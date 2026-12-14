#!/usr/bin/env python3
"""Exercise native dnsmasq DNS failover using only synthetic IPv4 loopback."""

import argparse
from contextlib import contextmanager, ExitStack
from pathlib import Path
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time


CLIENT = "127.0.0.1"
DISTINCT_SOURCES = sys.platform.startswith("linux")
LOOPBACK = "lo" if DISTINCT_SOURCES else "lo0"
WAN_SOURCE = "127.0.0.21" if DISTINCT_SOURCES else CLIENT
AWG_SOURCE = "127.0.0.22" if DISTINCT_SOURCES else CLIENT
PRIMARY = "127.0.0.11" if DISTINCT_SOURCES else CLIENT
RESERVE = "127.0.0.12" if DISTINCT_SOURCES else CLIENT
AWG = "127.0.0.13" if DISTINCT_SOURCES else CLIENT
ZONE = "ianus.test"
READY = "ready.ianus.test"
QUERY_NAME = "query.ianus.test"
READY_ADDR = "192.0.2.1"
WAN_ANSWER = "192.0.2.11"
RESERVE_ANSWER = "192.0.2.12"
AWG_ANSWER = "192.0.2.13"
IDENTIFIER = 0x5E71
HEADER = struct.Struct("!6H")
RR = struct.Struct("!HHIH")
CLIENT_LIMIT = 11.0
NO_ROUTE_LIMIT = 2.0
ORDERED = ("strict-order", "fast-dns-retry=500,8000", "ordered-failover")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"


def after_name(packet, cursor):
    while cursor < len(packet):
        count = packet[cursor]
        cursor += 1
        if not count:
            return cursor
        if count & 0xC0 == 0xC0:
            require(cursor < len(packet), "truncated DNS compression pointer")
            return cursor + 1
        require(count <= 63, "invalid DNS label")
        cursor += count
    raise RuntimeError("unterminated DNS name")


def question_end(packet):
    require(len(packet) >= HEADER.size and HEADER.unpack_from(packet)[2] == 1, "invalid DNS question count")
    end = after_name(packet, HEADER.size) + 4
    require(end <= len(packet) and packet[end - 4:end] == b"\x00\x01\x00\x01", "expected an A IN question")
    return end


def query(name):
    return HEADER.pack(IDENTIFIER, 0x0100, 1, 0, 0, 0) + encode_name(name) + b"\x00\x01\x00\x01"


def reply(packet, action, address):
    end = question_end(packet)
    if action == "silent":
        return None
    rcode = {"answer": 0, "nxdomain": 3, "nodata": 0, "servfail": 2, "refused": 5}[action]
    positive = action == "answer"
    negative = action in {"nxdomain", "nodata"}
    ident = HEADER.unpack_from(packet)[0]
    response = HEADER.pack(ident, 0x8180 | rcode, 1, int(positive), int(negative), 0)
    response += packet[HEADER.size:end]
    if positive:
        response += b"\xc0\x0c" + RR.pack(1, 1, 42, 4) + socket.inet_aton(address)
    if negative:
        soa = encode_name("ns." + ZONE) + encode_name("hostmaster." + ZONE)
        soa += struct.pack("!5I", 20261202, 60, 30, 120, 42)
        response += encode_name(ZONE) + RR.pack(6, 1, 42, len(soa)) + soa
    return response


def result(packet, request):
    end = question_end(packet)
    ident, flags, _, answers, nameservers, additional = HEADER.unpack_from(packet)
    require(ident == IDENTIFIER and flags & 0x8000 and not flags & 0x0200, "bad DNS response header")
    require(packet[HEADER.size:end].lower() == request[HEADER.size:].lower(), "wrong DNS response question")
    records = []
    for _ in range(answers + nameservers + additional):
        header = after_name(packet, end)
        require(header + RR.size <= len(packet), "short DNS RR")
        rrtype, rrclass, _, size = RR.unpack_from(packet, header)
        data = header + RR.size
        end = data + size
        require(end <= len(packet), "short DNS RR data")
        records.append((rrtype, rrclass, data, end))
    rcode = flags & 15
    if rcode == 0 and answers == 1:
        rrtype, rrclass, data, end = records[0]
        require((rrtype, rrclass, end - data) == (1, 1, 4), "unexpected positive DNS answer")
        return socket.inet_ntoa(packet[data:end])
    if rcode in (0, 3) and answers == 0:
        soa = [(start, stop) for kind, cls, start, stop in records[:nameservers] if (kind, cls) == (6, 1)]
        require(len(soa) == 1, "expected exactly one authority SOA for negative DNS response")
        start, stop = soa[0]
        serial = after_name(packet, after_name(packet, start))
        require(stop - serial == 20 and struct.unpack_from("!I", packet, serial)[0] == 20261202,
                "unexpected negative DNS authority")
        return "nxdomain" if rcode == 3 else "nodata"
    return {2: "servfail", 5: "refused"}.get(rcode, f"rcode-{rcode}")


def recv_exact(connection, count):
    data = bytearray()
    while len(data) < count:
        part = connection.recv(count - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


def recv_tcp(connection):
    size = int.from_bytes(recv_exact(connection, 2), "big")
    require(HEADER.size <= size <= 4096, "invalid DNS TCP frame size")
    return recv_exact(connection, size)


def tcp_frame(packet):
    return len(packet).to_bytes(2, "big") + packet


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, listener = self.request
        response = self.server.answer(packet, "udp", self.client_address[0])
        if response is not None:
            listener.sendto(response, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        try:
            packet = recv_tcp(self.request)
        except (EOFError, OSError):
            return
        response = self.server.answer(packet, "tcp", self.client_address[0])
        if response is None:
            self.server.stopping.wait(CLIENT_LIMIT)
        else:
            self.request.sendall(tcp_frame(response))


@contextmanager
def upstream(host, role, action, address, trace):
    stopping = threading.Event()

    def answer(packet, protocol, origin):
        question = packet[HEADER.size:question_end(packet)].lower()
        body = reply(packet, action, address)
        trace.append((role, protocol, origin, question))
        return body

    with socketserver.ThreadingTCPServer((host, 0), TCPHandler) as tcp:
        with socketserver.ThreadingUDPServer(tcp.server_address, UDPHandler) as udp:
            threads = []
            for server in (tcp, udp):
                server.answer = answer
                server.stopping = stopping
                worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
                worker.start()
                threads.append(worker)
            try:
                yield tcp.server_address[1]
            finally:
                stopping.set()
                for server in (tcp, udp):
                    server.shutdown()
                for worker in threads:
                    worker.join()


def ask(port, protocol, name, timeout):
    request = query(name)
    stream = protocol == "tcp"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as client:
            client.settimeout(timeout)
            client.connect((CLIENT, port))
            client.sendall(tcp_frame(request) if stream else request)
            return result(recv_tcp(client) if stream else client.recv(4096), request)
    except socket.timeout:
        return "timeout"
    except (EOFError, ConnectionResetError, ConnectionRefusedError):
        return "closed"


@contextmanager
def resolver(binary, network, servers):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((CLIENT, 0))
        port = listener.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="ianus-dns-failover-") as directory:
        config = Path(directory) / "dnsmasq.conf"
        config.write_text("\n".join((
            f"port={port}", f"interface={LOOPBACK}", f"listen-address={CLIENT}", "bind-interfaces",
            "no-resolv", "no-hosts", "no-poll", "cache-size=0", "log-facility=-",
            f"pid-file={Path(directory) / 'dnsmasq.pid'}",
            f"address=/{READY}/{READY_ADDR}", *network,
            *(f"server={host}#{upstream_port}@{source}" for host, upstream_port, source in servers),
        )) + "\n", encoding="ascii")
        with tempfile.TemporaryFile() as logs:
            daemon = subprocess.Popen(
                [str(binary), "--keep-in-foreground", f"--conf-file={config}"],
                stdout=logs, stderr=logs, start_new_session=True,
            )
            try:
                ready = time.monotonic() + 2.0
                while time.monotonic() < ready and daemon.poll() is None:
                    if ask(port, "udp", READY, 0.05) == READY_ADDR:
                        break
                    time.sleep(0.025)
                else:
                    logs.seek(0)
                    diagnostic = logs.read(1500).decode(errors="replace").strip()
                    raise RuntimeError(f"dnsmasq startup failed: {diagnostic}")
                yield port
            finally:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(daemon.pid, sig)
                    except ProcessLookupError:
                        break
                    try:
                        daemon.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                daemon.wait(timeout=2)


def scenario(binary, stock, mode, primary_action, reserve_action, protocol):
    trace = []
    normal = mode == "direct-enabled"
    flags = ()
    if normal:
        flags = ORDERED[:-1] if stock else ORDERED
    with ExitStack() as stack:
        # Keep a live public-server canary even when the policy excludes it.
        fallback = stack.enter_context(upstream(RESERVE, "reserve", reserve_action, RESERVE_ANSWER, trace))
        if mode == "guarded":
            awg = stack.enter_context(upstream(AWG, "awg", primary_action, AWG_ANSWER, trace))
            servers = [(AWG, awg, AWG_SOURCE)]
        else:
            primary = stack.enter_context(upstream(PRIMARY, "primary", primary_action, WAN_ANSWER, trace))
            servers = [(PRIMARY, primary, WAN_SOURCE)]
            if normal:
                servers.append((RESERVE, fallback, WAN_SOURCE))
        port = stack.enter_context(resolver(binary, flags, servers))
        started = time.monotonic()
        observed = ask(port, protocol, QUERY_NAME, CLIENT_LIMIT if normal else NO_ROUTE_LIMIT)
        elapsed_ms = int((time.monotonic() - started) * 1000)
    return observed, trace, elapsed_ms


def check(binary, stock, mode, action, reserve, protocol):
    observed, trace, elapsed_ms = scenario(binary, stock, mode, action, reserve, protocol)
    expected_role = "awg" if mode == "guarded" else "primary"
    expected_source = AWG_SOURCE if mode == "guarded" else WAN_SOURCE
    expected_main = AWG_ANSWER if mode == "guarded" else WAN_ANSWER
    expected_question = query(QUERY_NAME)[HEADER.size:]
    failover = mode == "direct-enabled" and action in {"refused", "servfail", "silent"}
    require(trace and trace[0] == (expected_role, protocol, expected_source, expected_question),
            f"missing primary-first query: {trace}")
    require(all(event[1:] == (protocol, expected_source, expected_question) for event in trace),
            f"unexpected upstream protocol, source or question: {trace}")
    reached_reserve = any(event[0] == "reserve" for event in trace)
    if failover:
        expected = RESERVE_ANSWER if reserve == "answer" else reserve
        passed = reached_reserve and observed == expected
    else:
        require(not reached_reserve, "unexpected access to the public reserve")
        expected = {"answer": expected_main, "nxdomain": "nxdomain", "nodata": "nodata"}.get(action)
        passed = observed == expected if expected is not None else observed in {"timeout", "closed", "servfail", "refused"}
    status = "PASS" if passed else "STOCK_BLOCKED" if stock and failover else "FAIL"
    print(f"DNS failover: status={status} mode={mode} proto={protocol} primary={action}"
          f" reserve={reserve} result={observed} reserve_reached={int(reached_reserve)}"
          f" primary_first=1 elapsed_ms={elapsed_ms}", flush=True)
    require(passed or (stock and failover), f"unexpected DNS result {observed}")
    return int(not passed)


def exhausted(binary, protocol):
    observed, trace, elapsed_ms = scenario(binary, False, "direct-enabled", "silent", "silent", protocol)
    require([event[0] for event in trace] == ["primary", "reserve"] and observed in {"servfail", "refused"},
            f"missing bounded result from two silent servers: {observed}, {trace}")
    require(elapsed_ms < 8000, f"error exceeded total budget: {elapsed_ms} ms")
    print(f"DNS failover: exhausted={protocol} result={observed} elapsed_ms={elapsed_ms}", flush=True)


def maximum_pool(binary, protocol):
    trace = []
    roles = [f"peer{index}" for index in range(10)]
    with ExitStack() as stack:
        servers = []
        for index, role in enumerate(roles):
            action = "answer" if index == len(roles) - 1 else "silent"
            port = stack.enter_context(upstream(PRIMARY, role, action, RESERVE_ANSWER, trace))
            servers.append((PRIMARY, port, WAN_SOURCE))
        port = stack.enter_context(resolver(binary, ORDERED, servers))
        started = time.monotonic()
        observed = ask(port, protocol, QUERY_NAME, CLIENT_LIMIT)
        elapsed_ms = int((time.monotonic() - started) * 1000)
    require(observed == RESERVE_ANSWER and [event[0] for event in trace] == roles and elapsed_ms < 8000,
            f"last server did not answer within budget: {observed}, {trace}, {elapsed_ms} ms")
    print(f"DNS failover: max_pool={protocol} upstreams=10 elapsed_ms={elapsed_ms}", flush=True)


def run(binary, stock):
    stock_failures = 0
    for protocol in ("udp", "tcp"):
        for action in ("answer", "nxdomain", "nodata"):
            check(binary, stock, "direct-enabled", action, "answer", protocol)
        for action in ("silent", "refused", "servfail"):
            for reserve in ("answer", "nxdomain", "nodata"):
                stock_failures += check(binary, stock, "direct-enabled", action, reserve, protocol)
        for mode in ("direct-optout", "guarded"):
            check(binary, stock, mode, "answer", "answer", protocol)
            check(binary, stock, mode, "silent", "answer", protocol)
        if not stock:
            exhausted(binary, protocol)
            maximum_pool(binary, protocol)
    require(not stock or stock_failures > 0, "stock unexpectedly passed every failover case")
    print(f"DNS failover: terminal=0 stock_blocked={stock_failures}")


def self_test():
    request = query(QUERY_NAME)
    for action, expected in (("answer", WAN_ANSWER), ("refused", "refused"), ("servfail", "servfail"),
                             ("nxdomain", "nxdomain"), ("nodata", "nodata")):
        require(result(reply(request, action, WAN_ANSWER), request) == expected, f"wire fixture failed: {action}")
    require(reply(request, "silent", WAN_ANSWER) is None, "silence fixture answered")
    print("DNS failover: self_test=PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--dnsmasq", type=Path, help="native dnsmasq executable with ordered-failover")
    action.add_argument("--self-test", action="store_true", help="check the synthetic wire fixture only")
    parser.add_argument("--expect-stock-failures", action="store_true", help="omit ordered-failover and observe baseline")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
        else:
            require(DISTINCT_SOURCES or sys.platform == "darwin", "loopback fixture supports Linux and macOS")
            binary = args.dnsmasq.resolve(strict=True)
            version = subprocess.run([str(binary), "--version"], check=True, timeout=3, capture_output=True, text=True)
            print(f"DNS failover: binary={version.stdout.splitlines()[0]}", flush=True)
            print(f"DNS failover: distinct_source_addresses={int(DISTINCT_SOURCES)}", flush=True)
            run(binary, args.expect_stock_failures)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"DNS failover: error={error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
