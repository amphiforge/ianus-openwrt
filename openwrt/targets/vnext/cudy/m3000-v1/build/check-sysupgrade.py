"""Offline stock U-Boot sysupgrade checks for Filogic M3000."""
import hashlib
import io
import json
import lzma
import re
import struct
import subprocess
import tarfile
import zlib

PROFILE = "cudy_m3000-v1"
BOARD = "cudy,m3000-v1"
OPENWRT = "25.12.5"
REVISION = "r33051-f5dae5ece4"
TARGET = "mediatek/filogic"
KERNEL = "6.12.94"
FIRMWARE_BYTES = 64 * 1024**2


class CheckError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise CheckError(message)


def unique_fields(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate JSON field")
    return dict(pairs)


def get(path, node, key, kind="s"):
    args = ["fdtget", "-t", kind, path, node, key]
    return subprocess.check_output(args, timeout=30).decode("ascii").strip()


def children(path, node):
    return subprocess.check_output(["fdtget", "-l", path, node], timeout=10).decode().split()


def payload(path, node):
    data = bytes(int(x, 16) for x in get(path, node, "data", "bx").split())
    algorithms = set()
    for name in children(path, node):
        child = node + "/" + name
        algorithm = get(path, child, "algo")
        algorithms.add(algorithm)
        expected = bytes(int(x, 16) for x in get(path, child, "value", "bx").split())
        observed = (struct.pack(">I", zlib.crc32(data)) if algorithm == "crc32"
                    else hashlib.new(algorithm, data).digest())
        require(observed == expected, "FIT hash mismatch")
    require("crc32" in algorithms and algorithms & {"sha1", "sha256"}, "missing FIT hashes")
    return data


def check_fit(path, dtb):
    cfg = "/configurations/" + get(path, "/configurations", "default")
    kernel = "/images/" + get(path, cfg, "kernel")
    tree = "/images/" + get(path, cfg, "fdt")
    require(set(children(path, "/images")) == {kernel.split("/")[-1], tree.split("/")[-1]},
            "unexpected FIT payload")
    require(get(path, kernel, "arch") == "arm64" and get(path, kernel, "compression") == "lzma"
            and get(path, kernel, "type") == "kernel" and get(path, tree, "type") == "flat_dt",
            "wrong kernel or DT type")
    raw = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 << 20)
    linux = raw.decompress(payload(path, kernel), 64 << 20)
    require(raw.eof and linux[56:60] == b"ARM\x64" and f"Linux version {KERNEL} ".encode() in linux,
            "wrong kernel architecture or version")
    dtb.write_bytes(payload(path, tree))
    require(get(dtb, "/", "compatible").split() == [BOARD, "mediatek,mt7981"]
            and get(dtb, "/", "model") == "Cudy M3000 v1/v2", "wrong device tree")
    dts = subprocess.check_output(["dtc", "-q", "-I", "dtb", "-O", "dts", dtb], timeout=10)
    ubi = re.findall(rb"partition@5c0000\s*\{([^}]+)\}", dts)
    require(len(ubi) == 1 and b'label = "ubi";' in ubi[0] and
            re.search(rb'reg = <0x0*5c0000 0x0*4000000>;', ubi[0]), "wrong UBI partition")
    require(b'ethernet-phy-ieee802.3-c45' in dts and b'yt8821' not in dts.lower(), "wrong PHY")
    require(b"ubootmod" not in dts.lower(), "wrong bootloader layout")
    return hashlib.sha256(dtb.read_bytes()).hexdigest()


def check_image(data, scratch):
    require(24 < len(data) <= FIRMWARE_BYTES, "invalid image length")
    magic, crc, kind, reserved, length = struct.unpack_from(">4sIB3sI", data, len(data) - 16)
    require((magic, kind, reserved) == (b"FWx0", 1, bytes(3)) and 24 < length < min(65536, len(data)),
            "wrong fwtool trailer")
    require(crc == zlib.crc32(data[:-16]) ^ 0xffffffff, "fwtool CRC mismatch")
    end = len(data) - length
    require(data[end:end + 8] == bytes(8), "wrong fwtool header")
    info = json.loads(data[end + 8:-16], object_pairs_hook=unique_fields)
    require(sorted(info["supported_devices"]) == sorted([BOARD, "R37"])
            and info["compat_version"] == "1.0" and "new_supported_devices" not in info,
            "wrong supported devices or compatibility")
    require(info["version"] == dict(dist="OpenWrt", version=OPENWRT, revision=REVISION,
                                    target=TARGET, board=PROFILE), "wrong image version")
    prefix = "sysupgrade-" + PROFILE
    with tarfile.open(fileobj=io.BytesIO(data[:end]), mode="r:") as archive:
        members = archive.getmembers()
        require(len(members) == 4 and {m.name for m in members} == {
            prefix, prefix + "/CONTROL", prefix + "/kernel", prefix + "/root"}, "unexpected sysupgrade tar")
        for member in members:
            require(member.isdir() if member.name == prefix else member.isfile()
                    and 0 < member.size <= end, "bad tar member")
        require(archive.extractfile(prefix + "/CONTROL").read() == f"BOARD={PROFILE}\n".encode(),
                "wrong CONTROL")
        fit = scratch / "fit"
        fit.write_bytes(archive.extractfile(prefix + "/kernel").read())
        squash = archive.extractfile(prefix + "/root").read()
    require(squash.startswith(b"hsqs"), "wrong filesystem")
    (scratch / "rootfs.squashfs").write_bytes(squash)
    return dict(dtb_sha256=check_fit(fit, scratch / "board.dtb"), kernel_fit_bytes=fit.stat().st_size,
                root_bytes=len(squash), board=BOARD, slot_bytes=FIRMWARE_BYTES)
