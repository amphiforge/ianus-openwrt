#!/usr/bin/env python3
"""Check the TP-Link Archer AX55 EU v1 rootfs and manifest without executing image files."""

import argparse
import os
from pathlib import Path
import re
import stat
import sys


TARGET = Path(__file__).resolve().parents[1]
ROOT = TARGET.parents[4]
RELEASE = "1.0.0"
NTP_HISTORY_SOCKET = b"/tmp/ianus-ntp/history.sock\0"
IANUS_CONFIG = "etc/config/ianus"
DATASET = "usr/share/ianus-vnext/datasets"
LUCI_VERSION = "26.325.26828~f372739"
LUCI_PACKAGES = (
    "luci", "luci-app-firewall", "luci-app-package-manager", "luci-base", "luci-lib-uqr",
    "luci-light", "luci-mod-admin-full", "luci-mod-network", "luci-mod-status", "luci-mod-system",
    "luci-proto-ipv6", "luci-proto-ppp", "luci-ssl", "luci-theme-bootstrap",
)
PACKAGE_VERSIONS = {
    "busybox": "1.38.0-r6",
    "dnsmasq": "2.93-r12",
    "amneziawg-tools": "1.0.20260618.2-r1",
    "kmod-amneziawg": "6.18.64.1.0.20260611-r1",
    "ianus-vnext": "1.0.0-r1",
    "ianus-vnext-fw4": "1-r1",
    "ianus-vnext-ru": "1-r3",
    "liblucihttp-ucode": "2023.03.15~9b5b683f-r1",
    "liblucihttp0": "2023.03.15~9b5b683f-r1",
    "rpcd": "2026.10.28~469d7852-r1",
    "rpcd-mod-luci": "20261111-r1",
    "uhttpd": "2026.11.05~93b05e0b-r1",
}
DISALLOWED_RUNTIME = (
    "ianus-awg-manager", "ianus-awg-watchdog", "ianus-support", "ianus-remote-support",
    "ianus-vnext-support", "ianus_remote_support", "autossh",
)
START_LINKS = {
    "S18ianus-vnext-runtime": "ianus-vnext-runtime",
    "S19dnsmasq": "dnsmasq",
    "S95ianus-vnext": "ianus-vnext",
}
EXECUTABLES = (
    "bin/busybox", "usr/bin/awg", "etc/uci-defaults/80-ianus-vnext",
    "etc/uci-defaults/91-ianus-http-lan", "etc/uci-defaults/92-ianus-ax55-wifi",
    "etc/board.d/99-ianus-ax55-access", "etc/init.d/sysntpd", "www/cgi-bin/luci",
    "usr/libexec/package-manager-call", "usr/sbin/uhttpd", "usr/libexec/ip-full",
)
IANUS_PROGRAMS = (
    "usr/bin/ianus-ssh-import",
    "usr/libexec/ianus-http-relay",
    "usr/libexec/ianus-vnext/registry-init",
    "usr/libexec/ianus-vnext/ru-dataset",
    "usr/sbin/ianus-vnext-controller",
)
FILES = (
    "lib/modules/6.18.64/amneziawg.ko",
    "usr/share/ucode/ianus_api_vnext.uc",
    "usr/share/luci/menu.d/ianus-api.json",
    "usr/share/luci/menu.d/ianus-vnext.json",
    "usr/share/rpcd/acl.d/luci-app-ianus-vnext.json",
    "usr/share/luci/menu.d/luci-app-package-manager.json",
    "usr/share/rpcd/acl.d/luci-app-package-manager.json",
    "www/luci-static/resources/ianus-api.js",
    "www/luci-static/resources/view/ianus-vnext.js",
    "www/luci-static/resources/view/package-manager.js",
)
OPENWRT_RELEASE = {
    "DISTRIB_REVISION": "r38511-6bd48701ef",
    "DISTRIB_TARGET": "qualcommax/ipq50xx",
    "DISTRIB_ARCH": "aarch64_cortex-a53",
}
SOURCE_FILES = {
    "etc/board.d/99-ianus-ax55-access": TARGET / "files/etc/board.d/99-ianus-ax55-access",
    "etc/uci-defaults/91-ianus-http-lan": TARGET / "files/etc/uci-defaults/91-ianus-http-lan",
    "etc/uci-defaults/92-ianus-ax55-wifi": TARGET / "files/etc/uci-defaults/92-ianus-ax55-wifi",
    "usr/share/ianus-vnext/licenses/Jansson.txt": ROOT / "vendor/jansson/LICENSE",
    "usr/share/ianus-vnext/licenses/Ianus.txt": ROOT / "vnext/core/LICENSE.ianus",
    "usr/share/ianus-vnext/licenses/Ianus-RU.txt": ROOT / "vnext/core/LICENSE.ianus",
    f"{DATASET}/ru-ipv4.txt": ROOT / "vnext/datasets/ru-ipv4.txt",
    f"{DATASET}/ru-ipv4.manifest.json": ROOT / "vnext/datasets/ru-ipv4.manifest.json",
    f"{DATASET}/ru-ipv4.LICENSE": ROOT / "vendor/ru/LICENSE.data",
}
for installed, source in {
    IANUS_CONFIG: "ianus.config",
    "etc/init.d/ianus-vnext": "ianus-vnext.init",
    "etc/init.d/ianus-vnext-runtime": "ianus-vnext-runtime.init",
    "etc/uci-defaults/80-ianus-vnext": "ianus-vnext-defaults",
}.items():
    SOURCE_FILES[installed] = ROOT / "openwrt/feeds/ianus/ianus-v1/files" / source
for installed, source in {
    "www/luci-static/resources/ianus-api.js": "ianus-api.js",
    "www/luci-static/resources/view/ianus-vnext.js": "ianus-view.js",
    "usr/share/ucode/ianus_api_vnext.uc": "ianus_api_vnext.uc",
    "usr/share/luci/menu.d/ianus-api.json": "ianus-api-menu.json",
    "usr/share/luci/menu.d/ianus-vnext.json": "ianus-view-menu.json",
    "usr/share/rpcd/acl.d/luci-app-ianus-vnext.json": "ianus-api-acl.json",
}.items():
    SOURCE_FILES[installed] = ROOT / "vnext/luci" / source


class CheckError(Exception):
    """An input did not match the expected AX55 layout."""


def require(condition, message):
    if not condition:
        raise CheckError(message)


def confined(root, relative):
    """Never follow an extracted image symlink into the host filesystem."""
    directory = root
    parts = Path(relative).parts
    for part in parts[:-1]:
        directory /= part
        require(not directory.is_symlink(), f"unexpected parent link for {relative}")
    return directory / parts[-1]


def regular(root, relative, executable=False):
    path = confined(root, relative)
    require(not path.is_symlink() and path.exists(), f"missing regular file {relative}")
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_size > 0, f"invalid file {relative}")
    if executable:
        require(meta.st_mode & 0o111, f"missing executable mode for {relative}")
    return path


def read_manifest(manifest):
    packages = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        name, sep, version = line.partition(" - ")
        require(sep and name and version and name not in packages, "invalid or duplicate manifest entry")
        packages[name] = version
    return packages


def check_manifest(manifest):
    packages = read_manifest(manifest)
    for name, version in PACKAGE_VERSIONS.items():
        require(packages.get(name) == version, f"missing or wrong manifest version for {name}")
    for name in LUCI_PACKAGES:
        require(packages.get(name) == LUCI_VERSION, f"missing or wrong approved LuCI version for {name}")
    require(any(name.startswith("libustream-mbedtls") for name in packages), "missing uhttpd TLS provider")
    dns_packages = {name for name in packages if name == "dnsmasq" or name.startswith("dnsmasq-")}
    require(dns_packages == {"dnsmasq"}, "manifest must contain one dnsmasq package")
    require(not any(flag in name for name in packages for flag in DISALLOWED_RUNTIME),
            "manifest contains a disallowed runtime package")
    return len(packages)


def check_startup(root):
    for entry, service in START_LINKS.items():
        link = confined(root, f"etc/rc.d/{entry}")
        require(link.is_symlink(), f"missing startup link for {service}")
        require(str(link.readlink()) in (f"../init.d/{service}", f"/etc/init.d/{service}"),
                f"unexpected startup link for {service}")
        regular(root, f"etc/init.d/{service}", executable=True)
    dhcp = regular(root, "etc/config/dhcp").read_text(encoding="ascii")
    instances = re.findall(r"(?m)^\s*config\s+['\"]?dnsmasq\b", dhcp)
    require(len(instances) == 1, "stock DHCP configuration must contain one dnsmasq instance")


def check_image_identity(root):
    marker = regular(root, "etc/ianus_release").read_bytes()
    require(marker == (TARGET / "files/etc/ianus_release").read_bytes(),
            "unexpected Ianus release identity")
    release = regular(root, "etc/openwrt_release").read_text(encoding="ascii")
    for key, expected in OPENWRT_RELEASE.items():
        values = re.findall(rf"(?m)^{key}=([^\r\n]+)$", release)
        variants = (expected, f"'{expected}'", f'"{expected}"')
        require(len(values) == 1 and values[0] in variants, f"wrong OpenWrt identity for {key}")


def walk_error(_error):
    raise CheckError("could not enumerate all image paths")


def check_unprovisioned(root):
    for _, directories, files in os.walk(root, onerror=walk_error, followlinks=False):
        require(not any(flag in name for name in directories + files for flag in DISALLOWED_RUNTIME),
                "rootfs contains a disallowed runtime path")
    for relative in ("etc/ianus-vnext", "etc/amneziawg", "root/.ssh", "etc/ssh"):
        path = confined(root, relative)
        require(not path.is_symlink(), "rootfs contains a provisioned-state link")
        require(not path.exists() or (path.is_dir() and not any(path.iterdir())),
                "rootfs contains preprovisioned application or SSH files")
    dropbear = confined(root, "etc/dropbear")
    require(not dropbear.is_symlink(), "rootfs contains a Dropbear state link")
    if dropbear.exists():
        require(not any(name.name.endswith("_host_key") or name.name == "authorized_keys"
                        for name in dropbear.iterdir()), "rootfs contains preprovisioned Dropbear keys")
    shadow = regular(root, "etc/shadow").read_text(encoding="ascii")
    root_entries = [entry.split(":") for entry in shadow.splitlines() if entry.startswith("root:")]
    require(len(root_entries) == 1 and root_entries[0][1] in ("", "!", "*"),
            "rootfs contains an unexpected root credential field")
    for relative in ("etc/config/wireless", "etc/config/network"):
        path = confined(root, relative)
        require(not path.is_symlink(), "rootfs contains a network configuration link")
        if path.exists():
            text = regular(root, relative).read_text(encoding="ascii")
            require(not re.search(r"(?m)^\s*option\s+['\"]?(?:key|password|private_key)\b", text),
                    "rootfs contains a preprovisioned network credential field")


def check_rootfs(root):
    check_image_identity(root)
    check_startup(root)
    for name in EXECUTABLES:
        regular(root, name, executable=True)
    for name in IANUS_PROGRAMS:
        with regular(root, name, executable=True).open("rb") as stream:
            header = stream.read(64)
        require(len(header) == 64 and header.startswith(b"\x7fELF\x02\x01\x01")
                and header[16:18] in (b"\x02\x00", b"\x03\x00") and header[18:20] == b"\xb7\x00",
                f"{name} is not an AArch64 executable")
    for name in FILES:
        regular(root, name)
    for installed, source in SOURCE_FILES.items():
        path = regular(root, installed)
        require(path.read_bytes() == source.read_bytes(), f"installed file differs from source for {installed}")
    board = regular(root, "etc/board.d/99-ianus-ax55-access")
    lan = b"ucidef_set_interface lan ipaddr '192.168.77.1' netmask '255.255.255.0'"
    require(board.read_bytes().splitlines().count(lan) == 1, "unexpected AX55 LAN gateway")
    require(NTP_HISTORY_SOCKET in regular(root, "bin/busybox").read_bytes(),
            "BusyBox lacks the Ianus NTP history socket")
    sysntpd = regular(root, "etc/init.d/sysntpd").read_text(encoding="ascii")
    require(re.search(r"(?m)^start_service\(\)", sysntpd)
            and re.search(r"(?m)^\s*procd_set_param command\s+", sysntpd)
            and re.search(r"\bntpd\b", sysntpd), "unexpected sysntpd startup script")
    require(b"ordered-failover\0" in regular(root, "usr/sbin/dnsmasq", executable=True).read_bytes(),
            "installed dnsmasq lacks ordered failover")
    check_unprovisioned(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        root = args.rootfs.resolve(strict=True)
        require(root.is_dir() and root != Path(root.anchor), "rootfs must be a separate extracted directory")
        check_manifest(args.manifest)
        check_rootfs(root)
    except CheckError as error:
        print(f"FAIL AX55 offline rootfs: {error}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError, RuntimeError):
        # A path or decoded input can contain data supplied by the image.
        print("FAIL AX55 offline rootfs: input could not be read", file=sys.stderr)
        return 1
    print("PASS AX55 offline rootfs and manifest checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
