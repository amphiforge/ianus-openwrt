#!/usr/bin/env python3
"""Verify the offline Ianus Netcraze NC-1812 export without executing target code."""

import argparse
import base64
import hashlib
import ipaddress
import json
import lzma
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import struct
import tarfile
import subprocess
import tempfile
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "openwrt/targets/vnext/netcraze/nc-1812"
SHARED = TARGET.parent.parent / "tp-link/archer-ax55-v1"
FEED = ROOT / "openwrt/feeds/ianus"
NC1812 = SimpleNamespace(**runpy.run_path(str(TARGET / "build/check-sysupgrade.py")))
require = NC1812.require
ARCH = "aarch64_cortex-a53"
RELEASE = "1.0.1"
CANDIDATE = "ianus-nc-1812"
VERSION_CODE = f"{NC1812.REVISION}-{CANDIDATE}"
PREFIX = f"openwrt-{CANDIDATE}-mediatek-filogic-{NC1812.PROFILE}"
IMAGE = PREFIX + "-squashfs-sysupgrade.bin"
MANIFEST = PREFIX + ".manifest"
FAILOVER = "dnsmasq-2.93-ordered-failover.patch"
APK = f"ianus-vnext-{RELEASE}-r1.apk"
RU_APK = "ianus-vnext-ru-1-r4.apk"
EXPORT = {
    IMAGE, MANIFEST, APK, RU_APK, "config.buildinfo", "version.buildinfo", "feeds.buildinfo",
    "profiles.json", FAILOVER, "native-apk-sha256.txt", "native-apk-files.sha256",
    "native-ru-helper.sha256", "awg-source.sha256",
}
CONTROLLER = "usr/sbin/ianus-vnext-controller"
RU_HELPER = "usr/libexec/ianus-vnext/ru-dataset"
PROGRAMS = (
    CONTROLLER, RU_HELPER, "usr/libexec/ianus-vnext/registry-init", "usr/libexec/ianus-http-relay",
    "usr/bin/ianus-ssh-import", "bin/busybox", "usr/bin/awg", "usr/bin/getrandom", "usr/sbin/dnsmasq",
    "sbin/usbmode", "usr/sbin/pppd", "usr/sbin/xl2tpd", "usr/sbin/uhttpd", "usr/libexec/ip-full",
)
DATASET = "usr/share/ianus-vnext/datasets"
BOARD_FILE = "etc/board.d/99-ianus-nc1812-access"
EXCLUDED = (
    "ianus-awg-manager", "ianus-awg-watchdog", "ianus-support", "ianus-remote-support",
    "ianus-managed", "ianus_managed", "support0", "ianus-vnext-support", "ianus_remote_support", "autossh",
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=NC1812.unique_fields)


def confined(root, name):
    """Refuse image symlinks in every parent, including absolute host links."""
    path = root
    parts = name.split("/")
    require(all(p not in ("", ".", "..") for p in parts), "invalid relative path")
    for part in parts[:-1]:
        path /= part
        require(not path.is_symlink(), "linked parent directory")
    return path / parts[-1]


def regular(root, name, executable=False):
    path = confined(root, name)
    require(not path.is_symlink() and path.is_file() and path.stat().st_size,
            f"missing or invalid file {name}")
    if executable:
        require(path.stat().st_mode & 0o111, f"missing executable mode on {name}")
    return path


def hashes(path):
    result = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64}) [ *]([A-Za-z0-9./_+-]+)", line)
        require(match, "invalid SHA-256 entry")
        expected, name = match.groups()
        name = name.removeprefix("./")
        require(name not in result and all(p not in ("", ".", "..") for p in name.split("/")),
                "invalid or duplicate checksum path")
        result[name] = expected
    return result


def check_export(output):
    sums = hashes(regular(output, "SHA256SUMS"))
    require(set(sums) == EXPORT, "wrong SHA256SUMS inventory")
    for name in sorted(EXPORT):
        require(digest(regular(output, name)) == sums[name], f"checksum mismatch for {name}")
    require(hashes(output / "native-apk-sha256.txt") == {APK: sums[APK]}, "wrong Ianus APK digest")
    for name in (APK, RU_APK):
        with (output / name).open("rb") as stream:
            require(stream.read(3) == b"ADB", f"invalid APK v3 header in {name}")
    require(sums[FAILOVER] == digest(SHARED / "build" / FAILOVER), "wrong dnsmasq patch")
    require(sums["feeds.buildinfo"] == digest(TARGET / "build/feeds.lock"), "wrong feed revisions")
    lock = (TARGET / "build/openwrt.lock").read_text(encoding="ascii").splitlines()
    commit = lock[0].split()[2]
    # The 25.12.6 release revision can differ from the hash of the source tag.
    require(commit == "64900e756efa667774214f9c6b17c113222e01f7", "unexpected OpenWrt commit")
    version = (output / "version.buildinfo").read_text(encoding="ascii").strip()
    match = re.fullmatch(r"r[0-9]+(?:\+[0-9]+)?-([a-f0-9]{7,40})", version)
    require(version == NC1812.REVISION or (match and commit.startswith(match[1])),
            "wrong OpenWrt build revision")
    archives = dict(line.split() for line in lock if line.startswith("dl/amneziawg"))
    require(len(archives) == 2 and hashes(output / "awg-source.sha256") == archives,
            "wrong AmneziaWG source archives")
    for package, version in (("amneziawg", "1.0.20260611"), ("amneziawg-tools", "1.0.20260618.2")):
        recipe = (FEED / package / "Makefile").read_text(encoding="utf-8")
        require(re.findall(r"(?m)^PKG_MIRROR_HASH:=(.*)$", recipe)
                == [archives[f"dl/{package}-{version}.tar.zst"]], "wrong AmneziaWG source pin")
    return sums


def check_profile(output, size, sha):
    info = read_json(output / "profiles.json")
    require(info["target"] == NC1812.TARGET and info["arch_packages"] == ARCH
            and info["version_code"] == VERSION_CODE and info["version_number"] == NC1812.OPENWRT
            and set(info["profiles"]) == {NC1812.PROFILE}, "wrong OpenWrt profile or version")
    board = info["profiles"][NC1812.PROFILE]
    require(board["supported_devices"] == [NC1812.BOARD] and board["image_prefix"] == PREFIX
            and board["file_size_limits"]["image"] == NC1812.FIRMWARE_BYTES
            and board["file_size_limits"]["kernel"] == NC1812.KERNEL_BYTES,
            "wrong NC-1812 device or size limit")
    images = [image for image in board["images"] if image["type"] == "sysupgrade"]
    require(images == [{"type": "sysupgrade", "filesystem": "squashfs", "name": IMAGE,
                        "size": size, "sha256": sha, "sha256_unsigned": sha}],
            "profiles.json does not match the sysupgrade bytes")
    kernel = info["linux_kernel"]
    require(kernel["version"] == NC1812.KERNEL and kernel["release"] == "1"
            and re.fullmatch("[0-9a-f]{32}", kernel["vermagic"]), "invalid kernel version or ABI")
    config = (output / "config.buildinfo").read_text(encoding="ascii").splitlines()
    profiles = [line for line in config if line.startswith("CONFIG_TARGET_mediatek_filogic_DEVICE_")
                and line.endswith("=y")]
    require(profiles == [f"CONFIG_TARGET_mediatek_filogic_DEVICE_{NC1812.PROFILE}=y"]
            and f'CONFIG_VERSION_CODE="{VERSION_CODE}"' in config
            and f'CONFIG_VERSION_NUMBER="{NC1812.OPENWRT}"' in config
            and "CONFIG_PACKAGE_ianus-vnext=y" in config
            and "CONFIG_SIGN_FIRMWARE=y" not in config and "CONFIG_TARGET_ROOTFS_INITRAMFS=y" not in config,
            "unexpected target, package or image options in config.buildinfo")
    return f"{NC1812.KERNEL}~{kernel['vermagic']}-r1"


def check_manifest(path, abi):
    packages = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-zA-Z0-9+_.-]+) - ([a-zA-Z0-9+_.~-]+)", line)
        require(match and match[1] not in packages, "invalid or duplicate package manifest entry")
        packages[match[1]] = match[2]
    expected = {
        "kernel": abi, "ianus-vnext": RELEASE + "-r1", "ianus-vnext-fw4": "1-r1",
        "ianus-vnext-ru": "1-r4", "kmod-amneziawg": NC1812.KERNEL + ".1.0.20260611-r1",
        "amneziawg-tools": "1.0.20260618.2-r1", "busybox": "1.37.0-r7",
        "dnsmasq": "2.93-r1", "ip-full": "6.18.0-r2", "nftables-json": "1.1.6-r2",
        "firewall4": "2025.03.17~b6e51575-r2", "wpad-basic-mbedtls": "2025.08.26~ca266cc2-r6",
        "usb-modeswitch": "2025.10.04~9b4d0a6e-r1", "libusb-1.0-0": "1.0.29-r1",
        "mt7988-wo-firmware": "20260221-r1", "mt7988-2p5g-phy-firmware": "20260221-r1",
        "netifd": "2026.02.26~cbb83a18-r2", "dropbear": "2025.89-r3",
        "rpcd": "2026.10.04~d99f703e-r1", "uhttpd": "2026.08.24~373145f7-r1",
    }
    for name in ("kmod-mii", "kmod-usb-net", "kmod-usb-net-cdc-ether", "kmod-usb3", "kmod-usb-xhci-mtk"):
        expected[name] = NC1812.KERNEL + "-r1"
    for name in ("kmod-mt7996e", "kmod-mt7992-firmware"):
        expected[name] = NC1812.KERNEL + ".2026.03.19~39c960c3-r3"
    for name in ("ppp", "ppp-mod-pppoe", "ppp-mod-pptp", "ppp-mod-pppol2tp"):
        expected[name] = "2.5.2-r4"
    for name in ("luci", "luci-app-firewall", "luci-app-package-manager", "luci-base", "luci-light",
                 "luci-mod-admin-full", "luci-mod-network", "luci-mod-status", "luci-mod-system",
                 "luci-proto-ppp", "luci-ssl", "luci-theme-bootstrap"):
        expected[name] = "26.288.56989~75a306d"
    for name, version in expected.items():
        require(packages.get(name) == version, f"missing or wrong package version for {name}")
    required = {"procd", "procd-ujail", "rpcd-mod-luci", "uhttpd-mod-ubus", "kmod-pppoe",
                "kmod-pptp", "kmod-pppol2tp", "curl", "ca-bundle"}
    for inventory in ("packages.generated.txt", "packages.target.txt"):
        for line in (TARGET / inventory).read_text(encoding="ascii").splitlines():
            if line.partition("#")[0].strip():
                required.add(line.split()[0])
    for name in sorted(required):
        require(name in packages, f"missing required package {name}")
    providers = {name for name in packages if name.startswith(("dnsmasq", "wpad"))}
    forbidden = {"wireguard-tools", "kmod-wireguard", "coredns", "nftables-nojson"}
    require(any(name.startswith("libustream-mbedtls") for name in packages), "missing mbedTLS provider")
    require(providers == {"dnsmasq", "wpad-basic-mbedtls"} and forbidden.isdisjoint(packages)
            and not any(flag in name for name in packages for flag in EXCLUDED),
            "unexpected runtime or competing package provider")
    return packages


def check_installed(database, packages, abi):
    """Compare every manifest record and exact kmod dependency to APK's installed database."""
    installed = {}
    modules = 0
    for block in database.read_bytes().strip().split(b"\n\n"):
        fields = {}
        for line in block.splitlines():
            if line[:2] in (b"P:", b"V:", b"A:", b"D:"):
                require(line[:1] not in fields, "duplicate APK database field")
                fields[line[:1]] = line[2:].decode("ascii")
        name, version, arch = fields[b"P"], fields[b"V"], fields[b"A"]
        require(name not in installed and arch in (ARCH, "noarch"), "unexpected APK architecture or duplicate")
        if name in ("kernel", "ianus-vnext", "ianus-vnext-ru", "amneziawg-tools"):
            require(arch == ARCH, "wrong target package architecture")
        installed[name] = version
        if name.startswith("kmod-"):
            deps = [dep for dep in fields.get(b"D", "").split() if re.match(r"kernel(?:[=~<>]|$)", dep)]
            require(arch == ARCH and deps == ["kernel=" + abi] and
                    version.startswith((NC1812.KERNEL + ".", NC1812.KERNEL + "-")),
                    "kmod has missing or incompatible kernel ABI")
            modules += 1
    require(installed == packages and installed.get("kernel") == abi and modules,
            "APK database differs from manifest or kernel ABI")
    return modules


def check_apk_files(root, files):
    """Bind the selected executables and every .ko to APK v3's installed file checksums."""
    seen = set()
    directory = name = None
    for line in regular(root, "lib/apk/db/installed").read_bytes().splitlines():
        if not line:
            directory = name = None
        elif line.startswith(b"F:"):
            directory, name = line[2:].decode("utf-8"), None
        elif line.startswith(b"R:"):
            name = f"{directory}/{line[2:].decode('utf-8')}"
        elif line.startswith(b"Z:") and name in files:
            # apk 3.0 writes the first 160 bits of each v3 SHA-256 using the Q1 encoding.
            checksum = bytes.fromhex(digest(regular(root, name)))[:20]
            require(name not in seen and line == b"Z:Q1" + base64.b64encode(checksum),
                    "installed executable or module checksum mismatch")
            seen.add(name)
    require(seen == files, "missing installed APK file checksum")


def check_sources(root):
    sources = {
        "usr/share/ianus-vnext/licenses/Jansson.txt": ROOT / "vendor/jansson/LICENSE",
        "usr/share/ianus-vnext/licenses/Ianus.txt": ROOT / "vnext/core/LICENSE.ianus",
        "usr/share/ianus-vnext/licenses/Ianus-RU.txt": ROOT / "vnext/core/LICENSE.ianus",
        "usr/share/ianus-vnext/licenses/Ianus-FW4.txt": FEED / "ianus-vnext-fw4/LICENSE.ianus",
        f"{DATASET}/ru-ipv4.txt": ROOT / "vnext/datasets/ru-ipv4.txt",
        f"{DATASET}/ru-ipv4.manifest.json": ROOT / "vnext/datasets/ru-ipv4.manifest.json",
        f"{DATASET}/ru-ipv4.LICENSE": ROOT / "vendor/ru/LICENSE.data",
    }
    for directory in ("table-pre", "chain-pre/forward_lan", "chain-pre/srcnat"):
        name = f"usr/share/nftables.d/{directory}/90-ianus-vnext-awg.nft"
        sources[name] = FEED / "ianus-vnext-fw4/files" / name
    for installed, source in {
        "etc/config/ianus": "ianus.config",
        "etc/init.d/ianus-vnext": "ianus-vnext.init",
        "etc/init.d/ianus-vnext-runtime": "ianus-vnext-runtime.init",
        "etc/uci-defaults/80-ianus-vnext": "ianus-vnext-defaults",
    }.items():
        sources[installed] = FEED / "ianus-v1/files" / source
    for installed, source in {
        "www/luci-static/resources/ianus-api.js": "ianus-api.js",
        "www/luci-static/resources/view/ianus-vnext.js": "ianus-view.js",
        "usr/share/ucode/ianus_api_vnext.uc": "ianus_api_vnext.uc",
        "usr/share/luci/menu.d/ianus-api.json": "ianus-api-menu.json",
        "usr/share/luci/menu.d/ianus-vnext.json": "ianus-view-menu.json",
        "usr/share/rpcd/acl.d/luci-app-ianus-vnext.json": "ianus-api-acl.json",
    }.items():
        sources[installed] = ROOT / "vnext/luci" / source
    sources["etc/uci-defaults/91-ianus-http-lan"] = TARGET / "files/etc/uci-defaults/91-ianus-http-lan"
    for installed, source in sources.items():
        require(digest(regular(root, installed)) == digest(source), f"source mismatch for {installed}")
    board = (TARGET / "files" / BOARD_FILE).read_bytes()
    marker = b"# IANUS_V1_INITIAL_LOGIN"
    shared = (SHARED / "files/etc/board.d/99-ianus-ax55-access").read_bytes()
    login = [line for line in shared.splitlines() if line.startswith(b"ucidef_set_root_password_hash ")]
    lan = b"ucidef_set_interface lan ipaddr '192.168.77.1' netmask '255.255.255.0'"
    require(b"if grep -q '^root::' /etc/shadow; then\n" + marker + b"\n    :\nfi" in board,
            "missing first-boot guard for a saved password")
    require(board.splitlines().count(lan) == board.splitlines().count(marker) == len(login) == 1
            and regular(root, BOARD_FILE, True).read_bytes() == board.replace(marker, login[0]),
            "unexpected NC-1812 first-boot LAN or administrator setup")
    for path in (root / "etc").rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        require(not path.name.endswith((".key", "_host_key")) and path.name != "authorized_keys"
                and not re.search(rb"(?m)^(?:-----BEGIN [^-]*PRIVATE KEY|\s*(?:PrivateKey|PresharedKey|Token)\s*=)",
                                  path.read_bytes()), "unexpected credential material")


def check_identity(root):
    marker = (f"IANUS_RELEASE={RELEASE}\nIANUS_CHANNEL=openwrt\nIANUS_TARGET={NC1812.PROFILE}\n"
              f"IANUS_OPENWRT_REVISION={NC1812.REVISION}\n").encode()
    require(regular(root, "etc/ianus_release").read_bytes() == marker, "unexpected Ianus release")
    release = regular(root, "etc/openwrt_release").read_text(encoding="ascii")
    for key, value in (("ID", "OpenWrt"), ("RELEASE", NC1812.OPENWRT), ("REVISION", NC1812.REVISION),
                       ("TARGET", NC1812.TARGET), ("ARCH", ARCH)):
        require(re.findall(rf"(?m)^DISTRIB_{key}=(.*)$", release) == [f"'{value}'"],
                f"unexpected DISTRIB_{key} in OpenWrt release")


def check_unprovisioned(root):
    def unreadable(error):
        raise error

    for _, dirs, files in os.walk(root, onerror=unreadable, followlinks=False):
        require(not any(flag in name.lower() for name in dirs + files for flag in EXCLUDED),
                "disallowed runtime present in rootfs")
    rules = confined(root, "usr/share/nftables.d/ruleset-post")
    require(not rules.is_symlink() and (not rules.exists() or rules.is_dir() and not any(
        "ianus" in entry.name.lower() or "awg" in entry.name.lower() for entry in rules.iterdir())),
        "unexpected extra Ianus or AWG rule")
    for name in ("etc/ianus-vnext", "etc/amneziawg", "etc/wireguard", "root/.ssh", "etc/ssh"):
        path = confined(root, name)
        require(not path.is_symlink() and (not path.exists() or path.is_dir() and not any(path.iterdir())),
                "unexpected provisioned application or SSH state")
    dropbear = confined(root, "etc/dropbear")
    require(not dropbear.is_symlink() and (not dropbear.exists() or not any(
        p.name == "authorized_keys" or p.name.endswith("_host_key") for p in dropbear.iterdir())),
        "unexpected provisioned Dropbear state")
    shadow = regular(root, "etc/shadow").read_bytes()
    require(re.findall(rb"(?m)^root:([^:]*):", shadow) in ([b""], [b"!"], [b"*"]),
            "unexpected initial root credential field")
    for name in ("etc/config/network", "etc/config/wireless"):
        path = confined(root, name)
        require(not path.is_symlink(), "linked network configuration")
        if path.exists():
            require(not re.search(rb"""(?m)^\s*option\s+['"]?(key|password|private_key)\b""", path.read_bytes()),
                    "unexpected provisioned network credential field")


def check_elf(path, module=False):
    data = path.read_bytes()
    types = (1,) if module else (2, 3)
    require(len(data) >= 52 and data.startswith(b"\x7fELF\x02\x01\x01")
            and data[16] in types and data[17:20] == b"\0\xb7\0", "expected little-endian AArch64 ELF64")
    if module:
        values = re.findall(rb"vermagic=([^\0]+)\0", data)
        require(len(values) == 1 and values[0].startswith(f"{NC1812.KERNEL} ".encode()),
                "wrong kernel module release")
        return values[0]


def check_modules(root):
    directory = confined(root, f"lib/modules/{NC1812.KERNEL}")
    require(not directory.is_symlink() and directory.is_dir(), "missing kernel module directory")
    names = {path.name for path in directory.glob("*.ko")}
    expected = {"mii.ko", "usbnet.ko", "cdc_ether.ko", "amneziawg.ko",
                "mt7996e.ko", "pppoe.ko", "pptp.ko", "l2tp_ppp.ko"}
    require(expected <= names, "missing AmneziaWG, wireless or WAN kernel module")
    require(all(re.fullmatch(r"[a-zA-Z0-9._+-]+\.ko", name) for name in names),
            "unexpected module filename")
    tags = {check_elf(regular(directory, name), module=True) for name in names}
    require(len(tags) == 1, "kernel modules disagree on Linux vermagic")
    require(regular(root, "etc/modules.d/30-amneziawg").read_bytes() == b"amneziawg\n",
            "wrong AmneziaWG autoload")
    return {f"lib/modules/{NC1812.KERNEL}/{name}" for name in names}


def check_modem(root):
    directory = confined(root, f"lib/modules/{NC1812.KERNEL}")
    for module, dependency in (("usbnet", b"mii"), ("cdc_ether", b"usbnet")):
        data = regular(directory, module + ".ko").read_bytes()
        deps = re.findall(rb"(?:^|\x00)depends=([^\x00]*)\x00", data)
        require(len(deps) == 1 and dependency in deps[0].split(b","), "missing USB module dependency")
        if module == "cdc_ether":
            # 64-bit struct usb_device_id with interface class 2, subclass 6, protocol 0.
            match = bytes.fromhex("80030000000000000000000000020600")
            require(any(data[i:i+16] == match for i in range(0, len(data) - 31, 8)),
                    "missing CDC Ethernet interface match")
    modes = read_json(regular(root, "etc/usb-mode.json"))
    rule = modes["devices"]["19d2:1225"]["*"]
    require(rule["mode"] == "StandardEject" and rule["t_vendor"] == 0x19d2
            and 0x1405 in rule["t_product"], "missing modem switch rule")
    autoload = regular(root, "etc/modules.d/usb-net-cdc-ether").read_text()
    require(any(line.replace("-", "_").split()[:1] == ["cdc_ether"] for line in autoload.splitlines()),
            "missing CDC Ethernet autoload")
    hooks = confined(root, "etc/hotplug.d/usb")
    require(hooks.is_dir() and not hooks.is_symlink() and any(
        b"usbmode" in regular(hooks, f.name).read_bytes() for f in hooks.iterdir()
        if not f.is_symlink() and f.is_file()), "missing USB modeswitch hotplug hook")


def check_runtime(root):
    for name in ("etc", "etc/uci-defaults", "etc/board.d", "usr", "usr/bin", "www"):
        mode = confined(root, name).lstat().st_mode
        require(stat.S_ISDIR(mode) and mode & 0o005 == 0o005, f"inaccessible directory {name}")
    for priority, service in (("12", "rpcd"), ("18", "ianus-vnext-runtime"), ("19", "dnsmasq"),
                              ("19", "dropbear"), ("19", "firewall"), ("20", "network"),
                              ("50", "uhttpd"), ("95", "ianus-vnext"), ("98", "sysntpd")):
        link = confined(root, f"etc/rc.d/S{priority}{service}")
        require(link.is_symlink() and str(link.readlink()) in (f"../init.d/{service}", f"/etc/init.d/{service}"),
                f"wrong startup link for {service}")
        regular(root, f"etc/init.d/{service}", True)
    require(len(re.findall(rb"""(?m)^\s*config\s+['"]?dnsmasq\b""", regular(root, "etc/config/dhcp").read_bytes()))
            == 1, "expected exactly one dnsmasq instance")
    for name in PROGRAMS:
        check_elf(regular(root, name, True))
    for name in ("etc/uci-defaults/80-ianus-vnext", "etc/uci-defaults/91-ianus-http-lan",
                 "etc/init.d/sysntpd", "www/cgi-bin/luci",
                 "usr/libexec/package-manager-call", "lib/netifd/proto/ppp.sh", "lib/netifd/proto/l2tp.sh"):
        regular(root, name, True)
    for name in ("mt7988/i2p5ge-phy-pmb.bin", "mt7988/mt7988_wo_0.bin",
                 "mt7988/mt7988_wo_1.bin", "mt7996/mt7992_wm.bin", "mt7996/mt7992_wa.bin"):
        regular(root, "lib/firmware/mediatek/" + name)
    for name in ("usr/share/luci/menu.d/luci-app-package-manager.json",
                 "usr/share/rpcd/acl.d/luci-app-package-manager.json",
                 "www/luci-static/resources/view/package-manager.js"):
        regular(root, name)
    for proto in ("pppoe", "pptp", "pppol2tp"):
        check_elf(regular(root, f"usr/lib/pppd/2.5.2/{proto}.so"))
    timeout = confined(root, "usr/bin/timeout")
    require(timeout.is_symlink() and str(timeout.readlink()) in ("../../bin/busybox", "/bin/busybox"),
            "missing BusyBox timeout applet")
    require(b"/tmp/ianus-ntp/history.sock\0" in regular(root, "bin/busybox").read_bytes(),
            "missing BusyBox NTP history")
    require(b"ordered-failover\0" in regular(root, "usr/sbin/dnsmasq").read_bytes(),
            "missing dnsmasq ordered failover")


def check_dataset(root):
    data = regular(root, f"{DATASET}/ru-ipv4.txt").read_bytes()
    info = read_json(regular(root, f"{DATASET}/ru-ipv4.manifest.json"))
    networks = [ipaddress.IPv4Network(line) for line in data.decode("ascii").splitlines()]
    require(networks and "".join(f"{net}\n" for net in networks).encode() == data
            and all(a.broadcast_address < b.network_address for a, b in zip(networks, networks[1:])),
            "noncanonical or overlapping RU dataset")
    measured = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "prefixes": len(networks), "addresses": sum(net.num_addresses for net in networks)}
    require(info["schema"] == "ianus-bundled-ru-ipv4-v1" and info["file"] == "ru-ipv4.txt"
            and all(info[k] == v for k, v in measured.items()), "RU dataset metadata mismatch")
    return {"version": info["version"], **measured}


def check_native(output, root):
    files = hashes(output / "native-apk-files.sha256")
    inventory = (TARGET / "verification/ianus-apk-files.txt").read_text(encoding="ascii").splitlines()
    require(sorted(files) == inventory, "unexpected Ianus APK file list")
    for name, sha in files.items():
        require(digest(regular(root, name)) == sha, f"native APK report mismatch for {name}")
    helper = digest(regular(root, RU_HELPER))
    require(hashes(output / "native-ru-helper.sha256") == {RU_HELPER: helper}, "wrong RU helper digest")
    config = files["etc/config/ianus"]
    declaration = "lib/apk/packages/ianus-vnext.conffiles"
    require(regular(root, declaration).read_bytes() == b"/etc/config/ianus\n"
            and regular(root, declaration + "_static").read_bytes() == f"/etc/config/ianus {config}\n".encode(),
            "wrong Ianus APK configuration declaration")
    return {"controller": files[CONTROLLER], "ru_helper": helper,
            "amneziawg": digest(regular(root, f"lib/modules/{NC1812.KERNEL}/amneziawg.ko")),
            "awg": digest(regular(root, "usr/bin/awg"))}


def verify(output, trusted, scratch):
    image = regular(output, IMAGE)
    with image.open("rb") as stream:
        data = stream.read(NC1812.FIRMWARE_BYTES + 1)
    require(len(data) <= NC1812.FIRMWARE_BYTES, "image exceeds NC1812 firmware partition")
    sha = hashlib.sha256(data).hexdigest()
    require(trusted is None or sha == trusted, "image differs from trusted SHA-256")
    sums = check_export(output)
    require(sums[IMAGE] == sha, "image changed during verification")
    abi = check_profile(output, len(data), sha)
    packages = check_manifest(output / MANIFEST, abi)
    layout = NC1812.check_image(data, scratch)
    root = scratch / "rootfs"
    result = subprocess.run(["unsquashfs", "-strict-errors", "-no-progress", "-no-xattrs", "-processors", "1",
                             "-excludes", "-d", root, scratch / "rootfs.squashfs", "dev/console"],
                            capture_output=True, timeout=90)
    require(result.returncode == 0 and not root.is_symlink() and root.is_dir(), "failed SquashFS extraction")
    check_identity(root)
    modules = check_installed(regular(root, "lib/apk/db/installed"), packages, abi)
    check_unprovisioned(root)
    check_sources(root)
    check_runtime(root)
    objects = check_modules(root)
    check_modem(root)
    check_apk_files(root, objects.union(PROGRAMS))
    components = check_native(output, root)
    return {"result": "PASS", "scope": "offline Netcraze NC-1812 sysupgrade verification",
            "release": RELEASE, "image": IMAGE, "image_bytes": len(data), "image_sha256": sha,
            "manifest_sha256": sums[MANIFEST], "kernel_abi": abi, "kmod_count": modules,
            "kernel_object_count": len(objects), "package_count": len(packages), "component_sha256": components,
            "ru_dataset": check_dataset(root), "usb_cdc_ether": True, **layout}


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Requires Python 3.11+, dtc, fdtget and unsquashfs.")
    parser.add_argument("output", type=Path, help="directory exported by scripts/build-nc1812")
    parser.add_argument("--image-sha256", help="trusted SHA-256 of the entire sysupgrade image")
    args = parser.parse_args()
    if args.image_sha256 is not None and not re.fullmatch("[0-9a-f]{64}", args.image_sha256):
        parser.error("--image-sha256 must be 64 lowercase hexadecimal digits")
    for tool in ("dtc", "fdtget", "unsquashfs"):
        if not shutil.which(tool):
            parser.exit(1, f"FAIL NC1812 verification: missing {tool}\n")
    try:
        with tempfile.TemporaryDirectory(prefix="ianus-verify-nc1812-") as directory:
            result = verify(args.output.resolve(strict=True), args.image_sha256, Path(directory))
    except NC1812.CheckError as error:
        parser.exit(1, f"FAIL NC1812 verification: {error}\n")
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, RuntimeError,
            struct.error, lzma.LZMAError, tarfile.TarError, subprocess.SubprocessError):
        parser.exit(1, "FAIL NC1812 verification: malformed or unreadable input\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
