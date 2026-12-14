#!/usr/bin/env python3
"""Verify a TP-Link Archer AX55 EU v1 build export offline."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import runpy
import shutil
import stat
import struct
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "openwrt/targets/vnext/tp-link/archer-ax55-v1"
APK_INVENTORY = TARGET / "verification/ianus-apk-files.txt"
CANDIDATE = "ianus-ax55-eu-v1"
IMAGE_SUFFIX = "-qualcommax-ipq50xx-tplink_archer-ax55-v1-squashfs-sysupgrade.bin"
IMAGE = f"openwrt-{CANDIDATE}{IMAGE_SUFFIX}"
MANIFEST = IMAGE.removesuffix("-squashfs-sysupgrade.bin") + ".manifest"
FAILOVER_PATCH = "dnsmasq-2.93-ordered-failover.patch"
DRIVER_PATCH = "pr25153-bb6ca03d.patch"
CONFFILES = "lib/apk/packages/ianus-vnext.conffiles"
STATIC_CONFFILES = f"{CONFFILES}_static"
APK_FILES = "native-apk-files.sha256"
APK_HASH = "native-apk-sha256.txt"
RU_HELPER = "usr/libexec/ianus-vnext/ru-dataset"
RU_HASH = "native-ru-helper.sha256"
CONTROLLER = "usr/sbin/ianus-vnext-controller"


class VerificationError(ValueError):
    """The build output failed an offline verification check."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path):
    def unique_keys(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON field")
        return result

    return json.loads(path.read_bytes(), object_pairs_hook=unique_keys)


def hashes(path, allow_directories=False):
    values = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64}) [ *]([A-Za-z0-9./_+-]+)", line)
        require(match, f"invalid SHA-256 entry in {path.name}")
        expected, name = match.groups()
        name = name.removeprefix("./")
        require(name not in values and all(part not in ("", ".", "..") for part in name.split("/"))
                and (allow_directories or "/" not in name), f"invalid or duplicate path in {path.name}")
        values[name] = expected
    require(values, f"empty checksum list {path.name}")
    return values


def check_export(output, rootfs_checker):
    versions = rootfs_checker["PACKAGE_VERSIONS"]
    apk = f"ianus-vnext-{versions['ianus-vnext']}.apk"
    ru_apk = f"ianus-vnext-ru-{versions['ianus-vnext-ru']}.apk"
    required = {IMAGE, MANIFEST, apk, ru_apk, APK_FILES, APK_HASH, RU_HASH,
                "config.buildinfo", "feeds.buildinfo", "version.buildinfo", "profiles.json",
                DRIVER_PATCH, FAILOVER_PATCH, "awg-source.sha256"}
    checksum_list = output / "SHA256SUMS"
    require(checksum_list.is_file() and not checksum_list.is_symlink(), "invalid build checksum list")
    sums = hashes(checksum_list)
    require(set(sums) == required, "unexpected file inventory in the build checksum list")
    for name in sorted(sums):
        file = output / name
        require(file.is_file() and not file.is_symlink() and digest(file) == sums[name],
                f"build checksum mismatch for {name}")
    require(hashes(output / APK_HASH) == {apk: sums[apk]}, "native Ianus APK checksum differs from the export")
    inputs = {"feeds.buildinfo": "feeds.lock", DRIVER_PATCH: DRIVER_PATCH, FAILOVER_PATCH: FAILOVER_PATCH}
    for exported, source in inputs.items():
        require(sums[exported] == digest(TARGET / "build" / source), f"{exported} differs from source")
    return sums, rootfs_checker["check_manifest"](output / MANIFEST), ru_apk


def check_profile(output, checker, image_size, image_hash):
    profile = checker["PROFILE"]
    revision = checker["REVISION"]
    lock = (TARGET / "build/openwrt.lock").read_text(encoding="ascii").splitlines()[0].split()
    require(len(lock) == 3 and lock[0] == "openwrt" and re.fullmatch(r"[a-f0-9]{40}", lock[2]),
            "invalid OpenWrt source pin")
    commit = lock[2]
    version_code = f"{revision}-{CANDIDATE}"
    profiles = read_json(output / "profiles.json")
    expected = {"arch_packages": "aarch64_cortex-a53", "git_commit": commit,
                "target": "qualcommax/ipq50xx", "version_code": version_code}
    for field, value in expected.items():
        require(profiles.get(field) == value, f"unexpected profiles.json {field}")
    kernel = profiles["linux_kernel"]
    require(kernel.get("version") == checker["KERNEL"] and kernel.get("release") == "1"
            and re.fullmatch(r"[a-f0-9]{32}", kernel.get("vermagic", "")), "unexpected kernel metadata")
    require(set(profiles["profiles"]) == {profile}, "unexpected OpenWrt profile inventory")
    board = profiles["profiles"][profile]
    require(board.get("supported_devices") == [checker["BOARD"]], "unexpected supported device")
    declared = [item for item in board["images"] if item.get("type") == "sysupgrade"]
    expected_image = {"type": "sysupgrade", "filesystem": "squashfs", "name": IMAGE, "size": image_size,
                      "sha256": image_hash, "sha256_unsigned": image_hash}
    require(declared == [expected_image], "profiles.json does not identify this exact sysupgrade image")
    config = (output / "config.buildinfo").read_text(encoding="ascii").splitlines()
    profiles_enabled = [line for line in config
                        if line.startswith("CONFIG_TARGET_qualcommax_ipq50xx_DEVICE_") and line.endswith("=y")]
    require(profiles_enabled == [f"CONFIG_TARGET_qualcommax_ipq50xx_DEVICE_{profile}=y"], "wrong build config profile")
    require("CONFIG_TARGET_ROOTFS_INITRAMFS=y" not in config and "CONFIG_SIGN_FIRMWARE=y" not in config,
            "unexpected initramfs or embedded firmware signing")
    # OpenWrt derives this count from the available history, including shallow builds.
    build_revision = re.fullmatch(r"r[0-9]+-([a-f0-9]{7,40})",
                                  (output / "version.buildinfo").read_text(encoding="ascii").strip())
    require(build_revision and commit.startswith(build_revision[1])
            and commit.startswith(revision.split("-", 1)[1]), "unexpected buildinfo revision")
    return kernel


def check_awg_sources(output):
    expected = {}
    for package in ("amneziawg", "amneziawg-tools"):
        recipe = ROOT / "openwrt/feeds/ianus" / package / "Makefile"
        text = recipe.read_text(encoding="utf-8")
        versions = re.findall(r"^PKG_VERSION:=([0-9.]+)$", text, flags=re.M)
        pins = re.findall(r"^PKG_MIRROR_HASH:=([0-9a-f]{64})$", text, flags=re.M)
        require(len(versions) == len(pins) == 1, f"missing or ambiguous source pin in the {package} recipe")
        expected[f"dl/{package}-{versions[0]}.tar.zst"] = pins[0]
    require(hashes(output / "awg-source.sha256", allow_directories=True) == expected,
            "AWG build sources differ from the package pin")


def check_ru(rootfs, checker):
    regular = checker["regular"]
    dataset = checker["DATASET"]
    data = regular(rootfs, f"{dataset}/ru-ipv4.txt").read_bytes()
    info = read_json(regular(rootfs, f"{dataset}/ru-ipv4.manifest.json"))
    require(info["schema"] == "ianus-bundled-ru-ipv4-v1" and info["file"] == "ru-ipv4.txt",
            "unexpected RU dataset schema or filename")
    networks = [ipaddress.IPv4Network(line) for line in data.decode("ascii").splitlines()]
    measured = {"version": info["version"], "prefixes": len(networks), "bytes": len(data),
                "addresses": sum(network.num_addresses for network in networks),
                "sha256": hashlib.sha256(data).hexdigest()}
    require(all(info[field] == value for field, value in measured.items()),
            "RU dataset metadata differs from the measured dataset")
    require(networks and "".join(f"{network}\n" for network in networks).encode("ascii") == data
            and all(a.broadcast_address < b.network_address for a, b in zip(networks, networks[1:])),
            "RU dataset is not canonical or contains overlaps")
    return measured


def check_rootfs(output, rootfs, checker):
    regular = checker["regular"]
    checker["check_rootfs"](rootfs)
    for name in (".", "etc", "etc/uci-defaults", "etc/board.d", "usr", "usr/bin", "www"):
        mode = (rootfs / name).lstat().st_mode
        require(stat.S_ISDIR(mode) and mode & 0o005 == 0o005, f"unexpected directory permissions for {name}")
    config_path = checker["IANUS_CONFIG"]
    config = regular(rootfs, config_path).read_bytes()
    require(b"config dns 'dns'\n\toption public_fallback '1'\n" in config,
            "unexpected public DNS reserve default")
    require(b"config awg_import 'awg_import'\n\toption allow_http_lan '1'\n" in config,
            "unexpected default AWG upload policy")
    require(regular(rootfs, CONFFILES).read_bytes() == f"/{config_path}\n".encode("ascii"),
            "unexpected Ianus APK conffiles declaration")
    config_digest = hashlib.sha256(config).hexdigest()
    require(regular(rootfs, STATIC_CONFFILES).read_bytes() ==
            f"/{config_path} {config_digest}\n".encode("ascii"), "unexpected Ianus APK conffile checksum")
    files = hashes(output / APK_FILES, allow_directories=True)
    require(set(files) == set(APK_INVENTORY.read_text(encoding="ascii").splitlines()),
            "native Ianus APK inventory differs")
    for name, expected in files.items():
        require(digest(regular(rootfs, name)) == expected, f"native APK report differs from rootfs for {name}")
    ru = digest(regular(rootfs, RU_HELPER, executable=True))
    require(hashes(output / RU_HASH, allow_directories=True) == {RU_HELPER: ru},
            "native RU helper digest differs from the rootfs")
    return files[CONTROLLER], ru, check_ru(rootfs, checker)


def verify(args, checker, rootfs_checker, scratch):
    output = args.output.resolve(strict=True)
    image = output / IMAGE
    require(image.is_file() and not image.is_symlink(), "missing or invalid sysupgrade image")
    with image.open("rb") as stream:
        data = stream.read(checker["SLOT_BYTES"] + 1)
    require(16 < len(data) <= checker["SLOT_BYTES"] * 9 // 10, "sysupgrade size violates the AX55 slot budget")
    image_hash = hashlib.sha256(data).hexdigest()
    require(args.image_sha256 is None or args.image_sha256 == image_hash, "unexpected trusted image SHA-256")
    sums, package_count, ru_apk = check_export(output, rootfs_checker)
    require(sums[IMAGE] == image_hash, "sysupgrade bytes differ from the build checksum")
    kernel = check_profile(output, checker, len(data), image_hash)
    check_awg_sources(output)

    signature = {"status": "NOT_CHECKED"}
    if args.signature is not None:
        signed_image = scratch / "image.bin"
        signed_image.write_bytes(data)
        signature = {"status": "VERIFIED", **checker["signature_receipt"](args, signed_image, scratch)}
    tar_end, firmware = checker["split_metadata"](data)
    checker["extract_payloads"](data, tar_end, scratch)
    fit, squashfs = scratch / "kernel.fit", scratch / "rootfs.squashfs"
    fit_result = checker["check_fit"](fit, scratch)
    release = rootfs_checker["RELEASE"]
    squashfs_result = checker["check_squashfs"](squashfs, release)
    ubi = checker["ubi_capacity"](fit.stat().st_size, squashfs.stat().st_size, 0)
    rootfs = scratch / "rootfs"
    checker["run"]("unsquashfs", ("-strict-errors", "-no-progress", "-no-xattrs", "-processors", "1",
                                 "-excludes", "-d", rootfs, squashfs, "dev/console"), "cannot extract SquashFS")
    controller, ru_helper, dataset = check_rootfs(output, rootfs, rootfs_checker)
    observed = {"image": image_hash, "manifest": sums[MANIFEST], "fit": fit_result["sha256"],
                "dtb": fit_result["dtb_sha256"], "rootfs": squashfs_result["sha256"],
                "rtl8365mb": squashfs_result["rtl8365mb_sha256"], "controller": controller,
                "ru_helper": ru_helper, "ru_apk": sums[ru_apk],
                "config": sums["config.buildinfo"], "feeds": sums["feeds.buildinfo"]}
    return {"result": "PASS", "scope": "offline AX55 artifact verification",
            "release": release, "image": IMAGE, "image_bytes": len(data), "image_sha256": image_hash,
            "firmware_metadata": firmware, "signature": signature, "package_count": package_count,
            "kernel": kernel, "ru_dataset": dataset,
            "modelled_overlay_remaining_bytes": ubi["rootfs_data"]["remaining_bytes"],
            "component_sha256": observed}


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Requires Python 3.11+, fdtget (device-tree-compiler), and unsquashfs. "
        "Detached signature verification additionally requires OpenSSL 3."))
    parser.add_argument("output", type=Path, help="directory exported by build-ax55")
    parser.add_argument("--image-sha256", help="trusted SHA-256 of the current sysupgrade image")
    parser.add_argument("--signature", type=Path, help="detached Ed25519 signature")
    parser.add_argument("--public-key", type=Path, help="Ed25519 public key in PEM form")
    parser.add_argument("--public-key-sha256", help="trusted SHA-256 of the public SPKI in DER form")
    args = parser.parse_args()
    if args.image_sha256 is not None and not re.fullmatch(r"[a-f0-9]{64}", args.image_sha256):
        parser.error("--image-sha256 must be 64 lowercase hexadecimal digits")
    signing = (args.signature, args.public_key, args.public_key_sha256)
    if any(signing):
        if not all(signing) or not re.fullmatch(r"[a-f0-9]{64}", args.public_key_sha256):
            parser.error("provide the signature, public key and 64-digit trusted public-key SHA-256 together")
    tools = ("fdtget", "unsquashfs", "openssl") if args.signature is not None else ("fdtget", "unsquashfs")
    for tool in tools:
        if shutil.which(tool) is None:
            parser.exit(1, f"FAIL AX55 offline verification: {tool} is missing\n")
    checker = runpy.run_path(str(TARGET / "build/check-sysupgrade.py"))
    rootfs_checker = runpy.run_path(str(TARGET / "build/check-rootfs.py"))
    try:
        with tempfile.TemporaryDirectory(prefix="ianus-verify-ax55-") as directory:
            result = verify(args, checker, rootfs_checker, Path(directory))
    except (VerificationError, checker["CheckError"], rootfs_checker["CheckError"]) as error:
        parser.exit(1, f"FAIL AX55 offline verification: {error}\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, tarfile.TarError, struct.error):
        parser.exit(1, "FAIL AX55 offline verification: malformed or unreadable input\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
