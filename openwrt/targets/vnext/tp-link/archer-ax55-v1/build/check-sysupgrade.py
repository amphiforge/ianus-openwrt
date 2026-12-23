#!/usr/bin/env python3
"""Check an AX55 sysupgrade, its FIT and SquashFS, and an optional Ed25519 signature."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib


PROFILE = "tplink_archer-ax55-v1"
BOARD = "tplink,archer-ax55-v1"
REVISION = "r38511-6bd48701ef"
KERNEL = "6.18.64"
CONFIG = "config@mp03.3"
ROOT_ARGUMENT = "root=/dev/ubiblock0_1"
RELEASE = "1.0.1"
PATCH_MARKER = b"SerDes brought up after %s link up\n\0"
AUTOLOAD = "42-dsa-rtl8365mb"

SLOT_BYTES = 42 * 1024 * 1024
PEB_BYTES = 128 * 1024
LEB_BYTES = PEB_BYTES - 2 * 2048
UBI_INTERNAL_PEBS = 4  # Two layout copies, wear levelling, atomic LEB changes.
BAD_BLOCK_BUDGET_PEBS = 20  # 20 per 1024 PEBs of the 128 MiB NAND chip.
PROVISIONING_BYTES = 128 * 1024  # Default sysupgrade creates this at the last volume ID.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class CheckError(ValueError):
    """The image did not pass the AX55 checks."""


def require(condition, message):
    if not condition:
        raise CheckError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run(tool, args, failure):
    try:
        return subprocess.run([tool, *map(str, args)], check=True,
                              capture_output=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        raise CheckError(f"{failure} ({tool})") from None


def parse_verification_args(parser, *, require_image_hash):
    parser.add_argument("--image-sha256", required=require_image_hash, help="trusted SHA-256 of the sysupgrade image")
    signing = parser.add_argument_group("detached signature", "For signed releases supply all three options.")
    signing.add_argument("--signature", type=Path, help="detached Ed25519 signature")
    signing.add_argument("--public-key", type=Path, help="Ed25519 public key in PEM form")
    signing.add_argument("--public-key-sha256", help="trusted SHA-256 of the public SPKI in DER form")
    args = parser.parse_args()
    supplied = (args.signature is not None, args.public_key is not None, args.public_key_sha256 is not None)
    if any(supplied) and not all(supplied):
        parser.error("--signature, --public-key and --public-key-sha256 must be given together")
    for digest in (args.image_sha256, args.public_key_sha256):
        if digest is not None and not re.fullmatch(r"[0-9a-f]{64}", digest):
            parser.error("SHA-256 inputs must be 64 lowercase hexadecimal digits")
    return args


def signature_receipt(args, data, scratch):
    if args.signature is None:
        return {"status": "NOT_CHECKED", "verified": False, "mode": "unsigned-build",
                "note": "No detached signature supplied. SHA-256 does not authenticate the publisher."}
    der = run("openssl", ("pkey", "-pubin", "-in", args.public_key, "-outform", "DER"),
              "could not read the public key")
    require(len(der) == 44 and der.startswith(ED25519_SPKI_PREFIX), "expected an Ed25519 public key")
    require(sha256(der) == args.public_key_sha256, "unexpected public key SHA-256")
    signature = args.signature.read_bytes()
    require(len(signature) == 64, "invalid Ed25519 signature size")
    image = scratch / "image.bin"
    image.write_bytes(data)
    public_key = scratch / "public.der"
    signature_copy = scratch / "image.sig"
    public_key.write_bytes(der)
    signature_copy.write_bytes(signature)
    run("openssl", ("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey",
                    public_key, "-sigfile", signature_copy, "-in", image),
        "image signature did not verify")
    return {"status": "VERIFIED", "algorithm": "Ed25519", "public_key_spki_sha256": sha256(der),
            "detached_signature_sha256": sha256(signature), "verified": True}


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate firmware metadata field")
    return result


def split_metadata(data):
    # OpenWrt fwtool INFO trailer, including its CRC over all preceding bytes.
    magic, checksum, info_type, reserved, length = struct.unpack_from(">4sIB3sI", data, len(data) - 16)
    require((magic, info_type, reserved) == (b"FWx0", 1, b"\0" * 3), "invalid fwtool INFO trailer")
    require(24 < length <= 65536 and len(data) > length, "invalid fwtool INFO length")
    require(checksum == (zlib.crc32(memoryview(data)[:-16]) ^ 0xFFFFFFFF), "fwtool CRC mismatch")
    start = len(data) - length
    require(data[start:start + 8] == b"\0" * 8, "invalid fwtool INFO header")
    metadata = json.loads(data[start + 8:-16], object_pairs_hook=unique_object)
    require(isinstance(metadata, dict) and metadata.get("metadata_version") == "1.1"
            and metadata.get("compat_version") == "1.0" and metadata.get("supported_devices") == [BOARD],
            "firmware metadata does not identify the exact AX55 profile")
    version = {"dist": "OpenWrt", "version": "SNAPSHOT", "revision": REVISION,
               "target": "qualcommax/ipq50xx", "board": PROFILE}
    require(metadata.get("version") == version, "unexpected OpenWrt version or target in firmware metadata")
    return start, metadata


def extract_payloads(data, tar_end, scratch):
    # Only fixed filenames can reach the filesystem. The tar itself is never extracted.
    directory = f"sysupgrade-{PROFILE}"
    expected = [directory, f"{directory}/CONTROL", f"{directory}/kernel", f"{directory}/root"]
    with tarfile.open(fileobj=io.BytesIO(data[:tar_end]), mode="r:") as archive:
        members = archive.getmembers()
        require([member.name for member in members] == expected, "unexpected or duplicate sysupgrade tar members")
        require(members[0].isdir() and members[0].size == 0, "missing sysupgrade board directory")
        offset = 0
        for member in members:
            require(member.offset == offset and member.offset_data == offset + 512 and not member.pax_headers,
                    "unexpected sysupgrade tar extension")
            offset = member.offset_data + (member.size + 511) // 512 * 512
        require(tar_end - offset >= 1024 and data.count(0, offset, tar_end) == tar_end - offset,
                "invalid sysupgrade tar padding")
        require(all(member.type == tarfile.REGTYPE and member.size > 0 for member in members[1:]),
                "sysupgrade payloads must be nonempty regular files")
        with archive.extractfile(members[1]) as control:
            require(control.read() == f"BOARD={PROFILE}\n".encode(), "invalid sysupgrade CONTROL board")
        for member, name in zip(members[2:], ("kernel.fit", "rootfs.squashfs")):
            with archive.extractfile(member) as stream:
                (scratch / name).write_bytes(stream.read())


def check_fit(fit, scratch):
    data = fit.read_bytes()
    magic, size = struct.unpack_from(">II", data)
    require(magic == 0xD00DFEED and size == len(data), "kernel is not one complete FIT")
    configs = run("fdtget", ("-l", fit, "/configurations"), "missing FIT configuration list").splitlines()
    require(configs == [CONFIG.encode()], "unexpected FIT configuration list")
    config = f"/configurations/{CONFIG}"
    kernel, device_tree = "/images/kernel-1", "/images/fdt-1"
    expected = (
        ("s", "/configurations", "default", CONFIG), ("s", config, "kernel", "kernel-1"),
        ("s", config, "fdt", "fdt-1"), ("s", kernel, "description", f"ARM64 OpenWrt Linux-{KERNEL}"),
        ("s", kernel, "type", "kernel"), ("s", kernel, "arch", "arm64"), ("s", kernel, "os", "linux"),
        ("s", kernel, "compression", "lzma"), ("x", kernel, "load", "41000000"),
        ("x", kernel, "entry", "41000000"), ("s", device_tree, "type", "flat_dt"),
        ("s", device_tree, "arch", "arm64"), ("s", device_tree, "compression", "none"),
    )
    for field_type, node, prop, value in expected:
        actual = run("fdtget", ("-t", field_type, fit, node, prop), "missing FIT property")
        require(actual == (value + "\n").encode(), "unexpected FIT configuration or image type")
    kernel_props = run("fdtget", ("-p", fit, kernel), "missing FIT kernel properties").split()
    require(sorted(kernel_props) == sorted([b"description", b"data", b"type", b"arch", b"os",
                                           b"compression", b"load", b"entry"]),
            "unexpected FIT kernel properties")
    props = run("fdtget", ("-p", fit, config), "missing FIT configuration properties").split()
    require(sorted(props) == [b"description", b"fdt", b"kernel"],
            "unexpected FIT configuration properties")
    dtb_hex = run("fdtget", ("-t", "bx", fit, device_tree, "data"), "could not extract embedded DTB")
    dtb = bytes(int(value, 16) for value in dtb_hex.split())
    path = scratch / "board.dtb"
    path.write_bytes(dtb)
    compatible = run("fdtget", ("-t", "s", path, "/", "compatible"), "missing AX55 compatible list").split()
    require(compatible and compatible[0] == BOARD.encode(), "unexpected DTB board")
    root = run("fdtget", ("-t", "s", path, "/chosen", "bootargs-append"), "missing AX55 bootargs").split()
    require([arg for arg in root if arg.startswith(b"root=")] == [ROOT_ARGUMENT.encode()],
            "unexpected DTB root argument")
    return {"config": CONFIG, "sha256": sha256(data), "dtb_sha256": sha256(dtb),
            "root_argument": ROOT_ARGUMENT}


def squash_cat(squashfs, relative):
    return run("unsquashfs", ("-strict-errors", "-processors", "1", "-cat", squashfs, relative),
               f"could not read SquashFS file {relative}")


def check_squashfs(squashfs, release):
    with squashfs.open("rb") as stream:
        require(stream.read(4) == b"hsqs", "sysupgrade root is not SquashFS")
    module = squash_cat(squashfs, f"lib/modules/{KERNEL}/rtl8365mb.ko")
    require(module.startswith(b"\x7fELF\x02\x01\x01") and module[16:20] == b"\x01\x00\xb7\x00",
            "rtl8365mb.ko is not an AArch64 relocatable object")
    require(f"vermagic={KERNEL} ".encode() in module, "rtl8365mb.ko has the wrong Linux release")
    require(PATCH_MARKER in module, "rtl8365mb.ko is missing the PR #25153 marker")
    for directory in ("modules.d", "modules-boot.d"):
        require(squash_cat(squashfs, f"etc/{directory}/{AUTOLOAD}") == b"rtl8365mb\n",
                "wrong rtl8365mb autoload entry")
    marker = (f"IANUS_RELEASE={release}\nIANUS_CHANNEL=openwrt\nIANUS_TARGET={PROFILE}\n"
              f"IANUS_OPENWRT_REVISION={REVISION}\n").encode()
    require(squash_cat(squashfs, "etc/ianus_release") == marker, "unexpected Ianus release identity")
    platform = squash_cat(squashfs, "lib/upgrade/platform.sh")
    nand = squash_cat(squashfs, "lib/upgrade/nand.sh")
    require(re.search(rb"(?m)^platform_do_upgrade\(\)", platform)
            and re.search(rb"\bnand_do_upgrade\b", platform),
            "platform upgrade script does not use the NAND upgrade path")
    require(re.search(rb"(?m)^nand_do_upgrade\(\)", nand)
            and re.search(rb"\bubiupdatevol\b", nand), "unexpected NAND upgrade script")
    upgrade_scripts = {"lib/upgrade/platform.sh": sha256(platform), "lib/upgrade/nand.sh": sha256(nand)}
    return {"sha256": sha256(squashfs.read_bytes()), "rtl8365mb_sha256": sha256(module), "patch_marker": True,
            "autoload": AUTOLOAD, "upgrade_scripts": upgrade_scripts}


def ubi_capacity(kernel_bytes, rootfs_bytes, extra_reserved_pebs):
    slot_pebs = SLOT_BYTES // PEB_BYTES
    kernel_lebs = (kernel_bytes + LEB_BYTES - 1) // LEB_BYTES
    rootfs_lebs = (rootfs_bytes + LEB_BYTES - 1) // LEB_BYTES
    provisioning_lebs = (PROVISIONING_BYTES + LEB_BYTES - 1) // LEB_BYTES
    available = slot_pebs - UBI_INTERNAL_PEBS - BAD_BLOCK_BUDGET_PEBS - extra_reserved_pebs
    overlay_lebs = available - kernel_lebs - rootfs_lebs - provisioning_lebs
    require(overlay_lebs > 0, "UBI payloads leave no space for rootfs_data")
    return {
        "slot_pebs": slot_pebs, "peb_bytes": PEB_BYTES, "leb_bytes": LEB_BYTES,
        "internal_reserved_pebs": UBI_INTERNAL_PEBS, "bad_block_budget_pebs": BAD_BLOCK_BUDGET_PEBS,
        "extra_reserved_pebs": extra_reserved_pebs,
        "kernel": {"id": 0, "bytes": kernel_bytes, "lebs": kernel_lebs},
        "rootfs": {"id": 1, "bytes": rootfs_bytes, "lebs": rootfs_lebs},
        "provisioning": {"id": "last", "bytes": PROVISIONING_BYTES, "lebs": provisioning_lebs},
        "rootfs_data": {"id": 2, "remaining_lebs": overlay_lebs, "remaining_bytes": overlay_lebs * LEB_BYTES},
        "assumptions": [
            "2 KiB subpage, 4 KiB UBI data offset, 20 PEB whole-chip bad-block allowance",
            "no additional PEB reservations beyond the supplied extra budget",
            "both payloads use the same UBI device with no raw kernel partition",
            "IDs 0–2 free after removal of known old volumes; default provisioning uses the last ID",
            "rootfs_data_max unset; remaining UBI space excludes filesystem overhead",
        ],
    }


def check(args, scratch):
    with args.image.open("rb") as stream:
        data = stream.read(SLOT_BYTES + 1)
    require(16 < len(data) <= SLOT_BYTES, "firmware image size is invalid")
    image_hash = sha256(data)
    require(image_hash == args.image_sha256, "unexpected firmware image SHA-256")
    signature = signature_receipt(args, data, scratch)
    tar_end, metadata = split_metadata(data)
    extract_payloads(data, tar_end, scratch)
    fit, squashfs = scratch / "kernel.fit", scratch / "rootfs.squashfs"
    manifest = args.manifest.read_bytes()
    require(bool(manifest), "manifest is empty")
    return {
        "result": "PASS", "release": args.release, "image_sha256": image_hash, "image_bytes": len(data),
        "manifest_bytes": len(manifest), "manifest_sha256": sha256(manifest),
        "firmware_metadata": metadata, "signature": signature,
        "fit": check_fit(fit, scratch), "squashfs": check_squashfs(squashfs, args.release),
        "ubi_model": ubi_capacity(fit.stat().st_size, squashfs.stat().st_size, args.extra_reserved_pebs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--release", choices=(RELEASE,), default=RELEASE, help="expected IANUS_RELEASE value")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--extra-reserved-pebs", type=int, default=0, help="additional PEB allowance for the UBI model")
    parser.add_argument("--payloads-dir", type=Path, help="new directory for the verified FIT, DTB and SquashFS")
    args = parse_verification_args(parser, require_image_hash=True)
    if args.extra_reserved_pebs < 0:
        parser.error("the additional PEB allowance must be nonnegative")
    try:
        with tempfile.TemporaryDirectory(prefix="ianus-ax55-sysupgrade-") as directory:
            scratch = Path(directory)
            receipt = check(args, scratch)
            if args.payloads_dir is not None:
                args.payloads_dir.mkdir()
                for name in ("kernel.fit", "board.dtb", "rootfs.squashfs"):
                    (args.payloads_dir / name).write_bytes((scratch / name).read_bytes())
    except CheckError as error:
        print(f"FAIL AX55 offline sysupgrade: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, tarfile.TarError, struct.error):
        print("FAIL AX55 offline sysupgrade: invalid or unreadable input", file=sys.stderr)
        return 1
    print(json.dumps(receipt, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
