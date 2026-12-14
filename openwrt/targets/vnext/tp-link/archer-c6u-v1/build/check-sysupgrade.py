"""Inspect the ramips C6U sysupgrade emitted by tplink-safeloader -S -j."""

import hashlib
import json
import lzma
import re
import struct
import subprocess
import zlib


PROFILE = "tplink_archer-c6u-v1"
BOARD = "tplink,archer-c6u-v1"
OPENWRT = "25.12.5"
REVISION = "r33051-f5dae5ece4"
TARGET = "ramips/mt7621"
KERNEL = "6.12.94"

# mt7621_tplink_archer-c6u-v1.dts and mt7621.mk, OpenWrt f5dae5ece4.
FIRMWARE_START = 0x40000
FIRMWARE_BYTES = 15744 * 1024
FIRMWARE_NODE = "/palmbus@1e000000/spi@b00/flash@0/partitions/partition@40000"
ALIGNMENT = 65536


class CheckError(ValueError):
    """A C6U image invariant failed."""


def require(condition, message):
    if not condition:
        raise CheckError(message)


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate JSON field")
    return fields


def split_metadata(data):
    require(64 < len(data) <= FIRMWARE_BYTES, "image outside C6U firmware partition budget")
    magic, crc, kind, reserved, length = struct.unpack_from(">4sIB3sI", data, len(data) - 16)
    require((magic, kind, reserved) == (b"FWx0", 1, bytes(3))
            and 24 < length <= min(65536, len(data) - 64), "invalid fwtool INFO trailer")
    require(crc == zlib.crc32(memoryview(data)[:-16]) ^ 0xFFFFFFFF, "fwtool CRC mismatch")
    end = len(data) - length
    require(data[end:end + 8] == bytes(8), "invalid fwtool INFO header")
    info = json.loads(data[end + 8:-16], object_pairs_hook=unique_fields)
    # Device/dsa-migration puts the usable board ID only in new_supported_devices.
    reason = "Config cannot be migrated from swconfig to DSA"
    legacy = (f"{BOARD} - Image version mismatch: image 1.1, device 1.0. "
              f"Please wipe config during upgrade (force required) or reinstall. Reason: {reason}")
    require(set(info) == {"metadata_version", "compat_version", "compat_message",
                          "new_supported_devices", "supported_devices", "version"}
            and info.get("metadata_version") == "1.1" and info.get("compat_version") == "1.1"
            and info.get("compat_message") == reason and info.get("new_supported_devices") == [BOARD]
            and info.get("supported_devices") == [legacy], "unexpected C6U DSA compatibility metadata")
    require(info.get("version") == {"dist": "OpenWrt", "version": OPENWRT, "revision": REVISION,
                                    "target": TARGET, "board": PROFILE}, "wrong firmware identity")
    return end, info


def check_dtb(kernel, path):
    # The ramips image recipe appends a single DTB before LZMA compression.
    offsets = [m.start() for m in re.finditer(b"\xd0\x0d\xfe\xed", kernel)
               if m.start() + 40 <= len(kernel)
               and struct.unpack_from(">I", kernel, m.end())[0] == len(kernel) - m.start()]
    require(len(offsets) == 1 and offsets[0] > 0, "missing or ambiguous appended device tree")
    dtb = kernel[offsets[0]:]
    path.write_bytes(dtb)
    for kind, node, key, expected in (
        ("s", "/", "compatible", f"{BOARD} mediatek,mt7621-soc"),
        ("s", "/", "model", "TP-Link Archer C6U v1"),
        ("s", FIRMWARE_NODE, "compatible", "denx,uimage"),
        ("s", FIRMWARE_NODE, "label", "firmware"),
        ("x", FIRMWARE_NODE, "reg", f"{FIRMWARE_START:x} {FIRMWARE_BYTES:x}"),
    ):
        output = subprocess.run(["fdtget", "-t", kind, path, node, key],
                                capture_output=True, timeout=10)
        require(output.returncode == 0 and output.stdout == (expected + "\n").encode(),
                f"unexpected C6U device tree property {node} {key}")
    return hashlib.sha256(dtb).hexdigest()


def check_image(data, scratch):
    end, info = split_metadata(data)
    header = bytearray(data[:64])
    magic, hcrc, _, size, load, entry, dcrc, kind, name = struct.unpack(">7I4s32s", header)
    header[4:8] = bytes(4)
    require(magic == 0x27051956 and hcrc == zlib.crc32(header), "invalid uImage header or CRC")
    require(kind == bytes((5, 5, 2, 3)) and load == entry == 0x80001000
            and name.rstrip(b"\0") == f"MIPS OpenWrt Linux-{KERNEL}".encode(),
            "unexpected uImage platform, kernel or compression")
    start = 64 + size
    require(size > 13 and start + 96 < end, "invalid uImage payload size")
    payload = data[64:start]
    require(zlib.crc32(payload) == dcrc, "uImage payload CRC mismatch")
    decoder = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=64 << 20)
    kernel = decoder.decompress(payload, max_length=64 << 20)
    require(decoder.eof and not decoder.unused_data and f"Linux version {KERNEL} ".encode() in kernel,
            "invalid LZMA stream or Linux kernel release")
    dtb_hash = check_dtb(kernel, scratch / "board.dtb")

    # Unlike a factory image, sysupgrade has no gap between uImage and SquashFS.
    require(data[start:start + 4] == b"hsqs" and struct.unpack_from("<HH", data, start + 28) == (4, 0),
            "missing SquashFS v4 after uImage")
    used = struct.unpack_from("<Q", data, start + 40)[0]
    last = start + used
    marker = (last + ALIGNMENT - 1) // ALIGNMENT * ALIGNMENT
    require(used > 96 and marker + 4 == end and data[last:marker] == b"\xff" * (marker - last)
            and data[marker:end] == bytes.fromhex("deadc0de"), "invalid SquashFS extent or JFFS2 marker")
    squashfs = data[start:last]
    (scratch / "rootfs.squashfs").write_bytes(squashfs)
    return {"firmware_metadata": info, "firmware_start": FIRMWARE_START,
            "firmware_limit_bytes": FIRMWARE_BYTES, "firmware_spare_bytes": FIRMWARE_BYTES - len(data),
            "payload_bytes_before_fwtool": end, "uimage_bytes": start, "squashfs_bytes": used,
            "jffs2_marker_offset": marker, "uimage_sha256": hashlib.sha256(data[:start]).hexdigest(),
            "dtb_sha256": dtb_hash, "rootfs_sha256": hashlib.sha256(squashfs).hexdigest()}
