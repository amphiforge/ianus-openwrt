"""Offline sysupgrade checks for the Netcraze NC-1812."""
import hashlib
import io
import json
import lzma
import re
import struct
import subprocess
import tarfile
import zlib

PROFILE = "netcraze_nc-1812"
BOARD = "netcraze,nc-1812"
OPENWRT = "25.12.6"
REVISION = "r33311-981c978eff"
TARGET = "mediatek/filogic"
KERNEL = "6.12.112"
FIRMWARE_BYTES = 235405312
KERNEL_BYTES = 6 * 1024**2
NAND = "/soc/spi@11007000/spi_nand@0"
DTB_SHA256 = "bbbb22362f808e9dd94e5d194deef82f94bb2feffebdc484be0cd4489b4ee958"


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
        require(algorithm in {"sha256", "sha1", "crc32"}, "unexpected FIT hash algorithm")
        algorithms.add(algorithm)
        expected = bytes(int(x, 16) for x in get(path, child, "value", "bx").split())
        observed = (struct.pack(">I", zlib.crc32(data)) if algorithm == "crc32"
                    else hashlib.new(algorithm, data).digest())
        require(observed == expected, "FIT hash mismatch")
    require("crc32" in algorithms and algorithms & {"sha1", "sha256"}, "missing FIT hashes")
    return data


def check_squashfs(data):
    require(len(data) >= 96 and data.startswith(b"hsqs"), "bad SquashFS header")
    size = struct.unpack_from("<Q", data, 40)[0]
    require(struct.unpack_from("<HH", data, 28) == (4, 0) and 96 <= size <= len(data)
            and not any(memoryview(data)[size:]), "wrong SquashFS version, size or padding")


def check_fit(path, dtb):
    image = path.read_bytes()
    require(8 <= len(image) <= KERNEL_BYTES, "kernel exceeds NC-1812 partition")
    size = struct.unpack_from(">I", image, 4)[0]
    require(0 < len(image) - size <= 4096, "missing or excessive FIT marker")
    check_squashfs(image[size:])
    cfg = "/configurations/" + get(path, "/configurations", "default")
    kernel = "/images/" + get(path, cfg, "kernel")
    tree = "/images/" + get(path, cfg, "fdt")
    require(set(children(path, "/images")) == {kernel.split("/")[-1], tree.split("/")[-1]},
            "unexpected FIT payload")
    require(get(path, kernel, "arch") == "arm64" and get(path, kernel, "compression") == "lzma"
            and get(path, kernel, "type") == "kernel" and get(path, tree, "type") == "flat_dt",
            "wrong kernel or DT type")
    require(get(path, kernel, "os") == "linux" and get(path, tree, "compression") == "none"
            and get(path, kernel, "load", "x") == get(path, kernel, "entry", "x") == "48000000",
            "unexpected FIT kernel location or compression")
    raw = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 << 20)
    linux = raw.decompress(payload(path, kernel), 64 << 20)
    require(raw.eof and linux[56:60] == b"ARM\x64" and b"Linux version 6.12.112 " in linux,
            "wrong kernel architecture or version")
    dtb.write_bytes(payload(path, tree))
    require(get(dtb, "/", "compatible").split() == [BOARD, "mediatek,mt7988d"]
            and get(dtb, "/", "model") == "Netcraze NC-1812", "wrong device tree")
    require(get(dtb, "/soc/spi@11007000", "status") == "okay"
            and get(dtb, NAND, "compatible") == "spi-nand"
            and get(dtb, NAND, "mediatek,nmbm") == ""
            and get(dtb, NAND, "mediatek,bmt-max-reserved-blocks", "u") == "256"
            and get(dtb, NAND, "mediatek,bmt-max-ratio", "u") == "1"
            and get(dtb, NAND, "spi-rx-bus-width", "u") == get(dtb, NAND, "spi-tx-bus-width", "u") == "4",
            "wrong NAND bus or NMBM configuration")
    dts = subprocess.check_output(["dtc", "-q", "-I", "dtb", "-O", "dts", dtb], timeout=10)
    require(b'compatible = "mtd-concat";' in dts and
            re.search(rb'partition@600000\s*\{\s*label = "ubi";\s*reg = <0x0*600000 0x0+>;', dts),
            "wrong NC-1812 UBI layout")
    digest = hashlib.sha256(dtb.read_bytes()).hexdigest()
    require(digest == DTB_SHA256, "device tree differs from the OpenWrt 25.12.6 NC-1812 profile")
    return digest


def check_image(data, scratch):
    require(24 < len(data) <= FIRMWARE_BYTES, "wrong NC-1812 image size")
    magic, crc, kind, reserved, length = struct.unpack_from(">4sIB3sI", data, len(data) - 16)
    require((magic, kind, reserved) == (b"FWx0", 1, bytes(3)) and 24 < length < 65536,
            "wrong fwtool trailer")
    require(crc == zlib.crc32(data[:-16]) ^ 0xffffffff, "fwtool CRC mismatch")
    end = len(data) - length
    require(data[end:end + 8] == bytes(8), "wrong fwtool header")
    info = json.loads(data[end + 8:-16], object_pairs_hook=unique_fields)
    require(info["supported_devices"] == [BOARD]
            and info["compat_version"] == "1.0" and "new_supported_devices" not in info,
            "wrong supported devices or compatibility")
    require(info["version"] == dict(dist="OpenWrt", version=OPENWRT, revision=REVISION,
                                    target=TARGET, board=PROFILE), "wrong image version")
    prefix = "sysupgrade-" + PROFILE
    with tarfile.open(fileobj=io.BytesIO(data[:end]), mode="r:") as archive:
        members = archive.getmembers()
        require(len(members) == 4 and {m.name for m in members} == {
            prefix, prefix+"/CONTROL", prefix+"/kernel", prefix+"/root"}, "unexpected sysupgrade tar")
        for member in members:
            require(member.isdir() if member.name == prefix else member.isfile()
                    and 0 < member.size <= end, "bad tar member")
        require(archive.extractfile(prefix+"/CONTROL").read() == f"BOARD={PROFILE}\n".encode(),
                "wrong CONTROL")
        fit = scratch / "fit"
        fit.write_bytes(archive.extractfile(prefix+"/kernel").read())
        squash = archive.extractfile(prefix+"/root").read()
    check_squashfs(squash)
    (scratch / "rootfs.squashfs").write_bytes(squash)
    return dict(dtb_sha256=check_fit(fit, scratch / "board.dtb"), kernel_fit_bytes=fit.stat().st_size,
                root_bytes=len(squash), board=BOARD, image_limit_bytes=FIRMWARE_BYTES,
                kernel_limit_bytes=KERNEL_BYTES)
