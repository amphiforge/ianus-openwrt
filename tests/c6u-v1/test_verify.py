"""Synthetic, non-bootable verifier fixtures. Requires dtc, fdtget and mksquashfs."""

import base64
import hashlib
import json
import lzma
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
import zlib


ROOT = Path(__file__).resolve().parents[2]
VERIFY = SimpleNamespace(**runpy.run_path(str(ROOT / "scripts/verify-c6u.py")))
IMAGE = VERIFY.C6U
ABI = "6.12.94~" + "1" * 32 + "-r1"
BOARD = "tplink,archer-c6u-v1"
DTS = """
/dts-v1/;
/ {
    model = "TP-Link Archer C6U v1";
    compatible = "tplink,archer-c6u-v1", "mediatek,mt7621-soc";
    palmbus@1e000000 { spi@b00 { flash@0 { partitions {
        #address-cells = <1>;
        #size-cells = <1>;
        partition@40000 {
            label = "firmware";
            compatible = "denx,uimage";
            reg = <0x40000 0xf60000>;
        };
    }; }; }; };
};
"""


def metadata():
    reason = "Config cannot be migrated from swconfig to DSA"
    return {
        "metadata_version": "1.1", "compat_version": "1.1", "compat_message": reason,
        "new_supported_devices": [BOARD],
        "supported_devices": [f"{BOARD} - Image version mismatch: image 1.1, device 1.0. "
                              f"Please wipe config during upgrade (force required) or reinstall. Reason: {reason}"],
        "version": {"dist": "OpenWrt", "version": "25.12.5", "revision": "r33051-f5dae5ece4",
                    "target": "ramips/mt7621", "board": "tplink_archer-c6u-v1"},
    }


def fwtool(payload, info):
    fields = bytes(8) + json.dumps(info).encode()
    data = payload + fields
    return data + struct.pack(">4sIII", b"FWx0", zlib.crc32(data) ^ 0xFFFFFFFF, 1 << 24, len(fields) + 16)


def fixture(dts, squashfs):
    dtb = subprocess.run(["dtc", "-q", "-I", "dts", "-O", "dtb"], input=dts.encode(),
                         check=True, capture_output=True).stdout
    kernel = lzma.compress(b"Linux version 6.12.94 test\0" + dtb, format=lzma.FORMAT_ALONE)
    header = bytearray(struct.pack(">7I4B32s", 0x27051956, 0, 0, len(kernel), 0x80001000, 0x80001000,
                                   zlib.crc32(kernel), 5, 5, 2, 3, b"MIPS OpenWrt Linux-6.12.94"))
    struct.pack_into(">I", header, 4, zlib.crc32(header))
    return (bytes(header) + kernel + squashfs).ljust(65536, b"\xff") + bytes.fromhex("deadc0de")


class ImageFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        source = cls.work / "source"
        source.mkdir()
        (source / "test").write_text("fixture")
        fs = cls.work / "fixture.squashfs"
        subprocess.run(["mksquashfs", source, fs, "-nopad", "-processors", "1", "-noappend"],
                       check=True, capture_output=True)
        cls.squashfs = fs.read_bytes()
        cls.payload = fixture(DTS, cls.squashfs)

    def test_correct_container_and_extracted_bytes(self):
        image = fwtool(self.payload, metadata())
        layout = IMAGE.check_image(image, self.work)
        self.assertEqual(layout["firmware_limit_bytes"], 0xf60000)
        self.assertEqual(layout["firmware_spare_bytes"] + len(image), 0xf60000)
        self.assertEqual(layout["jffs2_marker_offset"], 65536)
        self.assertEqual((self.work / "rootfs.squashfs").read_bytes(), self.squashfs)

    def test_wrong_device_tree_despite_matching_metadata(self):
        for dts in (DTS.replace("c6u-v1", "c6-v3"), DTS.replace("0xf60000", "0xfa0000")):
            with self.subTest(dts=dts), self.assertRaisesRegex(IMAGE.CheckError, "device tree"):
                IMAGE.check_image(fwtool(fixture(dts, self.squashfs), metadata()), self.work)

    def test_integrity_layers(self):
        for offset, error in ((0, "header"), (64, "payload"), (-5, "marker"), (-1, "marker")):
            modified = bytearray(self.payload)
            modified[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(IMAGE.CheckError, error):
                IMAGE.check_image(fwtool(bytes(modified), metadata()), self.work)
        image = fwtool(self.payload, metadata())
        with self.assertRaisesRegex(IMAGE.CheckError, "fwtool CRC"):
            IMAGE.check_image(b"x" + image[1:], self.work)
        with self.assertRaisesRegex(IMAGE.CheckError, "partition"):
            IMAGE.check_image(image.ljust(0xf60001, b"x"), self.work)

    def test_other_compat_or_build(self):
        for key, value in (("compat_version", "1.0"), ("new_supported_devices", ["tplink,archer-c6-v3"]),
                           ("supported_devices", [BOARD]), ("version", {"version": "25.12.4"})):
            with self.subTest(key=key), self.assertRaises(IMAGE.CheckError):
                IMAGE.split_metadata(fwtool(self.payload, {**metadata(), key: value}))


class Export(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.db = self.work / "installed"
        self.packages = {"kernel": ABI, "kmod-device": "6.12.94-r1", "app": "1-r1"}
        self.records = (f"P:kernel\nA:mipsel_24kc\nV:{ABI}\n\n"
                        f"P:kmod-device\nA:mipsel_24kc\nV:6.12.94-r1\nD:libc kernel={ABI}\n\n"
                        "P:app\nA:noarch\nV:1-r1\n\n")

    def test_exact_kernel_dependency_for_every_module(self):
        self.db.write_text(self.records)
        self.assertEqual(VERIFY.check_installed(self.db, self.packages, ABI), 1)
        for replacement in ("", "kernel", "kernel=6.12.94", "kernel=" + ABI.replace("11", "00"),
                            f"kernel={ABI} kernel={ABI}"):
            self.db.write_text(self.records.replace("kernel=" + ABI, replacement))
            with self.subTest(dep=replacement), self.assertRaisesRegex(IMAGE.CheckError, "kernel ABI"):
                VERIFY.check_installed(self.db, self.packages, ABI)

    def test_wrong_architecture_extra_package_and_wrong_version(self):
        for text in (self.records.replace("mipsel_24kc", "aarch64_cortex-a53"),
                     self.records + "P:extra\nA:noarch\nV:1-r1\n", self.records.replace("V:1-r1", "V:2-r1")):
            self.db.write_text(text)
            with self.assertRaises(IMAGE.CheckError):
                VERIFY.check_installed(self.db, self.packages, ABI)

    def test_checksums_and_path_confinement(self):
        sha = "a" * 64
        self.db.write_text(f"{sha}  ./image\n")
        self.assertEqual(VERIFY.hashes(self.db), {"image": sha})
        for name in ("../outside", "./image", "/root", "nested//file"):
            self.db.write_text(f"{sha}  image\n{sha}  {name}\n")
            with self.subTest(name=name), self.assertRaises(IMAGE.CheckError):
                VERIFY.hashes(self.db)
        (self.work / "etc").symlink_to(self.work)
        with self.assertRaises(IMAGE.CheckError):
            VERIFY.regular(self.work, "etc/installed")

    def test_installed_apk_checksum(self):
        database = self.work / "lib/apk/db/installed"
        database.parent.mkdir(parents=True)
        program = self.work / "usr/bin/awg"
        program.parent.mkdir(parents=True)
        program.write_bytes(b"fixture")
        sha = hashlib.sha256(program.read_bytes()).digest()
        database.write_bytes(b"F:usr/bin\nR:awg\na:0:0:755\nZ:Q1" + base64.b64encode(sha[:20]) + b"\n")
        VERIFY.check_apk_files(self.work, {"usr/bin/awg"})
        with self.assertRaisesRegex(IMAGE.CheckError, "missing"):
            VERIFY.check_apk_files(self.work, {"usr/bin/awg", "usr/bin/other"})
        program.write_bytes(b"modified")
        with self.assertRaisesRegex(IMAGE.CheckError, "mismatch"):
            VERIFY.check_apk_files(self.work, {"usr/bin/awg"})

    def test_profiles_json_and_image_binding(self):
        sha = "b" * 64
        image = {"name": VERIFY.IMAGE, "type": "sysupgrade", "size": 3333, "filesystem": "squashfs",
                 "sha256": sha, "sha256_unsigned": sha}
        profile = {"image_prefix": VERIFY.PREFIX, "file_size_limits": {"image": 0xf60000},
                   "supported_devices": [BOARD], "images": [{"type": "factory"}, image]}
        info = {"target": "ramips/mt7621", "arch_packages": "mipsel_24kc",
                "version_code": VERIFY.VERSION_CODE, "version_number": "25.12.5",
                "profiles": {"tplink_archer-c6u-v1": profile},
                "linux_kernel": {"version": "6.12.94", "release": "1", "vermagic": "1" * 32}}
        path = self.work / "profiles.json"
        path.write_text(json.dumps(info))
        (self.work / "config.buildinfo").write_text(
            "CONFIG_TARGET_ramips_mt7621_DEVICE_tplink_archer-c6u-v1=y\n"
            f'CONFIG_VERSION_CODE="{VERIFY.VERSION_CODE}"\n'
            'CONFIG_VERSION_NUMBER="25.12.5"\nCONFIG_PACKAGE_ianus-vnext=y\n')
        self.assertEqual(VERIFY.check_profile(self.work, 3333, sha), ABI)
        for size, digest in ((3334, sha), (3333, "a" * 64)):
            with self.assertRaises(IMAGE.CheckError):
                VERIFY.check_profile(self.work, size, digest)
        profile["images"].append(image)
        path.write_text(json.dumps(info))
        with self.assertRaises(IMAGE.CheckError):
            VERIFY.check_profile(self.work, 3333, sha)

    def test_mips_elf_only(self):
        header = bytearray(52)
        header[:7] = b"\x7fELF\x01\x01\x01"
        header[16:20] = bytes((3, 0, 8, 0))
        self.db.write_bytes(header)
        VERIFY.check_elf(self.db)
        for index, value in ((4, 2), (5, 2), (16, 1), (18, 183)):
            invalid = header.copy()
            invalid[index] = value
            self.db.write_bytes(invalid)
            with self.subTest(index=index), self.assertRaises(IMAGE.CheckError):
                VERIFY.check_elf(self.db)


if __name__ == "__main__":
    unittest.main()
