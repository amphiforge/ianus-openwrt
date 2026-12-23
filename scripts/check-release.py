#!/usr/bin/env python3
"""Check a source checkout or tag archive without building firmware or using the network."""

import hashlib
import hmac
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FEED = ROOT / "openwrt/feeds/ianus"
TARGETS = ROOT / "openwrt/targets/vnext"
ACCESS = TARGETS / "tp-link/archer-ax55-v1/files/etc/board.d/99-ianus-ax55-access"
VERSION = "1.0.1"
MODELS = {
    # selector: (recipe, source directory, OpenWrt profile, board name)
    "ax55-eu-v1": ("ax55", "tp-link/archer-ax55-v1", "tplink_archer-ax55-v1", "tplink,archer-ax55-v1"),
    "c6u-eu-v1": ("c6u", "tp-link/archer-c6u-v1", "tplink_archer-c6u-v1", "tplink,archer-c6u-v1"),
    "m3000-v1": ("m3000", "cudy/m3000-v1", "cudy_m3000-v1", "cudy,m3000-v1"),
    "nc-1812": ("nc1812", "netcraze/nc-1812", "netcraze_nc-1812", "netcraze,nc-1812"),
}


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def run(*args, cwd=ROOT, data=None):
    result = subprocess.run(args, cwd=cwd, input=data, capture_output=True, timeout=30)
    require(result.returncode == 0, f"Failed source check: {args[0]}")
    return result.stdout


def check_inputs(target):
    entries = (target / "build/openwrt.lock").read_text().splitlines()
    require(re.fullmatch(r"openwrt https://\S+ [0-9a-f]{40}", entries[0]), "Unpinned OpenWrt")
    seen = set()
    for entry in entries[1:]:
        name, digest = entry.split()
        require(name not in seen and re.fullmatch(r"[a-f0-9]{64}", digest), "Bad lock entry")
        seen.add(name)
        if name.startswith("dl/amneziawg-tools-"):
            path = ROOT / "vendor/amneziawg-tools" / Path(name).name
        elif name.startswith("dl/amneziawg-"):
            # This archive is downloaded during the build. Check the pinned mirror hash only.
            recipe = (FEED / "amneziawg/Makefile").read_text().splitlines()
            require("PKG_MIRROR_HASH:=" + digest in recipe, "AWG source pin mismatch")
            continue
        else:
            path = (target if name.startswith(("files/", "build/")) else ROOT) / name
        require(path.resolve().is_relative_to(ROOT) and path.is_file(), f"Missing input: {name}")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"Changed input: {name}")
    require("build/feeds.lock" in seen and len([n for n in seen if n.startswith("dl/")]) == 2,
            "Missing feed or AmneziaWG pins")
    if not ACCESS.is_relative_to(target):
        require(str(ACCESS.relative_to(ROOT)) in seen, "Shared access settings not pinned")
    feeds = (target / "build/feeds.lock").read_text().splitlines()
    require(feeds and all(re.fullmatch(r"src-git \S+ https://\S+\^[a-f0-9]{40}", x)
                          for x in feeds), "Unpinned feed")
    return len(seen)


def check_access(script, board, login):
    # Exercise only the board hook with stubbed commands and a disposable shadow file.
    hook = script.read_bytes()
    marker = b"# IANUS_V1_INITIAL_LOGIN"
    if script != ACCESS:
        require(hook.count(marker) == 1, "Missing login marker")
        hook = hook.replace(marker, login)
    require(hook.count(login) == 1 and hook.count(b"ucidef_set_root_password_hash ") == 1,
            "Unexpected initial login setup")
    hook = hook.replace(b". /lib/functions/uci-defaults.sh", b":").replace(b"/etc/shadow", b"./shadow")
    require(b". /lib/" not in hook and b"/etc/" not in hook, "Unsafe board fixture")
    stubs = b"""
board_name() { echo "$BOARD"; }
board_config_update() { :; }
board_config_flush() { :; }
ucidef_set_interface() { echo lan; }
ucidef_set_root_password_hash() { echo initial; }
"""
    with tempfile.TemporaryDirectory() as work:
        for device, field, output in (
            (board, b"", b"lan\ninitial\n"), (board, b"saved", b"lan\n"),
            (board, b"!", b"lan\n"), (board, b"*", b"lan\n"), ("unknown", b"", b""),
        ):
            Path(work, "shadow").write_bytes(b"root:" + field + b":0\n")
            result = run("sh", "-s", "--", device, cwd=work, data=b"BOARD=$1\n" + stubs + hook)
            require(result == output, f"{board}: unexpected first-boot decision")


def check_target(key, login):
    recipe, directory, profile, board = MODELS[key]
    target = TARGETS / directory
    build = ROOT / "scripts" / ("build-" + recipe)
    verifier = ROOT / "scripts" / ("verify-" + recipe + ".py")
    run("bash", "-n", build)
    run(build, "--help")
    description = (target / "target.yaml").read_text().splitlines()
    require(all(line in description for line in (f"id: {key}", f"  profile: {profile}",
                "  image_type: sysupgrade", "  mode: absent")), f"{key}: profile mismatch")
    values = dict(line.split("=", 1) for line in
                  (target / "files/etc/ianus_release").read_text().splitlines())
    require(values.get("IANUS_RELEASE") == VERSION and values.get("IANUS_TARGET") == profile
            and values.get("IANUS_CHANNEL") == "openwrt", f"{key}: release identity")
    config = build.read_text().splitlines()
    for line in (f"target_rel={target.relative_to(ROOT)}", f"profile={profile}", f"release={VERSION}",
                 f"image_id=ianus-{key}", f"ianus_apk_version={VERSION}-r1",
                 f"revision={values['IANUS_OPENWRT_REVISION']}"):
        require(line in config, f"{key}: recipe disagrees with release metadata")
    verify = runpy.run_path(str(verifier))
    require(verify["TARGET"] == target and verify["CANDIDATE"] == "ianus-" + key
            and f"  image_prefix: {verify['IMAGE'].removesuffix('-squashfs-sysupgrade.bin')}" in description,
            f"{key}: verifier expects a different target")
    if recipe == "ax55":
        check = runpy.run_path(str(target / "build/check-rootfs.py"))
        require(check["RELEASE"] == VERSION and check["PACKAGE_VERSIONS"]["ianus-vnext"] == VERSION + "-r1"
                and check["PACKAGE_VERSIONS"]["ianus-vnext-ru"] == "1-r4", "AX55: package identity")
    else:
        require(verify["RELEASE"] == VERSION and verify["RU_APK"] == "ianus-vnext-ru-1-r4.apk",
                f"{key}: verifier version")
        run("scripts/validate-target", target)
        with tempfile.TemporaryDirectory() as dest:
            shutil.copyfile(target / "target.yaml", Path(dest, "target.yaml"))
            run("scripts/render-openwrt-target", dest)
            for name in ("config.generated.seed", "packages.generated.txt"):
                require(Path(dest, name).read_bytes() == (target / name).read_bytes(),
                        f"{key}: stale {name}")
    if recipe == "nc1812":
        packages = set((target / "packages.target.txt").read_text().splitlines())
        require({"usb-modeswitch", "kmod-usb-net", "kmod-usb-net-cdc-ether", "kmod-mii"} <= packages,
                "NC-1812: missing USB Ethernet inputs")
    count = check_inputs(target)
    check_access(target / f"files/etc/board.d/99-ianus-{recipe}-access", board, login)
    for path in (target / "files").rglob("*"):
        if path.is_file():
            require(not re.search(rb"ianus[-_]managed|support0|ianus_awg_mss", path.read_bytes()),
                    f"{key}: unexpected overlay component")
    print(f"{key}: {count} input pins, metadata, board and first-boot checks passed")


def main():
    models = run("scripts/build", "--list").decode().splitlines()
    require([line.split("\t")[0] for line in models] == list(MODELS), "Unexpected model list")
    for package, version, revision in (("ianus-v1", VERSION, "1"), ("ianus-vnext-fw4", "1", "1"),
                                      ("ianus-vnext-ru", "1", "4")):
        lines = (FEED / package / "Makefile").read_text().splitlines()
        require("PKG_VERSION:=" + version in lines and "PKG_RELEASE:=" + revision in lines,
                f"{package}: package version")
    for path in (FEED / "ianus-vnext-fw4/files").rglob("*.nft"):
        require(not re.search(rb"ianus_awg_mss|tcp option maxseg", path.read_bytes()),
                "Unexpected Ianus MSS rule")
    login, = [line for line in ACCESS.read_bytes().splitlines()
              if line.startswith(b"ucidef_set_root_password_hash ")]
    match = re.fullmatch(rb"ucidef_set_root_password_hash '(\$6\$([a-zA-Z0-9./]{1,16})\$[a-zA-Z0-9./]{86})'", login)
    require(match, "Invalid shared initial login format")
    value = run("openssl", "passwd", "-6", "-salt", match[2].decode(), "-stdin", data=b"root\n")
    require(hmac.compare_digest(value.strip(), match[1]), "Unexpected initial login")
    for key in MODELS:
        check_target(key, login)
    print(f"Ianus {VERSION}: source checks passed for {len(MODELS)} models")


if __name__ == "__main__":
    main()
