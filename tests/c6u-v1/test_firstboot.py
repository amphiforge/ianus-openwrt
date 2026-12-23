"""Run C6U first-boot scripts on the host with synthetic OpenWrt and UCI state."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ETC = (Path(__file__).resolve().parents[2] /
       "openwrt/targets/vnext/tp-link/archer-c6u-v1/files/etc")

BOARD = """
board_name() { echo "$BOARD"; }
board_config_update() { echo update; }
ucidef_set_interface() { echo "$*"; }
board_config_flush() { echo flush; }
"""

HTTP = """
uci() {
    [ "$1" = -q ] || exit 1
    case "$2" in
        get) [ "$3" = uhttpd.main.listen_https ] && [ "$CASE" = existing ] ;;
        *) echo "$2 $3" ;;
    esac
}
"""

# Only control events go to fd 3. Batch data stays inside the test shell.
WIFI = r"""
exec 3>&1
batch=0
committed=0
logger() {
    [ "$#" = 3 ] && [ "$2" = ianus-firstboot ] && echo refused >&3
}
timeout() {
    [ "$*" = "-s KILL 10 getrandom 14" ] || return 1
    echo entropy >&3
    case "$CASE" in
        entropy_error) return 1 ;;
        short_read) printf abc ;;
        *) printf abcdefghijklmn ;;
    esac
}
if ! command -v hexdump >/dev/null; then
    hexdump() {
        od -A n -v -t u1 "$4" | awk '{for (i=1; i<=NF; i++) print $i}'
    }
fi

stock_get() {
    local option
    case "$1" in
        wireless.radio0.band) if [ "$CASE" = reversed ]; then echo 5g; else echo 2g; fi ;;
        wireless.radio1.band)
            case "$CASE" in
                reversed|duplicate) echo 2g ;;
                missing) return 1 ;;
                *) echo 5g ;;
            esac ;;
        wireless.radio[01]) echo wifi-device ;;
        wireless.radio[01].type) echo mac80211 ;;
        wireless.default_radio[01]) echo wifi-iface ;;
        *.device) option="${1#wireless.default_}"; echo "${option%.device}" ;;
        *.mode) echo ap ;;
        *.network) echo lan ;;
        *.ssid) if [ "$CASE" = replay ]; then echo changed; else echo OpenWrt; fi ;;
        *.encryption) echo none ;;
        *.disabled) if [ "$CASE" = enabled ]; then echo 0; else echo 1; fi ;;
        *.key) if [ "$CASE" = existing_key ]; then echo present; else return 1; fi ;;
        *) return 1 ;;
    esac
}

staged_get() {
    case "$1" in
        *.ssid) echo "$ssid" ;;
        *.key) [ "$CASE" = bad_readback ] || echo "$wifi_key" ;;
        *.encryption) echo sae-mixed+ccmp ;;
        *.ieee80211w) echo 1 ;;
        *.wps_pushbutton|*.disabled) echo 0 ;;
        *) return 1 ;;
    esac
}

stage_ap() {
    local name="wireless.default_radio$batch"
    [ "$CASE" = batch_error ] && [ "$batch" = 1 ] && return 1
    [ "${ssid%??????}" = ins- ] && [ "${#wifi_key}" = 8 ] || return 1
    [ "$(cat)" = "set $name.ssid='$ssid'
set $name.key='$wifi_key'
set $name.encryption='sae-mixed+ccmp'
set $name.ieee80211w='1'
set $name.wps_pushbutton='0'
set $name.disabled='0'" ] || return 1
    echo "stage$batch" >&3
    batch=$((batch+1))
    if [ "$CASE" = interleaved ]; then printf x > delta; fi
}

uci() {
    local private=0
    [ "$1" = -q ] || return 1
    shift
    if [ "$1" = -t ]; then
        [ "$2" = "$staging" ] && [ -d "$2" ] || return 1
        private=1
        shift 2
    fi
    case "$1" in
        batch) [ "$private" = 1 ] && stage_ap ;;
        commit)
            [ "$private" = 1 ] && [ "$batch" = 2 ] && [ "$2" = wireless ] || return 1
            echo commit >&3
            [ "$CASE" != commit_error ] || return 1
            committed=1
            echo published >&3 ;;
        get)
            if [ "$private" = 1 ] || [ "$committed" = 1 ]; then
                staged_get "$2"
            else
                stock_get "$2"
            fi ;;
        *) return 1 ;;
    esac
}
"""


class FirstBoot(unittest.TestCase):
    def script(self, name):
        source = ETC / name
        self.assertEqual(source.stat().st_mode & 0o777, 0o755)
        return source.read_text(encoding="utf-8")

    def run_script(self, script, case, expected):
        self.assertNotIn("/etc/shadow", script)
        self.assertNotIn("/tmp/", script)
        self.assertNotIn(". /lib/", script)
        board = "other" if case == "wrong_board" else "tplink,archer-c6u-v1"
        with tempfile.TemporaryDirectory() as work:
            fixture = {"empty": "root::0", "locked": "root:!:0"}.get(case, "root:$X$test-only:0")
            (Path(work) / "shadow").write_text(fixture + "\n", encoding="ascii")
            result = subprocess.run(
                ["/bin/sh", "-s"], cwd=work, input=BOARD + script,
                env={"PATH": "/usr/bin:/bin", "BOARD": board, "CASE": case},
                text=True, capture_output=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(len(result.stderr), 0)
            self.assertEqual(result.stdout.splitlines(), expected)
            self.assertFalse(any(Path(work).glob("ianus-c6u-wifi.*")))

    def board(self, case, expected):
        script = self.script("board.d/99-ianus-c6u-access")
        self.assertEqual(script.count("# IANUS_V1_INITIAL_LOGIN"), 1)
        script = script.replace(". /lib/functions/uci-defaults.sh", ":").replace("/etc/shadow", "./shadow")
        self.run_script(script.replace("# IANUS_V1_INITIAL_LOGIN", "echo provision"), case, expected)

    def test_board_access(self):
        self.board("empty", ["update", "lan ipaddr 192.168.77.1 netmask 255.255.255.0",
                              "provision", "flush"])

    def test_board_preserves_credentials(self):
        for case in ("normal", "locked"):
            with self.subTest(case=case):
                self.board(case, ["update", "lan ipaddr 192.168.77.1 netmask 255.255.255.0", "flush"])

    def test_board_mismatch(self):
        self.board("wrong_board", [])

    def test_http_existing_listeners(self):
        self.run_script(HTTP + self.script("uci-defaults/91-ianus-http-lan"), "existing", [
            "set uhttpd.main.redirect_https=0", "commit uhttpd",
        ])

    def test_http_missing_listeners(self):
        self.run_script(HTTP + self.script("uci-defaults/91-ianus-http-lan"), "absent", [
            "set uhttpd.main.redirect_https=0",
            "add_list uhttpd.main.listen_https=0.0.0.0:443",
            "add_list uhttpd.main.listen_https=[::]:443",
            "commit uhttpd",
        ])

    def wifi(self, case, expected="refused"):
        script = self.script("uci-defaults/92-ianus-c6u-wifi")
        script = script.replace(". /lib/functions.sh", ":").replace("/etc/shadow", "./shadow")
        script = script.replace("/tmp/.uci/wireless", "./delta")
        script = script.replace("/tmp/ianus-c6u-wifi.", "./ianus-c6u-wifi.")
        self.run_script(WIFI + script, case, expected.split())

    def test_wifi_both_bands(self):
        self.wifi("normal", "entropy stage0 stage1 commit published")

    def test_wifi_reversed_bands(self):
        self.wifi("reversed", "entropy stage0 stage1 commit published")

    def test_wifi_wrong_board(self):
        self.wifi("wrong_board")

    def test_wifi_empty_root(self):
        self.wifi("empty")

    def test_wifi_locked_root(self):
        self.wifi("locked")

    def test_wifi_duplicate_band(self):
        self.wifi("duplicate")

    def test_wifi_missing_band(self):
        self.wifi("missing")

    def test_wifi_changed_ssid(self):
        self.wifi("replay")

    def test_wifi_already_enabled(self):
        self.wifi("enabled")

    def test_wifi_existing_key(self):
        self.wifi("existing_key")

    def test_wifi_random_failure(self):
        self.wifi("entropy_error", "entropy refused")

    def test_wifi_short_random_read(self):
        self.wifi("short_read", "entropy refused")

    def test_wifi_second_batch_failure(self):
        self.wifi("batch_error", "entropy stage0 refused")

    def test_wifi_invalid_readback(self):
        self.wifi("bad_readback", "entropy stage0 stage1 refused")

    def test_wifi_commit_failure(self):
        self.wifi("commit_error", "entropy stage0 stage1 commit refused")

    def test_wifi_concurrent_change(self):
        self.wifi("interleaved", "entropy stage0 stage1 refused")


if __name__ == "__main__":
    unittest.main()
