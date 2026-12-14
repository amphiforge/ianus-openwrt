#!/bin/sh
set -eu

# Run on the staged stock sysntpd init script before packaging.
if [ "$#" -ne 2 ]; then
    printf '%s\n' 'usage: prepare-sysntpd.sh STAGED_SYSNTPD IANUS_VNEXT_SOURCE_DIR' >&2
    exit 2
fi

sysntpd=$1
patch_file=$2/openwrt/feeds/ianus/ianus-vnext-ntp/sysntpd-history.patch
expected=f4ae98536711bbaf5cd1e8de5154d1e654ebf88af6cc07d003119b0571745c0d

[ -f "$sysntpd" ] && [ ! -L "$sysntpd" ] && [ -r "$patch_file" ]
actual=$(sha256sum <"$sysntpd")
if [ "${actual%% *}" != "$expected" ]; then
    printf '%s\n' 'unexpected stock sysntpd, history mount not applied' >&2
    exit 1
fi
patch --batch --forward --fuzz=0 "$sysntpd" <"$patch_file"
