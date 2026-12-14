#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf '%s\n' 'usage: prepare-busybox.sh BUSYBOX_SOURCE_ROOT IANUS_V1_SOURCE_ROOT' >&2
    exit 2
fi

busybox_source=$1
ianus_source=$2
adapter="$ianus_source/vnext/adapters/openwrt"
patch_directory="$ianus_source/openwrt/targets/vnext/tp-link/archer-ax55-v1/build"
ntpd="$busybox_source/networking/ntpd.c"
before=b3d62844e39d24a868c795b4dd2641a772de3aae4502104f6ba95eab3a2868a5
after=3ba94b9596911a4906e9457ce1db1e2347d9bac2ad04c60025bf8bbaf30f14fa

for input in "$ntpd" "$adapter/ianus_ntp_history_vnext.c" "$adapter/ianus_ntp_history_vnext.h" "$patch_directory/busybox-1.38.0-ntp-history.patch"; do
    if [ ! -f "$input" ] || [ ! -r "$input" ]; then
        printf '%s\n' 'Missing AX55 BusyBox NTP build input' >&2
        exit 1
    fi
done

observed=$(sha256sum < "$ntpd")
if [ "${observed%% *}" != "$before" ]; then
    printf '%s\n' 'Unexpected stock-patched AX55 BusyBox ntpd; NTP hook refused' >&2
    exit 1
fi

patch --batch --forward --fuzz=0 -d "$busybox_source" -p1 < "$patch_directory/busybox-1.38.0-ntp-history.patch"
observed=$(sha256sum < "$ntpd")
if [ "${observed%% *}" != "$after" ]; then
    printf '%s\n' 'Unexpected AX55 BusyBox NTP port after patch' >&2
    exit 1
fi
cp "$adapter/ianus_ntp_history_vnext.c" "$adapter/ianus_ntp_history_vnext.h" "$busybox_source/networking/"
