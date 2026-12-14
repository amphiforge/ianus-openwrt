#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf '%s\n' 'usage: prepare-busybox.sh BUSYBOX_SOURCE_ROOT IANUS_V1_SOURCE_ROOT' >&2
    exit 2
fi

busybox_source=$1
ianus_source=$2
adapter="$ianus_source/vnext/adapters/openwrt"
patch_directory="$ianus_source/openwrt/targets/vnext/tp-link/archer-c6u-v1/build"
ntpd="$busybox_source/networking/ntpd.c"
before=e804245a440cc1367f5346e227eecab3637a942f948b4dfade0b6cfdcff37b87
after=b395909f68911b8242fa6779f3c5ecec49c7f75f5392880c4a3f16cd2c404020

for input in "$ntpd" "$adapter/ianus_ntp_history_vnext.c" "$adapter/ianus_ntp_history_vnext.h" "$patch_directory/busybox-1.37.0-ntp-history.patch"; do
    if [ ! -f "$input" ] || [ ! -r "$input" ]; then
        printf '%s\n' 'Missing C6U BusyBox NTP build input' >&2
        exit 1
    fi
done

observed=$(sha256sum < "$ntpd")
if [ "${observed%% *}" != "$before" ]; then
    printf '%s\n' 'Unexpected stock-patched C6U BusyBox ntpd; NTP hook refused' >&2
    exit 1
fi

patch --batch --forward --fuzz=0 -d "$busybox_source" -p1 < "$patch_directory/busybox-1.37.0-ntp-history.patch"
observed=$(sha256sum < "$ntpd")
if [ "${observed%% *}" != "$after" ]; then
    printf '%s\n' 'Unexpected C6U BusyBox NTP port after patch' >&2
    exit 1
fi
cp "$adapter/ianus_ntp_history_vnext.c" "$adapter/ianus_ntp_history_vnext.h" "$busybox_source/networking/"
