#!/bin/sh
# AX55 input check for the PR #25153 initramfs. Obtain the expected image
# and initramfs module digests from trusted build records. Check the image
# size and SHA-256 on the PC before transfer. A detached signature is optional.
# For signed releases, verify it with the trusted key before transfer.
# A successful router check confirms the observed prewrite conditions.
# Update, reset, boot and recovery require their own evidence. Obtain explicit
# operator consent before writing the image.

set -u

fail() {
	printf 'AX55 prewrite: %s\n' "$1" >&2
	exit 1
}

digest() {
	if command -v sha256sum >/dev/null 2>&1; then
		result=$(sha256sum <"$1") || return 1
	elif command -v shasum >/dev/null 2>&1; then
		result=$(shasum -a 256 <"$1") || return 1
	else
		return 1
	fi
	printf '%s\n' "${result%% *}"
}

match_board_field() {
	field=$(jsonfilter -s "$board" -e "$1") || return 1
	[ "$field" = "$2" ]
}

check_source() {
	root=$1
	board=$(ubus -t 3 call system board) || fail 'cannot read source system identity'
	match_board_field '@.board_name' 'tplink,archer-ax55-v1' &&
		match_board_field '@.release.distribution' OpenWrt &&
		match_board_field '@.release.version' SNAPSHOT &&
		match_board_field '@.release.revision' r38511-6bd48701ef &&
		match_board_field '@.release.target' 'qualcommax/ipq50xx' &&
		match_board_field '@.kernel' 6.18.64 &&
		match_board_field '@.rootfs_type' initramfs ||
		fail 'unsupported or unknown booted source'
	# DISTRIB_REVISION is shared with the official, unpatched image. Verify
	# the running build description and the exact module from the trusted initramfs.
	awk -v expected="DISTRIB_DESCRIPTION='OpenWrt SNAPSHOT r38511-6bd48701ef-pr25153'" '
	     /^DISTRIB_DESCRIPTION=/ { count++; match_build = ($0 == expected) }
	     END { exit !(count == 1 && match_build) }' "$root/etc/openwrt_release" ||
		fail 'unsupported initramfs build description'
	[ "$(digest "$root/lib/modules/6.18.64/rtl8365mb.ko")" = \
		"$module_digest" ] ||
		fail 'source Realtek module SHA-256 mismatch or read failure'
	awk '$2 == "/" { roots++; mounted = $3 }
	     END { exit !(roots == 1 && mounted == "tmpfs") }' "$root/proc/mounts" ||
		fail 'initramfs root mount is not confirmed'
	# The pinned AX55 platform script derives the inactive install slot from
	# ubi.mtd=. Check the observed primary boot and its actual UBI binding.
	awk '{ for (i=1; i<=NF; i++) if ($i ~ /^ubi[.]mtd=/) { count++; slot=$i } }
	     END { exit !(count == 1 && slot == "ubi.mtd=rootfs") }' "$root/proc/cmdline" &&
		awk '$4 == "\"rootfs\"" { primary++; first = ($1 == "mtd11:" && $2 == "02a00000" && $3 == "00020000") }
		     $4 == "\"rootfs_1\"" { secondary++; second = ($1 == "mtd12:" && $2 == "02a00000" && $3 == "00020000") }
		     END { exit !(primary == 1 && secondary == 1 && first && second) }' "$root/proc/mtd" &&
		IFS= read -r active_mtd <"$root/sys/class/ubi/ubi0/mtd_num" && [ "$active_mtd" = 11 ] ||
		fail 'primary boot slot or AX55 slot layout is not confirmed'
	boot_index=$(fw_printenv -n tp_boot_idx 2>&1) && [ "$boot_index" = 0 ] ||
		fail 'tp_boot_idx=0 without warnings is not confirmed'
	for binding in "$root"/sys/class/ubi/ubi[0-9]*/mtd_num; do
		IFS= read -r bound_mtd <"$binding" || fail 'cannot read UBI binding'
		case "$bound_mtd" in
			12) fail 'target mtd12 is already attached to UBI';;
			''|*[!0-9]*) fail 'invalid UBI binding';;
		esac
	done
}

private_directory() {
	listing=$(ls -ldn "$directory") || return 1
	printf '%s\n' "$listing" | awk 'NR == 1 && $1 == "drwx------" && $3 == "0" { valid=1 }
	                               END { exit !(NR == 1 && valid) }'
}

image_identity() {
	listing=$(ls -lidn "$image") || return 1
	printf '%s\n' "$listing" | awk 'NR == 1 && $1 ~ /^[1-9][0-9]*$/ && $2 == "-r--------" &&
	                               $3 == "1" && $4 == "0" && $6 ~ /^[0-9]+$/ { identity=$1 ":" $6 }
	                               END { if (NR != 1 || !length(identity)) exit 1; print identity }'
}

check_held_image() {
	[ "$(readlink -f "$image")" = "$image" ] &&
		private_directory &&
		[ "$(readlink "$held")" = "$image" ] &&
		[ "$(image_identity)" = "$identity" ] &&
		[ "$(digest "$held")" = "$expected" ]
}

check_digest_format() {
	case "$1" in ''|*[!0123456789abcdef]*) fail 'expected SHA-256 must be lowercase hex';; esac
	[ "${#1}" -eq 64 ] || fail 'expected SHA-256 must be 64 hex digits'
}

main() {
	case "${1:-}" in
		pc) [ "$#" -eq 3 ] || fail 'usage: check-prewrite.sh pc ABSOLUTE_IMAGE IMAGE_SHA256';;
		router)
			[ "$#" -eq 4 ] || fail 'usage: check-prewrite.sh router ABSOLUTE_IMAGE IMAGE_SHA256 INITRAMFS_MODULE_SHA256'
			module_digest=$4
			check_digest_format "$module_digest"
			;;
		*) fail 'expected pc or router mode';;
	esac
	mode=$1
	image=$2
	expected=$3
	check_digest_format "$expected"
	case "$image" in /*) ;; *) fail 'image path must be absolute';; esac
	[ -f "$image" ] && [ ! -L "$image" ] || fail 'image must be a regular file'

	case "$mode" in
		pc)
			[ "$(digest "$image")" = "$expected" ] || fail 'PC image SHA-256 mismatch or read failure'
			printf 'AX55_PC_HASH_OK %s\n' "$expected"
			;;
		router)
			PATH=/usr/sbin:/usr/bin:/sbin:/bin
			LC_ALL=C
			export PATH LC_ALL
			directory=${image%/*}
			case "$directory" in
				/tmp/*/*) fail 'use a direct staging directory under /tmp';;
				/tmp/*) ;;
				*) fail 'stage the router image in a private directory under /tmp';;
			esac
			check_source ''
			# A read-only root-owned file in an operator-controlled directory keeps
			# the checked name bound to the held file across native validation.
			[ "$(readlink -f "$image")" = "$image" ] || fail 'image path must be canonical'
			private_directory || fail 'router staging directory must be root-owned and mode 0700'
			identity=$(image_identity) ||
				fail 'router image must be root-owned, mode 0400 and singly linked'
			exec 3<"$image" || fail 'cannot hold the staged image'
			held=/proc/$$/fd/3
			held_inode=$(awk '$1 == "ino:" && $2 ~ /^[1-9][0-9]*$/ { print $2 }' "/proc/$$/fdinfo/3") ||
				fail 'cannot identify the held image'
			[ "$held_inode" = "${identity%%:*}" ] || fail 'held image inode differs from staged image'
			check_held_image || fail 'router image identity or SHA-256 mismatch'
			env -i PATH="$PATH" LC_ALL=C /sbin/sysupgrade -T -n "$image" 3<&- ||
				fail 'native reset-only prewrite validation refused the image'
			check_held_image || fail 'image changed during prewrite validation'
			printf 'AX55_NATIVE_PREWRITE_OK %s\n' "$expected"
			;;
		*) fail 'unknown mode';;
	esac
}

main "$@"
