#!/bin/sh
# Prepare the pinned Jansson sources for the Ianus package.
set -eu

fail() {
    printf '%s\n' "prepare-jansson: $*" >&2
    exit 1
}

verify_sha256() {
    expected=$1
    file=$2
    actual=$(sha256sum < "$file") || fail "could not hash $file"
    [ "${actual%% *}" = "$expected" ] || fail "SHA-256 mismatch for $file"
}

[ "$#" -eq 3 ] || fail "usage: $0 archive.b64 patch absolute-destination"
archive=$1
patch_file=$2
destination=$3

case "$destination" in
    /*) ;;
    *) fail "destination must be an absolute path" ;;
esac
leaf=${destination##*/}
case "$leaf" in
    ''|.|..) fail "destination must name a fresh directory" ;;
esac
parent=$(dirname "$destination")
[ -d "$parent" ] || fail "destination parent does not exist"
[ ! -e "$destination" ] && [ ! -L "$destination" ] || fail "destination already exists"

umask 077
stage=$(mktemp -d "$parent/.ianus-jansson.XXXXXX") || fail "could not create staging directory"
trap 'rm -rf "$stage"' 0
trap 'exit 1' HUP INT TERM

vendor_archive=$stage/jansson.tar.gz
selected_patch=$stage/ordinaryminimal.patch
base64 -d < "$archive" > "$vendor_archive" || fail "could not decode the archive"
verify_sha256 979210eaffdffbcf54cfc34d047fccde13f21b529a381df26db871d886f729a4 "$vendor_archive"
cp "$patch_file" "$selected_patch" || fail "could not stage the patch"
verify_sha256 f1b1a7e2981626f56380c082b4fa3565f9f21b16ccceee6052e607c6d18e0cd4 "$selected_patch"

prepared=$stage/prepared/$leaf
mkdir -p "$prepared" || fail "could not prepare extraction directory"
tar -xzf "$vendor_archive" --strip-components=1 -C "$prepared" || fail "could not unpack the archive"
patch --batch -F 0 -p1 -d "$prepared" -i "$selected_patch" || fail "could not apply the patch"
verify_sha256 c6fe51383309257db83c1484b9af42bf0e27f160d4b3c0d2de1056440b22303f "$prepared/src/load.c"

# Move into the parent with the final basename. No-clobber can report success
# after skipping an existing destination, so check that the source moved.
mv -n "$prepared" "$parent/" || fail "could not publish the prepared source"
[ ! -e "$prepared" ] || fail "destination appeared during preparation"
