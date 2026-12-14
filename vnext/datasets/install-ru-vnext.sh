#!/bin/sh
set -eu

[ "$#" -eq 3 ] || exit 2
destination=$1
binary=$2
data=$3
libexec=$destination/usr/libexec/ianus-vnext
datasets=$destination/usr/share/ianus-vnext/datasets

case "$destination" in
    ''|/) exit 2 ;;
esac

(
    cd "$data"
    sha256sum -c - <<'PINS'
4da1f3882b270c090034762cb2ebe967c9bc593164eb5bb76433eda623b1dd61  ru-ipv4.txt
cd72665c4e4c4d37f3de1cf7f77fa8fc6ee5acc6b56e67d6d9d46db1a3acdc28  ru-ipv4.manifest.json
a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499  ru-ipv4.LICENSE
PINS
) >/dev/null

mkdir -p "$libexec" "$datasets"
chmod 0755 "$libexec" "$datasets"
cp "$binary" "$libexec/ru-dataset"
chmod 0755 "$libexec/ru-dataset"
for file in ru-ipv4.txt ru-ipv4.manifest.json ru-ipv4.LICENSE; do
    cp "$data/$file" "$datasets/$file"
    chmod 0644 "$datasets/$file"
done
