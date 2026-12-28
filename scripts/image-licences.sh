#!/usr/bin/env bash
# Put the licences of a relay or directory image into <out>, in the image's
# build stage: the project's own, the texts of the code compiled into the
# binary, and for libgcc_s.so.1, which is copied from this Debian, its
# copyright file and where its source is.
# Usage: scripts/image-licences.sh <package> <out>
set -euo pipefail

package=${1:?usage: image-licences.sh <package> <out>}
out=${2:?out}

mkdir -p "$out/libgcc_s"
cp LICENSE NOTICE "$out/"
python3 scripts/third_party_notices.py "$package" "$(rustc --print host-tuple)" \
	third-party-licences/records.toml "$out/THIRD-PARTY-LICENCES.txt"
cp /usr/share/doc/libgcc-s1/copyright "$out/libgcc_s/copyright"
# shellcheck disable=SC2016 # dpkg-query's own fields, not the shell's
source=$(dpkg-query -W -f='${source:Package}/${source:Version}' libgcc-s1)
printf 'libgcc_s.so.1 is the file of the Debian package libgcc-s1, unchanged.\nIts source: https://snapshot.debian.org/package/%s/\n' \
	"$source" >"$out/libgcc_s/source"
