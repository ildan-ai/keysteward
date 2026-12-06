#!/bin/sh
# Builds the launcher as a static executable with no build id, no compiler ident and
# no builder path, so the same source built by the same compiler gives the same bytes.
# usage: native/build.sh OUTPUT_FILE [COMPILER]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh OUTPUT_FILE [COMPILER]}
cc=${2:-gcc}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export SOURCE_DATE_EPOCH
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -static \
    -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fno-ident \
    -ffile-prefix-map="$here=." -fno-asynchronous-unwind-tables \
    -Wl,--build-id=none -Wl,-z,relro,-z,now -s \
    -o "$out" "$here/ks-launch.c"
chmod 0755 "$out"
echo "built $out"
