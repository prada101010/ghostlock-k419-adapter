#!/usr/bin/env bash
# Fetch/build inputs and compile SukiSU-Nova v3.0.0 for 4.19.152-perf+ (k419).
# Requires Android NDK (exports NDK, or CLANG/LLD/OBJCOPY) and network on first run.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
SUKISU_SRC=${SUKISU_SRC:-$ROOT/.tmp/sukisu-src/repo}
TREE=${TREE:-$ROOT/.tmp/sukisu-src/kernel-tree}
KH=${KH:-$ROOT/.tmp/ko-inspect/kheaders}

if [ ! -e "$SUKISU_SRC/kernel/core/init.c" ]; then
	mkdir -p "$(dirname "$SUKISU_SRC")"
	git clone --depth 1 --branch v3.0.0 \
		https://github.com/SukiSU-Nova/SukiSU-Nova.git "$SUKISU_SRC"
fi

if [ ! -e "$TREE/security/selinux/include/avc.h" ]; then
	mkdir -p "$(dirname "$TREE")"
	git clone --depth 1 --filter=blob:none --sparse \
		-b deprecated/android-4.19-stable \
		https://github.com/aosp-mirror/kernel_common.git "$TREE"
	git -C "$TREE" sparse-checkout set \
		security/selinux include/linux include/uapi scripts/selinux/genheaders
fi

cp "$HERE/selinux/flask.h" "$TREE/security/selinux/flask.h"
cp "$HERE/selinux/av_permissions.h" "$TREE/security/selinux/av_permissions.h"

if [ ! -e "$KH/include/generated/autoconf.h" ]; then
	rm -rf "$KH"
	mkdir -p "$KH"
	tar -xJf "$HERE/kheaders.tar.xz" -C "$KH"
fi
UTS=$(sed -n 's/.*UTS_RELEASE "\(.*\)"/\1/p' "$KH/include/generated/utsrelease.h")
echo "kheaders UTS_RELEASE: $UTS"
[ "$UTS" = "4.19.152-perf+" ] || {
	echo "unexpected kheaders release: $UTS" >&2
	exit 1
}

export SUKISU_SRC TREE KH
bash "$HERE/sukisu/build.sh"
