#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
toolchain="$project_root/toolchains/openwrt/toolchain-mips_24kc_gcc-11.2.0_musl"
sysroot="$toolchain"
clang=/opt/homebrew/opt/llvm/bin/clang
lld=/opt/homebrew/opt/lld/bin/ld.lld
gcc_runtime="$toolchain/lib/gcc/mips-openwrt-linux-musl/11.2.0"
crt_dir="$project_root/toolchains/mips-crt"

test -x "$clang"
test -x "$lld"
test -f "$sysroot/lib/libc.a"

mkdir -p "$crt_dir"
for object in crt1.o crti.o crtn.o; do
    ln -sf "$toolchain/lib/$object" "$crt_dir/$object"
done
for object in crtbegin.o crtend.o; do
    ln -sf "$gcc_runtime/$object" "$crt_dir/$object"
done
ln -sf "$gcc_runtime/libgcc_eh.a" "$crt_dir/libunwind.a"
cd "$crt_dir"

exec "$clang" \
    --target=mips-unknown-linux-musl \
    --sysroot="$sysroot" \
    -fuse-ld="$lld" \
    -march=mips32r2 \
    -msoft-float \
    -B"$toolchain/lib" \
    -B"$gcc_runtime" \
    -L"$crt_dir" \
    -L"$toolchain/lib" \
    -L"$gcc_runtime" \
    "$@"
