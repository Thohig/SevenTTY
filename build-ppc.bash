#!/bin/bash
# PPC build of this fork, with the checks a release needs.
#   RETRO68_PATH=~/Retro68-build ./build-ppc.bash [--strict]
# RETRO68_PATH: the root of your Retro68 build folder (with the PPC
# toolchain, built with Apple's Universal Interfaces).
# This deletes build-ppc/ first, including any logs you kept there.
# Then: cmake, build, tools/check_no_setup_block.sh,
# tools/check_host_paths.sh and the sha256 sums of SevenTTY.bin and
# SevenTTYd.bin (the background sshd).
# --strict: check host paths without tools/host_paths_allow.txt. A build
# to publish must pass it, which needs a toolchain built under a neutral
# folder; without --strict the build may carry the toolchain's folder.
set -e
: "${RETRO68_PATH:?set RETRO68_PATH to your Retro68-build folder}"

cd "$(dirname "$0")"

ALLOW="--allow tools/host_paths_allow.txt"
if [ "$1" = "--strict" ]; then
  ALLOW=
fi

# count processors to build in parallel (nproc on Linux, sysctl on macOS)
BUILD_PARALLEL=
if command -v nproc >/dev/null 2>&1
then
  BUILD_PARALLEL="--parallel $(nproc)"
elif sysctl -n hw.ncpu >/dev/null 2>&1
then
  BUILD_PARALLEL="--parallel $(sysctl -n hw.ncpu)"
fi

echo "building PPC..."
rm -rf build-ppc
mkdir build-ppc
cmake -S . -B build-ppc -DCMAKE_TOOLCHAIN_FILE="$RETRO68_PATH/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake"
cmake --build build-ppc $BUILD_PARALLEL

echo "checking..."
sh tools/check_no_setup_block.sh build-ppc/SevenTTY.bin build-ppc/SevenTTYd.bin
sh tools/check_host_paths.sh $ALLOW build-ppc/SevenTTY.bin
sh tools/check_host_paths.sh $ALLOW build-ppc/SevenTTYd.bin

if command -v shasum >/dev/null 2>&1
then
  shasum -a 256 build-ppc/SevenTTY.bin build-ppc/SevenTTYd.bin
else
  sha256sum build-ppc/SevenTTY.bin build-ppc/SevenTTYd.bin
fi
echo "done."
