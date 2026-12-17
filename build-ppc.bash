#!/bin/bash
# Build of SevenTTYd (PowerPC), with the checks a release needs.
#   RETRO68_PATH=~/Retro68-build ./build-ppc.bash [--strict]
# RETRO68_PATH: the root of your Retro68 build folder (with the PPC
# toolchain, built with Apple's Universal Interfaces).
# This deletes build-ppc/ first, including any logs you kept there.
# Then: cmake, build (a compiler warning fails it), tools/check_no_setup_block.sh,
# tools/check_host_paths.sh, tools/stack_report.py (thread stacks), the
# code and data size against the partition, and the sha256 sum of
# SevenTTYd.bin.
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

echo "building SevenTTYd (PPC)..."
rm -rf build-ppc
mkdir build-ppc
cmake -S . -B build-ppc -DSEVENTTY_STACK_REPORT=ON \
  -DCMAKE_TOOLCHAIN_FILE="$RETRO68_PATH/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake"
# the build log is kept; a warning fails the build (C locale, so the
# check finds "warning:" whatever the language of the system)
LC_ALL=C cmake --build build-ppc $BUILD_PARALLEL 2>&1 | tee build-ppc/build.log
[ "${PIPESTATUS[0]}" -eq 0 ] || exit 1
if grep -q "warning:" build-ppc/build.log
then
  echo "build-ppc: the compiler warned (build-ppc/build.log):"
  grep "warning:" build-ppc/build.log | sort -u
  exit 1
fi

echo "checking..."
sh tools/check_no_setup_block.sh build-ppc/SevenTTYd.bin
sh tools/check_host_paths.sh $ALLOW build-ppc/SevenTTYd.bin
python3 -I tools/stack_report.py build-ppc/CMakeFiles/SevenTTYd.dir
sh tools/mem_report.sh "$RETRO68_PATH/toolchain/bin/powerpc-apple-macos-size" build-ppc/SevenTTYd.xcoff constants.r

if command -v shasum >/dev/null 2>&1
then
  shasum -a 256 build-ppc/SevenTTYd.bin
else
  sha256sum build-ppc/SevenTTYd.bin
fi
echo "done."
