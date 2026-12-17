#!/bin/bash
set -e

# upstream's fat build: needs both the 68K and the PPC toolchain.
# This fork builds PPC only, with build-ppc.bash.
# RETRO68_PATH: the root of your Retro68 build folder, e.g. ~/src/Retro68-build
: "${RETRO68_PATH:?set RETRO68_PATH to your Retro68-build folder}"

# count processors to build in parallel (nproc on Linux, sysctl on macOS)
BUILD_PARALLEL=
if command -v nproc >/dev/null 2>&1
then
  BUILD_PARALLEL="--parallel $(nproc)"
elif sysctl -n hw.ncpu >/dev/null 2>&1
then
  BUILD_PARALLEL="--parallel $(sysctl -n hw.ncpu)"
fi

################################################################################
echo "building PPC..."

rm -rf build-ppc
mkdir build-ppc

cmake -S . -B build-ppc -DCMAKE_TOOLCHAIN_FILE=$RETRO68_PATH/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake
cmake --build build-ppc $BUILD_PARALLEL

################################################################################
echo "building m68k..."

rm -rf build-m68k
mkdir build-m68k

cmake -S . -B build-m68k -DCMAKE_TOOLCHAIN_FILE=$RETRO68_PATH/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake
cmake --build build-m68k $BUILD_PARALLEL

################################################################################
echo "Rez-ing it all together..."

rm -rf build-fat
mkdir build-fat

$RETRO68_PATH/toolchain/bin/Rez \
$RETRO68_PATH/toolchain/m68k-apple-macos/RIncludes/RetroPPCAPPL.r \
-I$RETRO68_PATH/toolchain/m68k-apple-macos/RIncludes \
-DCFRAG_NAME="\"SevenTTY\"" \
--copy build-m68k/SevenTTY.code.bin \
-o build-fat/SevenTTY-fat.bin \
--cc build-fat/SevenTTY-fat.dsk --cc build-fat/SevenTTY-fat.APPL --cc build-fat/%SevenTTY-fat.ad \
-t APPL -c SSH7 \
--data build-ppc/SevenTTY.pef build-ppc/SevenTTY.r.rsrc.bin

sh tools/check_no_setup_block.sh build-fat/SevenTTY-fat.bin build-ppc/SevenTTY.bin build-ppc/SevenTTYd.bin build-m68k/SevenTTY.bin

echo "done."
