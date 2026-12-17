#!/bin/sh
# Builds and runs every host unit test that needs no network, with a
# given compiler and runner. CI uses it for the big-endian run (the Mac's
# byte order): 32-bit PowerPC Linux binaries under qemu-user.
#   sh tools/run_unit_tests.sh                       host cc, run directly
#   CC="powerpc-linux-gnu-gcc -static" RUN=qemu-ppc-static sh tools/run_unit_tests.sh
# CFLAGS adds flags (CI's big-endian run uses none: no sanitizers there).
# Needs python3 for the MacBinary round trip.
set -e
CC=${CC:-cc}
RUN=${RUN:-}
TOP=$(cd "$(dirname "$0")/.." && pwd)
O=$(mktemp -d)
trap 'rm -rf "$O"' EXIT
cd "$TOP"
C="$CC -g -O1 $CFLAGS"

step() { echo "== $1"; }
run() { $RUN "$@"; }
# run a test; its last line on success, all of its output on failure
t() {
  if ! $RUN "$@" > "$O/out" 2>&1; then cat "$O/out"; echo "FAILED: $*"; exit 1; fi
  tail -1 "$O/out"
}

step "byte order"
printf '#include <stdio.h>\nint main(void){unsigned x=1;puts(*(unsigned char*)&x?"little-endian":"big-endian");return 0;}\n' > "$O/e.c"
$C -o "$O/e" "$O/e.c"
run "$O/e"

step "engine hardening"
$C -o "$O/test_hardening" sshd-core/test_hardening.c sshd-core/sshd.c sshd-core/sha256.c \
  sshd-core/monocypher.c sshd-core/monocypher-ed25519.c
t "$O/test_hardening"
step "engine fuzz (short)"
$C -o "$O/fuzz_sshd" sshd-core/fuzz_sshd.c sshd-core/sshd.c sshd-core/sha256.c \
  sshd-core/monocypher.c sshd-core/monocypher-ed25519.c
t "$O/fuzz_sshd" ${FUZZ_N:-2000}
step "password hash"
$C -o "$O/test_pwhash" sshd-core/test_pwhash.c sshd-core/pwhash.c sshd-core/monocypher.c
t "$O/test_pwhash"

step "run log"
$C -DRUNLOG_HOST_TEST -o "$O/test_runlog" tools/test_runlog.c runlog.c
t "$O/test_runlog"
step "MacBinary round trip"
$C -o "$O/enc" tools/test_macbin_encode.c macbinary.c
$C -o "$O/dec" tools/test_macbinary.c macbinary.c
python3 -I -c 'import os,sys; open(sys.argv[1],"wb").write(os.urandom(3001)); open(sys.argv[2],"wb").write(os.urandom(701))' \
  "$O/data.in" "$O/rsrc.in"
run "$O/enc" "$O/data.in" "$O/rsrc.in" "$O/out.bin" > /dev/null
run "$O/dec" "$O/out.bin" "$O/back" > /dev/null
cmp "$O/data.in" "$O/back.data"
cmp "$O/rsrc.in" "$O/back.rsrc"
step "line prompt"
$C -o "$O/t" tools/test_lineprompt.c lineprompt.c
t "$O/t"
step "activity file"
$C -o "$O/t" tools/test_act_file.c act_file.c
t "$O/t"
step "key decoder"
$C -o "$O/t" tools/test_keydecode.c keydecode.c
t "$O/t"
step "settings file"
$C -o "$O/t" tools/test_cfg_file.c cfg_file.c sshd-core/pwhash.c sshd-core/monocypher.c
t "$O/t"
step "shell parsers"
$C -o "$O/t" tools/test_shell_parse.c shell_parse.c
t "$O/t" ${SHELL_N:-20000}
step "wget and ftp parsers"
$C -o "$O/t" tools/test_net_parse.c net_parse.c
t "$O/t" ${NET_N:-20000}
step "relay protocol"
$C -o "$O/t" tools/test_relay.c relay_proto.c sshd-core/sha256.c
t "$O/t" unit
step "setup block reader"
$C -o "$O/t" tools/test_setup_parse.c setup_parse.c cfg_file.c sshd-core/pwhash.c sshd-core/monocypher.c
t "$O/t"
step "selftest (as sshd selftest on the Mac)"
$C -o "$O/t" tools/test_selftest.c selftest.c relay_proto.c cfg_file.c net_parse.c shell_parse.c \
  sshd-core/sha256.c sshd-core/pwhash.c sshd-core/monocypher.c sshd-core/monocypher-ed25519.c
t "$O/t"
echo "all unit tests passed"
