#!/bin/sh
# Builds and runs every host unit test, with a given compiler, flags and
# runner. CI runs it twice: with sanitizers, and as 32-bit big-endian
# PowerPC Linux binaries under qemu-user (the Mac's byte order).
#   sh tools/run_unit_tests.sh
#   CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all" sh tools/run_unit_tests.sh
#   CC="powerpc-linux-gnu-gcc -static" RUN=qemu-ppc sh tools/run_unit_tests.sh
# CC      compiler (cc)            CFLAGS  extra flags (none)
# RUN     runs a test program (none: directly)
# OUT     keep the test programs in this folder (default: a temporary one);
#         the integration tests use them (see the end of this file)
# FUZZ_N  engine fuzz iterations (2000)   PARSE_N  parser random inputs (20000)
# Needs python3 (test files for MacBinary, BinHex and resource forks).
set -e
CC=${CC:-cc}
RUN=${RUN:-}
TOP=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
if [ -n "$OUT" ]; then mkdir -p "$OUT"; O=$(cd "$OUT" && pwd); else O=$W; fi
cd "$TOP"
C="$CC -g -O1 $CFLAGS"
E=sshd-core

step() { echo "== $1"; }
# build: b <program> <sources...>
b() { p=$1; shift; $C -o "$O/$p" "$@"; }
# run a test; its last line on success, all of its output on failure
t() {
  if ! $RUN "$@" > "$W/out" 2>&1; then cat "$W/out"; echo "FAILED: $*"; exit 1; fi
  tail -1 "$W/out"
}

step "byte order"
printf '#include <stdio.h>\nint main(void){unsigned x=1;puts(*(unsigned char*)&x?"little-endian":"big-endian");return 0;}\n' > "$W/e.c"
$C -o "$W/e" "$W/e.c"
$RUN "$W/e"

step "engine hardening"
b test_hardening $E/test_hardening.c $E/sshd.c $E/sha256.c $E/monocypher.c $E/monocypher-ed25519.c
t "$O/test_hardening"
step "engine fuzz"
b fuzz_sshd $E/fuzz_sshd.c $E/sshd.c $E/sha256.c $E/monocypher.c $E/monocypher-ed25519.c
t "$O/fuzz_sshd" ${FUZZ_N:-2000}
step "password hash"
b test_pwhash $E/test_pwhash.c $E/pwhash.c $E/monocypher.c
t "$O/test_pwhash"
step "engine test server (for tools/test_openssh.sh)"
b test_sshd $E/test_linux.c $E/sshd.c $E/sha256.c $E/monocypher.c $E/monocypher-ed25519.c
echo built

step "run log"
b test_runlog -DRUNLOG_HOST_TEST tools/test_runlog.c runlog.c
t "$O/test_runlog"
step "MacBinary round trip"
b test_macbin_encode tools/test_macbin_encode.c macbinary.c
b test_macbinary tools/test_macbinary.c macbinary.c
python3 -I -c 'import os,sys; open(sys.argv[1],"wb").write(os.urandom(3001)); open(sys.argv[2],"wb").write(os.urandom(701))' \
  "$W/data.in" "$W/rsrc.in"
t "$O/test_macbin_encode" "$W/data.in" "$W/rsrc.in" "$W/out.bin"
t "$O/test_macbinary" "$W/out.bin" "$W/back"
cmp "$W/data.in" "$W/back.data"
cmp "$W/rsrc.in" "$W/back.rsrc"
echo "same forks back"
step "resource fork and BinHex (test files from tools/make_test_forks.py)"
python3 -I tools/make_test_forks.py "$W"
b test_rsrcfork tools/test_rsrcfork.c rsrcfork.c
$RUN "$O/test_rsrcfork" "$W/test.rsrc" > "$W/rsrc.list" 2> "$W/out" || { cat "$W/out"; echo "FAILED: test_rsrcfork"; exit 1; }
diff "$W/test.rsrc.list" "$W/rsrc.list"
tail -1 "$W/out"
b test_binhex tools/test_binhex.c binhex.c
t "$O/test_binhex" "$W/test.hqx" "$W/hqx"
grep -qxF "$(cat "$W/test.hqx.info")" "$W/out" || { cat "$W/out"; echo "FAILED: BinHex header"; exit 1; }
cmp "$W/hqx.data" "$W/test.data"
cmp "$W/hqx.rsrc" "$W/test.rsrc"
echo "same forks back"
step "line prompt"
b test_lineprompt tools/test_lineprompt.c lineprompt.c
t "$O/test_lineprompt"
step "activity file"
b test_act_file tools/test_act_file.c act_file.c
t "$O/test_act_file"
step "key decoder"
b test_keydecode tools/test_keydecode.c keydecode.c
t "$O/test_keydecode"
step "settings file"
b test_cfg_file tools/test_cfg_file.c cfg_file.c $E/pwhash.c $E/monocypher.c
t "$O/test_cfg_file"
step "shell parsers"
b test_shell_parse tools/test_shell_parse.c shell_parse.c
t "$O/test_shell_parse" ${PARSE_N:-20000}
step "wget and ftp parsers"
b test_net_parse tools/test_net_parse.c net_parse.c
t "$O/test_net_parse" ${PARSE_N:-20000}
step "relay protocol"
b test_relay tools/test_relay.c relay_proto.c $E/sha256.c
t "$O/test_relay" unit
step "setup block reader"
b test_setup_parse tools/test_setup_parse.c setup_parse.c cfg_file.c $E/pwhash.c $E/monocypher.c
t "$O/test_setup_parse"
step "selftest (as sshd selftest on the Mac)"
b test_selftest tools/test_selftest.c selftest.c relay_proto.c cfg_file.c net_parse.c shell_parse.c \
  $E/sha256.c $E/pwhash.c $E/monocypher.c $E/monocypher-ed25519.c
t "$O/test_selftest"
echo "all unit tests passed"
# With OUT set, the integration tests can use the programs:
#   sh tools/test_openssh.sh $OUT/test_sshd
#   sh tools/test_relay.sh $OUT/test_relay
#   python3 -I tools/test_setup_block.py $OUT/test_macbin_encode $OUT/test_macbinary $OUT/test_setup_parse
