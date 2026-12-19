#!/bin/sh
# Memory budget of SevenTTYd against its partition (constants.r).
#   sh tools/mem_report.sh SIZE_TOOL SevenTTYd.xcoff constants.r
# SIZE_TOOL is the toolchain's powerpc-apple-macos-size. With VM off the
# code fragment loads into the partition, so code, data and bss count,
# plus the heap blocks of a busy moment: the server thread's stack, one
# worker and an nc read thread, the connection buffers, an Argon2 work
# area and a transfer buffer. An estimate, not a measurement (MACTEST.md
# has the measurement with "free"). Exit status 1 if the estimate leaves
# less than a quarter of the minimum partition free.
set -e
SIZE=$1 XCOFF=$2 CONST=$3
if [ -z "$SIZE" ] || [ -z "$XCOFF" ] || [ -z "$CONST" ]; then
  echo "usage: $0 SIZE_TOOL SevenTTYd.xcoff constants.r" >&2
  exit 2
fi

# "#define NAME  expr" in constants.r -> bytes (the expressions are
# products and sums of integers)
const() {
  expr=$(sed -n "s/^#define $1[[:space:]]\{1,\}//p" "$CONST" | tr -d '()')
  [ -n "$expr" ] || { echo "mem_report: $1 not in $CONST" >&2; exit 2; }
  echo $((expr))
}

# the size tool's second line: text, data, bss.  The pipeline's status is
# awk's, so a failed or changed size tool shows only in what it printed.
set -- $("$SIZE" "$XCOFF" | awk 'NR == 2 { print $1, $2, $3 }')
case "$#:$1$2$3" in
  3:*[!0-9]*|[!3]:*)
    echo "mem_report: no sizes from $SIZE $XCOFF" >&2; exit 2 ;;
esac
text=$1 data=$2 bss=$3
if [ "$text" -eq 0 ]; then echo "mem_report: $XCOFF has no code" >&2; exit 2; fi
min=$(const DAEMON_MINIMUM_PARTITION)
pref=$(const DAEMON_PREFERRED_PARTITION)
worker=$(const THREAD_STACK_WORKER)
reader=$(const THREAD_STACK_READ)

server=98304       # THREAD_STACK in sshd_mac.c
mainstack=65536    # the system's, a guess (tools/stack_report.py)
conn=106496        # TX_SIZE + RX_SIZE + TOUT_SIZE in sshd_mac.c
argon=262152       # PWHASH_BLOCKS KiB + 8 (pwhash.h, pw_work_new)
xfer=32768         # XFER_BUF in shell.c
history=16384      # SHELL_HISTORY_SIZE * SHELL_LINE_MAX, one login

fixed=$((text + data + bss))
busy=$((server + worker + reader + mainstack + conn + argon + xfer + history))
total=$((fixed + busy))

kb() { echo "$(( ($1 + 1023) / 1024 )) KB"; }
echo "memory: code $(kb $text), data $(kb $((data + bss))), busy heap $(kb $busy)"
echo "        estimate $(kb $total) of $(kb $min) minimum, $(kb $pref) preferred partition"
if [ $((total * 4)) -gt $((min * 3)) ]; then
  echo "mem_report: under a quarter of the minimum partition is left" >&2
  exit 1
fi
