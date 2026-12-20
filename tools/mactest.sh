#!/bin/sh
# The parts of MACTEST.md that need no one at the Mac, over ssh, with
# PASS/FAIL per check. Run it after the install line (MACTEST.md), from a
# host whose key the Mac takes:
#   sh tools/mactest.sh mac [--bin build-ppc/SevenTTYd.bin] [--password]
# mac        the ssh target (user@address or a host alias)
# --bin      also checks the install path (unbin of that file, then rm)
# --password also checks a password login and a refused one; the
#            password comes from $MACTEST_PW (never put it in a file)
# Exit status 1 if a check failed. The numbers it prints (free memory,
# times) go into your notes, not into the repository.
MAC=$1
[ -n "$MAC" ] || { echo "usage: $0 <ssh target> [--bin file] [--password]" >&2; exit 2; }
shift
BIN=
PW=0
while [ $# -gt 0 ]; do
  case $1 in
    --bin) BIN=$2; shift 2 ;;
    --password) PW=1; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
if [ $PW = 1 ] && [ -z "$MACTEST_PW" ]; then echo "--password needs MACTEST_PW" >&2; exit 2; fi

SSH="ssh -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=10 -o ServerAliveCountMax=6 -o LogLevel=ERROR"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $*"; }
# run a command on the Mac: output in $T/out, status in $ST
on_mac() { $SSH "$MAC" "$1" > "$T/out" 2>&1 < /dev/null; ST=$?; }
has() { grep -q -- "$1" "$T/out"; }

echo "== $(date '+%Y-%m-%d %H:%M') mactest"

on_mac 'sshd selftest'
cat "$T/out"
if [ $ST -eq 0 ] && has 'selftest: all passed'; then ok "sshd selftest"; else bad "sshd selftest (status $ST)"; fi

on_mac 'sshd status'
if [ $ST -eq 0 ] && has 'running'; then ok "sshd status"; else bad "sshd status"; cat "$T/out"; fi

on_mac 'free'
echo "free before:"; sed 's/^/  /' "$T/out"
cp "$T/out" "$T/free0"

on_mac 'echo hi; pwd'
if [ $ST -eq 0 ] && [ "$(head -1 "$T/out" | tr -d '\r')" = hi ]; then ok "exec: echo hi; pwd"; else bad "exec: echo hi; pwd"; fi

on_mac 'true'
if [ $ST -eq 0 ] && [ ! -s "$T/out" ]; then ok "true: status 0"; else bad "true: status $ST"; fi
on_mac 'false'
if [ $ST -eq 1 ] && [ ! -s "$T/out" ]; then ok "false: status 1"; else bad "false: status $ST"; fi

on_mac 'ls nosuch'
if [ $ST -ne 0 ]; then ok "ls nosuch: status $ST"; else bad "ls nosuch: status 0"; fi
on_mac 'ls nosuch; exit'
if [ $ST -eq 1 ]; then ok "ls nosuch; exit: status 1"; else bad "ls nosuch; exit: status $ST"; fi
on_mac 'exit'
if [ $ST -eq 0 ]; then ok "exit: status 0"; else bad "exit: status $ST"; fi

for c in 'ssh x@192.0.2.10' 'scp a b' 'telnet 192.0.2.10' 'md5sum f' 'sha1sum f' 'colors'; do
  on_mac "$c"
  if [ $ST -eq 127 ] && has 'command not found'; then ok "removed: $c"; else bad "removed: $c (status $ST)"; fi
done
for c in 'sshd start' 'sshd stop' 'sshd daemon'; do
  on_mac "$c"
  if [ $ST -eq 2 ] && has 'usage: sshd'; then ok "$c: usage, status 2"; else bad "$c (status $ST)"; fi
done

on_mac 'help'
if [ $ST -eq 0 ] && [ "$(wc -l < "$T/out")" -gt 5 ] && ! has 'more--'; then ok "help over exec, not paged"; else bad "help"; fi

on_mac 'wget https://192.0.2.10/x'
if [ $ST -ne 0 ] && has 'https is not supported'; then ok "wget https refused"; else bad "wget https (status $ST)"; fi
on_mac 'wget http://192.0.2.10/x a:b'
if [ $ST -eq 1 ] && has 'is not a file name here' && ! has 'Connecting'; then ok "wget refuses a name with ':'"; else bad "wget name a:b (status $ST)"; fi

on_mac 'sshd note -ok mactest'
on_mac 'sshd activity'
if [ $ST -eq 0 ] && has 'mactest'; then ok "sshd note and activity"; else bad "sshd note and activity"; fi
on_mac 'sshd activity 2026-13-45'
if [ $ST -eq 1 ]; then ok "sshd activity with a bad date: status 1"; else bad "sshd activity bad date (status $ST)"; fi

if [ -n "$BIN" ]; then
  name=mactest-$$.bin
  $SSH "$MAC" "unbin - $name" < "$BIN" > "$T/out" 2>&1; ST=$?
  if [ $ST -eq 0 ]; then ok "unbin of $(basename "$BIN")"; else bad "unbin (status $ST)"; cat "$T/out"; fi
  on_mac "rm $name"
  if [ $ST -eq 0 ]; then ok "rm of the copy"; else bad "rm $name (status $ST)"; fi
fi

if [ $PW = 1 ]; then
  printf '#!/bin/sh\nprintf "%%s\\n" "$MACTEST_PW"\n' > "$T/pw_ok"
  printf '#!/bin/sh\necho not-the-password\n' > "$T/pw_bad"
  chmod 700 "$T/pw_ok" "$T/pw_bad"
  PWO="-o ConnectTimeout=20 -o LogLevel=ERROR -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1"
  if MACTEST_PW=$MACTEST_PW SSH_ASKPASS=$T/pw_ok SSH_ASKPASS_REQUIRE=force DISPLAY=:0 ssh $PWO "$MAC" true < /dev/null > "$T/out" 2>&1
  then ok "password login"; else bad "password login"; fi
  if SSH_ASKPASS=$T/pw_bad SSH_ASKPASS_REQUIRE=force DISPLAY=:0 ssh $PWO "$MAC" true < /dev/null > "$T/out" 2>&1
  then bad "a wrong password got in"; else ok "wrong password refused"; fi
fi

# two logins right after each other, then 30 execs: no slot or memory leak
on_mac true; a=$ST
on_mac true
if [ $a -eq 0 ] && [ $ST -eq 0 ]; then ok "quick reconnect"; else bad "quick reconnect"; fi
python3 -I - "$MAC" <<'EOF' > "$T/times"
import subprocess, sys, time
ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "LogLevel=ERROR", sys.argv[1]]
times, fails = [], 0
for i in range(30):
    t = time.monotonic()
    r = subprocess.run(ssh + ["echo ok"], stdin=subprocess.DEVNULL, capture_output=True)
    times.append(time.monotonic() - t)
    if r.returncode != 0 or r.stdout.strip() != b"ok":
        fails += 1
times.sort()
print("fails %d median %.2f s max %.2f s" % (fails, times[len(times) // 2], times[-1]))
EOF
echo "30 execs: $(cat "$T/times")"
if grep -q '^fails 0 ' "$T/times"; then ok "30 execs in a row"; else bad "30 execs in a row"; fi

on_mac 'free'
echo "free after:"; sed 's/^/  /' "$T/out"
echo "(compare with before: the same within a few KB)"

on_mac 'sshd log'
if grep -qi 'error\|out of memory\|crash' "$T/out"; then
  echo "sshd log lines to look at:"; grep -i 'error\|out of memory\|crash' "$T/out" | tail -10 | sed 's/^/  /'
fi
on_mac 'lastrun'
echo "lastrun:"; head -3 "$T/out" | sed 's/^/  /'

echo "== $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
