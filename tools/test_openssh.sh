#!/bin/sh
# The SSH engine (sshd-core, in the test server test_linux.c) against the
# real OpenSSH client on 127.0.0.1: host key check, key and password
# logins, a refused key and password, exec with output and exit status,
# 300 KB out, 4 MB in (with and without rekeying), an aborted transfer,
# and a login after it.
#   sh tools/test_openssh.sh path/to/test_sshd
set -e
SERVER=$1
[ -x "$SERVER" ] || { echo "usage: $0 path/to/test_sshd (sshd-core/test_linux.c)" >&2; exit 2; }
SERVER=$(cd "$(dirname "$SERVER")" && pwd)/$(basename "$SERVER")
T=$(mktemp -d)
PID=
cleanup() {
  if [ -n "$PID" ]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$T"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- server log"; tail -20 "$T/server.log"; exit 1; }

PORT=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
ssh-keygen -q -t ed25519 -N '' -C test -f "$T/key"
ssh-keygen -q -t ed25519 -N '' -C other -f "$T/other"
KEYHEX=$(python3 -I -c 'import base64,sys; print(base64.b64decode(open(sys.argv[1]).read().split()[1])[19:].hex())' "$T/key.pub")

cd "$T"
SSHD_TEST_PORT=$PORT "$SERVER" "$KEYHEX" > server.log 2>&1 &
PID=$!
i=0
until grep -q '^ssh-ed25519 ' server.log 2>/dev/null && \
      python3 -I -c "import socket; socket.create_connection(('127.0.0.1',$PORT),1).close()" 2>/dev/null
do
  i=$((i + 1)); [ $i -lt 50 ] || fail "server did not start"; sleep 0.1
done
# the host key line the server printed is what the client must see
echo "[127.0.0.1]:$PORT $(grep '^ssh-ed25519 ' server.log | head -1)" > known_hosts

# ssh takes the first value of an option: BatchMode is not in BASE, so
# the password logins can turn it off
BASE="ssh -F /dev/null -p $PORT -o UserKnownHostsFile=$T/known_hosts -o StrictHostKeyChecking=yes \
 -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=4 -o LogLevel=ERROR"
SSH="$BASE -o BatchMode=yes"
KEY="-o IdentitiesOnly=yes -i $T/key"

# 1. exec with a key, host key checked
out=$($SSH $KEY mac@127.0.0.1 'hello world') || fail "key login"
[ "$out" = "you ran: hello world" ] || fail "exec output: $out"

# 2. 300 KB of output and exit status 7
set +e
$SSH $KEY mac@127.0.0.1 big > big.out
st=$?
set -e
[ $st -eq 7 ] || fail "exit status $st, 7 expected"
python3 -I - big.out <<'EOF' || fail "big output wrong"
import sys
d = open(sys.argv[1], "rb").read()
want = bytes(ord("a") + i % 26 for i in range(300000))
sys.exit(0 if d == want else 1)
EOF

# 3. 4 MB in, with and without rekeying every 16 KB
head -c 4194304 /dev/urandom > in.bin
want="sink 4194304 $(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' in.bin)"
got=$($SSH $KEY mac@127.0.0.1 sink < in.bin) || fail "sink"
[ "$got" = "$want" ] || fail "sink: $got"
got=$($SSH $KEY -o RekeyLimit=16K mac@127.0.0.1 sink < in.bin) || fail "sink with rekeying"
[ "$got" = "$want" ] || fail "sink with rekeying: $got"

# 4. a key the server does not know
if $SSH -o IdentitiesOnly=yes -i "$T/other" -o PasswordAuthentication=no mac@127.0.0.1 x 2>/dev/null
then fail "an unknown key got in"; fi

# 5. password logins through SSH_ASKPASS (OpenSSH 8.4 or later)
printf '#!/bin/sh\necho os9\n' > pw_ok; printf '#!/bin/sh\necho wrong\n' > pw_bad
chmod +x pw_ok pw_bad
PW="-o BatchMode=no -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1"
out=$(SSH_ASKPASS=$T/pw_ok SSH_ASKPASS_REQUIRE=force DISPLAY=:0 $BASE $PW mac@127.0.0.1 pw </dev/null) \
  || fail "password login"
[ "$out" = "you ran: pw" ] || fail "password exec output: $out"
if SSH_ASKPASS=$T/pw_bad SSH_ASKPASS_REQUIRE=force DISPLAY=:0 $BASE $PW mac@127.0.0.1 pw </dev/null 2>/dev/null
then fail "a wrong password got in"; fi
if SSH_ASKPASS=$T/pw_ok SSH_ASKPASS_REQUIRE=force DISPLAY=:0 $BASE $PW root@127.0.0.1 pw </dev/null 2>/dev/null
then fail "another user got in"; fi

# 6. a transfer cut off half way; the server takes the next login
$SSH $KEY mac@127.0.0.1 sink < /dev/urandom > /dev/null 2>&1 &
CUT=$!
sleep 1
kill "$CUT" 2>/dev/null || true
wait "$CUT" 2>/dev/null || true
out=$($SSH $KEY mac@127.0.0.1 after) || fail "login after an aborted transfer"
[ "$out" = "you ran: after" ] || fail "after: $out"

# 7. one session per connection: the connection ends with its session, so
#    with ControlMaster each command gets a login of its own, with its own
#    output and exit status, and never the session before it
CM="-o ControlMaster=auto -o ControlPath=$T/cm -o ControlPersist=30"
out=$($SSH $KEY $CM mac@127.0.0.1 'first one') || fail "ControlMaster, first command"
[ "$out" = "you ran: first one" ] || fail "ControlMaster, first output: $out"
out=$($SSH $KEY $CM mac@127.0.0.1 'second one') || fail "ControlMaster, second command"
[ "$out" = "you ran: second one" ] || fail "ControlMaster, second output: $out"
set +e
$SSH $KEY $CM mac@127.0.0.1 big > big2.out
st=$?
set -e
[ $st -eq 7 ] || fail "ControlMaster: exit status $st, 7 expected"
cmp -s big.out big2.out || fail "ControlMaster: big output wrong"
$SSH $KEY $CM -O exit mac@127.0.0.1 2>/dev/null || true

kill -0 "$PID" 2>/dev/null || fail "the server died"
echo "openssh: host key, key and password logins, refusals, exec, 300 KB out, 4 MB in (also rekeying), abort, ControlMaster ok"
