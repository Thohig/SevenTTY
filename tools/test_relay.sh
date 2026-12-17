#!/bin/sh
# The Mac's side of the relay protocol (relay_proto.c, built into
# test_relay) against the real tools/relay.py on 127.0.0.1:
#   1. handshake with the right secret, a client joins, bytes both ways
#   2. a wrong secret is refused
#   sh tools/test_relay.sh ./test_relay
set -e
AGENT=$1
[ -x "$AGENT" ] || { echo "usage: $0 path/to/test_relay" >&2; exit 2; }
TOP=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
RELAY_PID=
cleanup() {
  if [ -n "$RELAY_PID" ]; then kill "$RELAY_PID" 2>/dev/null || true; wait "$RELAY_PID" 2>/dev/null || true; fi
  rm -rf "$T"
}
trap cleanup EXIT

free_port() {
  python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}
AP=$(free_port)
CP=$(free_port)

python3 -I "$TOP/tools/relay.py" --new-secret "$T/secret" >/dev/null
python3 -I "$TOP/tools/relay.py" --secret-file "$T/secret" \
  --agent-bind 127.0.0.1 --agent-port "$AP" --client-port "$CP" > "$T/relay.log" 2>&1 &
RELAY_PID=$!

# wait for the relay to listen (on the agent port: a test connection to
# the client port would be joined to the agent below)
i=0
until python3 -I -c "import socket,sys; socket.create_connection(('127.0.0.1',$AP),1).close()" 2>/dev/null
do
  i=$((i + 1))
  [ $i -lt 50 ] || { echo "relay did not start"; cat "$T/relay.log"; exit 1; }
  sleep 0.1
done

# 1. right secret
"$AGENT" agent "$AP" "$T/secret" ok > "$T/agent.out" 2>&1 &
AGENT_PID=$!
i=0
until grep -q UP "$T/agent.out" 2>/dev/null
do
  i=$((i + 1))
  [ $i -lt 100 ] || { echo "agent did not come up"; cat "$T/agent.out" "$T/relay.log"; exit 1; }
  sleep 0.1
done
python3 -I - "$CP" <<'EOF'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 10)
s.settimeout(10)
s.sendall(b"hello\n")
got = b""
while not got.endswith(b"\n"):
    b = s.recv(16)
    if not b:
        break
    got += b
if got != b"world\n":
    sys.exit("client got %r" % got)
EOF
wait "$AGENT_PID" || { echo "agent failed"; cat "$T/agent.out" "$T/relay.log"; exit 1; }
grep -q served "$T/agent.out"

# 2. wrong secret
echo "0000000000000000000000000000000000" > "$T/wrong"
"$AGENT" agent "$AP" "$T/wrong" bad > "$T/bad.out" 2>&1 || { echo "a wrong secret was not refused"; cat "$T/bad.out" "$T/relay.log"; exit 1; }
grep -q refused "$T/bad.out"
grep -q "wrong secret" "$T/relay.log"

echo "relay: handshake, client join and wrong secret ok against relay.py"
