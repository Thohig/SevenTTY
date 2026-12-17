#!/usr/bin/env python3
# Relay for SevenTTYd's "sshd relay": lets you ssh to a Mac behind NAT.
#
# The Mac dials out to the relay's agent port and proves it knows the shared
# secret (HMAC challenge; the secret never crosses the wire).  A client that
# connects to the client port is then joined to that link, and ssh runs end
# to end between the client and the Mac: the relay only sees ciphertext.
#
# The client port listens on 127.0.0.1 by default, so on a public server it
# is reached through the server's own sshd (ProxyJump).  Only the agent port
# needs to be open to the internet.  See SSHD.md, "Relay".
#
#   python3 -I relay.py --new-secret relay.secret   # make a secret
#   python3 -I relay.py --secret-file relay.secret  # run
#
# Protocol (Mac = agent):
#   relay -> agent  "SEVENTTY-RELAY1 <32 hex nonce>\n"
#   agent -> relay  hex(HMAC-SHA256(secret, that line without \n)) "\n"
#   relay -> agent  "OK\n"                      (or closes)
#   relay -> agent  "." every 30 s, agent answers "."
#   relay -> agent  "G" when a client is there, agent answers "g";
#                   bytes from here on are the ssh connection.
import argparse, asyncio, hashlib, hmac, os, secrets, sys, time

KEEPALIVE = 30      # s between "." to the agent
SILENCE = 95        # s without an answer before the agent link is dropped
HANDSHAKE = 15      # s for the agent to answer the challenge
CLIENT_WAIT = 20    # s a client waits for an agent (it may be reconnecting)
GO_WAIT = 20        # s for the agent to answer "G"
MAX_PENDING = 16    # unauthenticated agent connections at once


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)


class Agent:
    def __init__(self, reader, writer, peer):
        self.reader, self.writer, self.peer = reader, writer, peer
        self.go = asyncio.get_running_loop().create_future()      # set by a client
        self.ready = asyncio.get_running_loop().create_future()   # set by the agent loop


class Relay:
    def __init__(self, secret):
        self.secret = secret
        self.agent = None
        self.agent_changed = asyncio.Event()
        self.pending = 0

    # ---- agent side ----
    async def on_agent(self, reader, writer):
        peer = writer.get_extra_info("peername")
        peer = f"{peer[0]}:{peer[1]}" if peer else "?"
        if self.pending >= MAX_PENDING:
            writer.close()
            return
        self.pending += 1
        try:
            nonce = secrets.token_hex(16)
            challenge = f"SEVENTTY-RELAY1 {nonce}"
            writer.write(challenge.encode() + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), HANDSHAKE)
            want = hmac.new(self.secret, challenge.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(line.strip().decode("ascii", "replace"), want):
                log(f"agent {peer}: wrong secret")
                writer.close()
                return
            writer.write(b"OK\n")
            await writer.drain()
        except (asyncio.TimeoutError, OSError, ConnectionError):
            writer.close()
            return
        finally:
            self.pending -= 1

        agent = Agent(reader, writer, peer)
        if self.agent is not None:
            log(f"agent {self.agent.peer}: replaced by a newer link")
            self.agent.writer.close()
        self.agent = agent
        self.agent_changed.set()
        log(f"agent {peer}: connected")
        await self.agent_loop(agent)

    async def agent_loop(self, a):
        last_rx = time.monotonic()
        read = None
        try:
            while True:
                if read is None:
                    read = asyncio.ensure_future(a.reader.read(1))
                done, _ = await asyncio.wait({read, a.go}, timeout=KEEPALIVE,
                                             return_when=asyncio.FIRST_COMPLETED)
                if a.go in done:
                    break
                if read in done:
                    b = read.result()
                    read = None
                    if b != b".":
                        log(f"agent {a.peer}: " + ("closed" if not b else "protocol error"))
                        return
                    last_rx = time.monotonic()
                    continue
                if time.monotonic() - last_rx > SILENCE:
                    log(f"agent {a.peer}: silent, dropped")
                    return
                a.writer.write(b".")
                await a.writer.drain()
            # a client is waiting: hand the link over once the agent says "g"
            if read is not None:
                read.cancel()
                try:
                    await read
                except asyncio.CancelledError:
                    pass
                read = None
            a.writer.write(b"G")
            await a.writer.drain()
            while True:
                b = await asyncio.wait_for(a.reader.read(1), GO_WAIT)
                if b == b"g":
                    break
                if b != b".":
                    raise ConnectionError("no answer to G")
            a.ready.set_result(True)
        except (asyncio.TimeoutError, OSError, ConnectionError) as e:
            log(f"agent {a.peer}: {e.__class__.__name__} {e}".rstrip())
        finally:
            if read is not None:
                read.cancel()
            if self.agent is a:
                self.agent = None
            if not a.ready.done():
                a.ready.set_result(False)
                a.writer.close()

    # ---- client side ----
    async def on_client(self, reader, writer):
        peer = writer.get_extra_info("peername")
        deadline = time.monotonic() + CLIENT_WAIT
        a = None
        while a is None:
            if self.agent is not None and not self.agent.go.done():
                a = self.agent
                self.agent = None          # one client per link
                break
            left = deadline - time.monotonic()
            if left <= 0:
                log(f"client {peer}: no Mac connected")
                writer.close()
                return
            self.agent_changed.clear()
            try:
                await asyncio.wait_for(self.agent_changed.wait(), left)
            except asyncio.TimeoutError:
                pass
        a.go.set_result(True)
        if not await a.ready:
            log(f"client {peer}: the Mac did not take the call")
            writer.close()
            return
        log(f"client {peer}: joined to {a.peer}")
        t0 = time.monotonic()
        up = await self.pipe(asyncio.gather(
            self.copy(reader, a.writer), self.copy(a.reader, writer)), writer, a.writer)
        log(f"client {peer}: done after {time.monotonic() - t0:.0f} s ({up[0]} bytes up, {up[1]} down)")

    @staticmethod
    async def pipe(both, w1, w2):
        try:
            return await both
        finally:
            for w in (w1, w2):
                w.close()

    @staticmethod
    async def copy(reader, writer):
        n = 0
        try:
            while True:
                b = await reader.read(65536)
                if not b:
                    break
                n += len(b)
                writer.write(b)
                await writer.drain()
        except (OSError, ConnectionError):
            pass
        finally:
            try:
                if writer.can_write_eof():
                    writer.write_eof()
            except (OSError, RuntimeError):
                pass
        return n


async def main(a):
    with open(a.secret_file) as f:
        secret = f.read().strip()
    if len(secret) < 32:
        sys.exit("secret too short (make one with --new-secret)")
    r = Relay(secret.encode())
    s1 = await asyncio.start_server(r.on_agent, a.agent_bind, a.agent_port)
    s2 = await asyncio.start_server(r.on_client, a.client_bind, a.client_port)
    log(f"agents on {a.agent_bind}:{a.agent_port}, clients on {a.client_bind}:{a.client_port}")
    async with s1, s2:
        await asyncio.gather(s1.serve_forever(), s2.serve_forever())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent-bind", default="0.0.0.0")
    ap.add_argument("--agent-port", type=int, default=2300)
    ap.add_argument("--client-bind", default="127.0.0.1")
    ap.add_argument("--client-port", type=int, default=2201)
    ap.add_argument("--secret-file")
    ap.add_argument("--new-secret", metavar="FILE", help="write a new secret to FILE and exit")
    a = ap.parse_args()
    if a.new_secret:
        fd = os.open(a.new_secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, (secrets.token_hex(16) + "\n").encode())
        os.close(fd)
        print(f"secret written to {a.new_secret}")
        sys.exit(0)
    if not a.secret_file:
        ap.error("--secret-file is required")
    try:
        asyncio.run(main(a))
    except KeyboardInterrupt:
        pass
