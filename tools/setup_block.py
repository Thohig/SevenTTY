#!/usr/bin/env python3
"""Setup blocks for a first install of SevenTTYd, the background sshd (see SSHD.md).

A setup block is text appended to the application's data fork. At its first
launch SevenTTYd applies it once (per id): it adds the keys, turns on
autostart and a Startup Items alias, mixes in the seed, starts sshd and,
with --hello, reports its address and host key to this computer.

  tools/setup_block.py add build-ppc/SevenTTYd.bin SevenTTYd-setup.bin \\
      --key ~/.ssh/id_ed25519.pub --hello 192.0.2.10:8001
  tools/setup_block.py wait-hello --port 8001 --known-hosts ~/.ssh/known_hosts
  tools/setup_block.py show SevenTTYd-setup.bin

Never hand out a file with a setup block: whoever launches it turns on sshd
with your key. tools/check_no_setup_block.sh finds such files.

Python 3, standard library only. Run it with python3 -I.
"""

import argparse
import base64
import hashlib
import ipaddress
import os
import re
import secrets
import socket
import struct
import sys
import time
import urllib.parse

MARK = b"#SevenTTY-setup-1"
END = b"#end"
# A block is the marker followed by a line break. The bare marker, followed
# by a NUL, is also in every build: it is the string read_setup() looks for.
BLOCK_RE = re.compile(rb"#SevenTTY-setup-\d+[\r\n]")
SETUP_MAX = 4096          # the Mac reads only the last 4096 bytes of the data fork
MAX_KEYS = 8              # MAX_KEYS in sshd_mac.c
COMMENT_MAX = 47          # key_comment[48] in sshd_mac.c
MAX_FORK = 0x01000000     # as macbinary.c


class SetupError(Exception):
    pass


# ---------------------------------------------------------------- MacBinary

def crc16(data):
    """CRC-16/XMODEM, as MacBinary II uses (same as macbinary.c)."""
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def pad128(n):
    return (n + 127) & ~127


def parse_macbinary(blob):
    """Returns (header, secondary header, data fork, resource fork, rest, version)."""
    if len(blob) < 128:
        raise SetupError("not MacBinary (file too short)")
    hdr = bytearray(blob[:128])
    if hdr[0] != 0 or hdr[74] != 0 or hdr[82] != 0 or not 1 <= hdr[1] <= 63:
        raise SetupError("not MacBinary")
    if crc16(hdr[:124]) == struct.unpack(">H", hdr[124:126])[0]:
        version = 3 if hdr[102:106] == b"mBIN" else 2
    elif any(hdr[99:126]):
        raise SetupError("MacBinary header CRC mismatch")
    else:
        version = 1
    data_len, rsrc_len = struct.unpack(">II", hdr[83:91])
    if data_len > MAX_FORK or rsrc_len > MAX_FORK:
        raise SetupError("fork too large")
    sec_len = struct.unpack(">H", hdr[120:122])[0] if version >= 2 else 0
    data_off = 128 + pad128(sec_len)
    rsrc_off = data_off + pad128(data_len)
    if data_off + data_len > len(blob):
        raise SetupError("file truncated (data fork)")
    if rsrc_len and rsrc_off + rsrc_len > len(blob):
        raise SetupError("file truncated (resource fork)")
    secondary = blob[128:data_off]
    data = blob[data_off:data_off + data_len]
    rsrc = blob[rsrc_off:rsrc_off + rsrc_len]
    rest = blob[rsrc_off + pad128(rsrc_len):] if rsrc_len else blob[rsrc_off:]
    return hdr, secondary, data, rsrc, rest, version


def build_macbinary(hdr, secondary, data, rsrc, rest, version):
    hdr = bytearray(hdr)
    hdr[83:87] = struct.pack(">I", len(data))
    if version >= 2:
        hdr[124:126] = struct.pack(">H", crc16(hdr[:124]))
    out = bytearray(hdr)
    out += secondary
    out += data + bytes(pad128(len(data)) - len(data))
    if rsrc:
        out += rsrc + bytes(pad128(len(rsrc)) - len(rsrc))
    out += rest
    return bytes(out)


# ---------------------------------------------------------------- the block

def read_pubkey(text):
    """'ssh-ed25519 AAAA... [comment]' -> (base64, comment), as parse_pubkey() takes it."""
    parts = text.strip().split(None, 2)
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise SetupError("not an ssh-ed25519 public key (only ed25519 keys work)")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise SetupError("public key: bad base64")
    if len(blob) != 51 or blob[:15] != b"\0\0\0\x0bssh-ed25519" or blob[15:19] != b"\0\0\0\x20":
        raise SetupError("public key: not a 32-byte ed25519 key")
    comment = parts[2] if len(parts) > 2 else ""
    comment = re.sub(r"[^\x21-\x7e ]", "", comment).strip()[:COMMENT_MAX]
    return base64.b64encode(blob).decode(), comment


def parse_hostport(text):
    host, sep, port = text.rpartition(":")
    try:
        ip = ipaddress.IPv4Address(host)
        port = int(port)
    except ValueError:
        raise SetupError("--hello wants IPv4:port, e.g. 192.0.2.10:8001 (no names: the Mac does no DNS)")
    if not sep or not 0 < port < 65536:
        raise SetupError("--hello: port out of range")
    return str(ip), port


def make_block(keys, autostart=True, startitem=False, password_off=False, hello=None,
               block_id=None, seed=None):
    """The text the Mac's apply_setup() reads. keys: list of (base64, comment)."""
    if not keys:
        raise SetupError("give at least one --key: a first install has no other way in")
    if len(keys) > MAX_KEYS:
        raise SetupError("at most %d keys" % MAX_KEYS)
    block_id = block_id or secrets.token_hex(8)
    seed = seed or secrets.token_hex(16)
    if not re.fullmatch(r"[0-9a-f]{8,23}", block_id):
        raise SetupError("id: 8 to 23 lowercase hex digits")
    if not re.fullmatch(r"[0-9a-f]{32,64}", seed):
        raise SetupError("seed: 32 to 64 lowercase hex digits")
    lines = [MARK.decode(), "id " + block_id]   # the id must come first
    for b64, comment in keys:
        lines.append(("key ssh-ed25519 %s %s" % (b64, comment)).rstrip())
    if autostart:
        lines.append("autostart 1")
    if startitem:
        lines.append("startitem 1")
    if password_off:
        lines.append("password -")
    lines.append("seed " + seed)
    if hello:
        lines.append("hello %s %d" % hello)
    lines.append(END.decode())
    text = ("\r".join(lines) + "\r").encode("ascii")
    if len(text) > SETUP_MAX - 96:
        raise SetupError("block too long (%d bytes)" % len(text))
    return text


def find_block(data):
    """The block text at the end of a data fork (as read_setup() finds it), or None."""
    tail = data[-SETUP_MAX:]
    found = [m.start() for m in re.finditer(re.escape(MARK) + rb"[\r\n]", tail)]
    return tail[found[-1]:] if found else None


def add_block(app_bin, block):
    hdr, secondary, data, rsrc, rest, version = parse_macbinary(app_bin)
    if BLOCK_RE.search(app_bin):
        raise SetupError("the file already carries a setup block; start from a clean build")
    if not rsrc:
        raise SetupError("no resource fork: this is not a SevenTTYd application")
    return build_macbinary(hdr, secondary, data + block, rsrc, rest, version)


# ---------------------------------------------------------------- hello

def fingerprint(b64):
    digest = hashlib.sha256(base64.b64decode(b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_hello(request_line):
    """'GET /hello?ip=..&app=..&key=.. HTTP/1.0' -> (ip, app, base64 key)."""
    m = re.fullmatch(r"GET (/hello\?\S{1,600}) HTTP/1\.[01]", request_line)
    if not m:
        raise SetupError("not a hello request")
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(m.group(1)).query, strict_parsing=True)
        ip = str(ipaddress.IPv4Address(q["ip"][0]))
        app = q["app"][0]
        b64, _ = read_pubkey(q["key"][0])
    except (KeyError, ValueError, SetupError):
        raise SetupError("hello request with bad fields")
    app = re.sub(r"[^\x20-\x7e]", "?", app)[:39]
    return ip, app, b64


def wait_hello(port, timeout, known_hosts, bind="0.0.0.0"):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(4)
    deadline = time.monotonic() + timeout
    print("waiting for the Mac's hello on port %d (up to %d s)..." % (port, timeout), file=sys.stderr)
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise SetupError("no hello within %d s" % timeout)
            srv.settimeout(left)
            try:
                conn, peer = srv.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(10)
                buf = b""
                try:
                    while b"\r\n" not in buf and len(buf) < 2048:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        buf += chunk
                except socket.timeout:
                    pass
                except OSError as e:
                    # a port scan or a reset connection does not end the wait
                    print("ignored a connection from %s: %s" % (peer[0], e), file=sys.stderr)
                    continue
                line = buf.split(b"\r\n", 1)[0].decode("latin-1")
                try:
                    ip, app, b64 = parse_hello(line)
                except SetupError as e:
                    print("ignored a request from %s: %s" % (peer[0], e), file=sys.stderr)
                    try:
                        conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
                    except OSError:
                        pass
                    continue
                try:
                    conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
                except OSError:
                    pass
            break
    finally:
        srv.close()
    if ip != peer[0]:
        print("note: the hello came from %s, which reports itself as %s" % (peer[0], ip), file=sys.stderr)
    print("app:          %s" % app)
    print("address:      %s" % ip)
    print("host key:     ssh-ed25519 %s" % b64)
    print("fingerprint:  %s" % fingerprint(b64))
    print("Compare the fingerprint with the one SevenTTYd shows in a notification on the Mac;")
    print("the hello itself is not authenticated.")
    if known_hosts and ip != peer[0]:
        # the address in the hello is the sender's own claim: writing it
        # would let anyone who reaches this port add a key for any host
        print("not added to %s: the hello came from %s but names %s. After comparing the"
              % (known_hosts, peer[0], ip), file=sys.stderr)
        print("fingerprint, add the line yourself: <address> ssh-ed25519 %s" % b64, file=sys.stderr)
    elif known_hosts:
        line = "%s ssh-ed25519 %s\n" % (ip, b64)
        with open(os.path.expanduser(known_hosts), "a") as f:
            f.write(line)
        print("added to %s" % known_hosts)
    return ip, b64


# ---------------------------------------------------------------- commands

def cmd_add(a):
    keys = []
    for k in a.key:
        path = os.path.expanduser(k)
        text = open(path).read() if os.path.exists(path) else k
        keys.append(read_pubkey(text))
    hello = parse_hostport(a.hello) if a.hello else None
    block = make_block(keys, startitem=not a.no_startitem,
                       password_off=a.password_off, hello=hello)
    with open(a.input, "rb") as f:
        out = add_block(f.read(), block)
    if os.path.exists(a.output) and not a.force:
        raise SetupError("%s exists (use --force to replace it)" % a.output)
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        # --force on an existing file: the mode above applies only to a new one
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        f.write(out)
    print("wrote %s: %d key(s)%s%s%s" % (a.output, len(keys),
          ", autostart", ", startup item" if not a.no_startitem else "",
          ", hello to %s:%d" % hello if hello else ""), file=sys.stderr)
    print("This file turns on sshd with your key. Install it on your own Mac only, and", file=sys.stderr)
    print("delete it afterwards; never hand it out.", file=sys.stderr)


def cmd_show(a):
    with open(a.file, "rb") as f:
        blob = f.read()
    _, _, data, _, _, _ = parse_macbinary(blob)
    block = find_block(data)
    if block is None:
        print("no setup block")
        return 1
    for line in block.decode("latin-1").replace("\r", "\n").splitlines():
        if line.startswith("seed "):
            line = "seed (%d hex digits, not shown)" % (len(line) - 5)
        print(line)
        if line == END.decode():
            break
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Setup blocks for a first install of SevenTTYd, the background sshd.")
    sub = p.add_subparsers(dest="cmd", required=True)
    pa = sub.add_parser("add", help="write a copy of a MacBinary build with a setup block")
    pa.add_argument("input", help="a clean build, e.g. build-ppc/SevenTTYd.bin")
    pa.add_argument("output", help="the new file (created with mode 600)")
    pa.add_argument("--key", action="append", default=[], required=True,
                    help="an ed25519 public key or a .pub file (up to 8; repeat the option)")
    pa.add_argument("--no-startitem", action="store_true",
                    help="no alias in Startup Items (sshd then does not start after a restart)")
    pa.add_argument("--password-off", action="store_true", help="turn off password login")
    pa.add_argument("--hello", metavar="IPv4:PORT", help="report address and host key here")
    pa.add_argument("--force", action="store_true", help="replace an existing output file")
    ps = sub.add_parser("show", help="print the setup block of a file (the seed is not shown)")
    ps.add_argument("file")
    pw = sub.add_parser("wait-hello", help="receive the Mac's address and host key")
    pw.add_argument("--port", type=int, default=8001)
    pw.add_argument("--timeout", type=int, default=600, help="seconds (600)")
    pw.add_argument("--known-hosts", metavar="FILE", help="append the host key to this file")
    a = p.parse_args(argv)
    try:
        if a.cmd == "add":
            cmd_add(a)
            return 0
        if a.cmd == "show":
            return cmd_show(a)
        wait_hello(a.port, a.timeout, a.known_hosts)
        return 0
    except (SetupError, OSError) as e:
        print("setup_block: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
