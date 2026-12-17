#!/usr/bin/env python3
"""Tests for tools/setup_block.py.

  python3 -I tools/test_setup_block.py [ENCODER DECODER [PARSER]]

ENCODER and DECODER are tools/test_macbin_encode.c and tools/test_macbinary.c
built on the host. With them the test also checks that macbinary.c (the
parser SevenTTYd itself uses) reads a file with a setup block back, and that
tools/check_no_setup_block.sh finds the block. PARSER is
tools/test_setup_parse.c: with it the test checks that setup_parse.c, the
block reader of SevenTTYd, reads every line this tool writes.
"""

import base64
import importlib.util
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("setup_block", os.path.join(HERE, "setup_block.py"))
sb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sb)

fails = 0


# the string constant read_setup() searches for, as it sits in a build
CODE_MARK = b"%c %s\0\0\0#SevenTTY-setup-1\0\0\0ssh-"

def check(ok, what):
    global fails
    print("%s %s" % ("ok  " if ok else "FAIL", what))
    if not ok:
        fails += 1


def raises(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except sb.SetupError:
        return True
    return False


def test_key(byte=7, comment="me@laptop"):
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([byte]) * 32
    return "ssh-ed25519 %s %s" % (base64.b64encode(blob).decode(), comment)


def macbinary(data, rsrc, version=2):
    """A MacBinary II file built the way macbinary.c's macbin_make_header() does."""
    hdr = bytearray(128)
    hdr[1] = 8
    hdr[2:10] = b"SevenTTY"
    hdr[65:73] = b"APPLSSH7"
    hdr[83:87] = len(data).to_bytes(4, "big")
    hdr[87:91] = len(rsrc).to_bytes(4, "big")
    if version >= 2:
        hdr[122] = hdr[123] = 129
        hdr[124:126] = sb.crc16(hdr[:124]).to_bytes(2, "big")
    return bytes(hdr) + data + bytes(sb.pad128(len(data)) - len(data)) + rsrc + bytes(sb.pad128(len(rsrc)) - len(rsrc))


def unit_tests():
    # keys
    b64, comment = sb.read_pubkey(test_key())
    check(comment == "me@laptop" and len(base64.b64decode(b64)) == 51, "ed25519 key is read")
    check(raises(sb.read_pubkey, "ssh-rsa AAAAB3NzaC1yc2E= x"), "rsa key is refused")
    check(raises(sb.read_pubkey, "ssh-ed25519 !!!"), "bad base64 is refused")
    short = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + b"\1" * 31).decode()
    check(raises(sb.read_pubkey, "ssh-ed25519 " + short), "short key is refused")
    _, c = sb.read_pubkey(test_key(comment="x\ty\x7f" + "z" * 80))
    check(len(c) <= sb.COMMENT_MAX and "\t" not in c, "comment is cleaned and cut to 47 characters")

    # the block
    keys = [sb.read_pubkey(test_key(1)), sb.read_pubkey(test_key(2, ""))]
    blk = sb.make_block(keys, startitem=True, password_off=True, hello=("192.0.2.10", 8001),
                        block_id="0123456789abcdef", seed="ab" * 16)
    lines = blk.decode().split("\r")
    check(lines[0] == "#SevenTTY-setup-1" and lines[1] == "id 0123456789abcdef", "marker, then the id first")
    check(lines[-2] == "#end" and lines[-1] == "", "ends with #end")
    check(sum(l.startswith("key ssh-ed25519 ") for l in lines) == 2, "both keys")
    check(lines[3].startswith("key ssh-ed25519 ") and not lines[3].endswith(" ") and len(lines[3].split()) == 3,
          "a key without comment has no trailing space")
    for want in ("autostart 1", "startitem 1", "password -", "seed " + "ab" * 16, "hello 192.0.2.10 8001"):
        check(want in lines, "line '%s'" % want)
    blk2 = sb.make_block(keys[:1])
    l2 = blk2.decode().split("\r")
    check("autostart 1" in l2 and "startitem 1" not in l2 and "password -" not in l2 and
          not any(l.startswith("hello") for l in l2), "defaults: autostart only")
    seeds = [l for l in l2 if l.startswith("seed ")]
    check(len(seeds) == 1 and len(seeds[0]) == 5 + 32, "a fresh 32-digit seed (16 or more: a host key is allowed)")
    check(sb.make_block(keys[:1]) != blk2, "id and seed differ every time")
    check(raises(sb.make_block, []), "no key: refused")
    check(raises(sb.make_block, keys * 5), "more than 8 keys: refused")
    check(raises(sb.parse_hostport, "mac.local:8001"), "--hello with a name: refused (no DNS on the Mac)")
    check(raises(sb.parse_hostport, "192.0.2.1:0"), "--hello port 0: refused")
    check(sb.parse_hostport("192.0.2.1:8001") == ("192.0.2.1", 8001), "--hello IPv4:port")

    # MacBinary. Every real build holds the bare marker (followed by a NUL)
    # as a string in its code; that must not count as a block.
    data, rsrc = os.urandom(1500) + CODE_MARK + os.urandom(1480), os.urandom(701)
    app = macbinary(data, rsrc)
    check(sb.find_block(data) is None, "the marker string in the code is no block")
    out = sb.add_block(app, blk)
    _, _, d2, r2, _, v = sb.parse_macbinary(out)
    check(v == 2 and d2 == data + blk and r2 == rsrc, "block appended to the data fork, resource fork kept")
    check(sb.find_block(d2) == blk, "the block is where the Mac looks (end of the data fork)")
    check(raises(sb.add_block, out, blk), "a file that already has a block is refused")
    check(raises(sb.add_block, macbinary(data, b""), blk), "a file without resource fork is refused")
    bad = bytearray(app)
    bad[5] ^= 1
    check(raises(sb.parse_macbinary, bytes(bad)), "a header with a bad CRC is refused")
    big = os.urandom(5000)
    d3 = sb.parse_macbinary(sb.add_block(macbinary(big, rsrc), blk))[2]
    check(sb.find_block(d3) == blk and len(blk) < sb.SETUP_MAX, "block found after a large data fork")
    _, _, d4, r4, _, v1 = sb.parse_macbinary(sb.add_block(macbinary(data, rsrc, version=1), blk))
    check(v1 == 1 and d4 == data + blk and r4 == rsrc, "MacBinary I input works too")

    # hello
    key_q = test_key(3).replace(" ", "%20").replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    ip, appname, k = sb.parse_hello("GET /hello?ip=192.0.2.20&app=SevenTTY-003&key=%s HTTP/1.0" % key_q)
    check(ip == "192.0.2.20" and appname == "SevenTTY-003" and k == sb.read_pubkey(test_key(3))[0],
          "hello request is read")
    check(sb.fingerprint(k).startswith("SHA256:") and "=" not in sb.fingerprint(k), "fingerprint as OpenSSH prints it")
    check(raises(sb.parse_hello, "GET /hello?ip=x&app=a&key=b HTTP/1.0"), "hello with bad fields: refused")
    check(raises(sb.parse_hello, "POST /hello HTTP/1.0"), "other requests: refused")


def hello_roundtrip():
    """wait_hello() on localhost, fed the request SevenTTYd's send_hello() makes."""
    import socket
    import threading
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    result = {}
    with tempfile.TemporaryDirectory() as t:
        kh = os.path.join(t, "known_hosts")

        def server():
            try:
                result["got"] = sb.wait_hello(port, 10, kh, bind="127.0.0.1")
            except sb.SetupError as e:
                result["err"] = str(e)

        th = threading.Thread(target=server)
        th.start()
        key_q = test_key(9).split()[1].replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        replies = []
        for req in ("GET /nothing HTTP/1.0\r\n\r\n",
                    "GET /hello?ip=127.0.0.1&app=SevenTTY-007&key=ssh-ed25519%%20%s HTTP/1.0\r\nHost: deploy\r\n\r\n" % key_q):
            for _ in range(50):
                try:
                    c = socket.create_connection(("127.0.0.1", port), timeout=5)
                    break
                except OSError:
                    import time
                    time.sleep(0.05)
            c.sendall(req.encode())
            replies.append(c.recv(100))
            c.close()
        th.join(15)
        want = sb.read_pubkey(test_key(9))[0]
        check(replies[0].startswith(b"HTTP/1.0 400") and replies[1].startswith(b"HTTP/1.0 200"),
              "wait-hello answers 400 to other requests, 200 to the hello")
        check(result.get("got") == ("127.0.0.1", want), "wait-hello returns address and host key")
        check(open(kh).read() == "127.0.0.1 ssh-ed25519 %s\n" % want, "wait-hello writes the known_hosts line")


def integration(encoder, decoder, parser=None):
    with tempfile.TemporaryDirectory() as t:
        p = lambda n: os.path.join(t, n)
        data, rsrc = os.urandom(1500) + CODE_MARK + os.urandom(1480), os.urandom(701)
        open(p("data.in"), "wb").write(data)
        open(p("rsrc.in"), "wb").write(rsrc)
        subprocess.run([encoder, p("data.in"), p("rsrc.in"), p("app.bin")], check=True, stdout=subprocess.DEVNULL)
        r = sb.main(["add", p("app.bin"), p("setup.bin"), "--key", test_key(),
                     "--hello", "192.0.2.10:8001"])
        check(r == 0, "add writes the file")
        check(os.stat(p("setup.bin")).st_mode & 0o077 == 0, "the file is readable by its owner only")
        check(sb.main(["add", p("app.bin"), p("setup.bin"), "--key", test_key()]) == 1, "an existing output is kept")
        res = subprocess.run([decoder, p("setup.bin"), p("back")], stdout=subprocess.PIPE)
        check(res.returncode == 0, "macbinary.c accepts the file (header CRC)")
        back = open(p("back.data"), "rb").read()
        check(back[:len(data)] == data and back[len(data):].startswith(b"#SevenTTY-setup-1\r"),
              "macbinary.c: data fork = the old one plus the block")
        check(open(p("back.rsrc"), "rb").read() == rsrc, "macbinary.c: resource fork unchanged")
        chk = os.path.join(HERE, "check_no_setup_block.sh")
        check(subprocess.run(["sh", chk, p("app.bin")], stderr=subprocess.DEVNULL).returncode == 0,
              "check_no_setup_block.sh passes the clean build")
        check(subprocess.run(["sh", chk, p("setup.bin")], stderr=subprocess.DEVNULL).returncode == 1,
              "check_no_setup_block.sh stops the file with a block")
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "setup_block.py"), "show", p("setup.bin")],
                             stdout=subprocess.PIPE, text=True).stdout
        check("id " in out and "startitem 1" in out and "not shown" in out and "hello 192.0.2.10 8001" in out,
              "show prints the block without the seed")
        if parser:
            # what setup_parse.c (on the Mac) reads from the data fork
            sb.main(["add", p("app.bin"), p("setup2.bin"), "--key", test_key(7, "me@laptop"),
                     "--key", test_key(9, "second"), "--password-off", "--hello", "198.51.100.7:8123"])
            subprocess.run([decoder, p("setup2.bin"), p("back2")], check=True, stdout=subprocess.PIPE)
            block = sb.find_block(open(p("back2.data"), "rb").read()).decode()
            lines = block.replace("\r", "\n").split("\n")
            block_id = [l[3:] for l in lines if l.startswith("id ")][0]
            seed = [l[5:] for l in lines if l.startswith("seed ")][0]
            res = subprocess.run([parser, p("back2.data")], stdout=subprocess.PIPE, text=True)
            want = ["id " + block_id,
                    "key " + "07" * 32 + " me@laptop",
                    "key " + "09" * 32 + " second",
                    "autostart 1", "startitem 1", "password -",
                    "seed " + seed,
                    "hello 198.51.100.7 8123",
                    "bad 0"]
            got = res.stdout.splitlines()
            check(res.returncode == 0 and got == want, "setup_parse.c reads every line setup_block.py writes")
            if got != want:
                print("    got:  %r\n    want: %r" % (got, want))
            # the clean build has none
            res = subprocess.run([parser, p("data.in")], stdout=subprocess.PIPE, text=True)
            check(res.returncode == 1 and res.stdout.strip() == "no block",
                  "setup_parse.c finds no block in a clean build (the bare marker is code)")


unit_tests()
hello_roundtrip()
if len(sys.argv) in (3, 4):
    integration(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]),
                os.path.abspath(sys.argv[3]) if len(sys.argv) == 4 else None)
else:
    print("(no encoder/decoder given: MacBinary cross-check skipped)")
print("%d check(s) FAILED" % fails if fails else "all checks passed")
sys.exit(1 if fails else 0)
