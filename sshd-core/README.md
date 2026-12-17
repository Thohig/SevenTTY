# sshd-core

Tiny portable SSH-2 server engine of SevenTTYd, the background sshd for
classic Mac OS.

- kex: curve25519-sha256 (+ strict kex), host key: ssh-ed25519,
  cipher: chacha20-poly1305@openssh.com, auth: password / ssh-ed25519 keys
- no sockets, threads or OS calls: the platform feeds bytes in and gets bytes out
- crypto: Monocypher (BSD-2 / CC0, see MONOCYPHER-LICENCE.md) + own SHA-256

Test on Linux or macOS against OpenSSH:

    cc -O2 -o test_sshd test_linux.c sshd.c sha256.c monocypher.c monocypher-ed25519.c
    ./test_sshd            # listens on 127.0.0.1:2222, user mac / password os9
    ssh -p 2222 mac@127.0.0.1

`./test_sshd <64 hex digits>` also takes that ed25519 public key. From the
top folder, `tools/test_openssh.sh` does it all on a free port: key and
password logins, refusals, exec with exit status, 300 KB out, 4 MB in with
and without rekeying, an aborted transfer (CI runs it on every push):

    sh tools/test_openssh.sh sshd-core/test_sshd

Hardening checks and the mutation fuzzer (host, with sanitizers):

    cc -g -fsanitize=address,undefined -o /tmp/test_hardening test_hardening.c sshd.c sha256.c monocypher.c monocypher-ed25519.c
    /tmp/test_hardening
    cc -g -O1 -fsanitize=address,undefined -o /tmp/fuzz_sshd fuzz_sshd.c sshd.c sha256.c monocypher.c monocypher-ed25519.c
    /tmp/fuzz_sshd 200000          # [iterations] [first seed]

CI runs 20000 iterations on every push, and four shards of a million each
night (`.github/workflows/fuzz-nightly.yml`). The fuzzer logs a seed every
5000 iterations: repeat a failure with `fuzz_sshd 5000 <that seed>`.

Password hashes (Argon2id) and the conversion of old clear-text settings:

    cc -g -fsanitize=address,undefined -o /tmp/test_pwhash test_pwhash.c pwhash.c monocypher.c
    /tmp/test_pwhash

`test_hardening` also checks rekeying (three rekeys in a row, output held
between KEXINIT and NEWKEYS). Against OpenSSH, force frequent rekeys:

    head -c 3000000 /dev/zero | ssh -p 2222 -o RekeyLimit=16K mac@127.0.0.1 sink

The test server prints `sink <bytes> <sha256>` when everything arrived. It
writes `hostkey.seed` in the current folder. If port 2222 is taken (an
emulator's port forward, say), set another with `SSHD_TEST_PORT`.

`../selftest.c` checks this engine's crypto against the standards' vectors
on the Mac itself (`sshd selftest`).
