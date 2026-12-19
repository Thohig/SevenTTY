SevenTTYd
=========
An SSH server for classic Mac OS 9 on PowerPC. It runs as a background-only
application: no windows, no menu bar, nothing to quit by accident. You `ssh`
into the Mac and get a shell with file commands, file transfer and a test
bench.

Version 2.0.0. For home networks only: never expose it to the internet. To
reach a Mac behind NAT, use the relay (`tools/relay.py`) or a VPN.
Experimental: test it on a Mac you can afford to restart.

**[SSHD.md](SSHD.md)** has setup and usage, [MACTEST.md](MACTEST.md) the
checklist of tests on a real Mac, `CLAUDE.md` the architecture.

origin
------
SevenTTYd comes from [SevenTTY](https://github.com/LXXero/SevenTTY) by LXXero,
an SSH client, local shell and terminal for classic Mac OS, which is itself a
fork of [ssheven](https://github.com/cy384/ssheven) by cy384. SevenTTYd keeps
SevenTTY's local shell and runs it for ssh clients. The terminal, the ssh,
scp and telnet clients, https in `wget`, `md5sum` and `sha1sum` are gone,
and with them libvterm, libssh2 and mbedtls.

The terminal with the same server built in (version 1.2.x) is commit
`a4bef4c` in this repository's history.

features
--------
* **SSH server**: ed25519 keys and passwords (Argon2id hash on disk),
  curve25519-sha256 with strict kex, ssh-ed25519 host key,
  chacha20-poly1305. Its own engine in `sshd-core/` (Monocypher and its own
  SHA-256), tested on the host with sanitizers, a fuzzer and the OpenSSH
  client (see "testing").
* **Shell**: SevenTTY's local shell over ssh, interactive or one command per
  `ssh` call: `ls`, `cd`, `cat`, `cp`, `mv`, `rm`, `grep`, `ps`, `free`,
  `df`, `getinfo`, `settype`, `setcreator` and many more; history, tab
  completion, `;`, `&&` and `||`.
* **File transfer over ssh**: `rx` and `tx` (stdin and stdout), MacBinary
  (`macbin`, `unbin`) and BinHex (`debinhex`).
* **Network clients**: `ftp`, `wget` (http and ftp, no https), `nc`.
* **Test bench**: `run` and `quit` applications, `screenshot`, AppleScript
  (`osa`), mouse and keys (`mouse`, `click`, `drag`, `key`), `peek`/`poke`,
  `pcicfg`, resources (`rlist`, `rget`), `lastrun` (how the previous run
  ended). Hardware writes are off unless turned on with `sshd hw on`, and
  never allowed through the relay.
* **Relay**: an outgoing link to `tools/relay.py`, for a Mac behind NAT.
* **Startup**: an alias in Startup Items starts it at boot. It retries
  port 22 for 2 minutes, and restarts a server that did not come up for
  10 minutes after launch.
* **Updates over ssh**: a new copy is sent with `unbin` and takes over
  from the old one (`sshd handover`).
* **Notes at the Mac**: problems, and the host key at the first install,
  appear as Notification Manager alerts.

system requirements
-------------------
* **CPU**: PowerPC (there is no 68K build)
* **System**: Mac OS 9, with Open Transport and the Thread Manager
* **Memory**: 3 MB partition preferred, 2.5 MB minimum (not yet measured
  under load)
* **Network**: a home network or a VPN

build
-----
Requires [Retro68](https://github.com/autc04/Retro68/) built with Apple's
Universal Interfaces (the free Multiversal headers lack `Threads.h`,
`Folders.h` and others), and cmake. There are no submodules.

```bash
RETRO68_PATH=/path/to/Retro68-build ./build-ppc.bash
```

`build-ppc.bash` deletes and rebuilds `build-ppc/`, which then holds
`SevenTTYd.bin` (MacBinary), `SevenTTYd.dsk` (HFS disk image) and
`SevenTTYd.APPL`. Any compiler warning fails the build. It then reports
the deepest stack of each thread against its stack size
(`tools/stack_report.py`) and the memory the program needs against its
partition (`tools/mem_report.sh`); either fails the build when the margin
is too small. It checks the build with `tools/check_no_setup_block.sh`
and `tools/check_host_paths.sh` and prints the sha256 sum. Use `--strict`
for a build you publish: it checks host paths without
`tools/host_paths_allow.txt`, which needs a toolchain built under a folder
that names no user (see `CLAUDE.md`). Every link also runs
`tools/check_daemon_link.sh`, which fails on dialog, window or menu calls
and on undefined symbols. By hand:

```bash
mkdir build-ppc && cd build-ppc
cmake .. -DCMAKE_TOOLCHAIN_FILE=/path/to/Retro68-build/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake
cmake --build . --parallel
```

This skips the release checks: run `tools/check_no_setup_block.sh` and
`tools/check_host_paths.sh` (without `--allow`) on the `.bin` before you
hand a build out.

install
-------
There is nothing to type at the Mac. The first install is a copy of the
build with a setup block: it adds your key, mixes in a fresh random seed
(so the Mac can make its host key), turns on sshd and its startup item,
and reports the Mac's address and host key to your computer.

```bash
python3 -I tools/setup_block.py add build-ppc/SevenTTYd.bin SevenTTYd-setup.bin \
    --key ~/.ssh/id_ed25519.pub --hello <your computer's IPv4>:8001
python3 -I tools/setup_block.py wait-hello --port 8001 --known-hosts ~/.ssh/known_hosts
```

Copy `SevenTTYd-setup.bin` to the Mac, unpack it with StuffIt Expander and
open it while `wait-hello` runs. The Mac shows the host key fingerprint in a note; compare it with the
one `wait-hello` prints. Then `ssh mac@<address>` works with your key. A
file with a setup block lets anyone who launches it in, so keep it to
yourself and delete it after the install. Details, other options, updates
and recovery: [SSHD.md](SSHD.md).

testing
-------
Most of the code that does not call the Mac Toolbox lives in files of its
own and is tested on the host: the SSH engine, the password hash, the
settings file, the key decoder, the shell's parsers, wget and ftp parsing,
the relay protocol, the setup block, MacBinary, the run log and the
activity file. GitHub Actions runs on every push:

* every unit test with AddressSanitizer and UndefinedBehaviorSanitizer,
  and again as 32-bit big-endian PowerPC binaries under qemu (the Mac's
  byte order) with `tools/run_unit_tests.sh`;
* the engine against the OpenSSH client (`tools/test_openssh.sh`): key and
  password logins, refusals, exec, 4 MB in with rekeying;
* the Mac's side of the relay against `tools/relay.py`, and the setup
  block reader against `tools/setup_block.py`;
* clang's static analyzer, and the release check scripts.

A nightly run (`.github/workflows/fuzz-nightly.yml`) fuzzes the engine and
the parsers with new seeds. To run the unit tests here:

```bash
sh tools/run_unit_tests.sh
```

On a Mac, `ssh mac 'sshd selftest'` runs known-answer tests of the crypto
and parsers on the Mac's own build, and `sh tools/mactest.sh mac` runs the
checks of MACTEST.md that need no one at the Mac.

status
------
The server engine comes from SevenTTY v1.2.0-sshd, which was tested on
Mac OS 9.2. SevenTTYd 2.0.0 itself has not run on a Mac yet; the first
step there is `sshd selftest` and `tools/mactest.sh`. Open until it has
run (MACTEST.md):

* the partition size under load (an Argon2 login plus a transfer);
* how long Open Transport takes to come up when SevenTTYd starts from
  Startup Items;
* the delay of a first answer while idle (8 ticks between events);
* whether a note goes away cleanly after its alert (`nmResp` -1);
* the move from an older SevenTTY with its own sshd: when that copy held
  port 22 (and no other SevenTTYd runs), SevenTTYd asks it to quit once it
  is reachable itself, and it replaces the old `SevenTTY sshd` alias in
  Startup Items.

Classic Mac OS has no memory protection: a crash in a test-bench command
takes sshd down, often the whole Mac.

license
-------
Licensed under the BSD 2 clause license, see `LICENSE` file.

Based on SevenTTY by [LXXero](https://github.com/LXXero/SevenTTY) and
ssheven by [cy384](https://github.com/cy384/ssheven).
