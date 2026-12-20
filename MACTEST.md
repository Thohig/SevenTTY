# Tests on a real Mac

Tests that only a Mac running Mac OS 9 can answer: the host tests and CI
cannot run SevenTTYd. This file is a checklist of steps and expected
results only; keep the results, and anything about the machines they ran
on, out of the repository. Report results by CPU class (G3, G4), not by
machine. Report runs in an emulator as their own class (QEMU), never as
a G3 or G4.

So far SevenTTYd 2.0.0 has run only under QEMU (`-M mac99`, Mac OS 9.2.1):
the smoke test and the steps that need no one at the Mac, plus the first
install (M0.2) and a restart from the startup item. No test has run on a
real Mac yet; every step below still needs a G3 and a G4.

`mac` below stands for the Mac's ssh address (`mac@<address>`, or a host
alias in `~/.ssh/config`); `<host>` is the computer you
test from. The addresses in the examples are documentation addresses: use
your own. `<Preferences>` is the path of the Mac's Preferences folder
(for example `"Macintosh HD:System Folder:Preferences"`; `df` lists the
disk's name).

## Smoke test (first thing on a new build or Mac)

After the install line (below), from the host:

```bash
sh tools/mactest.sh mac --bin build-ppc/SevenTTYd.bin
MACTEST_PW=<pw> sh tools/mactest.sh mac --password   # with a password set
```

It runs `sshd selftest` (known-answer tests of the crypto and parsers on
the Mac's own CPU and byte order: a FAIL there explains logins that never
work) and the checks of this file that need no one at the Mac: exec and
exit status, removed commands, wget https, notes and activity, the install
path, password logins, a quick reconnect and 30 execs in a row, with free
memory before and after and the times. Each line is PASS or FAIL; it exits
1 if any failed. Its numbers go into your notes like the rest. The
sections below still hold every step it does not cover.

## Common routines

**Install line.** Every test that installs a build over ssh uses one exec
for the handover, so that the new copy's bind retries (up to 180 s while
another copy runs) cover it (see SSHD.md, on updating):

```bash
ssh mac 'unbin - SevenTTYd-test' < build-ppc/SevenTTYd.bin
ssh mac 'sshd handover; open SevenTTYd-test'
```

`unbin` overwrites nothing: remove an older `SevenTTYd-test` first (when it
is not running), or use a new name.

**Before a test.**
- `ssh mac lastrun` reports a clean last run; note the output of `ssh mac free`.
- Before any test that touches the settings: copy `SevenTTY sshd`,
  `SevenTTY sshd host key` and `SevenTTY random seed` from the Preferences
  folder into a folder `sshd-backup`.
- A copy known to work, `SevenTTYd-good`, is on the Mac and is never
  overwritten.

**[at the Mac]** marks steps that need someone at the Mac: restarts, Shut
Down, settings moved away, a SevenTTYd that is not reachable.

**Quit at the Mac.** SevenTTYd has no window or menu. To quit it at the
Mac, send a quit from Script Editor (`tell application "SevenTTYd" to
quit`, with the name of the running copy), or restart the Mac. To read a
log at the Mac, open it from the Preferences folder in SimpleText.

**Hung client.** If a client hangs, kill it on your side and check that the
next login gets in within a few seconds: there is only one login slot.
An interactive login (`ssh -t`) does not end when the client's input
closes; only `exit`, Ctrl-D or a dropped connection ends it.

**Under QEMU.** Most steps run in an emulated Mac as well (see SSHD.md,
"Under QEMU", for the install). The steps marked [at the Mac] are done
over VNC, and a few by QEMU's monitor or QMP instead: a cut power or reset
is `system_reset`, an unplugged cable is `set_link` on the network card
(off, then on), and a file goes in as a CD image
(`blockdev-change-medium`). `system_powerdown` does not shut Mac OS 9
down. Under user-mode networking every client, and every server the Mac
reaches on the host, has the host's user-network address in place of
192.0.2.10. An emulator does not answer what needs real hardware: the
Argon2 time (M1.1), idle cost and pointer stutter (M5.2), the partition
with virtual memory off on a real memory size (M5.3), the boot timing of
Open Transport with a real network card (M4.4), and PCI and memory
writes on real hardware (M3.1).

## M0: build, first install and release

Build: `RETRO68_PATH=... ./build-ppc.bash --strict` from a clean checkout;
write down the sha256 sum it prints. All tests of this file use that one
build. Without `--strict` (a toolchain not under a neutral folder) the tests
still count, but M0.6 then needs a rebuild and a repeat of its steps.

### M0.1 no settings [at the Mac]

Move `SevenTTY sshd`, `SevenTTY sshd host key` and `SevenTTY random seed`
to `sshd-backup`. Copy the clean build (`build-ppc/SevenTTYd.bin`,
unpacked) to the Mac by other means, and open it.

1. [ ] A notification with a beep says `SevenTTYd does not start its
       server: sshd autostart is off, or there is no password or key.
       Install them with a setup block (tools/setup_block.py).`
       Clicking OK removes it.
2. [ ] No window, menu or Application menu entry appears; the Finder
       keeps working. The sshd log (`SevenTTY sshd log`) has no `setup
       ... applied` line.
3. [ ] Quit it from Script Editor: it quits, and its run log
       (`SevenTTY sshd run log`) ends with a quit line.

### M0.2 first install with a setup block [at the Mac]

On the host (never in the repository or the build folder):

```bash
python3 -I tools/setup_block.py add build-ppc/SevenTTYd.bin <scratch>/SevenTTYd-setup.bin \
    --key ~/.ssh/id_ed25519.pub --hello 192.0.2.10:8001
python3 -I tools/setup_block.py show <scratch>/SevenTTYd-setup.bin
sh tools/check_no_setup_block.sh <scratch>/SevenTTYd-setup.bin
```

- [ ] `show` prints the block without the seed, with `autostart 1` and
      `startitem 1`; the check exits 1. A second file made with
      `--no-startitem` has no `startitem 1` line.
- [ ] Port 8001 is open on the host for the test.

On the Mac without sshd settings (as after M0.1):

1. [ ] Run `python3 -I tools/setup_block.py wait-hello --port 8001
       --known-hosts <scratch>/kh`, then open the setup build on the Mac.
       - A notification at the Mac says `SevenTTYd is installed and
         listens at <address>. Host key: <fingerprint>`.
       - `wait-hello` prints the same fingerprint and writes `kh`.
       - The log has `setup <id> applied: 1 key(s), autostart on,
         password none`, `generating host key` and `hello to
         192.0.2.10:8001: sent`.
       - Startup Items holds an alias `SevenTTY sshd daemon`.
       - `ssh mac 'sshd selftest'` prints `selftest: all passed`; write
         down the time of a password check and the free memory.
2. [ ] `ssh -o UserKnownHostsFile=<scratch>/kh mac 'sshd status'` works
       with the key: `sshd: running on port 22, client logged in`,
       `password: none`, `keys: 1`, `startup item: on`, and the same
       host key fingerprint.
3. [ ] Quit (`ssh mac 'sshd quit'`, then log out) and open the same file
       again: nothing is applied a second time, and no new fingerprint
       notification appears.
4. [ ] With a new block and `wait-hello` not running: the log has
       `hello to 192.0.2.10:8001: no connection` after about 10 s; the
       fingerprint notification appears anyway, and sshd serves.
5. [ ] New files in the Preferences folder that SevenTTYd made (settings,
       log, activity) are listed by `ls -l` with type `TEXT` and creator
       `ttxt`, and open in SimpleText on a double-click. The host key and
       the seed keep creator `SSH7`.
6. [ ] Last, after `sshd status` and `ls` of Startup Items over ssh look
       right: restart the Mac. sshd comes up from the startup item.

Afterwards: delete the setup files on the host and on the Mac (they carry
the key and the seed).

### M0.3 seed requirement [at the Mac]

Settings with a key and autostart on, but no host key and no seed: copy the
settings away (backup), remove the `seeded 1` line from `SevenTTY sshd`
and delete `SevenTTY sshd host key`, then open SevenTTYd.

1. [ ] A notification says `SevenTTYd cannot make its host key: it was
       never given a seed. Install it with a setup block
       (tools/setup_block.py add), then open that copy.` No host key file
       is created; no ssh login gets in.
2. [ ] Quit it, make a setup block with the same key (M0.2) and open that
       copy: `generating host key` in the log, the server runs, ssh from
       the host shows a new fingerprint.
3. [ ] Put the files from `sshd-backup` back and open the copy again: the
       old host key is back (same fingerprint as before the test).

### M0.4 update between two copies (install line)

On a Mac where SevenTTYd serves with a startup item:

1. [ ] Run the install line.
   - The new copy's log (`ssh mac 'sshd log'` once it serves) has
     `--- SevenTTYd launched`, `another copy runs: the startup item moves
     here after the first login`, and a `starting server` line with
     `port retries 180 s`.
   - The old copy quits once the new one is reachable: `ps` no longer
     lists it, and the log has `handover: took over; asked 1 older copy
     to quit`.
   - Once the old copy has quit, `ssh mac lastrun` says `the previous
     run quit normally (<old copy>, after this copy took over)`, and
     `sshd status` shows `last run: quit normally`.
2. [ ] `ssh mac true` with the key: works, same host key fingerprint, no
       known_hosts warning. `sshd status` names `SevenTTYd-test` in its
       `app:` line.
3. [ ] Startup item: before the first login `sshd status` shows `startup
       item: on (older copy until a login here)`; after it, the log has
       `startup item now points at this copy` and `sshd startitem` says
       `sshd: startup item on`. The alias points at `SevenTTYd-test`
       (Get Info at the Mac, or the next restart).
4. [ ] A copy that never binds keeps its hands off the alias:
       `ssh mac 'unbin - SevenTTYd-test2' < build-ppc/SevenTTYd.bin`, then
       `ssh mac 'open SevenTTYd-test2'` without `sshd handover`. It cannot
       bind port 22; `sshd status` still names `SevenTTYd-test`, and the
       alias still points at it. Then `ssh mac 'quit SevenTTYd-test2'`.

Note any of these: a handover timeout (the old copy takes the server back
after 120 s), `out of memory (... largest block N)` in the password lines.

### M0.5 Get Info [at the Mac]

1. [ ] Get Info on SevenTTYd shows version 2.0.0 (short) and `2.0.0,
       background sshd for Mac OS 9 (from SevenTTY)` (long), 3072 K
       preferred and 2560 K minimum memory, and the application icon.

### M0.6 release smoke test

With the exact file to be published (built by `build-ppc.bash --strict`
from the tested commit, with a toolchain built under a neutral folder, and
`setup_block.py show` saying "no setup block"). A build that passes only
without `--strict` carries the toolchain's folder and the builder's user
name: do not publish it.
- [ ] Install it on each test Mac with the install line (this repeats
      M0.4).
- [ ] Key login and password login work; `sshd status` looks right.
- [ ] Get Info as in M0.5.
- [ ] The next restart brings sshd up from Startup Items.

## M1: logins and the shell

Install the build with the install line. The host you test from is
192.0.2.10 in the examples; `http://192.0.2.10/big.bin` stands for a large
file on an http server there.

### M1.1 logins and passwords

Set a password for these tests if none is set: `ssh mac 'sshd password
<pw>'` (`sshd: password set`).

1. [ ] `ssh mac true` with the key works; the log shows `key auth for
       'mac': matches key 1`.
2. [ ] `ssh -o PubkeyAuthentication=no mac true` with the right password:
       works; the log shows `password auth for 'mac': ok (check N ms, 256
       KiB, 1 pass)`. With a wrong password: refused, and the log shows
       `wrong user or password (check N ms, ...; failure 1, waiting 2 s)`.
3. [ ] `ssh mac 'tx "<Preferences>:SevenTTY sshd"'` shows a `pwhash
       argon2id 256 1 <32 hex> <64 hex>` line and no `password ` line.
4. [ ] Quit and open SevenTTYd again: the password still works.

Argon2 timing, on the slowest G3 and on a G4:
- [ ] 5 password logins
      (`time ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password mac true`)
      and 2 wrong passwords. Read `check N ms` in `sshd log`; compare
      `time` with a key login.
- [ ] [at the Mac] Move the mouse during a check: the pointer does not
      stop for long.
- [ ] `ssh mac free` before and after the password logins: the free
      memory is the same within a few KB.
- [ ] Record median and maximum per CPU class. Decision: under 1 s, keep
      256 KiB and 1 pass; over 1 s, or a stuttering pointer, or an `out of
      memory` line: lower the default.

### M1.2 interactive login and exec

1. [ ] `ssh -t mac`: the banner `SevenTTYd shell`, a prompt, line editing,
       arrow-up history, `ls`, `cat`, `rm -i` on a scratch file answered
       from the client, `help` and `echo hi` work.
2. [ ] Resize the client window during the login: nothing odd happens, the
       session keeps working.
3. [ ] `exit` ends the login with the last status (`ls nosuch`, then
       `exit`: the client's `echo $?` prints 1); SevenTTYd keeps running
       and a new login works. Ctrl-D on an empty line after `echo ok`: the
       login ends with status 0.
4. [ ] The End key on an empty line: no logout.
5. [ ] `ssh mac 'echo hi; pwd'` prints `hi` and the folder, status 0.
       Nothing appears at the Mac.
6. [ ] `ssh mac true; echo $?` prints 0 and `ssh mac false; echo $?`
       prints 1, with no output.
       `ssh mac 'ls nosuch'; echo $?` is not 0. `ssh mac 'ls nosuch;
       exit'; echo $?` prints 1. `ssh mac 'exit'; echo $?` and `ssh mac
       quit; echo $?` print 0, and SevenTTYd still runs (`ssh mac 'sshd
       status'`).
7. [ ] `ssh mac help | head` is not paged.
8. [ ] `ssh mac 'unbin - t.bin' < build-ppc/SevenTTYd.bin` works (the
       install path); `ssh mac 'rm t.bin'`.
9. [ ] Two interactive logins in a row, each ended with `exit`: the second
       one gets a prompt and works normally (nothing left over from the
       first).
10. [ ] `for i in $(seq 30); do ssh mac 'echo ok' >/dev/null; done; ssh mac
        free`: every exec works, and the free memory matches the first
        `free` within a few KB (no slot or memory leak).
11. [ ] `ssh mac 'run -t 60 SimpleText'` (use the Mac's path); kill the
        client after 5 s. The next `ssh mac 'echo ok'` works.
12. [ ] `ssh mac 'sshd log'` shows no new error lines.

### M1.3 one login at a time

1. [ ] With an interactive login open, `ssh mac true` from a second
       window: it waits about 5 s, then is refused with `busy: another ssh
       login is open on this Mac (one at a time)`. The open login keeps
       working.
2. [ ] `ssh mac true` twice right after each other (a quick reconnect):
       both work.
3. [ ] One session per connection: `ssh -o ControlMaster=auto -o
       ControlPath=/tmp/cm-%C -o ControlPersist=60 mac 'echo a'`, then the
       same line with `echo b` and with `ls nosuch; echo $?`: each prints
       its own output and status (the third 1), each is a login of its
       own in `sshd activity`, and none hangs.

### M1.4 removed commands

In `ssh -t mac`:

1. [ ] `ssh x@192.0.2.10`, `scp a b`, `telnet 192.0.2.10`, `md5sum f`,
       `sha1sum f` and `colors` each print `<name>: command not found
       (type 'help')`, and `echo $?` prints 127. Nothing appears at the
       Mac. None of them is in `help`, and Tab does not complete them.
2. [ ] `sshd start`, `sshd stop`, `sshd exec headless on` and `sshd
       daemon` print the `sshd` usage, status 2.
3. [ ] `sha256sum` and `sha512sum` of a file give the same sums as
       `shasum -a 256` and `shasum -a 512` of the same file on the host;
       `crc32` still works.
4. [ ] `clear` and `cls` clear the client's screen.
5. [ ] `sshd relay` prints `sshd: the relay was removed; ssh to the Mac
       directly`, status 1, and `sshd help` does not list it. With a
       `relay 192.0.2.1 2300 <secret>` line added to the settings file
       (back it up first), SevenTTYd starts as usual, `sshd status` shows
       no relay, and after the next change (`sshd autostart on`) the line
       is gone from the file.

### M1.5 wget and ftp

1. [ ] `ssh mac 'wget http://192.0.2.10/big.bin x.bin'; echo $?` prints 0
       when the transfer is done, and the file is `x.bin`; then `ssh mac
       'rm x.bin'`. `wget http://192.0.2.10/big.bin a:b`, `... .x` and a
       name of 32 characters are refused at once (`wget: '...' is not a
       file name here`), status 1, and nothing is fetched.
2. [ ] `ssh mac 'wget https://192.0.2.10/x'; echo $?`: `wget: https is
       not supported; use http:// or ftp://`, not 0.
3. [ ] A URL on the host's http server that redirects to an https:// URL:
       wget prints `Redirect 30x -> https://...`, then the same https line,
       and stops with a status that is not 0.
4. [ ] `wget ftp://<user>@192.0.2.10/<file>` and `ftp` against an FTP
       server on the host work as before (prompts in M2.3).
5. [ ] File names from the server: a host http server that answers with
       `Content-Disposition: attachment; filename="..:a:b.txt"` (a few
       lines of Python's `http.server`), then `ssh mac 'wget
       http://192.0.2.10/x; ls'`: the file is `_.-a-b.txt` in the current
       folder, and nothing is written in any other folder. Then remove it.
6. [ ] `ssh mac 'wget http://192.0.2.10/big.bin x.bin; free'` while `ssh
       mac 'sshd log'` stays free of errors: wget's 32 KB buffer is taken
       from the heap per transfer (it was on the thread's stack), and
       `free` afterwards matches `free` before within a few KB.
7. [ ] An existing file is replaced only by a complete download: `echo
       old > x.bin`, then `ssh mac 'wget http://192.0.2.10/big.bin
       x.bin'` stopped with Ctrl-C on the host's http server (or the
       server killed) halfway: `wget: incomplete after N bytes; the x.bin
       that was here is kept`, status 1, `cat x.bin` prints `old`, and
       `ls` shows no `download-*.part`. The same wget left to finish
       replaces x.bin; with no x.bin before, a cut transfer leaves x.bin
       with `(INCOMPLETE)` and status 1. `mkdir d; wget
       http://192.0.2.10/big.bin d`: the folder stays, the line names the
       `.part` file. Remove the files.

### M1.5a paths, redirects and the line editor

1. [ ] `mkdir a; echo one > a/f; echo two > f`. `cat a/../f` prints
       `two` and `cat a/./f` prints `one`; `cd a/..; pwd` is the folder
       you started in; `ls a/..` lists it; `cd a; cat ../f` prints `two`.
2. [ ] `echo keep > m.txt; grep ">" m.txt; echo $?`: no output, status 1,
       and `cat m.txt` still prints `keep` (a quoted `>` is no redirect).
       `echo x > m.txt; cat m.txt` prints `x`.
3. [ ] In an interactive login type `echo Bär` (a-umlaut from the
       client's keyboard): the line shows `Bär` and prints it; `touch
       Bär.txt; ls` shows the name, `rm Bär.txt` removes that file.
4. [ ] `touch t1; rm -i t1`, type `y`, then Ctrl-C: `^C`, and `ls` still
       shows t1. `rm -i t1`, `y`, Return removes it. In a long `help`
       page, Ctrl-C at `--more--` ends the listing.
5. [ ] `cut -f x m.txt` and `cut -f 1.3 m.txt` print `cut: bad field
       list ...` at once, status 1, and the login goes on.
6. [ ] `cp` over an existing longer file: `seq 1 500 > long; echo short >
       s; cp s long; cat long` prints only `short`. Copy an application
       over a text file of the same name: the copy has the application's
       type, creator and resource fork (`ls -l`, `rlist`).
7. [ ] `xxd -r` on a hex dump with 30 bytes per line (`xxd -p` on the
       host) writes the right bytes (`cmp`); on a file whose name is 31
       characters and ends in `.bin` it refuses and leaves the file.
8. [ ] Exit status. `echo "usage: x" > u.txt; cat u.txt; echo $?` prints
       0, and so does `echo usage: x; echo $?`. `ls > nofolder/x; echo
       $?` prints 1 and makes no file. `ssh mac 'wget
       http://192.0.2.10/nosuch'; echo $?` (a 404) and `ssh mac 'wget
       http://192.0.2.1/x'; echo $?` (nobody answers) print 1; a complete
       wget prints 0. `ssh mac 'echo "don'"'"'t" $?'` prints `don't 0`.
9. [ ] A Unix text file (LF only, from wget): `cat` shows its lines one
       under the other. `cat "Sys` + Tab completes to `cat "System
       Folder:` with no backslash. After more than 32 commands, Up stops
       at the 32nd line back and does not show newer ones again.
       `mkdir sub; ln -s u.txt sub/link; ls sub` shows `link`.
10. [ ] `nc 192.0.2.1 9` and Ctrl-C while it says `Connecting...`: the
       prompt is back within about 2 s, `free` before and after differs
       by a few KB at most, and a second `nc` to a listening host works.

### M1.6 nc

The host runs `nc -l 7777` (a listener that stays open) or, for the
closing tests, a one-shot server:

```bash
python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("",7777));s.listen(1);c,_=s.accept();c.sendall(b"hello\n");c.close()'
```

1. [ ] Interactive login, `nc 192.0.2.10 7777` against `nc -l 7777`: the
       client shows `Connecting to "192.0.2.10:7777"... done.`; lines
       typed on the host appear in the client; a line typed in the client
       and Return appears on the host. Ctrl-C prints `(disconnected)` and
       one prompt.
2. [ ] Interactive, a closed port (`nc 192.0.2.10 7778`): the client shows
       `connection refused.` and `nc: cannot connect to 192.0.2.10:7778`.
3. [ ] The host sends `åäö` (UTF-8): the client shows `åäö` unchanged.
4. [ ] `nc 192.0.2.10 7777 > nctest.txt`, the host sends three lines, then
       Ctrl-C; `tx nctest.txt` holds each line once. The same with `>>`:
       the lines are added to the end of the file.
5. [ ] A host line that starts with `usage: ` or `nc: ` does not change
       the status: after the peer closes, `echo $?` prints 0.
6. [ ] One-shot server, then `ssh mac 'nc 192.0.2.10 7777'; echo $?`:
       prints `hello` and `0` within about 2 s, and nothing else (no
       `Connecting...`, no `Connection closed`).
7. [ ] `ssh mac 'nc 192.0.2.10 7778'; echo $?` (closed port): an error
       line, `nc: cannot connect to 192.0.2.10:7778`, and `1`.
       `ssh mac 'nc 192.0.2.10 7778 || echo fallback'` prints `fallback`.
8. [ ] `ssh mac 'nc 192.0.2.10 7777; echo after'` with the one-shot server:
       `hello`, then `after`.
9. [ ] Interactive login, one-shot server: after `hello` and
       `Connection closed (rc=...)` the line `(connection closed)` and the
       prompt come without pressing a key, and only one prompt.
10. [ ] Interactive login: `nc 192.0.2.99 7777` (nothing answers), then
        Ctrl-C while it says `Connecting...`: `(cancelled)`, then exactly
        one prompt. No `(connection closed)` line may follow. Repeat with
        Esc and note what happens.
11. [ ] `ssh mac 'nc 192.0.2.10 7777'` against `nc -l 7777` that never
        closes: kill the client on your side; the next login (`ssh mac
        true`) gets in within a few seconds, and `ssh mac ps` shows nothing
        left over. Note what happens.
12. [ ] `sshd log` shows no line repeated on every idle pass after an nc
        ended. If the nc thread cannot be reclaimed (rare), `Warning:
        worker thread could not be reclaimed.` appears about every 2 s
        instead of the client hanging silently; note it if you ever see it.
13. [ ] Interactive login: `nc 192.0.2.10 80 > out.txt`, then kill the
        client. In the next login `rm out.txt` works (the file is no
        longer open).

### M1.7 appe counts as an application

Make a test copy: `cp SimpleText st-appe`, then `settype st-appe appe`
(use the Mac's path to SimpleText).

1. [ ] `ls` in that folder shows `st-appe` in bold green.
2. [ ] `which st-appe` (with its path) prints the path.
3. [ ] `run -t 10 st-appe` launches it and waits; `quit st-appe` (or its
       name or creator) ends it, and run reports that it quit.
4. [ ] `open st-appe` launches it; typing only the path at the prompt does
       the same.
5. [ ] With a real background-only application (`ls -l "System
       Folder:Extensions"` shows type `appe`) that is not running,
       `open <it>` launches it and `ps` lists it. If launching fails,
       note the error number. Quit it again only if it is not normally
       running, and prefer the test copy when unsure.
6. [ ] `open SimpleText`, `open notes.txt` (a document, by creator) and the
       colours of APPL files in `ls` are unchanged.

## M2: prompts and keys

Install the build with the install line. Prompts are read from the ssh
client, never at the Mac. The host you test from is 192.0.2.10 in the
examples.

### M2.1 Ctrl-L and control keys

In `ssh -t mac`:

1. [ ] Type `echo abc` without Return, then Ctrl-L: the screen clears, and
       the prompt comes back at the top with `echo abc` and the cursor at
       its end. Return runs it.
2. [ ] The same with the cursor moved left two characters before Ctrl-L:
       the cursor is at the same place afterwards.
3. [ ] Ctrl-U clears the line; Ctrl-C on a line with text gives a new
       prompt; numpad Enter runs a line (it is not Ctrl-C).

### M2.2 nested key loops: quit, client height, Mac keyboard

1. [ ] [at the Mac] In an ssh login: `echo x > q.txt`, then `rm -i q.txt`
       and leave it at the question. At the Mac, send a quit from Script
       Editor. Expected: the connection closes (the client may show `n`
       first), SevenTTYd quits, and after opening it again `q.txt` is still
       there.
       [ ] The same, but first drop a text file on the running copy's icon
           (an odoc queued ahead of the quit), then send the quit:
           SevenTTYd still quits.
2. [ ] [at the Mac] The same with `help` waiting at `--more--`: the pager
       stops and SevenTTYd quits.
3. [ ] [at the Mac] Shut Down from the Finder's Special menu while an ssh
       login waits at `rm -i`: the Finder does not report that SevenTTYd
       could not quit, and the Mac shuts down.
4. [ ] `help` in a client terminal of 30 rows pages every 28 lines; resize
       it to 50 rows, then `help` pages every 48 lines.
5. [ ] [at the Mac] While an ssh login waits at `rm -i`, type `y` and
       Return at the Mac's keyboard: the remote prompt does not react.
       Then answer in the client: it works.

### M2.3 ftp password prompt in the client

In `ssh -t mac` unless the step says otherwise.

1. [ ] `ftp get ftp://<user>@192.0.2.10/<file>` against an FTP server on
       the host (no password in the URL): `password:` without echo, the
       transfer works.
2. [ ] Ctrl-C at `password:`: `ftp: cancelled`, `echo $?` prints 130.
3. [ ] Leave `password:` unanswered for more than 2 minutes: `ftp:
       cancelled`, status 130; afterwards a new login gets in.
4. [ ] At `password:`, kill the client on your side. The next login (`ssh
       mac true`) gets in within a few seconds.
5. [ ] Without a pty (`ssh mac 'ftp get ftp://<user>@192.0.2.10/<file>';
       echo $?`): `ftp: needs a terminal for the password: use ssh -t, or
       put it in an ftp:// URL`, status 1, no prompt.
6. [ ] `ftp get ftp://<user>@192.0.2.10/<file> > log.txt`: the prompt
       still shows in the client, and `tx log.txt` holds no prompt and no
       password.

## M3: hardware commands, trust rules and lock-out guards

Install the build with the install line. Log in from a private address on
the local network. `hw` is off at the start
(`sshd status` shows `hw: off`).

### M3.1 hardware reads and writes

1. [ ] `ssh mac 'membuf alloc -n t 64k'; echo $?`: `membuf: writes over
       ssh are off; turn them on with 'sshd hw on'`, status 1.
2. [ ] Reads work with `hw` off: `ssh mac 'pcicfg list'` (on a PCI Mac)
       and `ssh mac lastrun`.
3. [ ] `ssh mac 'sshd hw on'`: `sshd: hardware writes (poke/membuf/pcicfg
       write) allowed over ssh from the local network (kept after
       restart)`; the log has `hardware access over ssh turned on (from
       <your address>)`, and `sshd status` shows `hw: on`.
4. [ ] `ssh mac 'membuf alloc -n t 64k; peek t; poke t 0; peek t; membuf
       free t'` works.
5. [ ] Quit and open SevenTTYd: `hw: on` is kept.
6. [ ] `ssh mac 'sshd hw off'`: `sshd: hardware writes over ssh off (reads
       stay allowed)`; step 1 is refused again.
7. [ ] `ssh mac 'sshd hw relay'`: `sshd: 'sshd hw relay' is no longer
       needed; hardware reads are always allowed`.
8. [ ] With `sshd hw on`: `membuf fill <name> FFFFFFFC 1 2` is refused
       (`membuf: no words, or past the end of the buffer`), and so are
       `pcicfg read -n 2 <dev> FFFFFFFC` and `pcicfg write <dev> FFFFFFFC
       0` (`pcicfg: offset must be aligned and below 0x100, ...`).
9. [ ] The settings file is replaced, not rewritten: after `sshd log
       off` and `sshd log on`, `ls -l` in Preferences shows `SevenTTY
       sshd` with the creator it had before and no `SevenTTY sshd new`;
       a new login works (keys and password are still there). After
       logout the same holds for `SevenTTY random seed`.

### M3.2 lock-out guards

Back up the settings. Steps 1 and 2 run in one interactive key login
(`ssh -t mac`) that stays open until they are done: there is only one
login slot.

1. [ ] With a password set and one key: `sshd delkey 1` works (`sshd: key
       removed`). Then `sshd password -`: refused with `sshd: no key is
       installed: without a password nobody could log in.` and `Add a key
       first (sshd addkey ...)`, status 1. `sshd addkey ssh-ed25519
       AAAA... test` puts the key back.
2. [ ] `sshd password -` with one key: `sshd: password login disabled`.
       Then `sshd delkey 1`: refused with `sshd: this is the last key and
       no password is set: nobody could log in.` and `Set a password or
       add another key first`, status 1; `sshd keys` still lists the key.
       Log out; a key login works.
3. [ ] `ssh mac 'sshd autostart off'`: `sshd: autostart off`, then the
       warning that nothing at the Mac can start sshd again except a
       launch of SevenTTYd. `sshd autostart on` again. `ssh mac 'sshd
       autostart 1'; echo $?`: the usage text, status 2, and `sshd
       status` still shows autostart on.
4. [ ] `ssh mac 'sshd startitem off'`: `sshd: startup item removed` and
       the same warning. `sshd startitem on` again.
5. [ ] `ssh mac 'sshd quit'` (a direct login): `sshd: SevenTTYd quits when
       this ssh connection closes` and the warning; after logout `ps` at
       the Mac no longer lists it [at the Mac: open it again].
6. [ ] `ssh mac 'sshd port 2222'`: `sshd: from the next launch sshd
       listens on port 2222 only ('ssh -p 2222').` and `'sshd port N -f'
       to change it`, status 1; `sshd status` still says port 22.
       `ssh mac 'sshd port 22'`: `sshd: port unchanged`, status 0.
7. [ ] `ssh mac 'sshd port 2222 -f; sshd port 22 -f'`: `sshd: port saved;
       used from the next launch of SevenTTYd or after sshd handover`
       twice; `sshd status` says port 22.
8. [ ] `ssh mac 'sshd user test'`: `sshd: every later login must then use
       'test@'.` and `'sshd user NAME -f' to change it`, status 1.
       `ssh mac 'sshd user ro@t -f'` and a name of 32 characters: refused
       with `sshd: a user name is 1 to 31 letters, digits, '.', '_' or
       '-'`, status 1. `ssh mac 'sshd user mac'`: `sshd: user unchanged`.
       `sshd status` still shows user `mac`.
9. [ ] `ssh mac 'sshd user test -f; sshd user mac -f'`: `sshd: user set;
       log in as test from now on`, then the same with `mac`; a login as
       `mac` works.
10. [ ] Put the password and keys back as they were.

## M4: handover, startup item, migration and notes

Install the build with the install line. Keep `SevenTTYd-good` on the Mac
and the settings in `sshd-backup`.

### M4.1 handover between two copies

1. [ ] Copy A (`SevenTTYd`) runs. `ssh mac 'unbin - SevenTTYd-B' <
       build-ppc/SevenTTYd.bin`, then `ssh mac 'sshd handover; open
       SevenTTYd-B'`. Within about a minute `ssh mac 'sshd status'` names
       `SevenTTYd-B`; `ps` no longer lists A. B's log line `starting
       server` says `port retries 180 s`; `sshd activity` has `handover:
       took over from the older copy`.
2. [ ] A's part is in the shared log: `handover: server stopped; the new
       copy has 120 s to take over` before B's `listening on port 22`.
3. [ ] Failure case: from B, `ssh mac 'sshd handover'` and do not open any
       new copy. After 120 s B takes the server back (log: `handover:
       taking the server back`), and a login works again.
4. [ ] `sshd handover 5` and `sshd handover 4000`: `sshd: handover time is
       10-3600 seconds`.
5. [ ] Rollback: `ssh mac 'sshd handover; open SevenTTYd-good'`: after
       logout the good copy serves within a few minutes.

### M4.2 migration from an old SevenTTY with its own server

On a Mac where an old SevenTTY (the terminal, v1.2.0-sshd or a later
build of it) serves sshd with a password, a key and its startup item on
(`ssh mac 'sshd startitem on'`; Startup Items holds `SevenTTY sshd`). Keep
copies of the settings and the host key.

1. [ ] `ssh mac 'unbin - SevenTTYd' < build-ppc/SevenTTYd.bin`, then
       `ssh mac 'sshd handover 300; open SevenTTYd'`.
   - Within a few minutes a new `ssh mac 'sshd status'` answers from
     SevenTTYd (`app: SevenTTYd`). No window, tab or menu appears at the
     Mac, and SevenTTYd is not in the Application menu. `ssh mac ps` lists
     it with `S7sd`.
   - Its log has `starting server ... port retries 180 s` and `handover:
     asked 1 old SevenTTY copy to quit`; `sshd activity` has `handover:
     asked the old SevenTTY to quit`. The old SevenTTY has quit (`ps`).
2. [ ] Same host key (no known_hosts warning); the password and the keys
       work.
3. [ ] If the old settings held a clear-text `password ` line (v1.2.0-sshd):
       the log has `password: old clear-text setting replaced by a hash
       (N ms, 256 KiB, 1 pass)`, and the settings file now has a `pwhash`
       line and no `password ` line.
4. [ ] Startup item: before the first login to SevenTTYd, the log has
       `'SevenTTY sshd' in Startup Items starts SevenTTY: replaced by this
       program's alias after the first login`, and `sshd status` shows
       `startup item: on (older copy until a login here)`. After a login:
       `startup item now points at this copy` and `removed the old startup
       item 'SevenTTY sshd' (it started SevenTTY)`. Startup Items holds
       only `SevenTTY sshd daemon`, and Get Info shows it points at
       SevenTTYd.
5. [ ] [at the Mac] Restart: only SevenTTYd starts, and a login works.
6. [ ] If the old settings had an `exec-headless` line: after any change
       that saves the settings (`sshd autostart on`), the line is gone.
7. [ ] [at the Mac] Open the old SevenTTY by hand while SevenTTYd serves:
       SevenTTYd sends it no quit (no new `asked ... old SevenTTY` line);
       the old SevenTTY cannot bind port 22 and does not take the server.
       If it then runs `sshd startitem on`, `sshd status` in SevenTTYd
       shows the warning that `'SevenTTY sshd' in Startup Items starts the
       old SevenTTY at boot`; `sshd startitem on` in SevenTTYd removes it
       (`the old alias 'SevenTTY sshd' (the old SevenTTY) is removed`).
       Quit the old SevenTTY.
8. [ ] An old SevenTTY open without its server, then `open SevenTTYd`
       (SevenTTYd binds at once): the old SevenTTY is not asked to quit and
       keeps running.

### M4.3 notes [at the Mac]

1. [ ] With SevenTTYd running, cut the power (or press reset). After the
       restart (or when you open it by hand): a notification with a beep
       says `SevenTTYd did not quit normally last time (crash or power
       loss). Log in over ssh and type lastrun for its last lines.`
       `lastrun` in a login shows the old run, and `sshd activity` has the
       line. Clicking OK removes the notification; the Mac keeps running
       normally afterwards.
2. [ ] A normal launch after a clean quit: no notification.
3. [ ] `ssh mac 'sshd autostart off'`, quit, then open SevenTTYd: the
       notification of M0.1 step 1, and no server runs. To recover, quit
       it, put the settings back from `sshd-backup` and open it again.
4. [ ] Optional, only on a test system: Open Transport off in Extensions
       Manager, restart, open SevenTTYd: `SevenTTYd needs Open Transport,
       which is not available. It has quit.`, and it quits about a minute
       later without hanging.

### M4.4 boot retries [at the Mac]

With the startup item on:

1. [ ] Unplug Ethernet, restart, plug it in after one minute: an ssh login
       works within about 10 s after the Mac has its address, and the
       sshd log shows `server not running (...): trying again every 10 s
       for up to 10 minutes` (each error once).
2. [ ] No network for more than 10 minutes after boot. Write down which
       of two things happens, both are right: (a) a notification says
       `SevenTTYd could not start its server in 10 minutes: <error>.`; or
       (b) none, because Open Transport bound port 22 without a link (`ssh
       mac 'sshd log'` later shows `listening` early), and a login works
       once the cable is in. Either way the Finder stays responsive (no
       CPU load from SevenTTYd). If (b), step 1 shows no retries either:
       then check only that the login works after the cable is plugged in.
3. [ ] Special > Restart with SevenTTYd running: the Finder does not
       report that it could not quit, and `SevenTTY sshd run log` ends
       with a quit line.
4. [ ] Special > Restart while `ssh mac 'wget http://192.0.2.10/big.bin
       x.bin'` runs: the Finder does not report that SevenTTYd could not
       quit; after the restart `lastrun` reports a clean end. Note whether
       a partial `x.bin` is left.
5. [ ] Boot after an update: the start-up retries and the 180 s bind
       window do not add up to more than about 3 minutes before a login
       works.

## M5: activity, logs and resources

### M5.1 activity

1. [ ] `ssh mac 'sshd note -ok test'` adds a line; `ssh mac 'sshd
       activity'` prints today's lines with it and the logins above.
2. [ ] `ssh mac 'sshd activity summary'` and `sshd activity <yesterday's
       date>` work; a malformed date (`2026/12/20`) or one that does not
       exist (`2026-13-45`, `2026-02-29`) gives `sshd: activity [summary]
       [YYYY-MM-DD]`, status 1.
3. [ ] `lastrun` shows SevenTTYd's own run log (`SevenTTY sshd run log`).
4. [ ] Trim: make the activity file larger than 128 KB (for example many
       `sshd note` lines in a loop), then quit and open SevenTTYd: the file
       is at most 64 KB, it starts with a whole line, and `sshd activity`
       prints today's lines without garbage.

### M5.2 idle cost

1. [ ] Time `ssh mac true` ten times with SevenTTYd idle: write it down.
2. [ ] [at the Mac] Scroll a long document in SimpleText and copy a large
       folder in the Finder, with SevenTTYd idle and without it: no
       visible difference.
3. [ ] An interactive login feels quick (typing, `ls` of a large folder).

### M5.3 partition

With virtual memory off, then on, and no other login open (there is one
login slot, and `free` shows SevenTTYd's own heap): (1) `ssh mac free`
idle; (2) five password logins, `ssh -o PubkeyAuthentication=no -o
PreferredAuthentications=password mac free`, then `ssh mac 'sshd log'`
shows no `out of memory` line (the Argon2 area is 256 KiB); (3) `ssh mac
'unbin - big; free' < 2mb.bin`; (4) `ssh mac 'wget
http://192.0.2.10/big.bin x.bin; free; rm x.bin'`. Write down the lowest
free and largest block of each.

1. [ ] At least 300 KB free at the worst point, with VM off.
2. [ ] If not: the partition in `constants.r` (`DAEMON_*_PARTITION`) needs
       to grow; if far more is free (likely, without the terminal's
       libraries), it can shrink.
