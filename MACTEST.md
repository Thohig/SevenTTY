# Tests on a real Mac

Tests that only a Mac running Mac OS 9 can answer: the host tests and CI
cannot run the application. Each milestone of the work on sshd adds its
section here. This file is a checklist of steps and expected results only;
keep the results, and anything about the machines they ran on, out of the
repository. Report results by CPU class (G3, G4), not by machine.

`mac` below stands for the Mac's ssh address (`mac@<address>`, or a host
alias in `~/.ssh/config`); `<host>` is the computer you test from. The
addresses in the examples are documentation addresses: use your own.

## Common routines

**Install line.** Every test that installs a build uses one exec for the
handover, so that the new copy's 30 s of bind retries cover it (see SSHD.md,
"Updating and recovery"):

```bash
ssh mac 'unbin - SevenTTY-test' < build-ppc/SevenTTY.bin
ssh mac 'sshd handover; open SevenTTY-test'
```

`unbin` overwrites nothing: remove an older `SevenTTY-test` first (when it is
not running), or use a new name. v1.2.0-sshd also knows `sshd handover`.

**Before a test.**
- `ssh mac lastrun` reports a clean last run; note the output of `ssh mac free`.
- A second way in works (LAN and relay, if a relay is set up).
- Before any test that touches the settings: copy `SevenTTY sshd`,
  `SevenTTY sshd host key` and `SevenTTY random seed` from the Preferences
  folder into a folder `sshd-backup`.
- A copy known to work, `SevenTTY-good`, is on the Mac and is never
  overwritten.

**[at the Mac]** marks steps that need someone at the Mac: restarts, Shut
Down, settings moved away, sshd stopped.

**Hung client.** If a client hangs, kill it on your side and check that the
next login gets in within a few seconds: there is only one login slot.

## M0: v1.2.1 before release

Build: `RETRO68_PATH=... ./build-ppc.bash --strict` from a clean checkout;
write down the sha256 sum it prints. All tests of this section use that one
build. Without `--strict` (a toolchain not under a neutral folder) the tests
still count, but M0.14 then needs a rebuild and a repeat of its steps.

### M0.10 Upgrade from v1.2.0-sshd (most important)

Preparation, on a Mac running v1.2.0-sshd with a password and a key:
- [ ] Keep copies of the settings and the host key, for example
      `ssh mac 'tx "<Preferences path>:SevenTTY sshd"' > old-settings.txt`.
      Check that the file has a `password ` line; keep the copy to yourself.
- [ ] Copy the old application to `SevenTTY-good` if that is not done yet.
- [ ] Keep a key login open in another window during the whole test.
- [ ] The old copy has a startup item: `ssh mac 'sshd startitem on'`, then
      `ssh mac 'sshd status'` shows `startup item: on`. Without it, steps 1,
      6 and 7 cannot show the startup item lines.

Steps and expected results:
1. [ ] Run the install line.
   - The new copy's log (`ssh mac 'sshd log'` once it serves) has
     `--- SevenTTY launched` and `password: old clear-text setting replaced
     by a hash (N ms, 256 KiB, 1 pass)`.
   - The log has `another copy runs: the startup item moves here after the
     first login`.
   - The old copy quits within about 30 tries of the new copy's bind.
2. [ ] `ssh mac true` with the key: works, same host key fingerprint, no
       known_hosts warning.
3. [ ] `ssh -o PubkeyAuthentication=no mac true` with the right password:
       works; the log shows `password auth for 'mac': ok (check N ms,
       256 KiB, 1 pass)`. With a wrong password: refused, and the log shows
       `wrong user or password (check N ms, ...; failure 1, waiting 2 s)`.
4. [ ] `ssh mac 'tx "<Preferences path>:SevenTTY sshd"'` shows a
       `pwhash argon2id 256 1 <32 hex> <64 hex>` line and no `password ` line.
5. [ ] Quit and relaunch the new copy: the password still works, and the log
       shows no second conversion.
6. [ ] Startup item. Any login to the new copy moves the alias, so
       read it from the log afterwards: `ssh mac 'sshd log'` shows `another
       copy runs: the startup item moves here after the first login` before
       the first login, then `startup item now points at this copy`.
       `sshd status` and `sshd startitem` show `startup item: on` (before
       the first login: `on (older copy until a login here)`), and the alias
       in Startup Items
       points at `SevenTTY-test` (Get Info at the Mac, or the next restart).
7. [ ] A copy that never binds keeps its hands off the alias:
       `ssh mac 'unbin - SevenTTY-test2' < build-ppc/SevenTTY.bin`, then
       `ssh mac 'open SevenTTY-test2'` without `sshd handover`. After 30 s
       its server gives up (`could not bind port`), and the alias still
       points at `SevenTTY-test`. Then `ssh mac 'quit SevenTTY-test2'`.

Note any of these: a handover timeout (the old copy takes the server back
after 120 s), `out of memory (... largest block N)` in the password lines.

### M0.11 Seed requirement [at the Mac]

Move `SevenTTY sshd`, `SevenTTY sshd host key` and `SevenTTY random seed` to
`sshd-backup`, then launch SevenTTY.

1. [ ] `sshd password test1234` then `sshd start`: refused with the text
       about no host key yet and `sshd seed` never run. No host key file is
       created.
2. [ ] `sshd seed abc`: "too little"; `sshd start` is still refused.
3. [ ] `sshd seed <32 hex characters>` (for example from `openssl rand -hex
       16` on the host): "entropy added"; the settings file has `seeded 1`.
4. [ ] `sshd start`: `generating host key` in the log, the server runs, ssh
       from the host shows a new fingerprint.
5. [ ] `sshd autostart on`, quit, launch again: the server starts with no
       question about the seed.
6. [ ] Put the files from `sshd-backup` back and relaunch: the old host key
       is back (same fingerprint as before the test).

### M0.12 First install with a setup block [at the Mac]

On the host (never in the repository or the build folder):

```bash
python3 -I tools/setup_block.py add build-ppc/SevenTTY.bin <scratch>/SevenTTY-setup.bin \
    --key ~/.ssh/id_ed25519.pub --startitem --hello 192.0.2.10:8001
python3 -I tools/setup_block.py show <scratch>/SevenTTY-setup.bin
sh tools/check_no_setup_block.sh <scratch>/SevenTTY-setup.bin
```

- [ ] `show` prints the block without the seed; the check exits 1.
- [ ] Port 8001 is open on the host for the test.

On a Mac without sshd settings (moved to `sshd-backup` as in M0.11):

- A. [ ] Launch the clean build first: the log has no `setup ... applied`
     line and the settings file is unchanged (marker fix).
- B. [ ] Run `python3 -I tools/setup_block.py wait-hello --port 8001
     --known-hosts <scratch>/kh`, then launch the setup build on the Mac.
     - The window shows "first install", the address and the host key
       fingerprint.
     - `wait-hello` prints the same fingerprint and writes `kh`.
     - The log has `setup <id> applied`, `generating host key` and
       `hello ... sent`. An alias is in Startup Items.
- C. [ ] `ssh -o UserKnownHostsFile=<scratch>/kh mac 'sshd status'` works
     with the key.
- D. [ ] Quit and launch the same file again: nothing is applied a second
     time.
- E. [ ] With a new block and `wait-hello` not running: `hello ...: no
     connection` after about 10 s, and sshd serves anyway.
- F. [ ] Last, after `sshd status` and `ls` of Startup Items over ssh look
     right: restart the Mac. sshd comes up from the startup item.

Afterwards: delete the setup file on the host and on the Mac (it carries the
key and the seed), and put the settings back from `sshd-backup`.

### M0.13 Ctrl-D, Argon2 timing, regressions

Ctrl-D:
1. [ ] Local, sshd running, one window with one tab: Ctrl-D on an empty line
       prints `exit`; the window hides; `ssh mac true` still works.
2. [ ] Local, sshd stopped (`sshd stop`), one tab: Ctrl-D quits SevenTTY.
3. [ ] Local, two tabs: Ctrl-D closes only the active tab.
4. [ ] Local, the End key on an empty line: nothing closes.
5. [ ] Over ssh, interactive login: Ctrl-D on an empty line ends the login
       with status 0; SevenTTY keeps running and the Mac shows the tab it
       showed before.
6. [ ] Over ssh, the End key: no logout.
7. [ ] Log in over ssh, close the Mac's local tab at the Mac so the login
       tab is the window's last, then Ctrl-D remotely: the login ends with
       status 0 and the window shows a fresh local tab (as M3.3 step 2).

Argon2 timing, on the slowest G3 and on a G4:
- [ ] 5 password logins
      (`time ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password mac true`)
      and 2 wrong passwords. Read `check N ms` in `sshd log`; compare
      `time` with a key login.
- [ ] Move the mouse during a check: the pointer does not stop for long.
- [ ] `free` in a local tab before and during a login.
- [ ] Record median and maximum per CPU class. Decision: under
      1 s, keep 256 KiB and 1 pass; over 1 s, or a stuttering pointer, or an
      `out of memory` line: lower the default.

scp exit status [at the Mac] (an sshd on the host that the Mac can reach,
e.g. at 192.0.2.10). Run the commands in a local tab at the Mac: there
every scp first shows the auth dialog; pick password or key and type the
credentials there. Over ssh scp asks in your terminal instead and needs
`ssh -t` (M2.6).
- [ ] (a) `scp user@192.0.2.10:/etc/hosts hosts.txt`, then `echo $?`:
      prints 0.
- [ ] (b) A file that does not exist on the host: 1.
- [ ] (c) An upload with a glob that matches 2 files (`scp *.txt
      user@192.0.2.10:/tmp`): 0, and the last line says
      `2 file(s) uploaded (0 failed)`.
- [ ] (d) A large download, stopped with Ctrl-C in the local tab:
      `scp: cancelled`, then `echo $?` prints 130.
- [ ] (e) A wrong password in the dialog: `Wrong password.` or a similar
      line, then `echo $?` prints 1.
- [ ] (f) An address where nothing answers (e.g. 192.0.2.99): the connect
      fails, `echo $?` prints 1.
- [ ] (g) Cancel in the auth dialog: `scp: cancelled`, `echo $?` prints 130.
- [ ] (h) Over ssh: `ssh -t mac 'scp user@192.0.2.10:/x x && echo ok'`
      with a wrong password at the `password:` prompt does not print `ok`.
      Without `-t` it prints `scp: needs a terminal: use ssh -t` and the
      status is 1.

Activity lines:
- [ ] After an ssh login and a few exec commands, press a key at the Mac:
      the cyan `[since HH:MM over ssh: ...]` line ends with a line break and
      the prompt is on its own line.
- [ ] Open the `sshd activity` tab: the `--- today so far: ... ---` line is
      followed by a line break.

Client and relay:
- [ ] Cmd-K (or File > Connect) to an ssh host still connects.
- [ ] If a relay is set up, it is connected again after the update
      (`sshd status` shows it).

### M0.14 Release smoke test

With the exact file to be published (built by `build-ppc.bash --strict`
from the tested commit, with a toolchain built under a neutral folder, and
`setup_block.py show` saying "no setup block"). A build that passes only
without `--strict` carries the toolchain's folder and the builder's user
name: do not publish it.
- [ ] Install it on each test Mac with the install line (this repeats the
      M0.10 path).
- [ ] Key login and password login work; `sshd status` looks right.
- [ ] Get Info in the Finder shows 1.2.1 (both the short and the long
      version).
- [ ] The next restart brings sshd up from Startup Items.

## M1: output reaches the ssh client (nc, printf_s)

Install the build with the install line. The host you test from is
192.0.2.10 in the examples; it runs `nc -l 7777` (a listener that stays
open) or, for the closing tests, a one-shot server:

```bash
python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("",7777));s.listen(1);c,_=s.accept();c.sendall(b"hello\n");c.close()'
```

### M1.1 printf_s through shell_term_out

1. [ ] Host: `nc -l 7777`. Interactive login (`ssh mac`), then
       `nc 192.0.2.10 7777`: the client shows `Connecting to
       "192.0.2.10:7777"... done.` (before this build only the Mac tab did).
2. [ ] Interactive, a closed port (`nc 192.0.2.10 7778`): the client shows
       `connection refused.` and `nc: cannot connect to 192.0.2.10:7778`.
3. [ ] In a local tab at the Mac [at the Mac]: an ssh connection (Cmd-K),
       `telnet 192.0.2.10` and `nc 192.0.2.10 7777` show their
       `Connecting...`, `Authenticating... done.` and similar lines as
       before, once each.
4. [ ] Local tab [at the Mac]: `nc 192.0.2.10 7778 > err.txt`, then
       `cat err.txt`: the `Connecting...` line is in the file once, and the
       tab did not show it.
5. [ ] Over ssh: `ssh -t mac 'scp user@192.0.2.10:/etc/hosts h.txt'`,
       answering the prompts in the client: the client also sees the
       connection lines that net.c prints (e.g. `Connecting...`).

### M1.2 received data through shell_term_out

1. [ ] Interactive login, `nc 192.0.2.10 7777` against `nc -l 7777` on the
       host: lines typed on the host appear in the client; a line typed in
       the client and Return appears on the host.
2. [ ] The host sends `åäö` (UTF-8): the client shows `åäö` unchanged.
3. [ ] `nc 192.0.2.10 7777 > nctest.txt`, the host sends three lines, then
       Ctrl-C; `tx nctest.txt` holds each line once.
4. [ ] The same with `>>`: the lines are added to the end of the file.
5. [ ] A host line that starts with `usage: ` or `nc: ` does not change
       the status: after the peer closes, `echo $?` prints 0.
6. [ ] Local tab [at the Mac]: steps 1 and 3 work as before.

### M1.3 nc ends when the connection closes

1. [ ] One-shot server on the host, then
       `ssh mac 'nc 192.0.2.10 7777'; echo $?`: prints `hello` and `0`
       within about 2 s, and nothing else (no `Connecting...`, no
       `Connection closed`). Before this build the command hung.
2. [ ] `ssh mac 'nc 192.0.2.10 7778'; echo $?` (closed port): an error
       line, `nc: cannot connect to 192.0.2.10:7778`, and `1`.
3. [ ] `ssh mac 'nc 192.0.2.10 7778 || echo fallback'` prints `fallback`.
4. [ ] `ssh mac 'nc 192.0.2.10 7777; echo after'` with the one-shot server:
       `hello`, then `after`.
5. [ ] Interactive login, one-shot server: after `hello` and
       `Connection closed (rc=...)` the line `(connection closed)` and the
       prompt come without pressing a key, and only one prompt.
6. [ ] Local tab [at the Mac]: `nc 192.0.2.99 7777` (nothing answers), then
       Ctrl-C while it says `Connecting...`: `(cancelled)`, then exactly
       one prompt (at once, or a moment later). No `(connection closed)`
       line may follow, and two prompts are a bug. Repeat with Esc.
7. [ ] Local tab [at the Mac]: an nc session that you end with Ctrl-C still
       prints `(disconnected)` and one prompt, and no `(connection closed)`
       follows. Then `nc 192.0.2.10 7777` against the one-shot server still
       prints `(connection closed)` (the flag is cleared per nc).
8. [ ] `ssh mac 'nc 192.0.2.10 7777'` against `nc -l 7777` that never
       closes: kill the client on your side; the next login
       (`ssh mac true`) gets in within a few seconds. Then check `ssh mac
       ps` or the Mac's tabs: no leftover nc tab. Note what happens.
9. [ ] `sshd log` shows no line repeated on every idle pass after an nc
       ended. If the nc thread cannot be reclaimed (rare), `Warning: worker
       thread could not be reclaimed.` appears about every 2 s instead of
       the client hanging silently; note it if you ever see it.

## M2: no dialogs in remote sessions

Install the build with the install line. From here on, scp and ftp over ssh
no longer show a dialog at the Mac (M0.13 runs its scp steps in a local
tab, where the dialog stays). The host you test from is 192.0.2.10 in the
examples and runs an sshd you can log in to; `<user>` is your account there.
Keep a copy of the Mac's `known_hosts` (Preferences folder) before M2.7.

### M2.1 pty size, key gate (no visible change)

1. [ ] Interactive login over the LAN, and through the relay if one is set
       up: prompt, typing, `rm -i` on a scratch file, `help` and `echo hi`
       work as before.
2. [ ] Resize the client window during the login: nothing odd happens, the
       session keeps working.
3. [ ] `ssh mac 'echo hi'` prints `hi`, exit status 0.
4. [ ] `ssh mac 'sshd log'` shows no new error lines.

### M2.2 nested key loops: quit, client height, local keys

1. [ ] [at the Mac] In an ssh login: `echo x > q.txt`, then `rm -i q.txt`
       and leave it at the question. At the Mac, send a quit from Script
       Editor: `tell application "SevenTTY" to quit` (use the name of the
       running copy, e.g. `SevenTTY-test`). Expected: the connection
       closes (the client may show `n` first), SevenTTY quits, and after
       a relaunch `q.txt` is still there. Do not use Shut Down from afar for this.
       If SevenTTY does not quit, note it: then `EventAvail` does not
       report the quit on this system version.
       [ ] The same, but first drop a text file on the running copy's icon
           (an odoc queued ahead of the quit), then send the quit:
           SevenTTY still quits.
2. [ ] [at the Mac] The same with `help` waiting at `--more--`: the pager
       stops and SevenTTY quits.
3. [ ] [at the Mac] Shut Down from the Finder's Special menu while an ssh
       login waits at `rm -i`: the Finder does not report that SevenTTY
       could not quit, and the Mac shuts down.
4. [ ] `help` in a client terminal of 30 rows pages every 28 lines; resize
       it to 50 rows, then `help` pages every 48 lines.
5. [ ] `ssh mac help | head` (no pager over a plain command) is unchanged.
6. [ ] [at the Mac] While an ssh login waits at `rm -i`, type `y` and
       Return at the Mac's keyboard: the remote prompt does not react.
       Then answer in the client: it works.
7. [ ] [at the Mac] In a local tab, `rm -i` and `help` behave as before
       (page size from the window height, y/n from the keyboard).

### M2.4 shell_read_line (regression only)

1. [ ] Normal login: typing, `rm -i`, `help`, and Ctrl-D on an empty line
       behave as before.

### M2.5 ssh and telnet refused over ssh

1. [ ] In an ssh login: `ssh <user>@192.0.2.10` prints `ssh: opens a window
       at the Mac; not available over ssh (scp works)`, and `echo $?`
       prints 1. Nothing opens at the Mac.
2. [ ] `telnet 192.0.2.10` prints the same kind of line for telnet,
       status 1, no new tab at the Mac.
3. [ ] [at the Mac] In a local tab, `ssh <user>@192.0.2.10` and
       `telnet 192.0.2.10` still open their tabs (and the connect dialog
       for ssh).

### M2.6 scp and ftp prompts in the terminal

Steps 1 to 8 in an interactive login (`ssh mac`) unless they say otherwise.
Nothing may appear at the Mac apart from the text in the login's tab.

1. [ ] `scp <user>@192.0.2.10:/etc/hosts h.txt`: `scp: password or key?
       [P/k]`, Return, then `password:`. Typing shows nothing in the
       client or in the Mac's tab; the transfer completes, `echo $?`
       prints 0.
2. [ ] The same with a wrong password: `Wrong password.` (or a similar
       line) appears in the client, `echo $?` prints 1.
3. [ ] Ctrl-C at `[P/k]` and at `password:`: `scp: cancelled`, `echo $?`
       prints 130. Then press Esc at `password:` and note what happens
       (expected: nothing until the next key, because the terminal
       decoder waits for an escape sequence; Ctrl-C is the way to cancel).
       [ ] Leave `[P/k]` unanswered for more than 2 minutes: `scp:
           cancelled`, status 130. Meanwhile the Mac's other windows do
           not react (known limit); afterwards they do, and a new login
           gets in.
4. [ ] At `password:`, kill the client on your side. The next login
       (`ssh mac true`) gets in within a few seconds, and the Mac shows no
       dialog.
5. [ ] `ssh mac 'scp <user>@192.0.2.10:/etc/hosts h.txt'; echo $?` (no
       `-t`): `scp: needs a terminal: use ssh -t` and 1, no prompt.
       `ssh -t mac 'scp <user>@192.0.2.10:/etc/hosts h.txt'` prompts and
       works.
6. [ ] Answer `k` while no key files are set in the terminal's
       preferences: `scp: no key files set; choose them once at the Mac
       (File > Connect) or use a password`, status 1. [at the Mac] With
       key files set once in File > Connect: `k` asks for the passphrase
       and the transfer works; `[p/K]` is then the default if the
       preferences say key.
7. [ ] `ftp get ftp://<user>@192.0.2.10/<file>` against an FTP server on
       the host (no password in the URL): `password:` without echo, the
       transfer works. Ctrl-C there: `ftp: cancelled`, status 130.
       Without `-t` as a command line: `ftp: needs a terminal ...`,
       status 1.
8. [ ] `scp <user>@192.0.2.10:/etc/hosts h.txt > log.txt`: the prompts
       still show in the client, and `tx log.txt` holds no prompt and no
       password.
9. [ ] [at the Mac] In a local tab, scp and ftp show the dialogs as
       before (auth chooser, password, key files).

### M2.7 new host keys in the terminal

Remove the host's line from the Mac's `known_hosts` (keep the copy), or use
a host the Mac has never contacted. All steps in `ssh mac`.

1. [ ] `scp <user>@192.0.2.10:/etc/hosts h.txt`: first `scp: password or
       key? [P/k]` and `password:` as in M2.6 (answer them); then the
       client shows `Host key fingerprint: SHA256:...` and `Accept and
       save this host key? (yes/no)`; nothing appears at the Mac. Compare with `ssh-keygen -lf`
       of the host key of the type the Mac negotiated (often
       `/etc/ssh/ssh_host_ed25519_key.pub`): the same text after
       `SHA256:`.
2. [ ] Answer `no`: `Rejected server public key!`, scp fails with status
       1, `known_hosts` is unchanged.
3. [ ] Run again, answer `[P/k]` and `password:`, then `yes`: `Saving
       host and key... done.`, then `Authenticating...` with no new
       `[P/k]` prompt; the transfer works. A third run asks only `[P/k]`
       and `password:`, no host key question.
4. [ ] Remove the line again; run and give no answer for more than 2
       minutes: rejected. Then type a command: the keys reach the shell
       (the gate is released), and the session works.
5. [ ] Ctrl-C at the question: `Rejected server public key!`, `echo $?`
       prints 1 (not 130), no hang, the prompt comes back.
6. [ ] `ssh mac 'scp <user>@192.0.2.10:/etc/hosts h.txt'` (no `-t`) to an
       unknown host: `unknown host key; run once with ssh -t`, status 1.
7. [ ] Kill the client at the question: the next login gets in within a
       few seconds, and `sshd log` shows nothing unusual.
8. [ ] [at the Mac] In a local tab, scp to a new host still shows the
       dialog.
9. [ ] Put the saved `known_hosts` back.

### M2.8 appe counts as an application

Make a test copy: `cp SimpleText st-appe`, then `settype st-appe appe`
(use the Mac's path to SimpleText).

1. [ ] `ls` in that folder shows `st-appe` in bold green.
2. [ ] `which st-appe` (with its path) prints the path; before this build
       it said not found.
3. [ ] `run -t 10 st-appe` launches it and waits; `quit st-appe` (or its
       name or creator) ends it, and run reports that it quit. Over ssh
       too.
4. [ ] `open st-appe` launches it; typing only the path at the prompt does
       the same.
5. [ ] With a real background-only application (`ls -l "System
       Folder:Extensions"` shows type `appe`) that is not running,
       `open <it>` launches it and `ps` lists it. If launching fails,
       note the error number. Quit it again only if it is not normally
       running, and prefer the test copy when unsure.
6. [ ] `open SimpleText`, `open notes.txt` (a document, by creator) and the
       colours of APPL files in `ls` are unchanged.

## M3: session teardown and headless exec

Install the build with the install line. Keep `SevenTTY-good` (the last
release) on the Mac: M3.4 changes exec, which is the install path. If exec
breaks, recover with an interactive login (`ssh -t mac`, no exec), then
`sshd exec headless off`, or open `SevenTTY-good` there.
`http://192.0.2.10/big.bin` stands for a large file on an http server on
the host you test from.

### M3.1 session_teardown() for close_session and close_window

1. [ ] [at the Mac] Open three tabs. Close the middle one with its close
       box, then one with Cmd-W. The tab bar disappears at one tab; no
       crash.
2. [ ] [at the Mac] In a tab: `wget http://192.0.2.10/big.bin x.bin`.
       Close that tab with Cmd-W while it runs. Within 2 s the tab is
       gone; `ls` in another tab shows no `x.bin`.
3. [ ] [at the Mac] File > New Window, the same wget there, then close the
       window with its close box: it closes within 2 s, `x.bin` is gone,
       and `free` shows the memory back.
4. [ ] [at the Mac] Three tabs, each with a running wget (different file
       names), then Special > Restart: the Finder does not report that
       SevenTTY could not quit. After the restart no half-written file is
       left and `lastrun` reports a clean end.
5. [ ] [at the Mac] Cmd-Q with one wget running: SevenTTY quits; on the
       next launch `lastrun` reports a clean end.
6. [ ] [at the Mac] In a tab: `nc 192.0.2.10 80`, then close the tab with
       Cmd-W. Open and close a new tab eight times: every time a tab
       opens (no slot is lost after an nc tab).
7. [ ] `ssh mac 'echo hi'` still works and its exec tab closes.

### M3.2 teardown hooks; sshd notices a closed session by hook

1. [ ] `ssh -t mac` with at least one other tab open at the Mac; type
       `exit`. The client returns status 0, the tab closes and the window
       shows the tab that was active before.
2. [ ] `ssh mac 'exit'; echo $?` prints 0, and the activity tab gets an
       exec line for `exit`.
3. [ ] `ssh mac 'ls nosuch; exit'; echo $?` prints 1.
4. [ ] In an interactive login: `ls nosuch`, then `exit`: the client's
       `echo $?` prints 1. Again with `echo ok`, then Ctrl-D: 0.
5. [ ] [at the Mac] In a local tab: `nc 192.0.2.10 80 > out.txt`, then
       close the tab with Cmd-W. In another tab `rm out.txt` works (the
       file is no longer open).
6. [ ] Two interactive logins in a row, each ended with `exit`: the second
       one gets a prompt and works normally (nothing left over from the
       first).
7. [ ] [at the Mac] During an interactive login (not the window's last
       tab), close the ssh tab with Cmd-W and at once open a new local tab
       with File > New Local. The client is disconnected with status 0
       (also after `ls nosuch` just before); the new tab shows its banner,
       and nothing typed in it reaches the client.

### M3.3 end_session(): also a window's last tab

Setup for 1 to 4: one window with one local tab at the Mac, then `ssh -t
mac`, so the ssh tab opens as the second tab; close the local tab at the
Mac with Cmd-W, so the ssh tab is the only one.

1. [ ] Type `exit` in the client: status 0, the window now shows a fresh
       `local shell` tab (banner and prompt), and `ssh mac 'sshd status'`
       says the server runs.
2. [ ] Same setup, Ctrl-D at an empty prompt: same result.
3. [ ] Same setup, then kill the client (close your terminal window):
       within a few seconds the Mac window shows a fresh local tab, not a
       tab that stays behind.
4. [ ] Same setup, then `exit; echo after` in the client: no `after`
       appears anywhere, and the fresh local tab shows one banner and one
       prompt only.
5. [ ] Same setup with the window hidden first (Cmd-W on the last window
       while sshd runs, then log in): after the remote `exit` the window
       is still hidden; choosing SevenTTY shows it with a local tab.
6. [ ] [at the Mac] A local `exit` in the last tab of the last window still
       hides the window while sshd runs, and quits SevenTTY after `sshd
       stop`.
7. [ ] Interactive login, then `exit` while the window has other tabs: the
       ssh tab closes, the window shows the tab that was active before.
8. [ ] No memory for the fresh tab (hard to reach; skip if `membuf`
       cannot fill the application heap). Setup as for 1. At the Mac, in
       a second tab, `membuf alloc` buffers (up to 16M, at most 8) until
       `free` shows the application heap's largest block under 30 KB, then
       close that tab with Cmd-W (the buffers stay). `exit` in the client.
       Expected: the client gets its status; SevenTTY does not quit; the
       window hides, and clicks or keys do nothing. Then free the buffers
       (`ssh mac 'membuf free <name>'` for each; needs `sshd hw on`, set at
       the Mac beforehand, and a private address):
       the window shows again by itself with one fresh `local shell` tab.
       `lastrun` lists "no free slot or memory ... waiting" and "fresh tab
       opened after a remote exit". `ssh mac 'sshd status'` says it runs.

### M3.4 headless exec (`sshd exec headless on`)

Install with the install line while the setting is still off (the install
itself is an exec). Then `ssh mac 'sshd exec headless on'`; `ssh mac 'sshd
status'` shows `exec: headless`. Recovery if exec breaks: `ssh -t mac`, then
`sshd exec headless off`.

1. [ ] Note `ssh mac free`. `ssh mac 'echo hi; pwd'` prints `hi` and the
       folder, status 0. No tab appears or flashes at the Mac; the activity
       tab gets an exec line.
2. [ ] `ssh mac 'ls nosuch'; echo $?` is not 0. `ssh mac help | head` is
       not paged.
3. [ ] `ssh mac 'wget http://192.0.2.10/big.bin x.bin'; echo $?` prints 0
       when the transfer is done; then `ssh mac 'rm x.bin'`.
4. [ ] `ssh mac 'unbin - t.bin' < build-ppc/SevenTTY.bin` works (the
       install path); remove the copy again.
5. [ ] `ssh mac 'exit'; echo $?` and `ssh mac quit; echo $?` print 0, and
       SevenTTY still runs (`ssh mac 'sshd status'`).
6. [ ] `ssh mac 'telnet 127.0.0.1 23'; echo $?`: refused, status 1.
7. [ ] `for i in $(seq 30); do ssh mac 'echo ok' >/dev/null; done; ssh mac
       free`: every exec works, and the free memory matches step 1 within
       a few KB (no slot or memory leak).
8. [ ] `ssh mac 'run -t 60 SimpleText'` (use the Mac's path); press
       Ctrl-C in the client after 5 s. The next `ssh mac 'echo ok'` works.
9. [ ] Hide the last window (Cmd-W while sshd runs), then `ssh mac 'echo
       hi'`: the window stays hidden.
10. [ ] [at the Mac] Cmd-Q while `ssh mac 'run -t 60 SimpleText'` waits:
        SevenTTY quits; on the next launch `lastrun` reports a clean end.
11. [ ] A full update round (install line, handover) with this build as
        the old copy, the setting on.
12. [ ] `ssh mac 'sshd exec headless off'`: the next `ssh mac 'echo hi'`
        opens and closes an exec tab as before. An older build started
        with the same settings file runs exec in a tab.

## M4: the background sshd (SevenTTYd)

Both programs come from one build: `build-ppc/SevenTTY.bin` and
`build-ppc/SevenTTYd.bin`. Do these tests on a Mac someone can reach,
with `SevenTTY-good` on it. After M4.1 and before the first daemon run
(M4.4), in the terminal: `sshd startitem off` (so a restart cannot start a
broken setup) and note `ssh mac free`. "Recovery" below is SSHD.md, "Background sshd", "Back to
the terminal".

### M4.1 the terminal with a daemon installed (terminal build only)

1. [ ] Install the new terminal with the install line. `ssh mac 'sshd
       daemon'` says `no background sshd`; `sshd status` has no
       `background sshd` line. Everything else as before.
2. [ ] [at the Mac] Create the marker by hand, in a local tab:
       `cd "Macintosh HD:System Folder:Preferences"` (the start-up disk's
       name instead of `Macintosh HD`; `df` lists it), then
       `echo x > "SevenTTY sshd daemon"`. `sshd status` shows
       `background sshd: installed (not running)`. `sshd user x` still
       works (no daemon runs); set it back.
3. [ ] [at the Mac] Quit and open the terminal: it does not start its
       server at once (`sshd status`: stopped), and the sshd log says the
       background sshd is installed (not running) and owns sshd. The
       startup item is unchanged.
4. [ ] [at the Mac] Wait 3 minutes: the server starts (no daemon runs,
       autostart on), the sshd log says `has not run for 3 minutes`, the
       activity tab has the line, and an ssh login works. The log and
       activity files are not trimmed, the startup item is unchanged.
5. [ ] [at the Mac] `sshd stop`, then wait 3 minutes: the server stays
       stopped. `sshd start` starts it.
6. [ ] [at the Mac] `sshd startitem on` in the terminal (allowed: no
       daemon runs), then restart the Mac with the marker still there (the
       reboot case: nothing launches a daemon). After about 3 minutes an ssh login reaches the terminal.
7. [ ] [at the Mac] `sshd daemon forget`: within 2 s the sshd log says
       sshd belongs to SevenTTY again; the server keeps running. Quit and
       open the terminal: it starts its server at once (autostart on), and
       ssh logins work.

### M4.4 first run of the daemon [at the Mac]

1. [ ] `ssh mac 'unbin - SevenTTYd' < build-ppc/SevenTTYd.bin`, then
       `ssh mac 'sshd handover 300; open SevenTTYd'`. Within 2 minutes a
       new `ssh mac 'sshd status'` answers with `background sshd: this
       program`. No window, tab or menu appears at the Mac, and SevenTTYd
       is not in the Application menu. `ssh mac ps` lists it with `S7sd`.
2. [ ] The terminal keeps running. Right after the daemon is reachable,
       the terminal's sshd log says `handover: the background sshd took
       over; not taking it back` (if that event did not arrive: `the
       background sshd has the server` after the 300 s), and its `sshd
       status` (at the Mac) shows `stopped` and `background sshd:
       running`. The startup item still points where it did. `sshd user x` in the terminal is
       refused with the hint to log in.
2a. [ ] The daemon gone during the 300 s: repeat step 1, then `quit
        S7sd` in the terminal before the 300 s are over. The terminal
        ended its standby in step 2, so about 3 minutes after the quit it
        serves (sshd log: `has not run for 3 minutes`), and an ssh login
        reaches it. Only if step 2 showed no `took over` line does it take
        the server back when the 300 s are over (sshd log: `taking the
        server back`). The startup item is unchanged (the marker is still
        there).
2b. [ ] The daemon back: with the terminal serving after 2a and no login
        open, `open SevenTTYd` at the Mac. Within a few seconds the
        terminal stops its server (sshd log: `leaving the server to it`),
        and within 2 minutes an ssh login reaches the daemon.
2c. [ ] The daemon gone later: with the daemon serving and the terminal
        running (after step 2), `quit S7sd`. About 3 minutes later the
        terminal serves (`has not run for 3 minutes` in its sshd log).
3. [ ] In `ssh -t mac`: prompt, line editing, arrow-up history, `ls`,
       `cat`, `help` paged by the client's height, `rm -i` answered from
       the client. `exit` ends the login with the last status; the daemon
       keeps running (a new login works). Again with Ctrl-D.
4. [ ] `ssh mac 'echo hi; ls nosuch'; echo $?`: `hi`, then not 0.
       `ssh mac 'unbin - t.bin' < build-ppc/SevenTTY.bin` works; remove
       `t.bin`.
5. [ ] `ssh mac 'wget http://192.0.2.10/big.bin x.bin'; echo $?` is 0;
       scp to and from the Mac from inside `ssh -t mac` asks for the
       password in the client.
5a. [ ] scp in the daemon leaves the terminal's preferences alone. Before:
        in the terminal at the Mac, `ls -l` in the Preferences folder;
        note whether `SevenTTY Preferences` exists, and its size and date.
        In `ssh -t mac` (a login to the daemon): `scp
        <user>@192.0.2.10:/etc/hosts h.txt` (password), an upload `scp
        h.txt <user>@192.0.2.10:/tmp`, one with a wrong password (status
        1), Ctrl-C at `password:` (status 130), and `k` at `[P/k]`: `scp:
        no key files set ...`, status 1, also when key files are set in
        the terminal's File > Connect. Expected: no crash; the login and
        the daemon keep running. `SevenTTY Preferences` has the same size
        and date as before, or still does not exist. `rm h.txt`.
6. [ ] Through the relay, if one is set up: a login works, and the menu
       bar icon blinks at the Mac during it.
7. [ ] `sshd activity` prints today's lines, with the logins above;
       `lastrun` shows `SevenTTY sshd run log`. The terminal's `lastrun`
       still shows its own log.
8. [ ] `for i in $(seq 30); do ssh mac 'echo ok' >/dev/null; done; ssh mac
       free`: the free memory matches the first login within a few KB.
9. [ ] `ssh mac 'telnet 127.0.0.1 23'; echo $?` and `ssh mac 'ssh x@y'`:
       refused, status 1; nothing appears at the Mac.
10. [ ] From the terminal at the Mac: `ssh mac@127.0.0.1` (loopback to the
        daemon). Write down whether it works: the plan for terminal
        control depends on it.
11. [ ] Rollback: `ssh mac 'sshd daemon forget; open SevenTTY-good; sshd
        quit'`. After logout the daemon quits (`ps` at the Mac) and within
        30 s an ssh login reaches the terminal. Repeat with the new
        terminal build instead of `SevenTTY-good`: it starts its server
        once the daemon is gone.
12. [ ] With the daemon running: `quit S7sd` in the terminal. It quits
        cleanly; its next launch reports no crash (no note).
13. [ ] Special > Restart with the daemon running (and its startup item
        off): the Finder does not report that it could not quit, and
        `SevenTTY sshd run log` ends with a quit line.
14. [ ] Get Info on SevenTTYd shows 3072 K preferred and 2560 K minimum,
        and the Finder shows the application icon.

### M4.6 notes [at the Mac]

1. [ ] With the daemon running, cut the power (or press reset). After the
       restart, open SevenTTYd by hand: an alert with a beep says it did
       not quit normally. `lastrun` in a login shows the old run, and
       `sshd activity` has the line. Clicking OK removes the alert; the
       Mac keeps running normally afterwards (nmResp -1 removes the
       request).
2. [ ] A normal launch after a clean quit: no alert.
3. [ ] Copy the settings away (backup!), remove `seeded 1` and the host
       key file, open the daemon: an alert names `sshd seed`. Put the
       backup back.
4. [ ] `sshd autostart off` in the terminal while the daemon is not
       running, then open the daemon: an alert says the server does not
       start. Set autostart on again.
5. [ ] Optional, only on a test system: Open Transport off in Extensions
       Manager, restart, open the daemon: an alert names Open Transport,
       and the daemon quits about a minute later without hanging.

### M4.7 boot retries [at the Mac]

For these the daemon needs a Startup Items alias, which it does not make
yet: make one by hand (Make Alias in the Finder, into Startup Items) and
remove the terminal's alias. Afterwards remove the hand-made alias and run
`sshd startitem on` in the terminal again, with the daemon not running.

1. [ ] Unplug Ethernet, restart, plug it in after one minute: an ssh login
       works within about 10 s after the Mac has its address, and the
       sshd log shows the retries (each error once).
2. [ ] No network for more than 10 minutes after boot. Write down which
       of two things happens, both are right: (a) one alert says sshd
       could not start, with the error; or (b) no alert, because Open
       Transport bound port 22 without a link (`ssh mac 'sshd log'` later
       shows `listening` early), and a login works once the cable is in.
       Either way the Finder stays responsive (no CPU load from the
       daemon). If (b), step 1 shows no retries either: then check only
       that the login works after the cable is plugged in.
3. [ ] Handover between two daemon copies: `ssh mac 'unbin - SevenTTYd-2'
       < build-ppc/SevenTTYd.bin`, then `ssh mac 'sshd handover; open
       SevenTTYd-2'`. The new copy answers within 2 minutes, the old one
       has quit, and `sshd status` names SevenTTYd-2.
4. [ ] The terminal's own handover still takes at most 30 s (install line
       with the terminal).

### M4.8 idle sleep

1. [ ] Time `ssh mac true` ten times with the daemon idle, and ten times
       with the terminal serving: write down both.
2. [ ] [at the Mac] Scroll a long document in SimpleText and copy a large
       folder in the Finder, with the daemon idle and without it: no
       visible difference.
3. [ ] An interactive login to the daemon feels as quick as one to the
       terminal (typing, `ls` of a large folder).

### M4.9 partition

With virtual memory off, then on, and no other login open (there is one
login slot, and `free` shows the daemon's own heap): (1) `ssh mac free`
idle; (2) five password logins, `ssh -o PubkeyAuthentication=no -o
PreferredAuthentications=password mac free`, then `ssh mac 'sshd log'`
shows no `out of memory` line (the Argon2 area is 256 KiB); (3) `ssh mac
'unbin - big; free' < 2mb.bin`; (4) `ssh mac 'wget
http://192.0.2.10/big.bin x.bin; free; rm x.bin'`. Write down the lowest
free and largest block of each.

1. [ ] At least 300 KB free at the worst point, with VM off.
2. [ ] If not: the partition in `constants.r` (`DAEMON_*_PARTITION`) needs
       to grow; if far more is free, it can shrink.

## M5: status, handover, migration and activity with the background sshd

Both programs from one build, as in M4. These tests need M4.4 (the
daemon's first run) to have passed. Keep `SevenTTY-good` on the Mac and
the backup of the settings in `sshd-backup`.

### M5.1 status file and window titles

With the daemon running, a relay set up and a SevenTTY open at the Mac:

1. [ ] Within 1–2 s of the relay link coming up, the SevenTTY window
       titles end with `relay connected`.
2. [ ] Log in over the LAN: the titles change to `ssh login from <your
       address>`. Log out: back to `relay connected`.
3. [ ] A relay login: the menu bar icon blinks (from the daemon), and the
       titles say `ssh login via relay`.
4. [ ] `quit S7sd`: within about a second the suffix disappears. `cat` of
       `SevenTTY sshd status` in the Preferences folder (in SevenTTY) is
       empty.
5. [ ] Open the daemon again: the titles come back after the relay link
       is up.

### M5.2 settings through ssh to 127.0.0.1

1. [ ] With the daemon running, `sshd user x` in SevenTTY is refused with
       the hint `ssh mac@127.0.0.1`.
2. [ ] In SevenTTY: `ssh mac@127.0.0.1` (the user from `sshd status`).
       Write down whether it connects (Open Transport loopback). If it
       does: `sshd addkey ssh-ed25519 AAAA... test` there, `sshd keys`
       lists it, `sshd delkey <n>` removes it; `sshd hw on` there is
       refused (`can only be changed at the Mac itself`). Log out.
3. [ ] If loopback does not work: `quit S7sd`, `sshd addkey ...` in
       SevenTTY works, open the daemon, and a login with that key works.

### M5.3 handover between two daemons

1. [ ] Daemon A (`SevenTTYd`) runs. `ssh mac 'unbin - SevenTTYd-B' <
       build-ppc/SevenTTYd.bin`, then `ssh mac 'sshd handover; open
       SevenTTYd-B'`. Within about a minute `ssh mac 'sshd status'` names
       `SevenTTYd-B`; `ps` no longer lists A. B's sshd log line `starting
       server` says `port retries 180 s` (a SevenTTY or A was running).
2. [ ] A SevenTTY open at the Mac during step 1 keeps running and its
       windows: a handover between daemons never quits a terminal.
3. [ ] Failure case: from B, `ssh mac 'sshd handover'` and do not open
       any new copy. After 120 s B takes the server back (sshd log:
       `taking the server back`), and a login works again.
4. [ ] Through the relay: the same as step 1 with the relay login
       (`unbin - SevenTTYd-C`). B quits only once C's relay link is up;
       `sshd activity` has `handover: took over from the older copy`.
5. [ ] Boot (once the daemon has a startup item): the start-up retries
       and the 180 s bind window do not add up to more than about 3
       minutes before a login works.

### M5.4 moving from SevenTTY's own server to the daemon

Unless the case says otherwise, start each case from a SevenTTY that
serves sshd, with the daemon not running and its marker deleted (`sshd daemon forget`; in case A from an
older SevenTTY, the marker was never there). The move is the two lines
of SSHD.md, "Moving to it" (`sshd handover 300; open SevenTTYd`).

A. [ ] An older SevenTTY (v1.2.0-sshd, or a build from before commit
       903a066, which has no `yild` handler) with its startup item on:
       - within about a minute after the daemon binds, the old SevenTTY
         quits (sshd log of the daemon: `asked the older SevenTTY to
         quit`);
       - `ssh mac` uses the same host key (no `known_hosts` warning), the
         password and the keys work, the relay is up;
       - Startup Items still holds `SevenTTY sshd` (the daemon makes no
         alias of its own yet), and the daemon's `sshd status` names it.
B. [ ] A SevenTTY of this version, opened by hand (a window shown): right
       after the daemon binds, its sshd log says `the background sshd
       took over; not taking it back`, and it keeps running with its
       windows. Its `sshd status` shows `background sshd: running`.
C. [ ] A SevenTTY of this version whose last window was closed while it
       served (window hidden): after the move it keeps running (`ps`
       in a login to the daemon lists it), its sshd log says `the
       background sshd took over; not taking it back`, and the window
       stays hidden. Then `quit S7sd`: after about 3 minutes the hidden
       SevenTTY serves sshd (`ssh mac 'sshd status'` answers from it).
       Open the daemon again to move back.
D. [ ] With the daemon already serving (marker present, a second or later
       launch), open an older SevenTTY by hand at the Mac: the daemon
       sends it no quit; it keeps running, fails to bind port 22 after its
       30 s (`last error` in its status) and does not take the server.
E. [ ] [at the Mac] With the terminal's startup item on (`sshd startitem
       on` in the terminal while no daemon runs): restart. The old alias
       starts SevenTTY, which serves
       after 3 minutes (no daemon runs); `open SevenTTYd` then moves the
       server to the daemon as in M4.4 step 2b.
F. [ ] Only once `DAEMON_STARTITEM` is 1 (a later build): after the
       move and one login, Startup Items holds only `SevenTTY sshd
       daemon`, Get Info shows it points at the daemon, and a restart
       starts only the daemon. An older SevenTTY that runs `sshd
       startitem on` afterwards brings `SevenTTY sshd` back: the
       daemon's `sshd status` warns about it, and `sshd startitem on` in
       the daemon removes it.
G. [ ] While the daemon tells the terminals (a SevenTTY open but busy,
       for example with a modal dialog up): the relay link of the daemon
       does not drop, and an `ssh mac true` started at that moment is
       served once the daemon is done (at most about 3 s later).
H. [ ] First launch of the daemon (no marker) with no SevenTTY serving,
       so it binds port 22 at once. Then open an older SevenTTY by hand
       at the Mac: it keeps running, and for the rest of the daemon's
       run its sshd log has no `asked the older SevenTTY to quit` line.

### M5.5 activity summaries after the move to act_file.c

1. [ ] Before installing this build, save `ssh mac 'sshd activity'` and
       `ssh mac 'sshd activity summary'` (and the same for yesterday's
       date) to files. After the install, the same commands give the
       same output for the same days (lines added since then aside).
2. [ ] The activity tab of a SevenTTY that serves sshd itself still opens
       on the first new line, with `--- today so far: ... ---`.

### M5.6 the activity tab follows the daemon's file

Daemon running, a SevenTTY open at the Mac:

1. [ ] `ssh mac 'sshd note -ok test'`: within 1–2 s a bold green line
       appears in the SevenTTY's `sshd activity` tab (the tab opens if it
       was not open).
2. [ ] Run `ssh mac ls` five times, wait 10 s, then press a key at an
       empty prompt in a local tab: a line `[since HH:MM over ssh: ...
       commands ...]` appears above the prompt. Quit and open SevenTTY,
       press a key: no `[since ...]` line for work from before the launch.
3. [ ] A relay login with no key typed at the Mac for a minute: the
       activity tab comes to the front. Type a key, log in through the
       relay again: it does not jump. With no key typed for a minute,
       `ssh <relay> true` (an exec through the relay, no shell): about
       10 s later the `relay: true, status 0` line appears and the tab
       comes to the front. `relay connected` / `relay lost` lines do
       not bring it to the front.
4. [ ] Trim: make the activity file larger than 128 KB (for example
       many `sshd note` lines in a loop), then quit and open the daemon:
       the tab shows `--- activity file trimmed ---` and today's lines,
       without garbage.
5. [ ] The terminal's own lines appear once, not twice: `quit S7sd`,
       wait until the SevenTTY serves (3 minutes, M4.4 step 2c), then
       `ssh mac true`: one line for it in the tab.
