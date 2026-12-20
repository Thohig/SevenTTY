# SevenTTYd: an SSH server for classic Mac OS

SevenTTYd is an SSH server for a Power Mac running Mac OS 9. It is a
background-only application: no windows, no menu bar, no dialogs. You can
`ssh` into the Mac and get a command shell, run single commands from
scripts, and move files over stdin/stdout. It is meant for developing and
testing classic Mac software from a modern computer.

> **Home network or VPN only.** Never expose the Mac's port 22 to the internet.
> The server is hardened and fuzzed (see "Security"), but it has had no
> outside review, and Mac OS 9 has no memory protection. To reach a Mac from
> elsewhere, use a VPN into the home network.

The SSH server first came in SevenTTY, a terminal program. v1.2.0-sshd of
that program was tested on Mac OS 9.2.1 under QEMU (mac99) and on a G4 with
Mac OS 9.2.2. SevenTTYd 2.0.0 is that server without the terminal. It has
run on Mac OS 9.2.1 under QEMU (mac99): the first install, `sshd selftest`,
`tools/mactest.sh` and the startup item after a restart work there (see
README.md, "status"). It has not run on a real Mac yet; speed, memory with
virtual memory off and real network hardware are untested. MACTEST.md
lists the tests. PPC builds only.

## Getting started

SevenTTYd has no window to type in, so it is installed with a setup block:
a copy of the build that sets itself up at its first launch. It adds your
key, turns on autostart, puts an alias in Startup Items, mixes in a fresh
random seed (so it can make its host key) and starts the server. With
`--hello` it also reports its address and host key to your computer.

Build SevenTTYd (see `CLAUDE.md`, "Building"), then on your computer:

```bash
python3 -I tools/setup_block.py add build-ppc/SevenTTYd.bin SevenTTYd-setup.bin \
    --key ~/.ssh/id_ed25519.pub --hello <your computer's IPv4>:8001
python3 -I tools/setup_block.py wait-hello --port 8001 --known-hosts ~/.ssh/known_hosts
```

Copy `SevenTTYd-setup.bin` to the Mac, unpack it with StuffIt Expander and
open it while `wait-hello` runs. Name the application as you like; this
document calls it `SevenTTYd`. Once the server listens, the Mac beeps and
shows a notification:

```
SevenTTYd is installed and listens at <address>. Host key: SHA256:...
```

Compare that fingerprint with the one `wait-hello` prints, since the hello
itself is not authenticated. Click OK to dismiss the notification. Then
`ssh mac@<address>` works with your key (OpenSSH 9.6 or newer). The
notification only appears with `--hello`. `--known-hosts` writes the line
only when the hello came from the address it names; otherwise `wait-hello`
says so and prints the key, and you add the line yourself after the
comparison.

Options of `add`:

- `--key` more than once: up to 8 ed25519 keys. At least one is needed:
  a first install has no other way in.
- `--no-startitem`: no alias in Startup Items. Then sshd does not start
  after a restart.
- `--password-off`: turn off password login. A new install has no
  password anyway; set one later with `sshd password`, if you want one.

`setup_block.py show <file>` prints a block, without the seed. A block is
applied once per id: launching the same file again changes nothing. A
line the Mac cannot use (a damaged key, say) is skipped and counted in the
sshd log: `setup: 1 line(s) of the block could not be used`.

The file with a block works for anyone who launches it, so keep it to
yourself and delete the `.bin` files after the install.
`tools/check_no_setup_block.sh` refuses such a file; `build-ppc.bash` runs
it.

On a Mac in an emulator, see "Under QEMU" below for getting the file in
and for the hello.

Then put a clean copy of the same build on the Mac as the fallback (see
"Recovery at the Mac"), and never overwrite it:

```bash
ssh mac@<address> 'unbin - SevenTTYd-good' < build-ppc/SevenTTYd.bin
```

### Startup item

The setup block makes an alias named `SevenTTY sshd daemon` in Startup
Items, so the Finder opens SevenTTYd at boot. `sshd startitem` shows it,
`sshd startitem on` points it at the copy you are logged in to, and
`sshd startitem off` removes it. The server starts at launch only with
`sshd autostart on`, which the setup block turns on.

At boot, TCP/IP may still be starting. SevenTTYd retries port 22 for
2 minutes, and if the server is still not running, it retries starting it
every 10 s for 10 minutes after launch.

SevenTTYd does not show in the Application menu; `ps` in a login lists
it. The Finder quits it at Shut Down and Restart.

### Under QEMU

SevenTTYd runs in Mac OS 9.2.1 under `qemu-system-ppc -M mac99,via=pmu`
with a `sungem` network card on QEMU's user-mode network and a port
forward to the guest's port 22. What differs from a real Mac:

- Getting the setup copy in: a raw HFS image (`hformat`, then `hcopy -m`)
  does not mount as a second IDE disk, but it does as a CD. Put it in the
  empty CD drive from QEMU's monitor or QMP (`blockdev-change-medium`, the
  CD drive's device, here `ide1-cd0`); use a copy of the image if QEMU
  still holds the file open, or the change fails on a lock. Copy the
  application to the hard disk (the desktop will do) and open it from
  there, not from the CD.
- The hello: under user-mode networking `--hello` names the host's
  address on QEMU's user network. The hello reaches `wait-hello` from the
  host itself, while it names the guest's own user-network address, so
  `--known-hosts` writes nothing. Compare the fingerprint in the note at
  the Mac (seen over VNC) with the one `wait-hello` prints, then add the
  line yourself, with the host name you use for the forwarded port:
  `<name> ssh-ed25519 AAAA...`.
- Bind the port forward and VNC to the host's loopback address, so the
  Mac's port 22 is not reachable from outside. Every client then shows up
  in the log and the activity file with the user network's host address,
  which counts as a private address: with `sshd hw on`, anyone who can
  reach the forwarded port may write.
- Use `usb-mouse`: Mac OS 9 has no driver for `usb-tablet`, and the
  pointer does not move.
- QEMU's `system_powerdown` does not shut down Mac OS 9. Use `ssh mac
  shutdown`, or Special > Shut Down over VNC.
- `sshd selftest` passes there, but the time of a password check and the
  execs per second say nothing about a real G3 or G4.

## sshd commands

Type these in an ssh login (`ssh mac@<address>`), or run one as
`ssh mac@<address> 'sshd status'`. `sshd` alone is `sshd status`; any
other unknown form prints the usage (exit status 2).

| Command | |
|---|---|
| `sshd status` | State and port, the running copy and its build date, user, password, keys, autostart, hw, startup item, last run, host key fingerprint, errors |
| `sshd password <pw>` / `sshd password -` | Set the password, or turn off password login (refused while no key is installed) |
| `sshd user <name> -f` | User name (default `mac`): 1 to 31 letters, digits, `.`, `_` or `-`. Applies to the next login. Without `-f` it only says what would change |
| `sshd port <n> -f` | Port (default 22). Used from the next launch of SevenTTYd, or after `sshd handover`. Without `-f` it only says what would change |
| `sshd addkey ssh-ed25519 AAAA… [comment]` | Authorize a key (at most 8) |
| `sshd keys` / `sshd delkey <n>` | List and remove keys. The last key is not removed while no password is set |
| `sshd autostart on\|off` | Start the server when SevenTTYd launches |
| `sshd startitem [on\|off]` | Alias in Startup Items, so SevenTTYd starts at boot; without an argument, show it |
| `sshd hw on\|off` | Allow hardware writes (`poke`, `membuf`, `pcicfg write`) over ssh. Reads are always allowed. See below |
| `sshd seed <text>` | Mix extra randomness into the pool |
| `sshd hostkey` | Print the public host key (for `known_hosts`) |
| `sshd handover [s]` | After logout, stop the server and let a newer copy take over; take it back if none does in s seconds (120, 10-3600) |
| `sshd quit` | Quit SevenTTYd after logout |
| `sshd note [-ok\|-warn\|-fail] <text>` | A line of its own in the activity file, for scripts |
| `sshd activity [summary] [YYYY-MM-DD]` | What sshd did that day (default today) |
| `sshd log [on\|off]` | Show the end of the debug log, or turn it on or off (default on) |
| `sshd selftest` | Known-answer tests of the crypto (SHA-256, X25519, Ed25519, ChaCha20-Poly1305, Argon2id) and parsers as built for this Mac; prints free memory and how long a password check takes. Status 1 if a test fails |

`sshd hw on|off` works only in the current login. Even with `hw on`, a
write is allowed only from a private address (10/8, 127/8, 172.16/12,
192.168/16, 169.254/16). The setting is kept after a restart.

### Commands that can lock you out

Nothing at the Mac can change a setting: every change goes through ssh. So:

- `sshd password -` is refused while no key is installed, and `sshd delkey`
  of the last key is refused while no password is set.
- `sshd autostart off`, `sshd startitem off` and `sshd quit` work, but print
  a warning: after them, only a launch of SevenTTYd (open it in the Finder,
  or restart with autostart and the startup item on) starts sshd again.
- `sshd user` and `sshd port` change nothing without `-f`: they print
  what would change (the new `user@`, or `ssh -p` from the next launch
  on) and end with exit status 1. A user name with other characters than
  letters, digits, `.`, `_` and `-`, or longer than 31, is refused. The
  same value as now gives `sshd: user unchanged` or `sshd: port
  unchanged`. Check `sshd status` before you log out.

If you are locked out anyway, see "Recovery at the Mac".

### Files

The settings live in `System Folder:Preferences:` as `SevenTTY sshd`
(text), `SevenTTY sshd host key` and `SevenTTY random seed`. SevenTTYd also
writes `SevenTTY sshd log` (debug log, emptied at launch above 64 KB),
`SevenTTY activity` (a timestamped line per login and command, cut to the
last 64 KB at launch above 128 KB) and `SevenTTY sshd run log` (`lastrun`).
The names are those of the SevenTTY terminal, so a Mac that ran sshd in
SevenTTY keeps its host key, password and keys.

## Commands and scripts over ssh

`ssh mac@<address> '<command>'` runs one line and returns an exit status:
0 for success, 1 when the command printed an error, 2 for a usage error,
127 for an unknown command, 124 when `run -t` timed out, 130 when Ctrl-C
stopped `run` waiting (the program keeps running) or cancelled a prompt.
Lists work: `;`, `&&`, `||`. There are no pipes on the Mac side, but pipes
on your side work as usual. `help` lists all commands. `true` and
`false` only return 0 and 1 (`ssh mac@<address> true` checks that a
login works). `exit` ends the
command with the status of the command before it (`ls nosuch; exit` gives
1); in an interactive login, `exit` and Ctrl-D also return the last status
to your ssh client. A login or command runs in the background and its
output goes only to your ssh client. Ending it (`exit`, Ctrl-D, or a lost
connection) ends its session; SevenTTYd and the server keep running.
`wget` and `ftp` return 0 only when the transfer is complete; a redirect
that cannot open its file (`ls > nofolder/x`) gives 1 and does not run the
command. What `cat`, `head`, `cut` and the like print from a file never
counts as an error message.

There is one login at a time, also for single commands. A second client
waits up to 5 s for the first to end and then gets `busy: another ssh login
is open on this Mac (one at a time)`. A connection carries one session
and ends with it: with OpenSSH's `ControlMaster` every command still logs
in anew, so it saves nothing here.

Moving files (nothing is overwritten; an interrupted transfer is removed):

```bash
ssh mac@<address> 'unbin -' < App.bin              # MacBinary: type, creator, resource fork
ssh mac@<address> 'debinhex - "New name"' < App.hqx
ssh mac@<address> 'rx notes.txt' < notes.txt        # plain file, data fork only
ssh mac@<address> 'tx notes.txt' > notes.txt        # data fork, byte for byte
ssh mac@<address> 'macbin App' > App.bin            # whole file as MacBinary
```

Use `tx`, not `cat`, for binary files: `cat` converts line endings and text
(MacRoman ↔ UTF-8).

Testing programs:

| Command | |
|---|---|
| `open <app> [docs…]` / `run [-t s] <app>` | Launch; `run` waits for it to quit. Also background-only applications (type `appe`) |
| `quit <name\|CREA> [-w s]` | Ask a program to quit |
| `lastrun` | How SevenTTYd's last run ended (exit status 1 if it crashed) |
| `screenshot -` | Screenshot as BMP on stdout |
| `osa -` | Run AppleScript from stdin |
| `tail -f <file>` | Follow a log; end with Ctrl-C |
| `nc <host> <port>` | Raw TCP (IPv4 address or name); see below |
| `ext list` / `ext on\|off <name>` | Extensions and control panels; applies after a restart |
| `restart` / `shutdown` | Quit SevenTTYd, then restart or shut down the Mac |
| `mouse`, `click`, `drag`, `key` | Synthetic mouse and keyboard input |

A program that hangs without calling `WaitNextEvent` freezes the whole Mac,
ssh included. There is no `kill`. Mac OS 9 has no memory protection, so a
crash in a command can take SevenTTYd down, often the whole Mac.

`nc` shows what the other side sends and ends when it closes the
connection, also in a command line (`ssh mac@<address> 'nc 192.0.2.10 7777'`)
and in lists (`nc ... || echo failed`). It exits 1 when it cannot connect.
In a command line it prints only the data (and errors) and sends nothing:
stdin is not passed on. In an interactive login, type a line and press
Return to send it; Ctrl-C ends `nc`.

`ftp` asks for a password in your terminal over ssh, without echo (unless
the user is `anonymous` or the `ftp://` URL carries one). That needs a
terminal: `ssh -t mac@<address> 'ftp get user@192.0.2.10:/file'`. Without
one, ftp refuses (status 1). Ctrl-C cancels (status 130); no answer within
2 minutes also cancels. Esc does not cancel over ssh: the Mac waits for the
rest of an escape sequence and takes the next key, so use Ctrl-C.

`wget` fetches over http and ftp only. An `https://` URL, or a redirect to
one, is refused: `wget: https is not supported; use http:// or ftp://`.
A redirect too long to keep is refused too, rather than cut.

`wget [-n] <url> [name]` saves to `name` in the current folder; `-n`
turns off the progress line. The name must be a plain file name: one
with `:`, a leading `.` or more than 31 characters is refused (status
1), never changed. Without a name, `wget` names the file after the
server's `Content-Disposition` or the last part of the URL, and `ftp`
after the remote file. Such a name never picks a folder: `:` and control
characters become `-`, a leading `.` becomes `_`, it is cut to 31
characters, and an empty name becomes `download`.

A download is written to `download-XXXXXXXX.part` in the current folder
and gets its name when the transfer is over. A file that already has that
name is replaced only by a complete download: after a cut or failed
transfer it is kept and the partial file is deleted (`wget: incomplete
after N bytes; the NAME that was here is kept`, status 1). With no such
file the partial download keeps the name and the line ends in
`(INCOMPLETE)`, status 1. A folder of that name, or a file that is in use
or locked, is never removed; the download then stays under its `.part`
name. A write error (full disk) ends the transfer.

## Updating

Keep the copy that is known to work, `SevenTTYd-good`, and never overwrite
it. Install new builds under another name, such as `SevenTTYd-test`
(`unbin` overwrites nothing: remove an old test copy first, or use a new
name). Update in one exec, so that the new copy's retries of port 22 cover
the handover:

```bash
ssh mac@<address> 'unbin - SevenTTYd-test' < build-ppc/SevenTTYd.bin
ssh mac@<address> 'sshd handover; open SevenTTYd-test'
```

The old copy stops its server when you log out. The new copy retries
port 22 for 3 minutes while another copy runs, binds it and, once it is
reachable, asks the old copy to quit. If
the new copy has not taken over within the handover time (120 s), the old
copy asks it to quit and takes the server back, with its startup item.

While another copy runs, a new copy leaves the startup item on the old one
until it has served one login (or listened for 10 minutes): `sshd status`
shows `startup item: on (older copy until a login here)`. So a build that
never comes up is not started at the next boot. Log in once
(`ssh mac@<address> true`) to move the alias, or run `sshd startitem on`.

A build can also be fetched from a web server on your side with `wget`
(http) and unpacked with `unbin` in the Mac's shell.

After an update, `ssh mac@<address> 'sshd selftest'` checks the crypto
and parsers of the new build on the Mac (`selftest: all passed`, status 0),
and `sh tools/mactest.sh mac@<address>` from a checkout runs a short set of
checks over ssh (see MACTEST.md).

If sshd does not come back:

1. Wait 3–4 minutes. If no new copy took over in time, the old copy takes
   port 22 and the startup item back.
2. If nothing answers, someone has to go to the Mac: see below.

## Recovery at the Mac

There is no terminal at the Mac: these steps use the Finder, SimpleText and
the Script Editor.

**Quit SevenTTYd.** In the Script Editor, run
`tell application "SevenTTYd" to quit` (with the name of the copy that
runs), or restart the Mac. To keep it from starting at boot, restart and
hold Shift from when the extension icons are done until the desktop
appears: that skips Startup Items but keeps the extensions, Open Transport
among them. Then remove the alias `SevenTTY sshd daemon` from Startup
Items. Shift held from the start of the boot ("Extensions Off") also turns
off Open Transport.

**Read the logs.** Open `SevenTTY sshd run log`, `SevenTTY sshd log` and
`SevenTTY activity` from the Preferences folder in SimpleText (File > Open;
text files SevenTTYd creates have SimpleText's creator, so a double-click
works on them; files made earlier by SevenTTY keep its creator). SimpleText
opens at most 32 KB of text; the log and the activity file can be larger,
so use another text editor for those. Notifications at
launch also tell what is wrong (below).

**Go back to the good copy.** Open `SevenTTYd-good` in the Finder. It uses
the same settings and host key. If the startup item points at a broken
copy, log in and run `sshd startitem on` in the good one.

**Start over.** If the settings lock you out (wrong user or port, no key,
autostart off) or are damaged: quit SevenTTYd, move `SevenTTY sshd` out of
the Preferences folder, and install again with a new setup block (Getting
started). Keep `SevenTTY sshd host key`: the host key stays the same, and
no new `known_hosts` entry is needed. The password and other
settings are gone with the file; set them again over ssh. A new setup block
alone, without moving the settings, adds its keys and turns on autostart
and the startup item (unless made with `--no-startitem`), but does not
change the user or the port, and sets no password.

Keep a copy of `SevenTTY sshd`, `SevenTTY sshd host key` and `SevenTTY
random seed` before risky updates.

### Notifications

SevenTTYd cannot open a window. Problems at launch show as a Notification
Manager note with a beep, which waits until someone clicks it (at most 4
per run; each also goes to the run log and the debug log):

- it did not quit normally last time (crash or power loss): log in and type
  `lastrun`; `sshd activity` has the line too;
- it does not start its server: autostart is off, or there is no password
  or key;
- it cannot make a host key, as it was never given a seed;
- it could not start its server within 10 minutes, with the error;
- the Thread Manager or Open Transport is missing (it quits a minute later).

In the cases about settings, install with a setup block (above).

**Memory.** The partition is 3 MB, at least 2.5 MB (Get Info). That is a
first guess, to be checked with `free` during a password login and a
transfer with virtual memory off.

## Moving from SevenTTY with its own sshd

On a Mac where the SevenTTY terminal (creator `SSH7`, any version with
`sshd handover`) serves sshd, install SevenTTYd over ssh:

```bash
ssh mac@<address> 'unbin - SevenTTYd' < build-ppc/SevenTTYd.bin
ssh mac@<address> 'sshd handover 300; open SevenTTYd'
```

What SevenTTYd does:

- While a SevenTTY runs, it retries port 22 for 3 minutes. SevenTTY stops
  its server when you log out, and SevenTTYd binds the port.
- It asks every running SevenTTY to quit once it is reachable, so
  SevenTTY's handover wait does not take the
  server back. It does so only if a SevenTTY ran when its server started,
  no other copy of SevenTTYd ran, and it found port 22 in use (not just
  TCP/IP still starting) before it could bind it. A SevenTTY that did not
  hold the port (one open without its server) is left alone.
- SevenTTY's alias `SevenTTY sshd` in Startup Items is replaced by
  `SevenTTY sshd daemon` once SevenTTYd has served a login (or listened for
  10 minutes); `sshd startitem on` replaces it at once. Until then
  `sshd status` shows `startup item: on (older copy until a login here)`;
  if the old alias comes back later, it shows a warning.
- Everything carries over, as the files are the same: host key (no new
  `known_hosts` entry on the client), password, keys, seed and
  activity. An `exec-headless` line in the settings is ignored and dropped
  at the next save.

What you do:

- Log in again and check `sshd status`: the `app:` line names the copy.
- If a SevenTTY still runs, quit it: `quit SSH7`.
- Then copy SevenTTYd to `SevenTTYd-good` (see "Getting started"), and do
  not use the old SevenTTY on that Mac any more: it reads the same settings,
  and with autostart on it starts a server of its own. Keep it, if at all,
  outside Startup Items and do not open it.
- Files SevenTTYd does not use can go once SevenTTY is gone:
  `SevenTTY sshd daemon` and `SevenTTY sshd status` in the Preferences
  folder (left by an earlier test version of the background sshd) and
  SevenTTY's own preferences.

## Removed

SevenTTYd 2.0.0 is SevenTTY without the terminal. Gone with it:

- the subcommands `sshd start`, `sshd stop` (the server runs while SevenTTYd
  runs; use `sshd handover` or `sshd quit`), `sshd exec headless` (every
  session is headless) and `sshd daemon` (there is only one program);
- the shell commands `ssh`, `scp`, `telnet`, `md5sum`, `sha1sum` and
  `colors`; `wget` over https;
- the activity tab, the window titles and the `[since ...]` line: the
  activity file and `sshd activity` keep everything;
- sshd settings at the Mac: everything goes through ssh or a setup block;
- the relay (`sshd relay`, `tools/relay.py`), the outgoing link for a Mac
  behind NAT, and its menu bar icon: use a VPN. An old `relay` line in the
  settings is ignored and dropped at the next save, and `sshd relay` only
  says that it is gone.

## Security

- Algorithms: curve25519-sha256 with strict kex (required, Terrapin
  protection), ssh-ed25519, chacha20-poly1305@openssh.com. Needs OpenSSH 9.6
  or newer; only ed25519 keys. Crypto from Monocypher, plus our own SHA-256.
  A client without strict kex is refused; `ssh-keyscan` is one, so after a
  scan `sshd status` shows `last error: client lacks strict kex (Terrapin
  protection)`, which is expected. Use `sshd hostkey` to read the key.
- One login at a time (see above).
- A connection that has not logged in is dropped after 30 s, a silent client
  after three missed keepalives (about 4 minutes). Failed passwords wait
  2–30 s, also across connections; at most 6 attempts per connection. With the
  password off, only `publickey` is offered.
- MACs are checked before decryption and compared in constant time; every
  length field from the network is checked.
- Hardened against a review of all code reached before login, and fuzzed
  with AddressSanitizer and UndefinedBehaviorSanitizer (800 000 runs, past key
  exchange and login) with no findings left open. See `sshd-core/README.md`
  for the tests and the fuzzer.
- Entropy comes from timing and a seed file. SevenTTYd makes no host key
  until it has been given a seed of at least 16 characters (recorded as
  `seeded 1` in the settings); the setup block carries one. An existing
  host key keeps working without it. Run `sshd seed` again after restoring
  a virtual machine from a copy.
- The password is not stored, only a salted Argon2id hash of it (256 KiB,
  one pass: low settings, so that a check stays fast on a G3 or G4 and fits
  in the application's memory). Settings files from older versions, which
  kept the password in clear text, are converted at the first launch. The
  old text may remain in free disk blocks, so set a new password after the
  update if that matters. A SevenTTY older than the hash does not understand
  it: it turns password login off, and drops the hash if it saves the
  settings. Passwords longer than 63 characters are cut to 63, as before.
- Not supported: port forwarding, SFTP, an scp server, more than one channel
  per connection, IPv6.

Never hand out a build that carries a setup block (see `CLAUDE.md`): whoever
launches it turns on sshd with your key.
