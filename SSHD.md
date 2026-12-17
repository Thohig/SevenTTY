# sshd: an SSH server for classic Mac OS

The `sshd-server` branch of this fork adds an SSH server to SevenTTY. You can
`ssh` into a Power Mac running Mac OS 9 and get SevenTTY's local shell, run
single commands from scripts, and move files over stdin/stdout. It is meant for
developing and testing classic Mac software from a modern computer.

> **Home network or VPN only.** Never expose the Mac's port 22 to the internet.
> The server is hardened and fuzzed (see "Security"), but it has had no
> outside review, and Mac OS 9 has no memory protection. To reach a Mac from
> elsewhere, use the relay (below), which keeps the Mac behind NAT.

v1.2.0-sshd was tested on Mac OS 9.2.1 under QEMU (mac99) and on a G4 with
Mac OS 9.2.2. The changes since (version 1.2.1: prompts over ssh, headless
exec, the background sshd) have not run on a real Mac yet; MACTEST.md lists
the tests. PPC builds only.

## Getting started

Build SevenTTY (see `CLAUDE.md`, "Building"), copy `SevenTTY.bin` to the Mac,
unpack it with StuffIt Expander and launch it. In the local shell tab:

```
sshd seed <32 random hex characters>
sshd password <password>
sshd start
ifconfig
```

Run `sshd seed` **before** the first `sshd start`: that is when the host key is
made, and classic Mac OS has no random number generator (see "Security").
`sshd start` refuses to make a host key until `sshd seed` has been given at
least 16 characters. On a modern computer, `openssl rand -hex 16` gives a
seed. `sshd start` prints
the host key fingerprint; compare it with what `ssh` shows on first login.

From the other computer (OpenSSH 9.6 or newer):

```bash
ssh -o PubkeyAuthentication=no mac@<the Mac's address>
```

Then add an ed25519 key and turn on autostart, so that the server comes back
after a restart. These run over ssh with the password, so nobody has to type
the long key at the Mac:

```bash
ssh -o PubkeyAuthentication=no mac@<address> "sshd addkey $(cat ~/.ssh/id_ed25519.pub)"
ssh -o PubkeyAuthentication=no mac@<address> 'sshd autostart on'
ssh -o PubkeyAuthentication=no mac@<address> 'sshd startitem on'
ssh mac@<address> 'sshd status'      # now with the key
```

Keep the password as a fallback, or turn it off with `sshd password -`.

### First install without typing (setup block)

`tools/setup_block.py` writes a copy of a build that sets itself up at its
first launch: it adds your key, turns on autostart, mixes in a fresh random
seed (so it can make its host key) and starts sshd. With `--hello` it also
reports its address and host key to your computer.

```bash
python3 -I tools/setup_block.py add build-ppc/SevenTTY.bin SevenTTY-setup.bin \
    --key ~/.ssh/id_ed25519.pub --startitem --hello <your computer's IPv4>:8001
python3 -I tools/setup_block.py wait-hello --port 8001 --known-hosts ~/.ssh/known_hosts
```

Copy `SevenTTY-setup.bin` to the Mac and launch it while `wait-hello` runs.
The Mac shows the host key fingerprint on screen; compare it with the one
`wait-hello` prints, since the hello itself is not authenticated. Then
`ssh mac@<address>` works with your key.

Write the block into `SevenTTY.bin`. In `SevenTTYd.bin` (the background
sshd, below) it works too, but `--startitem` does nothing yet and no
fingerprint is shown at the Mac: compare with the `host key` line of
`sshd status` in a SevenTTY at the Mac (they share the host key file).

Other options: `--password-off` (turn off password login), `--no-autostart`,
`--key` more than once (up to 8 ed25519 keys). `setup_block.py show <file>`
prints a block, without the seed. A block is applied once per id: launching
the same file again changes nothing.

The file with a block works for anyone who launches it, so keep it to
yourself and delete it after the install. `tools/check_no_setup_block.sh`
refuses such a file; `build-ppc.bash` and `build-fat.bash` run it.

## sshd commands

| Command | |
|---|---|
| `sshd start` / `stop` / `status` | Start, stop, show status (version, fingerprint, errors) |
| `sshd password <pw>` / `sshd password -` | Set or turn off password login |
| `sshd user <name>` / `sshd port <n>` | User name (default `mac`) and port (default 22) |
| `sshd addkey ssh-ed25519 AAAA… [comment]` | Authorize a key (at most 8) |
| `sshd keys` / `sshd delkey <n>` | List and remove keys |
| `sshd autostart on\|off` | Start the server when SevenTTY launches |
| `sshd startitem [on\|off]` | Alias in Startup Items, so SevenTTY starts at boot; without an argument, show it |
| `sshd exec headless [on\|off]` | Run `ssh mac@<address> '<command>'` without a tab (default off); without on/off, show the setting. See "Commands and scripts over ssh" |
| `sshd hw on\|off` | Allow hardware writes (`poke`, `membuf`, `pcicfg write`) over ssh from a private address. Only at the Mac; reads are always allowed |
| `sshd seed <text>` | Mix extra randomness into the pool; needed (16 characters or more) before the first host key |
| `sshd hostkey` | Print the public host key (for `known_hosts`) |
| `sshd relay …` | See "Relay" |
| `sshd handover [s]` | Stop the server (over ssh: after logout) and let a newer copy take over; take it back if none does in s seconds (120) |
| `sshd quit` | Quit SevenTTY (over ssh: after logout) |
| `sshd note [-ok\|-warn\|-fail] <text>` | A bold line in the activity tab, for scripts |
| `sshd activity [summary] [YYYY-MM-DD]` | What sshd did that day |
| `sshd log [on\|off]` | Show the end of the debug log, or turn it on or off |
| `sshd daemon [forget]` | Is the background sshd installed or running? `forget` deletes its marker file, so SevenTTY runs sshd again. See "Background sshd" |

Settings live in `System Folder:Preferences:` as `SevenTTY sshd` (text),
`SevenTTY sshd host key`, `SevenTTY random seed`, `SevenTTY sshd log` and
`SevenTTY activity`. The background sshd adds `SevenTTY sshd daemon` (its
marker), `SevenTTY sshd status` (its window-title text, for the terminal)
and `SevenTTY sshd run log`.

Everything sshd does shows on the Mac: an `sshd activity` tab with a timestamped
line per login and command, the login state at the end of every window title,
and a blinking icon in the menu bar during a relay login. The first key
typed at the Mac after remote work prints a line above an empty prompt
with what happened since the last key (or since SevenTTY was opened):
`[since 09:12 over ssh: 1 shell login (4 min), 7 commands. ...]`.

## Commands and scripts over ssh

`ssh mac@<address> '<command>'` runs one line in a new shell tab (see
`sshd exec headless` below for none) and returns
an exit status: 0 for success, 1 when the command printed an error, 2 for a
usage error, 127 for an unknown command, 124 when `run -t` timed out, 130 when
Ctrl-C stopped `run` waiting (the program keeps running) or cancelled an `scp`
transfer. An incomplete or failed `scp` gives 1; an upload of several files
(`scp *.txt host:dir`) gives 0 only if every file went through. Lists
work: `;`, `&&`, `||`. There are no pipes on the Mac side, but pipes on your
side work as usual. `help` lists all commands. `exit` ends the command with
the status of the command before it (`ls nosuch; exit` gives 1); in an
interactive login, `exit` and Ctrl-D also return the last status to your
ssh client; a login whose tab is closed at the Mac (Cmd-W, close box)
returns 0. Ending a login (`exit`, Ctrl-D, or a lost connection) closes its
tab; if it was the window's only tab, the window gets a new local shell tab
instead, and a hidden window stays hidden. SevenTTY and the server keep
running. If there is no memory or free tab for the new tab, the window
hides and takes no keys or clicks until the tab can be opened (it shows
again by itself).

With `sshd exec headless on` (saved in the settings; default off), a
command line runs in the background instead: no tab opens or flashes at the
Mac, no window is needed, and a hidden window stays hidden. The output goes
only to your ssh client; the activity tab still gets its line. A command
that needs a window (`ssh`, `telnet`) is refused either way. This is new:
keep `SevenTTY-good` around (see "Updating and recovery"). If commands stop
working with it, log in interactively (`ssh -t mac@<address>`, which does
not use this path) and run `sshd exec headless off`. Older versions ignore
the setting.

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
| `lastrun` | What crashed last time (exit status 1 if the last run crashed) |
| `screenshot -` | Screenshot as BMP on stdout |
| `osa -` | Run AppleScript from stdin |
| `tail -f <file>` | Follow a log; end with Ctrl-C |
| `nc <host> <port>` | Raw TCP (IPv4 address or name); see below |
| `ext list` / `ext on\|off <name>` | Extensions and control panels; applies after a restart |
| `restart` / `shutdown` | Restart or shut down the Mac |
| `mouse`, `click`, `drag`, `key` | Synthetic mouse and keyboard input |

A program that hangs without calling `WaitNextEvent` freezes the whole Mac,
ssh included. There is no `kill`.

`nc` shows what the other side sends and ends when it closes the
connection, also in a command line (`ssh mac@<address> 'nc 192.0.2.10 7777'`)
and in lists (`nc ... || echo failed`). It exits 1 when it cannot connect.
In a command line it prints only the data (and errors) and sends nothing:
stdin is not passed on. In an interactive login, type a line and press
Return to send it; Ctrl-C ends `nc`.

`scp` from the Mac to another computer asks for the password, or the key
passphrase, in your terminal over ssh, without echo, and shows nothing at
the Mac: `scp: password or key? [P/k]`, then `password:`. Ctrl-C cancels
(status 130). Esc does not cancel over ssh: the Mac waits for the rest of
an escape sequence and takes the next key, so use Ctrl-C. No answer within
2 minutes also cancels; while one of these questions waits, the Mac does
nothing else (other windows, new logins, the activity tab). A command line needs a terminal for that: `ssh -t mac@<address>
'scp user@192.0.2.10:/etc/hosts h.txt'`; without `-t` scp refuses with
`needs a terminal: use ssh -t` (status 1). Key login uses the key files set
once at the Mac in File > Connect (not in the background sshd, below).
`ftp` asks for a password the same way (unless the user is `anonymous` or
the `ftp://` URL carries one).
A host that the Mac has not seen before shows its key fingerprint
(`SHA256:...`, compare with `ssh-keygen -lf` on that host) and asks
`Accept and save this host key? (yes/no)`; only `yes` or `y` saves it.
This question comes after the password. No answer within 2 minutes, or
Ctrl-C, is a no: scp ends with `Rejected server public key!` and status 1,
not 130. Without `-t`, scp refuses an unknown
host: `unknown host key; run once with ssh -t`.

`ssh` and `telnet` are refused inside an ssh login (exit status 1): they
would open a window, and for `ssh` a dialog, at the Mac. Use `nc` for raw
TCP and `scp` for files.

## Updating and recovery

Keep a copy that is known to work on every Mac, named `SevenTTY-good`, and
never overwrite it. Install new builds under another name, such as
`SevenTTY-test` (`unbin` overwrites nothing: remove an old test copy first, or
use a new name). Update in one exec, so that the new copy's 30 s of bind
retries cover the handover:

```bash
ssh mac@<address> 'unbin - SevenTTY-test' < build-ppc/SevenTTY.bin
ssh mac@<address> 'sshd handover; open SevenTTY-test'
```

The old copy stops its server when you log out; the new copy binds port 22
and then asks the old one to quit. While another copy runs, a new copy leaves
the Startup Items alias on the old one until it has served one login (or
listened for 10 minutes): `sshd status` shows `startup item: on (older copy
until a login here)`. So a build that never comes up is not started at the
next boot. Log in once (`ssh mac@<address> true`) to move the alias.
This holds whenever another copy runs at launch, also for a copy opened by
hand with autostart off: such a copy never moves the alias. Run `sshd
startitem on` in the copy that should start at boot.

If sshd does not come back:

1. Wait 2–3 minutes. If no new copy took over within 120 s, the old copy
   takes port 22 and the startup item back.
2. If commands over ssh fail but an interactive login works: `ssh -t
   mac@<address>`, then `sshd handover; open SevenTTY-good` on one line,
   and log out at once: the good copy's 30 s of bind retries start when it
   opens.
   A build can also be fetched from a web server on your side with `wget` and
   unpacked with `unbin` in the Mac's shell.
3. If only the relay answers: the same through the relay. Hardware writes are
   refused there, but `open` and `sshd handover` work.
4. If the Mac hangs or crashes at boot (someone must be at the Mac): restart
   and hold Shift from when the extension icons are done until the desktop
   appears. That skips Startup Items but keeps the extensions, Open
   Transport among them. Remove the alias from Startup Items, open
   `SevenTTY-good`, run `sshd startitem on` and look at `lastrun`. Shift held
   from the start of the boot ("Extensions Off") also turns off Open
   Transport: then remove the alias and restart normally first.
5. If the settings are damaged: put back a copy of `SevenTTY sshd`,
   `SevenTTY sshd host key` and `SevenTTY random seed` from the Preferences
   folder (keep one before risky updates). Without the host key file, a new
   key needs `sshd seed` at the Mac.

## Background sshd (experimental)

`build-ppc` also makes `SevenTTYd.bin`: sshd as a background-only
application, built from the same sources (DAEMON.md step 4). It has no menu
bar, no windows and no dialogs, and its own creator code, `S7sd`. It runs
sshd, the relay link and the shells of ssh logins and exec commands; none of
them has a tab, and their output goes only to the client. It does not show
in the Application menu; `ps` lists it. Quitting or crashing the terminal no
longer takes sshd along, and Cmd-Q cannot end it. Mac OS 9 has no memory
protection, so a crash in a command still takes the daemon down, often the
whole Mac.

It is new and untested on a Mac: keep `SevenTTY-good` (the terminal), and
try it first on a Mac someone can reach. It makes no Startup Items alias yet
(this comes once its boot behaviour has passed its tests); start it by hand
or by a handover.

**Moving to it** from a SevenTTY that serves sshd now (any version with
`sshd handover`, v1.2.0-sshd on):

```bash
ssh mac@<address> 'unbin - SevenTTYd' < build-ppc/SevenTTYd.bin
ssh mac@<address> 'sshd handover 300; open SevenTTYd'
```

What happens:

- SevenTTY stops its server when you log out, and the daemon binds port
  22. While a SevenTTY runs it tries for 3 minutes (2 minutes otherwise).
- Once the daemon has taken port 22 over from the SevenTTY (its first try
  to bind was refused) and is reachable (relay link up, if a relay is on),
  it tells every running SevenTTY that it has the server. A SevenTTY of this
  version or later ends its handover wait at once and leaves the server,
  the settings and the startup item to the daemon. It keeps running, also
  with its last window hidden: the daemon has not served a login yet, and
  if it quits or dies, that SevenTTY serves sshd again after 3 minutes
  without a daemon (with autostart on). Once the daemon has proven
  itself, quit it with `quit SSH7` in a login if you do not want it.
- An older SevenTTY does not understand that message. Left alone, it
  would try to take the server back when its handover time is over (and
  fail, as the daemon holds port 22). At the daemon's first launch (no
  marker file yet) and when no other daemon runs, the daemon asks such a
  SevenTTY to quit, but only if it had to wait for the port. That is every older SevenTTY that runs, also one
  opened by hand at the Mac. At later launches it never quits a
  SevenTTY: quit an older one yourself (`quit SSH7` in a login to the
  daemon) within its handover time. A SevenTTY that does not answer
  within 3 seconds is left alone.
- If port 22 was already free at the daemon's first try (the SevenTTY's
  server stopped before the daemon came up), the daemon sends no message
  and asks no SevenTTY to quit. A current SevenTTY then leaves the server
  to the daemon when its handover time is over; quit an older one
  yourself (`quit SSH7`) within its handover time.
- Everything carries over, as the files are the same: host key (no new
  `known_hosts` entry on the client), password, keys, relay, seed and
  activity. The daemon keeps its own run log (`lastrun`).
- Log in again: `sshd status` says `background sshd: this program`.

When its handover time is over, a current SevenTTY looks only at whether a
daemon process runs, not whether it is reachable. If none runs (it quit or
crashed), the SevenTTY takes the server back (not its startup item). If one
runs, the SevenTTY leaves the server to it even if the daemon never bound
port 22 or brought up its relay link; it serves sshd again only once no
daemon has run for 3 minutes. The same holds if the daemon quits or dies
later.

**Startup items.** The daemon makes no startup item yet. The old alias
`SevenTTY sshd` stays in Startup Items and starts SevenTTY at boot, which
serves sshd after 3 minutes while no daemon runs (below). `sshd status` in
the daemon names that alias. A later version of the daemon makes its own
alias, `SevenTTY sshd daemon`, and replaces the old one once it has
served a login (or listened for 10 minutes); `sshd startitem on` in it
replaces it at once. From then on, do not let an old SevenTTY run `sshd
startitem on`: the Mac would start both at boot. `sshd status` in the
daemon warns when the old alias is back.

**Updating the daemon** works like updating SevenTTY, with a new name
each time:

```bash
ssh mac@<address> 'unbin - SevenTTYd-2' < build-ppc/SevenTTYd.bin
ssh mac@<address> 'sshd handover; open SevenTTYd-2'
```

The new copy retries port 22 for 3 minutes while the old one runs, and
asks it to quit once it is reachable. A handover between daemons only
ever quits background copies, never a terminal. If the new copy has not
taken over within the handover time (120 s), the old one asks it to quit
and takes the server back.

**Shared files.** The terminal and the daemon use the same settings, host
key, seed, debug log, activity file and `known_hosts`. At every launch the
daemon writes the marker file `SevenTTY sshd daemon` in the Preferences
folder. While a daemon runs or the marker exists, the terminal does not
trim the log or the activity file, apply a setup block, touch its startup
item or save the seed at logout and quit, and it does not start its
server at launch.

**Changing settings while it runs.** While the daemon runs, only these
`sshd` commands work in the terminal: `status`, `keys`, `hostkey`,
`activity`, `daemon`, `stop`, `quit`, and without arguments `log`, `relay`,
`startitem` and `exec headless`. All others (also `start`, `handover`,
`note` and `log on|off`) are refused, with a hint: the daemon may write the
same files at any time. To change
settings, log in to the daemon from the terminal's own ssh client and type
the command there:

```
ssh mac@127.0.0.1
sshd addkey ssh-ed25519 AAAA... laptop
exit
```

(the user name from `sshd status`; the password or a key, as from any
other computer). This goes through Open Transport's loopback and has not
been tried on Mac OS 9 yet (MACTEST.md M4.4 step 10). Such a login is an
ssh login like any other: `sshd hw` cannot be changed in it, and the one
login slot is taken while it lasts. For `sshd hw`, or if loopback does not
work: quit the daemon (`quit S7sd`), change the setting in the terminal
(allowed while the daemon is installed but not running, also to fix a
daemon that cannot start), and open the daemon again. A protocol of Apple
events between terminal and daemon (DAEMON.md step 6) is left until
loopback proves unusable.

**When the daemon does not run.** A running terminal checks every 2
seconds. If the daemon is installed (marker) but no daemon has run for 3
minutes, the terminal starts its own server (with autostart on), so the Mac
stays reachable; the log line says `has not run for 3 minutes`. This
matters after a restart or power cut: the daemon makes no startup item yet,
so nothing launches it, and the terminal's `SevenTTY sshd` alias brings up
the terminal, which serves after those 3 minutes. Once a daemon runs
again, the terminal stops its server as soon as no client is logged in to
it, so the daemon can bind port 22. `sshd stop` in the terminal turns this
off until `sshd start`. To make the terminal the only server again, use
`sshd daemon forget` (below).

**Differences in the daemon.** Logins and `ssh mac@<address> '<command>'`
both run without a tab (`sshd exec headless` does not matter there). It
has no activity tab of its own: `sshd activity` prints the day. `lastrun`
shows the daemon's own run log, `SevenTTY sshd run log`. `ssh` and
`telnet` are refused, as in every ssh session. `scp` to another computer
logs in with a password only: the daemon does not read SevenTTY's
preferences, so it has no key files and no File > Connect (`k` at the
prompt is refused).

**On the screen.** A SevenTTY that runs beside the daemon shows what the
daemon does, as it did for its own server:

- the daemon's state at the end of every window title (`ssh login from
  ...`, `relay connected`, ...), from the file `SevenTTY sshd status`,
  which the daemon writes when the state changes and empties when it
  quits. It is looked at once a second, and shown only while the daemon
  runs;
- the `sshd activity` tab, which follows the activity file: new lines
  appear within a second or two, and the tab opens on the first one. A
  relay login, logout or command brings it to the front, unless a key was
  typed at the Mac in the last minute. Commands through the relay come
  grouped, so their line appears about 10 s after the last one;
- the `[since ...]` line at the first key after remote work;
- the menu bar icon during a relay login comes from the daemon itself.

Without a SevenTTY open, nothing shows but the icon; the activity file
keeps everything (`sshd activity` in a login).

**Quit** it with `sshd quit` in a login (it quits after logout), or
`quit S7sd` in the terminal or a script. The Finder quits it at Shut Down
and Restart.

**At boot** (when it is started from Startup Items later): the port is
retried for 2 minutes instead of 30 s, and if the server is still not
running, starting it is retried every 10 s for 10 minutes after launch, as
TCP/IP and DHCP may still be coming up. While another daemon or a
SevenTTY runs (a handover), the port is retried for 3 minutes.

**Notes.** A background program cannot open a window; problems at launch
show as an alert with a beep (a Notification Manager note), which waits
until someone clicks it:

- it did not quit normally last time (crash or power loss): log in and type
  `lastrun`; `sshd activity` has the line too;
- it does not start its server: autostart is off, or there is no password
  or key;
- it cannot make a host key, as `sshd seed` has never run;
- it could not start its server within 10 minutes, with the error;
- the Thread Manager or Open Transport is missing (it quits a minute later).

In the last two cases, and when autostart or keys are missing, quit it,
fix the settings in the terminal (allowed while the daemon is not
running), and open it again.

**Back to the terminal.** In one exec, so that the steps follow each other:

```bash
ssh mac@<address> 'sshd daemon forget; open SevenTTY-good; sshd quit'
```

`sshd daemon forget` deletes the marker (the daemon writes it again at its
next launch). The daemon quits when you log out; the terminal binds port 22
then (an older one within its 30 s of retries; a current one starts its
server once the daemon is gone and the marker deleted, if autostart is on).
At the Mac: `quit S7sd` in the terminal, then `sshd daemon forget` and
`sshd start`. Moving to the daemon again after `forget` counts as its
first launch: an older SevenTTY that runs then is asked to quit (see
"Moving to it").

**If sshd does not come back** after an update of the daemon or the move
to it:

1. Wait 2–3 minutes. If the new copy did not take over within the
   handover time, an old daemon takes the server back. An old SevenTTY
   takes it back only if no daemon runs any more; while one runs, even
   one that is not reachable, it leaves the server to it (step 2 and 4).
2. If a SevenTTY is open at the Mac (also one whose last window is
   hidden: a SevenTTY that handed the server to the daemon keeps
   running), it serves sshd itself once no daemon has run for 3 minutes
   (with autostart on). Log in to it and open the
   old daemon again (`open SevenTTYd`), or go back to the terminal as
   above.
3. If only the relay answers: the same through the relay.
4. If nothing answers, someone at the Mac types `quit S7sd` in a
   SevenTTY (if the daemon still runs but does not answer) and opens
   `SevenTTY-good`. An older SevenTTY starts its server at once (with
   autostart on); a current one after 3 minutes, or at once with `sshd
   start`. The steps under "Updating and recovery" above apply from
   there.

**Memory.** The partition is 3 MB, at least 2.5 MB (Get Info). That is a
first guess, to be checked with `free` during a password login and an scp
transfer with virtual memory off.

## Relay

A Mac behind a router cannot be reached from outside. With `sshd relay`,
SevenTTY dials out to a small relay on a server you run and keeps that link
open; when you connect to the relay, you are joined to the Mac.

```
you --ssh--> server (ProxyJump) --127.0.0.1:2201--> relay.py <--port 2300-- the Mac
```

- **End to end encryption.** ssh runs between your computer and the Mac; the
  relay sees only ciphertext and holds no keys.
- **Shared secret.** The Mac proves to the relay that it knows the secret
  (HMAC-SHA256 of a random challenge); the secret never crosses the wire.
- **Keys only.** Password login and hardware writes are always refused through
  the relay.
- **One Mac per relay.** A new link with the same secret replaces the old one.

On the server (Python 3, no dependencies), open only the agent port (2300) to
the internet:

```bash
python3 -I tools/relay.py --new-secret relay.secret
python3 -I tools/relay.py --secret-file relay.secret      # e.g. as a systemd service
```

The client port listens on `127.0.0.1:2201`, so you reach it through the
server's own sshd. In `~/.ssh/config`:

```
Host mac-relay
    HostName 127.0.0.1
    Port 2201
    User mac
    ProxyJump you@relay.example.org
    HostKeyAlias mac
```

On the Mac, over the LAN or typed at the Mac:

```
sshd relay <server IPv4> 2300 <secret>
sshd status                       # relay: connected, waiting for a client
```

`HostKeyAlias` makes ssh check the Mac's own host key, so log in once over the
LAN as `ssh -o HostKeyAlias=mac mac@<address>` to record it. Then
`ssh mac-relay` works from anywhere. The setting is saved and the link comes
back after a restart; on failure SevenTTY retries after 5 s, doubling up to
1 minute. `sshd relay off` pauses it (through the relay it needs `-f`, since
you will not get back in until someone runs `sshd relay on`), and
`sshd relay forget` deletes the address and secret. IPv4 only, no DNS.

## Security

- Algorithms: curve25519-sha256 with strict kex (required, Terrapin
  protection), ssh-ed25519, chacha20-poly1305@openssh.com. Needs OpenSSH 9.6
  or newer; only ed25519 keys. Crypto from Monocypher, plus our own SHA-256.
- One login at a time. A second client waits up to 5 s and then gets
  `busy: another ssh login is open on this Mac`.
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
- Entropy comes from timing and a seed file. `sshd start` makes no host key
  until `sshd seed` has run with at least 16 characters (recorded as
  `seeded 1` in the settings); an existing host key keeps working without
  it. Run `sshd seed` again after restoring a virtual machine from a copy.
  A setup block can carry a `seed` line for the first launch.
- The password is not stored, only a salted Argon2id hash of it (256 KiB,
  one pass: low settings, so that a check stays fast on a G3 or G4 and fits
  in the application's memory). Settings files from older versions, which
  kept the password in clear text, are converted at the first launch. The
  old text may remain in free disk blocks, so set a new password after the
  update if that matters. An older SevenTTY does not understand the hash: it
  turns password login off, and drops the hash if it saves the settings.
  Passwords longer than 63 characters are cut to 63, as before.
- Not supported: port forwarding, SFTP, an scp server, more than one channel
  per connection, IPv6.

Never hand out a build that carries a setup block (see `CLAUDE.md`): whoever
launches it turns on sshd with your key.
