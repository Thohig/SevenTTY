# SevenTTY

SSH client, local shell, and terminal emulator for classic Mac OS 7/8/9.
Fork of [ssheven](https://github.com/cy384/ssheven) by cy384. Upstream: LXXero/SevenTTY;
this fork: Thohig/SevenTTY.

**This is the `sshd-server` branch** of a public fork. `origin` is this fork;
there is no remote for upstream, which has not changed since the commit this
fork is based on (`dfda5ee`, v1.2.0). It adds an SSH *server* (`sshd`
command), a relay link, a test-bench shell and a background-only build of
the server, `SevenTTYd` (experimental; plan and status in `DAEMON.md`,
checklist for a real Mac in `MACTEST.md`); usage is in `SSHD.md`. This
file holds the code architecture only. The sections below marked upstream
describe the original client.

This repository is public: no machine names, addresses, owners, secrets or
notes about the computers it is tested on, in files or commit messages.

## Build Environment

### Retro68 Cross-Compiler

SevenTTY builds with [Retro68](https://github.com/autc04/Retro68/), a GCC cross-compiler for classic Macintosh. The toolchain lives at:

```
~/Retro68-build/toolchain/
├── m68k-apple-macos/     # 68K toolchain (upstream; not built here)
│   └── cmake/retro68.toolchain.cmake
└── powerpc-apple-macos/  # PPC toolchain
    └── cmake/retroppc.toolchain.cmake
```

Retro68 provides Universal Interfaces headers (Mac Toolbox APIs) and the `add_application()` cmake macro which handles Mac resource forks, MacBinary packaging, and HFS disk image creation.

The toolchain can live anywhere: the paths here are examples, and
`build-ppc.bash` and `build-fat.bash` read it from `RETRO68_PATH`. It must be built with Apple's
Universal Interfaces. A toolchain with only the free Multiversal headers lacks
`Threads.h`, `Folders.h` and others, and mbedtls and `sshd_mac.c` do not
compile.

Clone with `git submodule update --init --recursive`: mbedtls has a submodule
of its own (`framework`), and cmake stops without it.

### Building

This fork builds PPC only: the toolchain used here has no 68K part, so the
68K and fat-binary steps below are upstream's. `build-ppc.bash` is this
fork's build: it requires `RETRO68_PATH`, deletes and rebuilds `build-ppc/`,
runs `tools/check_no_setup_block.sh` and `tools/check_host_paths.sh` (with
`tools/host_paths_allow.txt`; `--strict` without it) and prints the sha256
sum. `build-fat.bash` is upstream's fat build and needs both toolchains.

```bash
RETRO68_PATH=~/Retro68-build ./build-ppc.bash
```

`CMakeLists.txt` maps the source folder to `.` (`-ffile-prefix-map`), so
`__FILE__` strings carry no path of the build host. Three newlib paths from
the toolchain's libc remain until the toolchain is built under a neutral
folder; `tools/host_paths_allow.txt` lists them. The list is for
development builds only: they carry the toolchain's folder, and with it the
builder's user name. A build to publish must pass `build-ppc.bash --strict`,
which needs a toolchain built under a neutral folder: the Retro68 source
tree and its build folder both, since newlib records its source path. For
example `/Users/Shared/Retro68` and `/Users/Shared/Retro68-build`
(`check_host_paths.sh` accepts `/Users/Shared/`, which names no user) or
`/opt`. It is a full toolchain build (`build-toolchain.bash --no-68k
--no-carbon --universal`), not `--skip-thirdparty`, since newlib is built
with gcc.

Always delete and recreate build directories when cmake config changes (target rename, new files, etc.) — stale CMakeCache.txt causes cryptic errors.

```bash
# 68K build (upstream)
mkdir build-m68k && cd build-m68k
cmake .. -DCMAKE_TOOLCHAIN_FILE=~/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake
cmake --build . --parallel    # Linux: --parallel $(nproc); macOS has no nproc

# PPC build by hand
mkdir build-ppc && cd build-ppc
cmake .. -DCMAKE_TOOLCHAIN_FILE=~/Retro68-build/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake
cmake --build . --parallel

# Fat binary (both architectures combined; upstream)
RETRO68_PATH=~/Retro68-build ./build-fat.bash
```

Build outputs: `SevenTTY.bin` (MacBinary), `SevenTTY.dsk` (HFS disk image), `SevenTTY.APPL` (raw application),
and the same for `SevenTTYd`, the background-only sshd (PPC only). Every
SevenTTYd link runs `tools/check_daemon_link.sh` (see "Background sshd"
below); a hit fails the build.

### Install over ssh (this fork)

A running SevenTTY with sshd can take a new copy over ssh:
`ssh mac 'unbin - SevenTTY-test' < build-ppc/SevenTTY.bin`, then
`ssh mac 'sshd handover; open SevenTTY-test'` in one exec, so the new copy's
30 s of bind retries cover the handover (see below). `SevenTTY-good` on each
Mac is never overwritten; SSHD.md, "Updating and recovery", has the order of
steps when sshd does not come back.

A setup block appended to the application's data fork (`sshd_mac.c`,
"setup block") installs a key and settings on first launch.
`tools/setup_block.py add` writes one into a copy of a build (with a fresh
id and seed), `wait-hello` receives the Mac's address and host key, `show`
prints a block; see `SSHD.md`. Never hand out a
build that carries one: whoever launches it turns on sshd with that key.
`tools/check_no_setup_block.sh <files>` fails on such a file; `build-ppc.bash`
and `build-fat.bash` run it on their outputs. Run it, and
`tools/check_host_paths.sh`, by hand on any file before a release.

### Deploy to QEMU Emulator (upstream, not used here)

```bash
hmount ~/git/quadra800/full-os8.1.hda
hdel :SevenTTY 2>/dev/null
hcopy -m build-m68k/SevenTTY.bin :
humount
# Then run: ~/git/quadra800/run.sh
```

The `hcopy -m` flag reads MacBinary format. The embedded app name comes from the cmake target name (`SevenTTY`). Use `hls -l` to verify files on the HFS image.

## Dependencies (git submodules, built automatically)

- **opentransport-mbedtls** — TLS library patched for classic Mac OS (no real RNG, uses mediocre entropy)
- **opentransport-libssh2** — SSH library patched to use Open Transport instead of BSD sockets
- **libvterm** — terminal emulator library (VT100/xterm), patched with cmake build

Do NOT modify files inside these submodule directories.

## Source File Layout

| File | Lines | Purpose |
|------|-------|---------|
| `app.c` | ~3000 | Main event loop, windows and tabs (`new_session`, `close_session`, `close_window`), menus, preferences, dialogs, ssh client connection, key batching |
| `session.c` | ~470 | Session slots without windows: `sessions[]`, `exit_requested`, `init_session`, thread reaping, `session_teardown()` (disconnect, worker wait, free; no window work), `end_session()`, `new_headless_session(history)`, `FSpPathFromLocation`. Linked by the daemon too |
| `app.h` | ~300 | All shared types: `struct session` (incl. `thread_id`), `struct window_context`, `struct console_metrics`, `struct preferences` |
| `console.c` | ~2300 | Terminal drawing (color + fast mode), symbol font, 256-color/RGB, font metrics, scrollback, cursor, mouse selection, tab bar |
| `console.h` | ~48 | Console function prototypes (incl. `output_callback`) |
| `shell.c` | ~15500 | Local shell (and `printf_s`, shared with the daemon): many commands (ls, cd, cat, cp, mv, rm, mkdir, ps, free, df, etc.), wildcards, `;`/`&&`/`\|\|` lists, tab completion, history, FTP client, wget/scp file transfer, test-bench commands (peek/poke, pcicfg, rlist, osa, ...) |
| `sshd_mac.c` | ~4100 | sshd on Mac OS: Open Transport listener, server thread, session tab, `sshd` command, prefs/keys, setup block (`--first`), relay link, handover, activity tab; daemon detection (`sshd_daemon_present`, `files_owned`), the terminal's view of a daemon (status file, activity tail, `ae_has_server`) and, under `SSHD_DAEMON`, the daemon's paths (no tabs, boot retries, status file, `terminals_yield`, old alias) |
| `act_file.c`, `act_file.h` | ~150, ~50 | The activity file's line format, summaries (`act_summarize`) and day filter (`act_day_lines`) on a memory buffer; no Toolbox calls, host test `tools/test_act_file.c`. The file access stays in `sshd_mac.c` |
| `daemon_main.c` | ~220 | SevenTTYd only: `main()` (InitGraf only, Apple event handlers, Gestalt checks), the event loop, `daemon_note()` (Notification Manager) |
| `daemon_stubs.c`, `daemon.h` | ~170 | SevenTTYd only: what the shared sources take from `app.c` and `console.c`, without windows (`windows[]`, `prefs` defaults, NULL/-1/no-op window functions, dialogs returning 0, `save_prefs` doing nothing (the daemon never writes the terminal's preferences), `printf_i` to the sshd log) |
| `daemon.r` | ~70 | SevenTTYd resources: SIZE onlyBackground, vers, signature and bundle for creator `S7sd`; no menus or dialogs |
| `sshd-core/sshd.c` | ~900 | Portable SSH-2 server engine, no OS calls (see below) |
| `sshd-core/pwhash.c` | ~180 | Argon2id password hash for the settings file (`pwhash` line), conversion of old clear-text `password` lines |
| `input.c` | ~280 | Synthetic mouse/keyboard (`mouse`, `click`, `drag`, `key`): a step script run by a Time Manager task, so a press is released even while the front app tracks the mouse. Moves via `CursorDeviceMoveTo` (Menu Manager tracking ignores the low-memory globals alone; needs `CursorDevicesGlue`), buttons via `MBState` + `PPostEvent` with our own where/modifiers |
| `runlog.c` | ~300 | Run log with BEGIN/END lines and crash analysis (`lastrun`) |
| `lineprompt.c`, `lineprompt.h` | ~100 | Line editor for prompts read from an ssh client (passwords, yes/no): Return/Enter, Ctrl-C/Esc, backspace, Ctrl-U, no echo for secrets. No Toolbox calls; host test in `tools/test_lineprompt.c` |
| `macbinary.c`, `binhex.c`, `rsrcfork.c` | ~100-220 | MacBinary, BinHex 4.0 and resource fork parsers (host tests in `tools/test_*.c`) |
| `shell.h` | ~60 | Shell function prototypes |
| `telnet.c` | ~1070 | Telnet and raw TCP (nc): OT connection, telnet IAC negotiation, read threads, inline nc |
| `telnet.h` | ~20 | Telnet/nc function prototypes (incl. `tcp_output_callback`) |
| `net.c` | ~910 | SSH networking: Open Transport TCP, libssh2 session, read thread, known hosts, EAGAIN handling |
| `net.h` | ~27 | Network function prototypes |
| `debug.c` | ~200 | libssh2 and Open Transport error code to string conversion |
| `debug.h` | ~12 | Debug macros: `OT_CHECK()`, `SSH_CHECK()` |
| `unicode.h` | ~4400 | Mac Roman ↔ Unicode translation table (auto-generated by `tools/generate_unicode_table.py`) |
| `symbolfont.r` | ~1660 | Custom bitmap NFNT/FOND resource for box drawing, block elements, geometric shapes (auto-generated by `tools/generate_symbolfont.py`) |
| `constants.r` | ~155 | All `#define` constants: version, resource IDs, menu IDs, dialog IDs, daemon creator and partition |
| `resources.r` | ~670 | Rez resource definitions: dialogs, alerts, menus, SIZE, version, icons |
| `icons.r` | ~490 | Application and file icon pixel data |
| `build-ppc.bash` | ~50 | This fork's build: clean PPC build of both programs, setup block and host path checks, sha256 |
| `build-fat.bash` | ~50 | Upstream's script to build combined 68K+PPC fat binary (needs both toolchains) |
| `tools/generate_symbolfont.py` | ~1180 | Generates `symbolfont.r` bitmap font at 7 sizes |
| `tools/generate_unicode_table.py` | ~370 | Generates `unicode.h` translation table |
| `tools/itermcolors2sttheme.py` | ~36 | Converts iTerm2 color schemes to `.sttheme` format |
| `tools/check_no_setup_block.sh` | ~20 | Exit status 1 if a file carries a setup block |
| `tools/check_no_dialogs.sh`, `tools/daemon_sources.txt` | ~45, ~45 | Exit status 1 if a file in the list calls the Dialog Manager, TEInit, an alert, Standard File or Navigation Services (CI). The list names the files the daemon compiles: add each new one. Dialogs live in `app.c` (`password_dialog`, `key_dialog`, `scp_auth_dialog`, `new_host_dialog`) |
| `tools/check_daemon_link.sh` | ~90 | After each SevenTTYd link (CMake POST_BUILD): exit status 1 if the linked xcoff holds Dialog, Window, Menu, TextEdit or font glue, Standard File or Navigation Services, or leaves a symbol undefined that no import library in the toolchain's `powerpc-apple-macos/lib` provides (the XCOFF link accepts it, MakePEF drops it, a call crashes the Mac; a few Retro68 runtime names are allowed; skipped without that folder); prints the stub surface. CI tests it with a stand-in nm and toolchain folder |
| `tools/check_host_paths.sh` | ~45 | Exit status 1 if a file holds a home folder path of the build host; `--allow tools/host_paths_allow.txt` accepts the toolchain's newlib paths |
| `tools/setup_block.py` | ~330 | Writes a setup block into a copy of a MacBinary build; receives the first-install hello (Python 3, stdlib). Its block format must match `apply_setup()` in `sshd_mac.c`; tests in `tools/test_setup_block.py` |
| `.github/workflows/host-tests.yml` | ~140 | CI: the host tests below (plus `-Wall -Wextra -Werror` on `sshd.c` and `pwhash.c`), the run log, MacBinary round trip, line prompt and activity file tests in `tools/` (the run log also with `SSHD_DAEMON`), the setup block, host path, dialog and link check scripts, `tools/test_setup_block.py` and a compile of `tools/relay.py`, on every push |
| `tools/relay.py` | ~230 | Relay server for `sshd relay` (Python 3, asyncio); its protocol must match `relay_poll()` in `sshd_mac.c` |
| `SSHD.md` | | User documentation for sshd and the relay. Update it with any change to `sshd` commands or the relay |
| `MACTEST.md` | | Checklist of tests on a real Mac, per milestone: steps and expected results only, no results or machine details |
| `DAEMON.md` | | Plan and status of sshd as a separate background-only application (steps 1-5 and 7 in code, 6 and 8 in part; none tested on a Mac) |
| `README.md` | | Project overview, build, differences from upstream |
| `CMakeLists.txt` | ~65 | Both targets from `SEVENTTY_CORE_SOURCES`, `-ffile-prefix-map`, the SevenTTYd POST_BUILD link check |
| `sshd_mac.h` | ~65 | sshd interface for `app.c`, `shell.c`, `session.c` and the daemon |
| `sshd-core/sha256.c` | ~90 | Own SHA-256 for the engine |
| `tools/host_paths_allow.txt` | ~10 | Newlib paths `tools/check_host_paths.sh --allow` accepts in development builds |

Not listed: the other headers (prototypes of the `.c` file of the same
name), `sshd-core/README.md` (how to run the host tests), the host tests
`tools/test_*.c`, and upstream's test helpers (`tools/test_symbols.sh`,
`tools/color_test.sh`, `tools/ansi_test_server.py`,
`tools/ftp_test_server.py`, `tools/restart_ftp.sh`).

## sshd Architecture (this fork)

- **`sshd-core/`**: the SSH engine. No sockets, threads or OS calls: the
  platform feeds bytes in (`sshd_feed`) and gets bytes out through callbacks.
  curve25519-sha256 with strict kex (required), ssh-ed25519, chacha20-poly1305,
  password and ed25519 keys. Crypto: Monocypher + own SHA-256. Engine calls
  do not yield, except the auth callbacks: `cb_auth_password` yields while
  it hashes (`pw_yield`) and during the failure delay. That is safe because
  `S.session_idx` is -1 during auth, and `sshd_mac_getkey()` returns at once
  for any other session, before it flushes output or reopens the window.
- **Server thread** (`sshd_mac.c`): a cooperative Thread Manager thread that
  only moves bytes between Open Transport and the engine and queues requests.
- **Main thread**: all shell work happens in `sshd_mac_idle()`, called from
  the event loop in `app.c`. A shell login opens a local shell tab; its
  output is mirrored to the client. An exec does the same, or, with the
  settings line `exec-headless 1` (`sshd exec headless on`, default off),
  runs in a headless session (`open_exec_session`, `new_headless_session`:
  no window, vterm, scrollback, history or tab; output only to the client).
  At quit `main()` tears down windowless sessions after the windows.
- In any remote session (tab or headless), `exit`, Ctrl-D and a lost
  connection end the session with `end_session()` (session.c): close the
  tab, or give a window's last tab a fresh local tab (`window_end_session`).
  The fresh tab never takes the old slot, so callers up the stack of
  `exit` see it free; with no other slot or no memory the window hides,
  takes no input, and the event loop retries (`fresh_tab_poll`).
  `session_teardown()` calls `shell_session_closed()` and
  `sshd_mac_session_closed()`; the latter sets `S.ended`, which
  `sshd_mac_idle` acts on (it no longer polls `in_use`). The client gets
  the last status after `exit`/Ctrl-D (`sshd_mac_shell_exit`), 0 when the
  tab was closed at the Mac.
- **Background sshd** (`SevenTTYd`, DAEMON.md step 4): a second CMake
  target from `SEVENTTY_CORE_SOURCES` with `-DSSHD_DAEMON`, plus
  `daemon_main.c`, `daemon_stubs.c` and `daemon.r` instead of `app.c`,
  `console.c` and the terminal's resources. Creator `S7sd`, SIZE
  onlyBackground, InitGraf only; quit and other Apple events are handled
  in its loop. Under `SSHD_DAEMON`, `open_remote_session()` opens shell
  logins headless too (with history), `act_flush()` writes only the file,
  the run log is `SevenTTY sshd run log`, the bind of port 22 is retried
  120 s (`S.bind_tries`, 30 in the terminal) and `sshd_mac_boot_retry()`
  restarts a server that did not come up for 10 minutes; problems go to
  the Mac as Notification Manager notes (`daemon_note()`). It makes no
  startup item while `DAEMON_STARTITEM` is 0. The daemon writes the marker
  `Preferences:SevenTTY sshd daemon`; while it exists or a daemon runs
  (`sshd_daemon_present()`), the terminal's `files_owned()` is 0: no
  trims, setup block, startup item, autostart or routine seed saves, and
  changing `sshd` subcommands are refused while the daemon runs.
  `daemon_poll()` (terminal, `daemon_wait`) yields the port to a running
  daemon (stops its server when no client is on), serves itself when the
  marker exists but no daemon has run for 3 minutes (`DAEMON_GRACE`; the
  reboot case while the daemon has no startup item), and takes sshd back
  when the marker is deleted. A handover to the daemon is taken back
  unless a daemon process runs (`handover_poll`). Both
  programs share the other sshd files (creator `SSH7`). The daemon writes
  its title status to `Preferences:SevenTTY sshd status` (empty at launch
  and quit); a terminal under a daemon reads it once a second when length
  or date changed (`ext_status_poll`) and shows it while it has no status
  of its own (`titles_refresh`). It also follows the activity file
  (`act_tail`, `tail_pos`): new whole lines from the daemon go into its
  activity tab and count as remote work; its own lines are written to the
  tab directly and `act_append` moves `tail_pos` past them. The `[since
  ...]` summary starts at launch (`away_reset`). Settings are changed in
  the daemon through `ssh` to 127.0.0.1 (DAEMON.md step 6 reduced). The
  daemon's startup alias is `SevenTTY sshd daemon` with creator `S7sd`;
  with `DAEMON_STARTITEM` 1 it replaces the old `SevenTTY sshd` alias
  (`legacy_alias`, by Finder info, never resolved) after its probation. New code in the
  shared sources must not call windows, menus or dialogs in daemon paths:
  `tools/check_daemon_link.sh` fails the build if such glue is linked, or
  if a symbol stays undefined (the XCOFF link does not complain): a
  function of `app.c` or `console.c` that a shared file calls needs a
  version in `daemon_stubs.c`, as `save_prefs` has.
- One login at a time. `serve_connection()` runs on the listener's thread, so
  its loop calls `busy_poll()`: a second caller waits up to 5 s (`BUSY_WAIT`)
  for the live login to end and is then served by `server_thread`; otherwise
  it is accepted on a spare endpoint and gets an unencrypted SSH DISCONNECT 12
  ("busy: ..."). Without this the caller sat in the OT queue with no banner
  until the client timed out (fixed in 244abec). Rejecting at once broke
  quick reconnects of update scripts, hence the wait. A relay client that
  arrives during a local login waits up to 15 s (`RELAY_GO_WAIT`) and is
  then dropped.
- `sshd relay <ip> <port> <secret>`: the server thread also keeps one
  outgoing link to a relay (`tools/relay.py`), a state machine
  in `relay_poll()` called from the listener loop and from
  `serve_connection()`. Handshake: HMAC-SHA256 of the relay's challenge line;
  then "." keepalives both ways, and "G"/"g" hands the link over as a plain
  ssh connection (`S.via_relay`: no password auth, hw writes refused;
  hw reads are allowed everywhere, `sshd_mac_hw_allowed(idx, write, ...)`).
  IPv4 only (no DNS). One Mac per relay secret.
  `sshd relay off` keeps address and secret (saved as a `relay-off` line,
  which older versions ignore); `on` resumes, `forget` deletes. Through the
  relay `off` needs `-f`. Backoff 5 s doubling to 60 s.
- `sshd handover [s]` (for updates over ssh): after logout the old copy stops
  its server but keeps running (`standby_begin`). The new copy, whose bind
  of port 22 needed retries (`S.took_over`), asks the other copies
  (`other_copies()`, below) to quit once it is reachable (relay link up if one is on). If nobody takes
  over within s (120) the old copy quits the others and restarts its server
  and startup item (`handover_poll`, called first in `sshd_mac_idle`).
  "Others" is `other_copies()` = `copies_of(creator, background, ...)`:
  the daemon only sees background-only daemons, the terminal only
  terminals. The daemon retries a busy port 180 s while another daemon or
  a terminal runs (`BIND_TRIES_HANDOVER`). After a takeover it sends
  `S7sd`/`yild` to each terminal with a 3 s reply wait
  (`terminals_yield`): a current terminal ends its standby at once
  (`ae_has_server`, `yield_to_daemon`; it keeps running, also with its
  last window hidden, as the fallback `daemon_poll` starts after 3
  minutes without a daemon); the wait's idle proc yields to the server
  thread, and both sends use `kAENeverInteract`. One without the handler
  (errAEEventNotHandled) is older and gets a quit, only at the daemon's
  first launch (no marker yet) with no other daemon running
  (`legacy_quit_ok`, cleared at the first bind or takeover). Quit events are never filtered by sender.
  A copy launched while another copy runs (`other_copies(0)` in
  `sshd_mac_init`) does not repoint the startup item at launch
  (`S.alias_pending`): `alias_poll()` does it after the first authenticated
  login, or after 10 minutes of listening.
- On screen: `actk(kind, ...)` / `act_add()` queue timestamped lines (any
  thread) and `act_flush()` appends them to `Preferences:SevenTTY activity`
  (text, `YYYY-MM-DD HH:MM:SS K* text`, trimmed at launch) and writes them,
  colored by kind, into the "sshd activity" tab; a new tab first shows
  today's lines from the file. `sshd note` (scripts) adds bold lines and
  silences its own exec line; `sshd activity [summary] [date]` prints a
  day or counts it (`act_summary` reads the file; `act_summarize()` and
  `act_day_lines()` in `act_file.c` parse it). Exec lines are
  grouped per source until 10 s pass (`act_exec`/`group_flush`). The first
  local key after remote work prints a summary above an empty prompt
  (`sshd_mac_local_key`, called from `shell_input`). The tab is a SESSION_LOCAL
  tab with `log_only` set (no banner or prompt, `shell_input` ignores it).
  Relay logins bring it to the front unless a key was typed at the Mac in
  the last minute (a terminal following the daemon's file: any line of
  the source `relay: `; the bytes of its own last append are skipped,
  `own_from`/`own_to`) (`shell_last_local_key`); ssh tabs return the window to
  the tab that was active before (`restore_prev_tab`). `status_poll()` keeps
  `sshd_mac_title_status()`, which `set_window_title()` in app.c appends to
  every window title, and a Notification Manager icon (an SICN built in
  code) that blinks in the menu bar during and 30 s after a relay login.
- pty: `cb_on_pty` and `cb_on_resize` keep `S.has_pty`, `S.cols` and
  `S.rows` (cleared per connection); `sshd_mac_has_tty()` and
  `sshd_mac_rows()` give them to the shell (prompts need a pty, `help`
  pages by the client's rows). A session's `key_reader` flag keeps
  `sshd_mac_idle()` from delivering the client's keys, so a worker thread
  can read them (`shell_read_line(..., SRL_WORKER, ...)`).
- Rekeying: between our KEXINIT and our NEWKEYS the engine holds channel
  output (`kex_hold`) and sends it in `kex_resume`.
- Output to the client: everything a session prints goes through
  `term_write()` in shell.c (vterm, `sshd_mac_output` when `remote` is
  set, and the exit-status rule). Other files reach it through
  `shell_term_out()`: console `printf_s` (telnet.c, net.c, e.g. nc's
  "Connecting..." and net.c's lines during scp) and nc's received data.
  `shell_term_out` never writes the redirect file; its callers do.
- Debug log: `Preferences:SevenTTY sshd log`, flushed per line.
- Password: the settings file holds `pwhash argon2id <KiB> <passes> <salt>
  <hash>` (`sshd-core/pwhash.c`), never the password. An old clear-text
  `password` line is hashed in `load_config()` and the file is saved again.
  The Argon2 work area is a `NewPtr` per hash, and the hash yields between
  segments (`pw_yield`). `cb_auth_password` hashes on every attempt, also for
  a wrong user.
- Host key: `server_start()` makes none until `sshd seed` has had 16
  characters or more (`cfg.seeded`, saved as `seeded 1`). The seed file is
  no such sign: it is written at every quit. A setup block may carry a
  `seed` line for the first launch.

Host tests (run from `sshd-core/`, see `sshd-core/README.md`; CI runs the
first three on every push (the fuzz run with 20000 iterations), with
`-fno-sanitize-recover=all`, and compiles `sshd.c` and `pwhash.c` with
`-Wall -Wextra -Werror`; the tests in
`tools/`, such as `tools/test_act_file.c`, are run from the top folder as
`.github/workflows/host-tests.yml` shows):

```bash
cc -g -fsanitize=address,undefined -o /tmp/test_hardening test_hardening.c sshd.c sha256.c monocypher.c monocypher-ed25519.c && /tmp/test_hardening
cc -g -O1 -fsanitize=address,undefined -o /tmp/fuzz_sshd fuzz_sshd.c sshd.c sha256.c monocypher.c monocypher-ed25519.c && /tmp/fuzz_sshd 200000
cc -g -fsanitize=address,undefined -o /tmp/test_pwhash test_pwhash.c pwhash.c monocypher.c && /tmp/test_pwhash
cc -O2 -o /tmp/test_sshd test_linux.c sshd.c sha256.c monocypher.c monocypher-ed25519.c   # OpenSSH test server, 127.0.0.1:2222
```

If port 2222 is taken (an emulator's port forward, say), change the port in a
copy of `test_linux.c`. The test server writes `hostkey.seed` in
the current folder. Check rekeying with `ssh -o RekeyLimit=16K ... sink`.

## Architecture (upstream client)

### Multi-Window / Multi-Session

```
windows[MAX_WINDOWS=8]        sessions[MAX_SESSIONS=8]
┌─────────────────────┐       ┌──────────────────────┐
│ window_context      │       │ session              │
│   win (WindowPtr)   │──────▶│   type (SSH/LOCAL)   │
│   session_ids[]     │       │   vterm/vts          │
│   num_sessions      │       │   scrollback[][]     │
│   active_session_idx│       │   shell state        │
│   size_x, size_y    │       │   SSH channel/endpoint│
└─────────────────────┘       │   window_id          │
                              └──────────────────────┘
```

- Each window has its own tab bar and can hold multiple sessions
- Sessions are `SESSION_SSH`, `SESSION_TELNET`, `SESSION_NETCAT` (threaded network I/O) or `SESSION_LOCAL` (shell interpreter)
- Telnet opens in a new tab; nc runs inline in the local shell session (same vterm, thread reads into it). `nc_raw_read()` writes the redirect file itself, then passes the data to `shell_term_out()` (judge 0), so an ssh client sees it too. When the read thread is DONE (peer closed, connect failed), `shell_idle()` calls `nc_finish()` on the main thread, so `ssh mac 'nc ...'` and lists go on without a key
- Convenience macros: `ACTIVE_WIN`, `ACTIVE_S` — use these to access current window/session
- Helper functions: `find_window_context(WindowPtr)`, `window_for_session(idx)`, `active_session_global()`
- Slots live in `session.c` (`sessions[]`, `find_free_session_slot()`). `session_teardown(idx)` ends a session without touching windows: disconnect by type, worker wait (`SESSION_WORKER_WAIT`, 2 s), vterm and buffers, then `in_use = 0`. `in_use` stays 1 until then, because `ssh_disconnect`/`telnet_disconnect` look up the window. `close_session` and `close_window` call it, then `remove_session_from_window`; `close_window` and quit give all workers one shared deadline (`session_teardown_by`)

### Scrollback

Compact ring buffer per session: `struct sb_cell scrollback[100][80]` = 32KB/session.
Each `sb_cell` is 4 bytes (char, fg, bg, attrs) vs ~36 bytes for `VTermScreenCell`.

- `sb_pushline()` / `sb_popline()` — vterm callbacks when lines scroll off screen
- `get_cell_scrolled()` — returns cell from scrollback or live screen based on `scroll_offset`
- Shift+PageUp/Down to scroll, any other key snaps back to live

### Local Shell

Shell commands are dispatched in `shell_execute()` via a long if/else chain (not a function table).
Each command is `static void cmd_foo(int idx, int argc, char* argv[])` where `idx` is the session index.

Output goes through `vt_write(idx, str)` (null-terminated) and `vt_print_long(idx, num)`.
The shell has its own working directory per session (`shell_vRefNum`, `shell_dirID`).

Prompts in remote sessions: `shell_read_line()` reads a line (password,
yes/no) from the ssh client with `lineprompt.c`, and never opens a dialog.
Its prompt and echo go through `shell_term_out(..., 0)`: not into a
redirect file, not counted for the exit status. It needs a pty
(`sshd_mac_has_tty()`): without one, callers refuse rather than read the
exec command's stdin. On the main thread it waits in `shell_wait_event()`
(the nested-loop helper of `shell_confirm()` and `shell_more_prompt()`:
it dispatches every high-level event as the main loop does and leaves on
`exit_requested` or a lost client; local keys are dropped for remote
sessions). That blocks the event loop, so main-thread callers pass
`SRL_WAIT_TICKS` (2 minutes). A worker thread passes `SRL_WORKER`: it
sets the session's `key_reader` before writing the prompt (writing can
yield), so `sshd_mac_idle()` leaves the keys alone, and polls
`sshd_mac_getkey()` with `YieldToAnyThread()` only.

Variables: `expand_vars()` replaces `$?` (status of the last command) and
`$membuf.<name>.phys|log|size` before each command of a line or chain runs.
There are no other variables.

### SSH Threading

SSH uses cooperative threads via the Mac Thread Manager. The read thread polls `libssh2_channel_read()` and writes data into the session's vterm. The main thread handles keyboard input → `libssh2_channel_write()`.

Thread lifecycle is tracked per session via `thread_id` (ThreadID). `session_reap_thread()` safely disposes threads using `GetThreadState()`/`DisposeThread()`. The event loop calls `reap_detached_sessions()` periodically to clean up leaked resources from sessions whose threads finished after the session was closed.

### Key Repeat Batching

Rapid key repeat (autoKey events) for network sessions is batched to prevent escape sequence fragmentation. The vterm output callback is nulled, up to 5 pending autoKey events are drained from the Mac event queue, then the accumulated vterm output is flushed in a single `session_write()`. This prevents remote TUIs from misinterpreting a bare `ESC` (split from `ESC [ B`) as an Escape keypress. The batch cap (4 extra events) prevents TUI list overshoot.

### Symbol Font

Custom bitmap font (`symbolfont.r`) for Unicode characters that don't exist in Mac Roman: box drawing (U+2500-U+257F), block elements (U+2580-U+259F), geometric shapes, and some CP437 characters. Generated by `tools/generate_symbolfont.py` at 7 sizes (9, 10, 12, 14, 18, 24, 36pt) with metrics matched to Monaco. Font family ID 29183 (high random value to avoid classic Mac font ID conflicts). The renderer switches fonts mid-draw-run when a symbol character is encountered (flagged in scrollback attrs bit 4).

## Classic Mac OS API Quick Reference

### Memory Manager (used by `free` command)
- `ApplicationZone()`, `SystemZone()` — heap zone pointers
- `FreeMem()`, `FreeMemSys()` — free bytes in app/system heap
- `MaxBlock()` — largest contiguous free block
- `TempFreeMem()` — temporary memory (outside app heap)

### Process Manager (used by `ps` command)
- `GetNextProcess(&psn)` — iterate running processes
- `GetProcessInformation(&psn, &info)` — get ProcessInfoRec
- `MacGetCurrentProcess(&psn)` — identify self

### File Manager (used by shell file commands)
- `PBHGetVInfo()` — volume info (for `df`)
- `PBGetCatInfoSync()` — file/folder metadata
- `HCreate()`, `HDelete()` — file operations
- `FSSpec` + `vRefNum`/`dirID` — how classic Mac OS identifies files

### Open Transport (networking)
- `OTOpenEndpoint()` — create TCP endpoint
- `OTConnect()` — TCP connect
- `OTSnd()` / `OTRcv()` — send/receive data

## Constants Naming Convention

All constants live in `constants.r` (shared by C code and Rez resources):

- `APP_*` — application-level: version, partition size, icon IDs
- `SSH_BUFFER_SIZE` — network buffer size
- `DEFAULT_TERM_STRING` — terminal type ("xterm-256color")
- `MBAR_MAIN` — menu bar resource ID
- `MENU_*` — menu resource IDs
- `FMENU_*` — File menu item indices
- `DLOG_*` / `DITL_*` / `ALRT_*` — dialog/alert resource IDs
- `CNTL_PREF_*` — preferences dialog control IDs

## Color Theme System

### Architecture
- 16-color ANSI palette stored in `prefs.palette[16]` as `RGBColor` (16-bit per channel)
- Theme bg/fg/cursor stored in `prefs.theme_fg`, `prefs.theme_bg`, `prefs.theme_cursor`
- Original theme colors (before overrides) stored in `prefs.orig_theme_bg`, `prefs.orig_theme_fg`
- Color overrides: `prefs.fg_color`/`prefs.bg_color` = `COLOR_FROM_THEME` (-1) means use theme colors, otherwise a QD color constant
- Built-in palettes: `init_dark_palette()` (black bg, VGA ANSI), `init_light_palette()` (white bg, VGA ANSI)

### Theme File Format (`.sttheme`)
20 lines of text, parsed by `load_theme_file()`:
```
STTY1           <- magic
000000          <- background (6-char hex, 8-bit per channel)
F2F2F2          <- foreground
4D4D4D          <- cursor
2A2A2A          <- ANSI 0 through ANSI 15 (16 lines)
...
```
Converter: `tools/itermcolors2sttheme.py`

### Prefs Persistence (Resource Fork)
- Prefs stored as `'PREF'` resource 128 in `System Folder:Preferences:SevenTTY Preferences`
- Binary `struct disk_prefs` — no text parsing, no field desync bugs
- `save_prefs()`: `FSpCreateResFile` / `FSpOpenResFile` / `AddResource` / `WriteResource`
- `load_prefs()`: `FSpOpenResFile` / `Get1Resource` / size+version check / `ReleaseResource`
- Handles old text-based prefs file: if `FSpOpenResFile` fails, deletes and recreates as resource file
- Version field allows future migration; mismatched version silently uses defaults
- Flow: `init_prefs()` → `load_prefs()` → `apply_color_overrides()` at startup

### Rendering (console.c)
- Sentinel values: `COLOR_DEFAULT_FG=-1`, `COLOR_DEFAULT_BG=-2` (negative ints, no collision with 0-255 palette)
- Packed RGB: `COLOR_PACK_RGB(r,g,b)` sets bit 24, always > 255 so no collision with palette or sentinels
- `extract_fg()`/`extract_bg()`: Convert VTermScreenCell color to abstract ID (sentinel, palette index 0-255, or packed RGB)
- `set_draw_fg()`/`set_draw_bg()`: Map sentinel to `prefs.theme_fg`/`theme_bg`, 0-15 to `prefs.palette[]`, 16-231 to xterm 6x6x6 cube, 232-255 to grayscale ramp, packed RGB to direct color. **Must handle BOTH sentinels** — reverse video swaps fg↔bg
- `xterm256_to_rgb()`: Converts palette index 16-255 to Mac `RGBColor` (16-bit per channel)
- `rgb_to_xterm256()`: Approximates 8-bit RGB to nearest xterm index for scrollback storage (scrollback only has 1 byte per color)
- Uses `RGBForeColor()`/`RGBBackColor()` exclusively (Color QuickDraw). **Never use indexed `BackColor()`/`ForeColor()`** — on a CGrafPort, once RGB colors are set, indexed calls don't reliably override the RGB fields, causing stale color bleed
- `draw_screen_fast()` (monochrome mode) unchanged, ignores theme colors

### Dirty Row Tracking
- Per-session fields: `dirty_start_row`, `dirty_end_row` (inclusive/exclusive range), `force_full_redraw`, `scrollbar_dirty`
- `mark_dirty(session, start, end)` — union with existing dirty range; `mark_full_dirty()` — sets force flag; `clear_dirty()` — resets after draw
- `console_mark_full_dirty(session_idx)` — public, called from app.c on resize/tab switch/update events
- `draw_screen_color()` and `draw_screen_fast()` only loop `dirty_start_row..dirty_end_row` instead of all rows
- Performance: cursor blink redraws 1 row instead of 24 (~24x fewer cells), single char echo = 1 row
- Every full-window `InvalRect` path must also call `mark_full_dirty` or `console_mark_full_dirty`

### Vertical Scrollbar
- `ControlHandle vscroll` per `window_context`, created in `new_window()` with `scrollBarProc`
- Window width += 16px to accommodate scrollbar; terminal `size_x` computed from `(width - 4 - 16) / cell_width`
- `sync_scrollbar(wc)` maps `scroll_offset` ↔ control value, called from scroll functions and event handlers
- `scrollbar_dirty` flag set from `sb_pushline`/`sb_popline` callbacks (no control API from worker threads); main event loop drains flag
- Scrollbar click handling: `FindControl` → `TrackControl` with action proc for arrows/page parts, direct value read for thumb
- `ControlActionUPP` cached as module-level global (created once at init, disposed at shutdown)

### GWorld Offscreen Row Buffer (Flicker-Free Rendering)
- 32-bit GWorld (`g_row_gworld`) holds one row; each dirty row composed offscreen then blitted via `CopyBits`
- `ensure_row_gworld(width, height)` — creates/reuses GWorld; `cleanup_row_gworld()` — disposed at app exit
- **CRITICAL: `SetGWorld(g_row_gworld, saved_gd)` — pass the WINDOW's GDevice, NOT NULL**
  - `SetGWorld(gw, NULL)` uses GWorld's own GDevice which has `gdType=clutType` (indexed)
  - Color2Index then does CLUT lookup instead of direct RGB truncation → shifted/wrong colors
  - Apple TN: "Attaching direct pixMaps to indexed devices often yields rather blue results"
  - `saved_gd` obtained from `GetGWorld(&saved_port, &saved_gd)` before switching to GWorld
- Background fills: `set_draw_bg()` + `EraseRect()` (works correctly with window's directType GDevice)
- Text rendering: `TextMode(srcOr)` — paints foreground pixels only, background from EraseRect
- Per-row pipeline: SetGWorld → EraseRect (bg) → per-run EraseRect+DrawText → SetGWorld back → CopyBits
- CopyBits: `(BitMap*)*row_pm` → `&wc->win->portBits`, srcCopy, NULL region
- Cursor drawn directly on window after CopyBits (InvertRect is already atomic)
- Memory: ~13KB at 8bpp, ~38KB at 24bpp for one row buffer. Negligible
- Graceful degradation: if `NewGWorld` or `LockPixels` fails, falls back to direct window drawing

### VTerm Color Internals
- `VTermColor` is a tagged union: `uint8_t type` at offset 0, `indexed.idx`/`rgb.red` at offset 1 (overlap!)
- Type flags: `VTERM_COLOR_RGB=0x00`, `VTERM_COLOR_INDEXED=0x01`, `VTERM_COLOR_DEFAULT_FG=0x02`, `VTERM_COLOR_DEFAULT_BG=0x04`
- After `vterm_state_reset` → `vterm_state_newpen`: defaults are **RGB** not indexed: `default_fg={type=0x02, rgb=(240,240,240)}`, `default_bg={type=0x04, rgb=(0,0,0)}`
- `vterm_screen_set_default_colors()` updates screen pen AND existing buffer cells (use this, not state-level)
- `vterm_state_set_default_colors()` only updates state internals (insufficient alone)
- In `setup_session_vterm()`: MUST call `vterm_screen_reset()` BEFORE setting default colors, otherwise reset undoes them

### Bugs Fixed
- **sscanf prefs parsing catastrophe**: The original `load_prefs` used one giant `sscanf` with `\n` in the format. In C, `\n` in scanf matches ANY whitespace, so empty fields (hostname, username) caused all subsequent fields to desync — "THEME" ended up as username, hex data in other fields. Fix: per-line `read_line()` parsing.
- **read_line multi-newline skip**: `read_line()` originally skipped ALL consecutive `\n`/`\r`, merging empty lines. Empty privkey+pubkey fields got collapsed. Fix: skip exactly one line ending (`\r`, `\n`, or `\r\n`).
- **Scrollback color type fields**: `get_cell_scrolled()` and `sb_popline()` set `cell->fg.indexed.idx` but not the `type` field — type stayed 0 from memset, so `VTERM_COLOR_IS_INDEXED` returned false and all scrollback colors were lost. Fix: set `VTERM_COLOR_INDEXED` or `VTERM_COLOR_DEFAULT_FG/BG` type flags.
- **extract_fg/bg false defaults**: `extract_fg` treated indexed color 7 as default, `extract_bg` treated indexed color 0 as default. This incorrectly converted explicit `\033[37m`/`\033[40m` ANSI colors to theme fg/bg. Fix: only use `VTERM_COLOR_IS_DEFAULT_FG/BG` flag check.
- **Paul Millr bg = 000000**: Same as default dark palette, making theme load failures invisible. Use Adventure Time (bg=1E1C44) or Atelier Sulphurpool (bg=202746) to verify theme bg rendering.
- **Corrupt prefs file**: If a buggy version saved garbled data, all subsequent loads are broken. Delete `System Folder:Preferences:SevenTTY Preferences` to reset.
- **Reverse video sentinel leak**: `set_draw_bg()` only checked for `COLOR_DEFAULT_BG`, so when reverse video passed `COLOR_DEFAULT_FG` (0xFE), it fell through to `palette[0xFE & 0x0F]` = palette[14] = bright cyan. Fix: both `set_draw_fg` and `set_draw_bg` must handle both `COLOR_DEFAULT_FG` and `COLOR_DEFAULT_BG`.
- **Indexed QuickDraw color bleed**: `draw_tab_bar()` used `BackColor(whiteColor)` which doesn't override the RGB fields on a CGrafPort after `RGBBackColor()` was used. Fix: use `RGBBackColor()`/`RGBForeColor()` everywhere, never indexed calls.
- **Numpad Enter = Ctrl+C**: `kEnterCharCode` = 0x03 = ETX, same value as Ctrl+C. Shell's `if (c == 3)` caught numpad Enter. Fix: only treat 0x03 as Ctrl+C when `controlKey` modifier is set.
- **Right arrow = Ctrl+]**: `kRightArrowCharCode` = 0x1D = GS, same as Ctrl+]. Fix: check virtual keycode 0x1E (physical `]` key), not charcode.
- **Right-Ctrl sends no modifier**: QEMU sends control codes without `controlKey` modifier flag for right-Ctrl. Fix: heuristic — if charcode < 32, no controlKey, and virtual keycode maps to the letter that would produce that code, treat as Ctrl+key.
- **nc inline stuck after cancel**: If `nc_inline_disconnect` can't wait for thread to finish, `recv_buffer` stays non-NULL, trapping shell in nc mode forever. Fix: force-free buffers from main thread (safe under cooperative threading — thread is suspended).
- **Thread must set DONE before returning**: Both `telnet_read_thread` and `nc_read_thread` must set `thread_state = DONE` at end of all exit paths, otherwise disconnect functions can't detect thread completion.
- **Escape sequence fragmentation on key repeat**: Holding arrow keys sent each `ESC [ B` as a separate SSH write. Remote TUIs (e.g. `claude --resume`) split reads mid-sequence, interpreting bare `ESC` as Escape keypress. Fix: batch up to 5 autoKey events into single coalesced write. Cap at 4 extra events to prevent TUI list overshoot.
- **Session teardown crash (Type 1 bus error)**: Key batching code accessed `sessions[sid].vterm` after `handle_keypress` could tear down the session (e.g. Option-D disconnect). Fix: re-check `vterm != NULL` and `thread_state == OPEN` before flushing.
- **Telnet callback restore after batching**: Key batching always restored `output_callback` (SSH), but telnet sessions use `tcp_output_callback`. Fix: check session type when restoring.
- **ssh_write_s EAGAIN = fatal disconnect**: `libssh2_channel_write` returns `LIBSSH2_ERROR_EAGAIN` (-37) in non-blocking mode, but was treated as fatal (r < 1). Fix: yield and retry on EAGAIN.
- **ssh_write_s partial writes**: Single `libssh2_channel_write` call could return fewer bytes than requested. Remaining bytes silently dropped. Fix: loop until all bytes written.
- **Right-Ctrl broken in local shell**: Ctrl+C (cancel line), Ctrl+D (close tab), and nc disconnect all required `controlKey` modifier, but QEMU right-Ctrl sends charcode without modifier. Fix: accept bare charcode 3/4, exclude numpad Enter (vkeycode 0x4C) and End key (vkeycode 0x77) by vkeycode.
- **Thread lifecycle leaks**: Session slots reused while thread still running. `DisposeThread` never called. Fix: track `thread_id` per session, require `thread_id == kNoThreadID` for slot reuse, `session_reap_thread()` for safe disposal.
- **Copy selection memory leak**: `get_selection()` allocated buffer but caller never freed it. Fix: `free(selection)` after `PutScrap`.
- **GWorld offscreen color mapping**: `SetGWorld(gworld, NULL)` sets TheGDevice to the GWorld's own device, which has `gdType=clutType` (indexed). Color2Index uses CLUT lookup instead of direct RGB truncation, producing completely wrong colors (blue→orange, default fg invisible on dark bg). Fix: `SetGWorld(gworld, saved_gd)` — pass the window's screen GDevice (directType) so Color QuickDraw maps RGB correctly. Also, `PaintRect` + `PenPat(&qd.white)` doesn't reliably fill backgrounds in GWorlds with a foreign GDevice; use `set_draw_bg()` + `EraseRect()` instead.

## Gotchas and Lessons Learned

- **Memory is precious**: 2 MB minimum partition, 3 MB preferred (`constants.r`). Scrollback uses compact 4-byte cells, not full VTermScreenCells (would be ~950KB/session)
- **Page keys as control chars**: `kPageDownCharCode` = 0x0C = form feed. Must intercept page up/down/home/end in `shell_input()` before they reach vterm
- **Shift keys are separate bits**: `shiftKey` (0x0200) is left shift only. Must check `(shiftKey | rightShiftKey)` for both
- **`hcopy -m` filename length**: HFS has a 31-char filename limit. If the source path is too long, copy to /tmp first with a shorter name
- **cmake cache after renames**: Always nuke `build-*/` when renaming source files or the cmake target
- **`constants.r` and Rez**: the `.r` files are not rebuilt when `constants.r` changes, so an incremental build keeps the old version in the `vers` resources. Build clean (`build-ppc.bash`) after changing it
- **C89 by convention**: Retro68's GCC accepts C99, and the build sets no `-std`, so nothing enforces it. Upstream files (`app.c` and others) have `//` comments; new code, and all sshd code, stays C89: no `//` comments (never in headers shared with Rez), no mixed declarations and code, no VLAs
- **Rez resource compiler**: `.r` files are processed by Rez, not the C compiler. They share `constants.r` via `#include` but use Rez syntax for resource definitions
- **Thread Manager**: Required for SSH (cooperative multitasking). System 7.5+ has it built in; 7.1-7.4 need the extension
- **Open Transport**: Required for networking. Not available on very old System 7 installs. Local shell works without it
- **kEnterCharCode = 0x03**: Numpad Enter char code is ETX (same as Ctrl+C). Always check `controlKey` modifier to distinguish them
- **Never use indexed `BackColor()`/`ForeColor()`**: On CGrafPort (color windows), use `RGBBackColor()`/`RGBForeColor()` exclusively. Indexed calls don't reliably override RGB state
- **`#include <Resources.h>`**: Required for Resource Manager calls (`FSpCreateResFile`, `FSpOpenResFile`, `Get1Resource`, `AddResource`, etc.)
- **Cooperative threading = no true concurrency**: Only one thread runs at a time. Safe to free shared buffers from main thread as long as the thread checks for NULL when it resumes. But never set `thread_state = DONE` from main thread — only the thread itself should do that (prevents use-after-free of endpoint)
- **OTCancelSynchronousCalls from notifier**: The reliable way to cancel a blocking `OTConnect`. Set a deadline, check it in `tcp_ot_notifier` on `kOTSyncIdleEvent`, call `OTCancelSynchronousCalls` from there
- **OTUseSyncIdleEvents must be false during read loop**: Otherwise `OTRcv` blocks instead of returning `kOTNoDataErr`
- **`#include <Threads.h>`**: Required for `YieldToAnyThread()` — needed in any file that uses threading
- **libssh2 non-blocking mode**: Session is set non-blocking (`libssh2_session_set_blocking(s, 0)`). All libssh2 calls can return `LIBSSH2_ERROR_EAGAIN` (-37) which must be retried, not treated as fatal
- **vterm output callback vs buffer**: When outfunc is set, vterm calls it immediately. When NULL, buffers internally (4096 bytes). Drain with `vterm_output_read()`. Used by key batching to coalesce writes
- **Restoring vterm output callback**: SSH sessions use `output_callback`, telnet sessions use `tcp_output_callback`, local sessions use `local_output_callback`. Must restore the correct one per session type
- **autoKey batching cap**: Draining ALL pending autoKey events causes TUI list overshoot (sends too many arrows at once). Cap at 4 extra events per batch
- **Charcode 3 = numpad Enter AND Ctrl+C**: Use vkeycode 0x4C to distinguish. Charcode 4 = End key AND Ctrl+D: use vkeycode 0x77 to distinguish. This applies to both SSH handler (app.c) and local shell (shell.c)
- **session_reap_thread safety**: Never dispose the currently-running thread. Check `MacGetCurrentThread()` first. Handle `threadNotFoundErr` (thread already gone). Force-stop only as last resort
- **Symbol font rendering**: `symbolfont.r` defines NFNT resources at IDs 29183-29189. Font family FOND at ID 29183, name "SevenTTY Symbols". Uses a high random ID to avoid classic Mac font ID conflicts with system or third-party fonts. Glyph metrics must exactly match Monaco at each size for seamless tiling
- **GWorld + SetGWorld GDevice parameter**: Always `SetGWorld(gw, window_gd)`, NEVER `SetGWorld(gw, NULL)`. NULL uses the GWorld's own GDevice (often clutType/indexed), causing Color2Index to use CLUT lookup instead of direct RGB. The window's GDevice is directType and gives correct color mapping. Get it with `GetGWorld(&saved_port, &saved_gd)` before switching. See Apple TN "Realistic Color for Real-World Applications" (1990)
- **GWorld background fills**: Use `RGBBackColor()` + `EraseRect()`, not `PaintRect` + `PenPat(&qd.white)` hack. The PenPat trick doesn't work reliably in GWorlds with a foreign (window) GDevice. EraseRect works fine once the correct directType GDevice is active
