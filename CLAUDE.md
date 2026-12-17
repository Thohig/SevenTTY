# SevenTTYd

A background-only SSH server for classic Mac OS 9 (PowerPC): `ssh` into the
Mac and get a shell, run single commands from scripts, move files over
stdin/stdout. One program, `SevenTTYd` (creator `S7sd`, version 2.0.0 in
`constants.r`). Usage is in `SSHD.md`, the checklist for a real Mac in
`MACTEST.md`. This file holds the code architecture.

History: derived from SevenTTY (LXXero/SevenTTY), an SSH client, local
shell and terminal for Mac OS 7/8/9, itself a fork of
[ssheven](https://github.com/cy384/ssheven) by cy384. This fork
(Thohig/SevenTTY) first added an SSH server to the terminal, then a
background-only build of it; now only that server is left. The terminal,
the ssh, scp and telnet clients, md5sum/sha1sum, wget over https, libvterm,
libssh2 and mbedtls are gone. The last version with the terminal is the tag
`v1.2.1-terminal`. The default branch is `main`. There is no remote for upstream.

This repository is public: no machine names, addresses, owners, secrets or
notes about the computers it is tested on, in files or commit messages.

## Build Environment

### Retro68 Cross-Compiler

SevenTTYd builds with [Retro68](https://github.com/autc04/Retro68/), a GCC
cross-compiler for classic Macintosh. Only the PowerPC toolchain is used:

```
~/Retro68-build/toolchain/
└── powerpc-apple-macos/
    └── cmake/retroppc.toolchain.cmake
```

Retro68 provides Universal Interfaces headers (Mac Toolbox APIs) and the
`add_application()` cmake macro which handles Mac resource forks, MacBinary
packaging, and HFS disk image creation.

The toolchain can live anywhere: the paths here are examples, and
`build-ppc.bash` reads it from `RETRO68_PATH`. It must be built with Apple's
Universal Interfaces. A toolchain with only the free Multiversal headers
lacks `Threads.h`, `Folders.h` and others, and `sshd_mac.c` does not
compile.

There are no submodules. The engine's crypto (Monocypher, plus an own
SHA-256) is in `sshd-core/`.

### Building

PowerPC only: `CMakeLists.txt` stops with an error for any other toolchain.
`build-ppc.bash` requires `RETRO68_PATH`, deletes and rebuilds
`build-ppc/`, runs `tools/check_no_setup_block.sh` and
`tools/check_host_paths.sh` (with `tools/host_paths_allow.txt`; `--strict`
without it) on `SevenTTYd.bin` and prints its sha256 sum. It builds with
`-DSEVENTTY_STACK_REPORT=ON` (`-fstack-usage -fcallgraph-info=su`, same
code), fails on any compiler warning (`build-ppc/build.log`), then runs
`tools/stack_report.py` (deepest stack per thread against its stack size,
16 KB margin) and `tools/mem_report.sh` (code, data and a busy heap
against `DAEMON_MINIMUM_PARTITION`); either fails the build. A new pointer
call (callback) must be added to `INDIRECT` in `stack_report.py`, or it is
counted as the deepest function and reported.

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

Always delete and recreate the build directory when cmake config changes
(target rename, new files, etc.): a stale CMakeCache.txt causes cryptic
errors.

```bash
# PPC build by hand
mkdir build-ppc && cd build-ppc
cmake .. -DCMAKE_TOOLCHAIN_FILE=~/Retro68-build/toolchain/powerpc-apple-macos/cmake/retroppc.toolchain.cmake
cmake --build . --parallel    # Linux: --parallel $(nproc); macOS has no nproc
```

Build outputs: `SevenTTYd.bin` (MacBinary), `SevenTTYd.dsk` (HFS disk
image), `SevenTTYd.APPL` (raw application). Every link runs
`tools/check_daemon_link.sh` (CMake POST_BUILD; see "Background-only"
below); a hit fails the build.

### Install over ssh

A running SevenTTYd can take a new copy over ssh:
`ssh mac 'unbin - SevenTTYd-test' < build-ppc/SevenTTYd.bin`, then
`ssh mac 'sshd handover; open SevenTTYd-test'` in one exec. The new copy
finds port 22 busy until the old copy's login ends; while another copy (or
an old SevenTTY, creator `SSH7`) runs it retries the bind for 180 s
(`BIND_TRIES_HANDOVER`; 120 s, `BIND_TRIES_DAEMON`, otherwise), which
covers the handover (see below).
`SevenTTYd-good` on each Mac is never overwritten; `SSHD.md` has the order
of steps when sshd does not come back.

First install is only by a setup block: a block appended to the
application's data fork (`sshd_mac.c`, "setup block") installs a key and
settings on first launch. `tools/setup_block.py add` writes one into a copy
of `build-ppc/SevenTTYd.bin` (with a fresh id and seed), `wait-hello`
receives the Mac's address and host key, `show` prints a block; see
`SSHD.md`. Never hand out a build that carries one: whoever launches it
turns on sshd with that key. `tools/check_no_setup_block.sh <files>` fails
on such a file; `build-ppc.bash` runs it on its output. Run it, and
`tools/check_host_paths.sh`, by hand on any file before a release.

## Source File Layout

| File | Lines | Purpose |
|------|-------|---------|
| `daemon_main.c` | ~220 | `main()` (InitGraf only, Apple event handlers, Gestalt checks for the Thread Manager and Open Transport), the event loop, `daemon_note()` (Notification Manager), quit and teardown |
| `daemon.h` | ~10 | `daemon_note()` only |
| `daemon.r` | ~70 | Resources: SIZE onlyBackground, vers, signature and bundle for creator `S7sd`; no menus or dialogs. Includes `icons.r` |
| `icons.r` | ~160 | The application icon family (`APP_ICON`) |
| `constants.r` | ~40 | Shared by C and Rez: version, `DAEMON_CREATOR`, `DAEMON_*_PARTITION`, `NC_BUFFER_SIZE`, thread stack sizes, `APP_ICON` |
| `app.h` | ~110 | `struct session`, `sessions[]`, `exit_requested`, the enums, and the session slot functions of `session.c` |
| `session.c` | ~280 | Session slots: `sessions[]`, `exit_requested`, `init_session`, `find_free_session_slot`, thread reaping, `session_teardown()` (worker wait, free), `new_headless_session(history)`, `end_session()` |
| `shell.c` | ~13450 | The shell of every login: many commands (ls, cd, cat, cp, mv, rm, mkdir, ps, free, df, etc.), wildcards, `;`/`&&`/`\|\|` lists, tab completion, history, ftp client, wget (http and ftp), nc, hashes (sha256sum, sha512sum, crc32), test-bench commands (peek/poke, pcicfg, membuf, rlist, osa, ...), `printf_s`, `shell_read_line` |
| `shell.h` | ~65 | Shell interface for `sshd_mac.c`, `nc.c`, `session.c` and `daemon_main.c` |
| `sshd_mac.c` | ~3100 | sshd on Mac OS: Open Transport listener, server thread, headless login sessions, `sshd` command, settings and keys, setup block, relay link, handover, migration from an old SevenTTY, startup item, activity file, relay icon, boot retries |
| `sshd_mac.h` | ~50 | sshd interface for the shell, `session.c` and `daemon_main.c` |
| `sshd-core/sshd.c` | ~920 | Portable SSH-2 server engine, no OS calls (see below) |
| `sshd-core/pwhash.c` | ~170 | Argon2id password hash for the settings file (`pwhash` line), conversion of old clear-text `password` lines |
| `sshd-core/sha256.c` | ~90 | Own SHA-256 for the engine (also `sha256sum`) |
| `cfg_file.c`, `cfg_file.h` | ~220, ~70 | The settings file `Preferences:SevenTTY sshd`: `struct sshd_cfg`, one line (`cfg_parse_line`), the whole text (`cfg_format`), public key lines, IPv4 addresses, user names; no Toolbox calls, host test `tools/test_cfg_file.c`. Reading, writing and the password hash of an old clear-text line stay in `sshd_mac.c` (`load_config`, `save_config`) |
| `keydecode.c`, `keydecode.h` | ~90, ~45 | The client's UTF-8 and VT100 escapes to Mac keys (`keydec_byte`, `KEY_*`); no Toolbox calls, host test `tools/test_keydecode.c` |
| `act_file.c`, `act_file.h` | ~160, ~50 | The activity file's line format, summaries (`act_summarize`) and day filter (`act_day_lines`) on a memory buffer; no Toolbox calls, host test `tools/test_act_file.c`. The file access stays in `sshd_mac.c` |
| `nc.c`, `nc.h` | ~540, ~10 | nc (raw TCP) for the shell: OT connection with a connect deadline, read thread, `lf_to_crlf`, `nc_raw_read` |
| `input.c` | ~280 | Synthetic mouse/keyboard (`mouse`, `click`, `drag`, `key`): a step script run by a Time Manager task, so a press is released even while the front app tracks the mouse. Moves via `CursorDeviceMoveTo` (Menu Manager tracking ignores the low-memory globals alone; needs `CursorDevicesGlue`), buttons via `MBState` + `PPostEvent` with our own where/modifiers |
| `runlog.c` | ~300 | Run log `SevenTTY sshd run log` with BEGIN/END lines and crash analysis (`lastrun`) |
| `shell_parse.c`, `shell_parse.h` | ~240, ~50 | The shell's parsers: arguments and quotes (`sp_parse_args`), wildcards (`sp_glob_match`, linear), `;`/`&&`/`\|\|` lists (`sp_chain_next`), `$?` and `$membuf...` (`sp_expand_vars`, with a lookup callback), numbers and sizes, `sym+off` addresses; no Toolbox calls, host test `tools/test_shell_parse.c` |
| `net_parse.c`, `net_parse.h` | ~330, ~70 | wget and ftp: HTTP status, headers, Content-Length, redirects, the download name (`np_download_name`, `np_hfs_name`: no `:`, no leading `.`, 31 characters), PASV, ftp URLs and replies; no Toolbox calls, host test and fuzzer `tools/test_net_parse.c` |
| `relay_proto.c`, `relay_proto.h` | ~75, ~60 | The Mac's side of the relay handshake and keepalives (`rp_byte`), `hmac_sha256`; `relay_poll()` in `sshd_mac.c` does the OT part. Tested against the real `tools/relay.py` by `tools/test_relay.sh` |
| `setup_parse.c`, `setup_parse.h` | ~80, ~45 | The setup block: finding it (`sb_find`) and its lines (`sb_parse`); `apply_setup()` in `sshd_mac.c` applies them. `tools/test_setup_block.py` checks it reads every line `setup_block.py` writes |
| `selftest.c`, `selftest.h` | ~260, ~20 | `sshd selftest`: known-answer tests (FIPS 180-2, RFC 4231, 7748, 8032, 8439, 9106, the pwhash line, settings round trip, parsers) on the Mac's own build; also `tools/test_selftest.c` and the big-endian CI run |
| `lineprompt.c`, `lineprompt.h` | ~105, ~30 | Line editor for prompts read from an ssh client (passwords, yes/no): Return/Enter, Ctrl-C/Esc, backspace, Ctrl-U, no echo for secrets. No Toolbox calls; host test in `tools/test_lineprompt.c` |
| `macbinary.c`, `binhex.c`, `rsrcfork.c` | ~105-220 | MacBinary, BinHex 4.0 and resource fork parsers (host tests in `tools/test_*.c`) |
| `CMakeLists.txt` | ~40 | The one target `SevenTTYd`, `-ffile-prefix-map`, the POST_BUILD link check |
| `build-ppc.bash` | ~60 | Clean PPC build that fails on warnings, stack and memory reports, setup block and host path checks, sha256 |
| `tools/stack_report.py`, `tools/mem_report.sh` | ~250, ~50 | Stack depth per thread from GCC's call graphs (`INDIRECT` maps pointer calls to their targets) and the memory estimate; run by `build-ppc.bash` |
| `tools/check_no_setup_block.sh` | ~20 | Exit status 1 if a file carries a setup block |
| `tools/check_no_dialogs.sh`, `tools/daemon_sources.txt` | ~40, ~40 | Exit status 1 if a file in the list calls the Dialog Manager, TEInit, an alert, Standard File or Navigation Services (CI). The list names every file the program compiles: add each new one |
| `tools/check_daemon_link.sh` | ~80 | After each link (CMake POST_BUILD): exit status 1 if the linked xcoff holds Dialog, Window, Menu, TextEdit or font glue, Standard File or Navigation Services, or leaves a symbol undefined that no import library in the toolchain's `powerpc-apple-macos/lib` provides (a few Retro68 runtime names are allowed; skipped without that folder). CI tests it with a stand-in nm and toolchain folder |
| `tools/check_host_paths.sh` | ~50 | Exit status 1 if a file holds a home folder path of the build host; `--allow tools/host_paths_allow.txt` accepts the toolchain's newlib paths |
| `tools/host_paths_allow.txt` | ~10 | Newlib paths `tools/check_host_paths.sh --allow` accepts in development builds |
| `tools/setup_block.py` | ~340 | Writes a setup block into a copy of `SevenTTYd.bin`; receives the first-install hello (Python 3, stdlib). Its block format must match `setup_parse.c`; tests in `tools/test_setup_block.py` (with `tools/test_setup_parse.c`, both sides) |
| `tools/relay.py` | ~230 | Relay server for `sshd relay` (Python 3, asyncio); its protocol must match `relay_proto.c` (`tools/test_relay.sh` runs both) |
| `tools/run_unit_tests.sh` | ~80 | Builds and runs every unit test with `$CC` and `$RUN`; CI runs it as big-endian PowerPC Linux binaries under qemu-user |
| `tools/test_openssh.sh` | ~110 | The engine (`sshd-core/test_linux.c`) against the OpenSSH client: logins, refusals, exec, 300 KB out, 4 MB in with rekeying, an aborted transfer |
| `tools/mactest.sh` | ~150 | The checks of `MACTEST.md` that need no one at the Mac, over ssh, PASS/FAIL (`sshd selftest` first) |
| `.github/workflows/host-tests.yml` | ~250 | CI on every push: the host tests below with sanitizers and `-Werror` (the portable files also as C89), the relay and setup block against the Python tools, the OpenSSH test, the big-endian run, clang's static analyzer (any finding fails), the check scripts with stand-ins |
| `.github/workflows/fuzz-nightly.yml` | ~60 | Nightly (and by hand): four shards of a million engine connections and 20 million parser inputs, new seeds per run; GitHub stops scheduled runs after 60 days without a push |
| `SSHD.md` | | User documentation. Update it with any change to `sshd` commands or the relay |
| `MACTEST.md` | | Checklist of tests on a real Mac: steps and expected results only, no results or machine details |
| `README.md` | | Project overview, build, history |

Not listed: the other headers (prototypes of the `.c` file of the same
name), `sshd-core/README.md` (how to run the host tests), Monocypher in
`sshd-core/`, the host tests `tools/test_*.c`, and the ftp test helpers
(`tools/ftp_test_server.py`, `tools/restart_ftp.sh`).

## sshd Architecture

- **`sshd-core/`**: the SSH engine. No sockets, threads or OS calls: the
  platform feeds bytes in (`sshd_feed`) and gets bytes out through callbacks.
  curve25519-sha256 with strict kex (required), ssh-ed25519, chacha20-poly1305,
  password and ed25519 keys. Crypto: Monocypher + own SHA-256. Engine calls
  do not yield, except the auth callbacks: `cb_auth_password` yields while
  it hashes (`pw_yield`) and during the failure delay. That is safe because
  `S.session_idx` is -1 during auth, and `sshd_mac_getkey()` returns at once
  for any other session, before it flushes output.
- **Server thread** (`sshd_mac.c`): a cooperative Thread Manager thread that
  only moves bytes between Open Transport and the engine and queues requests.
- **Main thread**: all shell work happens in `sshd_mac_idle()`, called from
  the event loop in `daemon_main.c`. Every login is a headless session
  (`open_remote_session`, `new_headless_session`): no window; output only
  to the client. A shell login gets history (`remote` 1, banner and
  prompt); an exec gets none (`remote` 2, no banner or prompt). Old
  `exec-headless` lines in the settings file are ignored and dropped at
  the next save.
- `exit`, Ctrl-D, a finished exec and a lost connection end the session
  with `end_session()` (session.c), which is `session_teardown()`.
  `session_teardown()` calls `shell_session_closed()` and
  `sshd_mac_session_closed()` while `in_use` is still 1; the latter sets
  `S.ended`, which `sshd_mac_idle` acts on (it does not poll `in_use`,
  which missed a reused slot). The client gets the last status after
  `exit`/Ctrl-D (`sshd_mac_shell_exit`, from `shell_end_session()` in
  shell.c), 0 for any other end.
- **Background-only**: `SevenTTYd` is built from `daemon_main.c`,
  `daemon.r` and the shared sources. SIZE onlyBackground, InitGraf only;
  the Font, Window, Menu, TextEdit and Dialog Managers are never set up,
  and there are no dialogs or alerts. Apple events (quit, oapp, rapp,
  odoc, pdoc) are handled in its loop and in `shell_wait_event`. The loop
  sleeps 8 ticks in `WaitNextEvent` when idle (`DAEMON_IDLE_SLEEP`), 1
  while a client is connected or a worker runs. Problems go to the Mac
  as Notification Manager notes (`daemon_note()`: system heap, `nmResp`
  -1, at most 4 per run, each also in the run log and the sshd log): no
  Thread Manager or Open Transport (the program quits after a minute),
  a crash last time (run log state 1 or 2), no server configured, no
  seed, a server that did not come up at boot. At launch the bind of port
  22 is retried 120 s (`S.bind_tries`), and `sshd_mac_boot_retry()`
  starts the server again every 10 s for 10 minutes after launch (OT may
  still be loading TCP/IP or waiting for DHCP at boot); a missing seed is
  noted at once. New code must not call windows, menus or dialogs:
  `tools/check_daemon_link.sh` fails the build if such glue is linked, or
  if a symbol stays undefined. The XCOFF link does not fail on an
  undefined symbol (with or without `-Wl,-gc-sections`): it accepts it,
  MakePEF drops it, and a call crashes the Mac. `-Wl,-gc-sections` drops
  Toolbox glue nobody calls, which the glue check relies on.
- **Startup item**: the alias `SevenTTY sshd daemon` in Startup Items
  (`STARTITEM_NAME`, `startitem_create`), made by a setup block line
  `startitem 1` (`setup_block.py add` writes it unless given
  `--no-startitem`; `autostart 1` it always writes) or `sshd startitem
  on`. At launch an existing one is repointed at this copy, unless
  another copy runs (`S.alias_pending`):
  then `alias_poll()` does it after the first authenticated login, or
  after 10 minutes of listening (`ALIAS_PROBATION`), so a broken version
  never takes the boot path.
- **Files**: the settings, keys, seed, log and activity files keep their
  names in `Preferences:`, so installed Macs keep working. New text files
  (settings via `write_file`, the sshd log, the activity file, the run
  log) get creator `ttxt`, so SimpleText opens them on a double-click;
  the host key (`skey`) and the seed (`rand`) keep SevenTTY's creator
  `SSH7`. Existing files keep the creator they have.
- One login at a time. `serve_connection()` runs on the listener's thread, so
  its loop calls `busy_poll()`: a second caller waits up to 5 s (`BUSY_WAIT`)
  for the live login to end and is then served by `server_thread`; otherwise
  it is accepted on a spare endpoint and gets an unencrypted SSH DISCONNECT 12
  ("busy: ..."). Without this the caller sat in the OT queue with no banner
  until the client timed out. Rejecting at once broke quick reconnects of
  update scripts, hence the wait. A relay client that arrives during a
  direct login waits up to 15 s (`RELAY_GO_WAIT`) and is then dropped.
- `sshd relay <ip> <port> <secret>`: the server thread also keeps one
  outgoing link to a relay (`tools/relay.py`): `relay_poll()`, called
  from the listener loop and from `serve_connection()`, does the OT part,
  and `rp_byte()` (`relay_proto.c`) the protocol, byte by byte, returning
  what to send and what happened. Handshake: HMAC-SHA256 of the relay's challenge line;
  then "." keepalives both ways, and "G"/"g" hands the link over as a plain
  ssh connection (`S.via_relay`: no password auth). IPv4 only (no DNS).
  One Mac per relay secret. `sshd relay off` keeps address and secret
  (saved as a `relay-off` line, which older versions ignore); `on`
  resumes, `forget` deletes. Through the relay `off` needs `-f`. Backoff
  5 s doubling to 60 s. A Notification Manager icon (an SICN built in
  code) blinks in the menu bar during and 30 s after a relay login
  (`relay_icon_poll`).
- **Trust rules.** Every session is remote; nothing counts as typed at the
  Mac. Hardware reads (peek, poll, pcicfg reads, vramdump) are always
  allowed. Writes (poke, membuf, pcicfg write) need `sshd hw on`, a
  private client address and the current login, never through the relay
  (`sshd_mac_hw_allowed(idx, write, ...)`; a session that is not the
  current login, `sshd_mac_is_remote()`, gets none). `sshd hw on|off`,
  `sshd handover` and `sshd quit` work only in the current login; `sshd
  hw` is refused through the relay, `sshd quit` through the relay needs
  `-f`. There is no setup block line for `hw`.
- **Lock-out guards.** `sshd password -` is refused while no key is
  installed; `sshd delkey` of the last key is refused while no password
  is set (through the relay it also needs `-f`, since the relay takes no
  password). `sshd autostart off`, `sshd startitem off` and `sshd quit`
  warn that nothing at the Mac can start sshd again except a launch of
  SevenTTYd (`warn_no_way_back`). `sshd user` and `sshd port` change
  nothing without `-f` (they print what would change, status 1); a user
  name must be 1 to 31 letters, digits, `.`, `_` or `-`; the same value
  as now gives `unchanged`.
- `sshd handover [s]` (updates over ssh; only from the current login):
  after logout the old copy stops its server but keeps running
  (`standby_begin`). The new copy, whose bind of port 22 needed retries
  (`S.took_over`), asks the other copies (`other_copies()` =
  `copies_of(DAEMON_CREATOR, 1, ...)`: background-only processes with
  creator `S7sd`) to quit once it is reachable (relay link up if one is
  on). If nobody takes over within s (120) the old copy quits the others
  and restarts its server and startup item (`handover_poll`, called first
  in `sshd_mac_idle`). Quit events go with `kAENoReply |
  kAENeverInteract` and are never filtered by sender: `quit SevenTTYd`
  typed in an ssh login runs in the program itself and must still work.
- **Migration from an old SevenTTY** (the terminal, creator `SSH7`, which
  ran its own sshd): `server_start()` uses the 180 s bind window when an
  `SSH7` process runs too, and sets `S.old_terminal` when one ran there
  and no other SevenTTYd did. The bind sets `S.port_held` when it found
  port 22 in use (`kOTAddressBusyErr`, or OT gave another port), not
  just TCP/IP still starting. Only when both are set, and the bind then
  succeeded after retries (`S.took_over`), the new daemon sends one quit
  to every non-background `SSH7` process once it is reachable
  (`handover_poll`). One that did not hold the port is left alone. The
  old alias `SevenTTY sshd` in Startup Items (`LEGACY_STARTITEM`;
  `legacy_alias`, recognized by its Finder info, alias with creator
  `SSH7`, never resolved, so no mount dialog can come up) is replaced by
  ours after the probation (`alias_poll`, `legacy_alias_remove`), or at
  once with `sshd startitem on`. Until then `sshd status` shows the
  startup item as `on (older copy until a login here)`; if the old alias
  appears again later, it prints a warning.
- **Activity file**: `actk(kind, ...)` / `act_add()` queue timestamped lines
  (any thread) and `act_flush()` appends them to `Preferences:SevenTTY
  activity` (text, `YYYY-MM-DD HH:MM:SS K* text`, trimmed at launch). `sshd
  note` (scripts) adds lines marked `*` and silences its own exec line;
  `sshd activity [summary] [date]` prints a day or counts it
  (`act_summary` reads the file; `act_summarize()` and `act_day_lines()`
  in `act_file.c` parse it; `sshd activity summary` passes `since_tod`
  0, the whole day). Exec lines are grouped per source until 10 s pass
  (`act_exec`/`group_flush`).
- **First install**: `apply_setup()` applies the block once per id (`key`,
  `seed`, `autostart 1`, `password -`, `startitem 1`, `hello`).
  `read_setup()` reads the last 4096 bytes of the data fork, `sb_find()`
  and `sb_parse()` (`setup_parse.c`) find and read the block; lines it
  cannot use are counted and logged (`setup: N line(s) of the block
  could not be used`), never their text. With a
  `hello` line the server thread reports address and host key to
  `setup_block.py wait-hello` (`send_hello`), and the main thread shows
  the same address and host key fingerprint at the Mac in a note
  (`hello_note`, posted by `sshd_mac_idle`), whether or not the hello
  arrived, so the two can be compared.
- pty: `cb_on_pty` and `cb_on_resize` keep `S.has_pty`, `S.cols` and
  `S.rows` (cleared per connection); `sshd_mac_has_tty()` and
  `sshd_mac_rows()` give them to the shell (prompts need a pty, `help`
  pages by the client's rows). A session's `key_reader` flag keeps
  `sshd_mac_idle()` from delivering the client's keys, so a worker thread
  can read them (`shell_read_line(..., SRL_WORKER, ...)`).
- Keys: `keydec_byte()` (`keydecode.c`) turns the client's UTF-8 and
  VT100 escapes into Mac key codes with virtual key codes (`(vkeycode <<
  8) | charcode`, as in `EventRecord.message`), and `deliver_key()`
  passes them to `shell_input()`. End is `VK(0x77, 0x04)`, so the shell
  can tell it from Ctrl-D (see Gotchas). Overlong UTF-8 forms,
  surrogates and code points past U+10FFFF give `?`, so no control key
  arrives in a multi-byte form.
- Settings file: `cfg_parse_line()` (`cfg_file.c`) keeps the old value
  of a line it cannot use (`CFGL_BAD`; `load_config` logs the line's
  first word, never a secret or key): a damaged `port` line leaves port
  22, not a port OT picks. Unknown lines are ignored. `user` lines are
  not checked with `cfg_user_ok()`, so a name an older version saved
  keeps working; `sshd user` checks new names with it.
- Rekeying: between our KEXINIT and our NEWKEYS the engine holds channel
  output (`kex_hold`) and sends it in `kex_resume`.
- Output to the client: everything a session prints goes through
  `term_write()` in shell.c (`sshd_mac_output` when `remote` is set, and
  the exit-status rule). Other files reach it through `shell_term_out()`:
  `printf_s` (nc.c, session.c) and nc's received data. `shell_term_out`
  never writes the redirect file; its callers do.
- Debug log: `Preferences:SevenTTY sshd log`, flushed per line.
- Password: the settings file holds `pwhash argon2id <KiB> <passes> <salt>
  <hash>` (`sshd-core/pwhash.c`), never the password. An old clear-text
  `password` line is hashed in `load_config()` and the file is saved again.
  The Argon2 work area is a `NewPtr` per hash, and the hash yields between
  segments (`pw_yield`). `cb_auth_password` hashes on every attempt, also for
  a wrong user.
- Host key: `server_start()` makes none until `sshd seed` has had 16
  characters or more, or a setup block brought a `seed` line
  (`cfg.seeded`, saved as `seeded 1`). The seed file is no such sign: it
  is written at every quit and after every connection.

Host tests. `sh tools/run_unit_tests.sh` builds and runs all unit tests
(no sanitizers; CI also runs it as big-endian PowerPC under qemu-user).
`.github/workflows/host-tests.yml` shows each with sanitizers
(`-fno-sanitize-recover=all`), and the C89 compile of each portable file
(`-std=c89 -pedantic`; `selftest.c`, which includes Monocypher's headers
with `//` comments, as `-std=gnu89 -Wdeclaration-after-statement`).
Integration tests from the top folder: `tools/test_openssh.sh <test_sshd>`
(the engine against the OpenSSH client), `tools/test_relay.sh
<test_relay>` (relay_proto.c against relay.py), `python3 -I
tools/test_setup_block.py <encoder> <decoder> <test_setup_parse>`
(setup_parse.c against setup_block.py). The engine's own tests, run from
`sshd-core/` (see `sshd-core/README.md`):

```bash
cc -g -fsanitize=address,undefined -o /tmp/test_hardening test_hardening.c sshd.c sha256.c monocypher.c monocypher-ed25519.c && /tmp/test_hardening
cc -g -O1 -fsanitize=address,undefined -o /tmp/fuzz_sshd fuzz_sshd.c sshd.c sha256.c monocypher.c monocypher-ed25519.c && /tmp/fuzz_sshd 200000
cc -g -fsanitize=address,undefined -o /tmp/test_pwhash test_pwhash.c pwhash.c monocypher.c && /tmp/test_pwhash
cc -O2 -o /tmp/test_sshd test_linux.c sshd.c sha256.c monocypher.c monocypher-ed25519.c   # OpenSSH test server, 127.0.0.1:2222
```

If port 2222 is taken (an emulator's port forward, say), set another with
`SSHD_TEST_PORT` (`tools/test_openssh.sh` picks a free one). The test
server writes `hostkey.seed` in the current folder. Check rekeying with
`ssh -o RekeyLimit=16K ... sink`. On a Mac, `sshd selftest` and
`tools/mactest.sh` (MACTEST.md, smoke test) come first.

## Sessions and the shell

### Session slots

`sessions[MAX_SESSIONS=8]` (`app.h`, `session.c`). Every session is
`SESSION_LOCAL` with `remote` 1 (shell login) or 2 (exec); `remote` is 0
only while a slot is free or being set up. `find_free_session_slot()`
finds a slot; `session_teardown(idx)` ends one: it cancels a worker's
blocking OT call (`OTCancelSynchronousCalls` on the session's endpoint),
waits for the worker (`SESSION_WORKER_WAIT`, 2 s), frees history and
buffers, then sets `in_use = 0`. At quit `main()` stops sshd first, then
tears down all sessions with one shared deadline
(`session_teardown_by`).

nc runs inline in a session (`WORKER_NC`, read thread in nc.c).
`nc_raw_read()` writes the redirect file itself, then passes the data to
`shell_term_out()` (judge 0). When the read thread is DONE (peer closed,
connect failed), `shell_idle()` calls `nc_finish()` on the main thread, so
`ssh mac 'nc ...'` and lists go on without a key.

### Shell

`shell_execute()` splits a line into lists; `shell_execute_one()`
hands a command to `shell_dispatch()`, which looks it up in one
alphabetical table, `shell_cmds[]` (name, function, `CF_` flags). The
flags say how `glob_prepare()` treats wildcards (`CF_RAW` none, `CF_EACH`
once per match, `CF_HEADER` with `==> name <==`, `CF_RM` `*` alone only
with `-f`, `CF_DEST` several matches need a folder last) and hide a name
from tab completion (`CF_HIDDEN`); completion lists the table in its
order. Adding a command is one table line, kept in alphabetical order. Each
command is `static void cmd_foo(int idx, int argc, char* argv[])` where
`idx` is the session index; a command that needs other arguments gets a
small wrapper (`cmd_exit`, `cmd_quit`, `cmd_restart`, ...).

Output goes through `vt_write(idx, str)` (Mac Roman, null-terminated),
`vt_write_n` and `vt_print_long(idx, num)`: Mac Roman is converted to UTF-8
(the table `mac_roman_to_unicode` in shell.c), written to the redirect
file if any, and to the client through `term_write()` unless `> file`.
There is no terminal emulator: no vterm, no screen, no scrollback.
The shell has its own working directory per session (`shell_vRefNum`,
`shell_dirID`). The prompt colour is a constant (`PROMPT_COLOR`, ANSI 4).

Prompts: `shell_read_line()` reads a line (password, yes/no) from the ssh
client with `lineprompt.c`, and never opens a dialog. Its prompt and echo
go through `shell_term_out(..., 0)`: not into a redirect file, not counted
for the exit status. It needs a pty (`sshd_mac_has_tty()`): without one,
callers refuse rather than read the exec command's stdin. On the main
thread it waits in `shell_wait_event()` (the nested-loop helper of
`shell_confirm()` and `shell_more_prompt()`: it dispatches every
high-level event as the main loop does, waits with `WaitNextEvent`, and
leaves on `exit_requested` or a lost client; keys come only from
`sshd_mac_getkey`). That blocks the event loop, so main-thread callers
pass `SRL_WAIT_TICKS` (2 minutes). A worker thread passes `SRL_WORKER`: it
sets the session's `key_reader` before writing the prompt (writing can
yield), so `sshd_mac_idle()` leaves the keys alone, and polls
`sshd_mac_getkey()` with `YieldToAnyThread()` only. A lone Esc from the
client never reaches a prompt (the decoder waits for an escape sequence):
over ssh only Ctrl-C cancels.

Variables: `expand_vars()` replaces `$?` (status of the last command) and
`$membuf.<name>.phys|log|size` before each command of a line or chain runs
(`sp_expand_vars()` in `shell_parse.c`, with `expand_var()` looking up
membuf). There are no other variables. The parsing itself (arguments,
wildcards, lists, numbers, addresses) is in `shell_parse.c`; shell.c keeps
thin wrappers.

wget and ftp parse with `net_parse.c`. A downloaded file's name comes from
the server (`Content-Disposition`, `filename*` first) or the URL, and goes
through `np_hfs_name()`: `:` and control characters become `-`, a leading
`.` becomes `_` (a driver name), at most 31 characters, `download` if
empty. A server must never pick a folder: `:` is the path separator. A
redirect, ftp URL or host that does not fit is refused, never cut.

Removed commands (ssh, scp, telnet, md5sum, sha1sum, colors) are unknown
commands now. `wget https://...`, and a redirect to https, is refused
("https is not supported; use http:// or ftp://"). `launch_app`, `open`,
`run`, `which` and `ls` accept `appe` as well as `APPL` (`is_app_type()`).

### Worker threads

Workers (nc, wget, ftp, run, rx, wait) are cooperative Thread Manager
threads. Thread lifecycle is tracked per session via `thread_id`
(ThreadID). `session_reap_thread()` safely disposes threads using
`GetThreadState()`/`DisposeThread()`; a slot is reused only with
`thread_id == kNoThreadID`. The event loop calls `reap_detached_sessions()`
to clean up sessions whose threads finished after the session was closed.

## Classic Mac OS API Quick Reference

### Memory Manager (used by `free` command)
- `ApplicationZone()`, `SystemZone()` — heap zone pointers
- `FreeMem()`, `FreeMemSys()` — free bytes in app/system heap
- `MaxBlock()` — largest contiguous free block
- `TempFreeMem()` — temporary memory (outside app heap)

### Process Manager (used by `ps`, `quit` and the handover)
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

- `APP_VERSION*`, `APP_LONG_VERSION`, `APP_RELEASE_*` — version and `vers` resources
- `DAEMON_CREATOR` — creator code `S7sd`
- `DAEMON_MINIMUM_PARTITION`, `DAEMON_PREFERRED_PARTITION` — SIZE resource
- `NC_BUFFER_SIZE` — nc's receive and send buffers
- `THREAD_STACK_READ`, `THREAD_STACK_WORKER` — thread stack sizes
- `APP_ICON` — icon family ID

## Open items (need a Mac)

Nothing has been tested on a real Mac yet; `MACTEST.md` lists the tests.

- Partition: 3 MB preferred, 2.5 MB minimum (`DAEMON_*_PARTITION`), a
  first guess. Measure with `free` during Argon2 logins and a transfer
  (`sshd selftest` and `tools/mactest.sh` print free memory and the time
  of a password check).
- Idle latency: the loop sleeps 8 ticks when idle, so an idle login waits
  up to that long for its first answer. An OT notifier with
  `WakeUpProcess` is left until this is measured.
- Boot timing of Open Transport for a Startup Items program (the boot
  retries above cover 10 minutes).
- Whether `nmResp` -1 removes a note cleanly on 8.6 to 9.2.
- Later, maybe: an `appe` file in the Extensions folder instead of an
  `APPL` in Startup Items (`APPL` keeps `open` and `sshd handover`
  working).

Rejected: an INIT or driver (the shell, File Manager work and Argon2 cannot
run at interrupt or deferred-task time, and debugging would be much
harder); key waits that only call `YieldToAnyThread` (they freeze the
Mac); ignoring quit events from our own creator (breaks `quit SevenTTYd`
over ssh). There is no memory protection: test-bench commands (`peek`,
`poke`, `pcicfg`, `click`, ...) run in the server, and a crash there takes
sshd down, often the whole Mac.

## Gotchas and Lessons Learned

- **Memory**: the partition is `DAEMON_*_PARTITION` (above). With VM off the
  code fragment loads into the partition too. Thread stacks come from the
  application heap (`THREAD_STACK_*` in `constants.r` for nc and the
  workers, `THREAD_STACK` 96 KB in `sshd_mac.c` for the server thread); the
  Argon2 work area is a `NewPtr` per hash
- **Stacks are small and fixed**: workers 64 KB, nc's read thread 48 KB,
  the server thread 96 KB, and interrupt code runs on whichever stack is
  current. Never put a large buffer (kilobytes) in a local variable: use
  `NewPtr` (as `xfer_buf_new()` for wget and ftp). `build-ppc.bash` fails
  when a thread's deepest call chain leaves less than 16 KB
  (`tools/stack_report.py`); a new callback needs its `INDIRECT` line
- **Portable code in its own file**: logic without Toolbox calls
  (parsers, protocols, formats) goes into a file with a host test, as
  `shell_parse.c`, `net_parse.c` or `relay_proto.c`; add it to
  `CMakeLists.txt`, `tools/daemon_sources.txt`, `tools/run_unit_tests.sh`,
  the CI workflow and the analyzer list there
- **cmake cache after renames**: Always nuke `build-ppc/` when renaming
  source files or the cmake target
- **`constants.r` and Rez**: `daemon.r` is not rebuilt when `constants.r`
  changes, so an incremental build keeps the old version in the `vers`
  resources. Build clean (`build-ppc.bash`) after changing it
- **C89 by convention**: Retro68's GCC accepts C99, and the build sets no
  `-std`; only CI's `-std=c89 -pedantic` compile of the portable files
  enforces it. New and edited code stays C89: no `//`
  comments (never in headers shared with Rez), no mixed declarations and
  code, no VLAs. Much older code in shell.c still mixes declarations and
  code
- **Rez resource compiler**: `.r` files are processed by Rez, not the C
  compiler. They share `constants.r` via `#include` but use Rez syntax for
  resource definitions
- **Thread Manager**: Required (server thread, workers). System 7.5+ has it
  built in; 7.1-7.4 need the extension. Without it SevenTTYd notes it and
  quits
- **Open Transport**: Required. Without it SevenTTYd notes it and quits
- **`#include <Resources.h>`**: Required for Resource Manager calls (setup
  block, startup alias)
- **`#include <Threads.h>`**: Required for `YieldToAnyThread()` — needed in
  any file that uses threading
- **Cooperative threading = no true concurrency**: Only one thread runs at a
  time. Safe to free shared buffers from the main thread as long as the
  thread checks for NULL when it resumes. But never set `thread_state =
  DONE` from the main thread — only the thread itself should do that
  (prevents use-after-free of the endpoint). `nc_read_thread` sets DONE on
  every exit path, otherwise `nc_inline_disconnect` cannot see it finish;
  if it cannot wait for the thread, it leaves the buffers to the thread
  rather than trap the shell in nc mode
- **OTCancelSynchronousCalls from notifier**: The reliable way to cancel a
  blocking `OTConnect`. Set a deadline, check it in `tcp_ot_notifier` on
  `kOTSyncIdleEvent`, call `OTCancelSynchronousCalls` from there
- **OTUseSyncIdleEvents must be false during read loop**: Otherwise `OTRcv`
  blocks instead of returning `kOTNoDataErr`
- **session_reap_thread safety**: Never dispose the currently-running
  thread. Check `MacGetCurrentThread()` first. Handle `threadNotFoundErr`
  (thread already gone). Force-stop only as last resort
- **Charcode 3 = numpad Enter AND Ctrl+C; charcode 4 = End AND Ctrl+D**:
  `shell_input()` tells them apart by the virtual key code: 0x4C is numpad
  Enter, 0x77 is End. `keydec_byte()` in keydecode.c sends End with
  vkeycode 0x77, so keep the two in step. Bare charcodes 3 and 4 with any
  other vkeycode count as Ctrl-C and Ctrl-D: `deliver_key()` passes no
  modifiers, so this is how they work over ssh at all. Ctrl-L (0x0C)
  reaches the shell (it clears the screen)
- **Never wait with `YieldToAnyThread()` alone on the main thread**: it
  starves every other process; nested key loops use `WaitNextEvent`
  (`shell_wait_event`)
