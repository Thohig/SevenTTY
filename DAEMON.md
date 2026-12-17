# Plan: sshd as a background-only application

Status: steps 1 to 5 and 7 are done in code and wait for their tests on
a Mac (MACTEST.md, M1 to M5). Headless exec (step 2) is behind a setting
that is off by default (`sshd exec headless on`). Step 4 builds the
daemon, `SevenTTYd`, which makes no startup item yet (`DAEMON_STARTITEM`
0). Of step 6 only the status file is built; the terminal controls the
daemon through `ssh` to 127.0.0.1 instead of Apple events, which is still
untested. Of step 8 the activity view from the file is built; the server
stays in the terminal until the daemon has proven itself (MACTEST.md M5,
then two weeks without an unclean `lastrun`); the removal waits on a
branch, `terminal-without-sshd`, not yet published or merged.

## Goal

The project's purpose is an SSH server for Mac OS 9. Today sshd lives
inside the SevenTTY terminal application: a login opens a local shell tab
and the tab's output is mirrored to the client. The goal is a second
program, built from the same source tree, that runs sshd as a
background-only application:

- SIZE flag `onlyBackground`; no menu bar, no windows
- started from Startup Items, later optionally as an `appe` file in the
  Extensions folder
- the terminal application becomes a plain client

A system extension (INIT) or driver was rejected: the shell, the File
Manager work and Argon2 cannot run at interrupt or deferred-task time,
and debugging would be much harder.

## What the split buys, and what it does not

Buys:

- a smaller partition (no vterm, scrollback, fonts or window code)
- no accidental quit with Cmd-Q or by closing the last window
- the terminal can be updated, quit or crash without taking sshd along

Does not buy: memory protection. Classic Mac OS has none. Test-bench
commands (`peek`, `poke`, `pcicfg`, `click`, ...) run in the daemon, and a
crash there still takes sshd down, often the whole Mac.

## What the code looks like today

Mapped before this plan was written. The shell's output side is already
close to headless; the work is elsewhere.

- **Output.** Every byte the shell prints passes through `term_write()` in
  `shell.c`. It writes to the vterm only if the session has one, and to
  `sshd_mac_output()` when `sessions[idx].remote` is set. A session with
  no vterm already sends its output only to the client.
- **Input.** `shell_input()` takes Mac key codes, both from `app.c`
  (keyDown) and from `sshd_mac.c` (decoded client keys). Line editing,
  history and completion only write VT escapes.
- **Nested key loops.** `shell_confirm()` (`rm -i`), `shell_more_prompt()`
  and `shell_read_line()` wait in `shell_wait_event()`: it handles update
  events with `find_window_context()`/`draw_screen()`, acts on the quit
  Apple event, leaves on `exit_requested` or a lost client, and drops
  keys typed at the Mac for remote sessions (fixed in step 1).
- **Session and window lifecycle.** Slots and `session_teardown()` live
  in `session.c`, without window code. In a remote session `exit`, `quit`
  and Ctrl-D call `end_session()`, which never quits; local ones still
  close tabs or windows or set `exit_requested` (`shell_close_tab()`).
  `shell_paged_write()` reads the window height for local sessions only.
- **Dialogs.** All in `app.c`: `password_dialog()` (ftp, scp),
  `key_dialog()`, `scp_auth_dialog()` and `new_host_dialog()`. Remote
  sessions never reach them: scp, ftp and known hosts ask the client
  through `shell_read_line()` (step 1). In a background-only app without
  DLOG resources they would crash the Mac, so the daemon stubs them.
- **`net.c` and `telnet.c`** call `window_for_session()`,
  `draw_tab_bar()`, `save_prefs()`, `active_session_global()` and
  `new_host_dialog()`, and read `prefs` (`ButtonFrameProc` moved to
  `app.c` with the known-hosts dialog). `nc` inline output and console
  `printf_s` go through `shell_term_out()`, so they reach an ssh client
  (fixed in step 1).
- **`sshd_mac.c`** is mostly UI-free (server thread, OT listener, engine
  glue, config and keys, relay). The UI parts: the session tab per
  login (an exec has none with `sshd exec headless on`), the activity tab, `restore_prev_tab`, the window-title status,
  the Notification Manager icon, `sshd_mac_local_key`, and
  `sshd_mac_idle()` being called from the `app.c` event loop.
- **Shared files.** `sshd_mac_init()` creates the startup alias
  (`startitem_create`), applies a setup block, trims the log and activity
  files, may rewrite the settings file, and saves the seed at quit.

## Steps

Every step needs the PPC build (Retro68 with Apple's Universal
Interfaces) and a test on a Mac before the next one starts.

1. **Fix remote hazards in the current app.** Each is a defect today.
   - [x] Ctrl-D on the last tab quit SevenTTY, and with it sshd. It now
     goes through `shell_close_tab()`, like `exit`.
   - [x] Remote sessions never reach a Dialog Manager call. scp, ftp and
     known hosts get a no-echo prompt over `sshd_mac_getkey()` instead
     (scp has no `-p`/`-i` options): `shell_read_line()` with
     `lineprompt.c`, which needs the client's pty (`ssh -t` for a command
     line) and reads from the scp worker thread for known hosts
     (`key_reader`). The dialogs moved into `app.c`.
   - [x] Nested key loops act on the quit Apple event (set
     `exit_requested` and return "no") and leave when `exit_requested` is
     set. They wait with `WaitNextEvent`, never with only
     `YieldToAnyThread`, which would starve every other process.
     `shell_wait_event()` peeks at the high-level queue with `EventAvail`
     and takes and dispatches any high-level event as the main loop does
     (oapp/odoc/pdoc are ignored), so an odoc at the head cannot hide a
     quit behind it. Remote prompts ignore the Mac's keyboard, and `help`
     pages by the client's height. A main-thread prompt (scp, ftp) blocks
     the event loop while it waits, so it gives up after 2 minutes
     (`SRL_WAIT_TICKS`); `rm -i` and `--more--` have no such limit and
     end only on an answer, quit or a lost client. A lone Esc from the
     client never reaches a prompt (the terminal decoder waits for an
     escape sequence): over ssh only Ctrl-C cancels.
   - [x] `nc` inline output goes through `term_write()` (mind the redirect
     file: `nc_raw_read()` already writes it). Done with
     `shell_term_out()`, which console `printf_s` uses as well; the
     redirect is written in `nc_raw_read()` only. `nc` also ends when the
     peer closes (`shell_idle`), so `ssh mac 'nc ...'` returns.
   - [x] `ssh` and `telnet` are refused in remote sessions (exit status
     1). `ssh` went `new_session(SESSION_SSH)` -> `ssh_connect` ->
     `intro_dialog`, a modal dialog at the Mac; `telnet` opened a tab
     there. The test is `sessions[idx].remote`, so headless sessions and
     the daemon are covered too. Not in the original list.
   - [x] `launch_app` accepts `appe` as well as `APPL`. So do `open`,
     `run`, `which`, `ls` (bold green) and launching by typing a path
     (`is_app_type()` in `shell.c`).
   - [x] A CI check (grep) fails if daemon sources call `GetNewDialog`,
     `ModalDialog`, `InitDialogs`, `TEInit`, `Alert` or `StopAlert`. The
     linker cannot catch these: they resolve against InterfaceLib.
     `tools/check_no_dialogs.sh` on `tools/daemon_sources.txt`; the list
     must grow with every file the daemon links.

2. **Headless sessions for `exec`** in the current app: a session with no
   vterm and no tab. This tests the headless path on real hardware long
   before the daemon exists, and removes the orphan tab `exec` can leave
   when `close_session()` refuses a window's last tab.
   - [x] `new_headless_session()` (`session.c`): a slot with
     `window_id = -1` and no vterm, scrollback, history or tab.
   - [x] `open_exec_session()` in `sshd_mac.c` uses it when the settings
     file has `exec-headless 1` (`sshd exec headless on|off`). Default
     **off**: exec is the install path. Make it the default only after a
     full update round with it on, on every Mac (MACTEST.md M3.4).
   - [x] At quit, sessions without a window are torn down after the
     windows, with the same 2 s worker deadline.

3. **Split session teardown from tab closing** (`session_teardown()` out of
   `close_session()`), so a remote `exit` can end any session, also a
   window's last tab. Audit callers that keep running after a session is
   freed inside `shell_execute()`: chain stepping and the exec path in
   `sshd_mac_idle()`.
   - [x] `session.c` holds `sessions[]`, `exit_requested`, slot search,
     thread reaping, `FSpPathFromLocation` and `session_teardown()`;
     `close_session()` and `close_window()` call it. `close_window()` and
     quit share one 2 s deadline for workers.
   - [x] Teardown hooks: `shell_session_closed()` (redirect file, script,
     list, run log) and `sshd_mac_session_closed()` (sets `S.ended`; sshd
     no longer polls `in_use`, which missed a reused slot).
     `glob_run_each` stops when its session is gone.
   - [x] `end_session()`: a remote `exit`, Ctrl-D, finished exec or lost
     connection ends the session; a window's last tab gets a fresh local
     tab in another slot (callers up the stack see the old slot free).
     `exit` returns the status of the command before it.
   - Not changed: Cmd-D and Ctrl-] in an ssh-client or telnet tab that is
     the last tab of the last window still quit SevenTTY from `app.c`.

4. **Daemon target.** Done in code (`SevenTTYd`, creator `S7sd`);
   untested on a Mac (MACTEST.md M4). User documentation: SSHD.md,
   "Background sshd".
   - [x] A second `add_application` in `CMakeLists.txt`, built with
     `-DSSHD_DAEMON` from the shared `SEVENTTY_CORE_SOURCES` plus
     `daemon_main.c`, `daemon_stubs.c` and `daemon.r`; PPC only.
   - [x] TYPE `APPL` with `onlyBackground`, `canBackground`,
     `isHighLevelEventAware`; its own creator code. `APPL` keeps `open` and
     `sshd handover` working; `appe` can come later.
   - [x] Toolbox init: `InitGraf` only. Gestalt checks for the Thread
     Manager and Open Transport report through a Notification Manager note
     (`daemon_note()`: system heap, `nmResp` -1) and the run log.
   - [x] The quit, open-application, reopen and document Apple event
     handlers are installed before `sshd_mac_init()`.
   - [x] `WaitNextEvent` sleep of 8 ticks when idle, 1 while a client is
     connected or a worker runs. The OT notifier with `WakeUpProcess` is
     left until the idle latency is measured (MACTEST.md M4.8).
   - [x] At boot the bind of port 22 is retried for 120 s
     (`S.bind_tries`; 30 in the terminal), and `sshd_mac_boot_retry()`
     starts the server again every 10 s for 10 minutes after launch.
   - [x] A note and an activity line after a crash (run log state 1 or 2),
     and notes when the server does not or cannot start.
   - [ ] Partition: 3 MB preferred, 2.5 MB minimum for now
     (`DAEMON_*_PARTITION` in `constants.r`); measure with `free` during
     an Argon2 login plus an scp transfer (MACTEST.md M4.9).
   - [x] libvterm stays linked (`term_write()`, `net.c` and `telnet.c`
     still reference it). `daemon_stubs.c` holds what the shared sources
     take from `app.c` and `console.c`, recounted after step 3:
     `windows[]`, `num_windows`, `prefs` (the terminal's defaults; the
     terminal's preferences file is never read or written),
     `window_for_session`, `find_window_context`, `active_session_global`,
     `new_session`, `close_session`, `close_window`,
     `hide_window_of_session`, `window_end_session`, `draw_screen`,
     `draw_tab_bar`, `ssh_disconnect`, the four dialogs (0, cancel),
     `save_prefs` (a no-op: the daemon never writes the terminal's
     preferences file; only net.c's `read_thread`, which the daemon never
     starts, calls it) and `printf_i` (to the sshd log). `printf_s` moved to `shell.c`. In
     `sshd_mac.c`, `SSHD_DAEMON` opens logins without a tab, writes the
     activity to the file only, and names the startup item `SevenTTY sshd
     daemon`; the run log is `SevenTTY sshd run log`. The menu calls in
     `net.c` and `telnet.c` are left out of the daemon build.
   - [x] `tools/check_daemon_link.sh` runs after every daemon link and
     fails on reachable Dialog, Window, Menu, TextEdit and font calls,
     Standard File and Navigation Services. It also fails on a symbol the
     link leaves undefined that no import library in the toolchain's
     `powerpc-apple-macos/lib` provides (the XCOFF link accepts it, MakePEF
     drops it, a call crashes the Mac), apart from a few Retro68 runtime
     names every build has; without that folder this part is skipped. CI
     tests both parts with a stand-in nm and toolchain folder. It also
     prints the stub surface.
   - [ ] A Startup Items alias of its own (`DAEMON_STARTITEM` 1), once
     MACTEST.md M4.6 and M4.7 have passed.

5. **One owner of the sshd files.** Once a daemon is installed (a marker
   file, `SevenTTY sshd daemon`, which older versions never touch, unlike a
   line in the settings file) or running, the terminal skips
   `startitem_create`, `apply_setup`, the log and activity trims, settings
   rewrites and the seed save. Without this, opening an older or current
   SevenTTY once points the startup item back at the terminal and silently
   undoes the split.
   - [x] The minimum, with step 4: `sshd_daemon_present()`, the marker,
     `files_owned()`, and changing `sshd` subcommands refused in the
     terminal while the daemon runs; `sshd daemon [forget]`.
   - [x] A terminal with the marker but no running daemon serves after 3
     minutes (`daemon_poll`), and yields the port once a daemon runs, so a
     restart without a daemon startup item does not leave the Mac without
     sshd; a handover to a daemon that quit is taken back.
   - [x] The daemon's alias has a name of its own, `SevenTTY sshd daemon`,
     and its creator. Older terminals only repoint an alias named
     `SevenTTY sshd`. Once the daemon makes its alias (`DAEMON_STARTITEM`
     1), it replaces that old alias after its probation (one login or 10
     minutes), or at once with `sshd startitem on`; it is recognized by
     its Finder info (alias, creator `SSH7`), never resolved, so no mount
     dialog can come up (`legacy_alias`). Until then the old alias stays:
     after a restart it is what brings sshd back (the terminal's fallback).
     `sshd status` in the daemon names it.
   - [x] The daemon writes its window-title text to `SevenTTY sshd
     status`; the terminal reads it once a second while a daemon runs and
     only when length or date changed (`ext_status_poll`).

6. **Terminal to daemon control.** Reduced for now: the terminal refuses
   changing `sshd` commands while the daemon runs and points to `ssh
   <user>@127.0.0.1`, a login to the daemon through Open Transport's
   loopback with the usual rules (no `sshd hw`, one login slot). Whether
   loopback works on 8.6 to 9.2 is MACTEST.md M4.4 step 10. The Apple event
   protocol below is left until loopback proves unusable. The status file
   is built (step 5).
   The deferred design: `sshd ...` typed in the terminal is sent
   as an Apple event with a protocol version field. The daemon queues it
   and runs it from its top-level loop only, never while a remote command
   is running (nested loops act only on quit). Long commands reply with
   `AESuspendTheCurrentEvent`. The window-title status comes from a status
   file the daemon writes, not from a synchronous Apple event. Whether
   `keyAddressAttr` gives the sender's process on 8.6 to 9.2 must be
   checked on hardware.

7. **Migration and handover.** Done in code (MACTEST.md M5.3, M5.4):
   - [x] `other_copies()` is `copies_of(creator, background, ask_quit)`;
     the daemon counts and quits only background-only daemons.
   - [x] While another daemon or a terminal runs, the daemon retries port
     22 for 180 s (`BIND_TRIES_HANDOVER`), as an old copy given `sshd
     handover` over ssh stops only at logout.
   - [x] After a takeover the daemon sends `S7sd`/`yild` to every
     terminal and waits up to 3 s for each reply (`terminals_yield`). A
     terminal with this code ends its standby at once (`ae_has_server`,
     `yield_to_daemon`) and keeps running, also with its last window
     hidden, as the fallback server after 3 minutes without a daemon
     (quitting it there left a headless Mac without sshd if the new
     daemon died). One without a handler (errAEEventNotHandled) is older
     and gets a quit, but only at the daemon's first launch (the marker
     was missing) when no other daemon ran (`legacy_quit_ok`). No answer:
     left alone.

   The original plan: the daemon's `other_copies` also requires
   `modeOnlyBackground`. A running old SevenTTY with sshd is ended through
   its standby path once the daemon is up; a guarded legacy quit (only
   after `S.took_over`) covers copies older than that. Never filter quit
   Apple events by sender: `quit SevenTTY` typed in an ssh login runs in
   the daemon and must still work. Mind the new copy's 30-try bind window
   when the old copy hands over.

8. **Remove the server from the terminal**, once the daemon has run for a
   while. The activity can be shown in the terminal by reading the
   activity file (a new `act_file.c`, testable on the host).
   - [x] `act_file.c`: the line format, the summaries (`act_summarize`)
     and the day filter (`act_day_lines`) on a memory buffer, without
     Toolbox calls; host test `tools/test_act_file.c` in CI, with the
     expected summaries taken from the code before the move.
   - [x] The terminal follows the activity file while a daemon is
     installed (`act_tail`): new whole lines go into its activity tab,
     a trimmed file reloads it, relay lines (login, logout, commands)
     bring it to the front, and
     the `[since ...]` line counts the daemon's lines. That line now
     starts at the terminal's launch, not at midnight.
   - [ ] The server out of the terminal: only after two weeks on every
     Mac without an unclean `lastrun` in the daemon and at least one
     handover between daemons, with `SevenTTY-good` kept as the fallback.
     The work is done and waits, not yet published or merged, on a branch
     `terminal-without-sshd` (shared `sshd_config.c` and `sshd_files.c`,
     the terminal's `sshd_ctl.c` and `sshd_stub.c`, and its own tests, M6
     in that branch's MACTEST.md) until
     the daemon has met that criterion. It also needs the daemon's own
     startup item (`DAEMON_STARTITEM` 1): without a server in the
     terminal, the old `SevenTTY sshd` alias brings sshd back after a
     restart only while it points at a terminal with a server.

## Rejected

- Splitting `struct session` into a core and views, and extracting line
  editing into pure files: weeks of churn the daemon does not need.
- Key waits that only call `YieldToAnyThread`: they freeze the Mac.
- Ignoring quit events from the daemon's creator: breaks `quit SevenTTY`
  over ssh.

## Open questions (need a Mac)

- Partition size under load.
- Boot timing of Open Transport for a Startup Items daemon.
- Sender address of local Apple events on 8.6 to 9.2.
- Whether `ssh` to 127.0.0.1 (OT loopback) works on 8.6 to 9.2, so the
  terminal can control the daemon without Apple events (step 6).
- Whether `nmResp` -1 removes a note cleanly on 8.6 to 9.2.
- Whether `AESend` with `kAEWaitReply` to an application without a
  handler for the event reports `errAEEventNotHandled` (as the result or
  in the reply) on 8.6 to 9.2: the legacy quit of step 7 depends on it.
  If it does not, an older terminal is not quit and must be quit by hand.

Answered: the XCOFF link does not fail on an undefined symbol, with or
without `-Wl,-gc-sections`: it accepts it, and MakePEF drops it, so a call
to it would crash the Mac. A test link after step 3 left 25 undefined
without the stubs; `save_prefs` was found undefined later.
`tools/check_daemon_link.sh` therefore fails on any undefined symbol that
no import library of the toolchain provides. `-Wl,-gc-sections` drops
Toolbox glue nobody calls, which the script's dialog and window check
relies on.
