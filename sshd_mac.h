/*
 * SevenTTY sshd - SSH server glue for classic Mac OS (Open Transport).
 * See sshd-core/sshd.h for the protocol engine.
 */
#pragma once
#include <stddef.h>

struct EventRecord;

void sshd_mac_init(void);                       /* at launch: load prefs, autostart */
void sshd_mac_shutdown(void);                   /* at quit */
void sshd_mac_idle(void);                       /* call often from the main thread */
const char* sshd_mac_title_status(void);
void sshd_mac_local_key(int session_idx);         /* a key typed at the Mac itself, before it is handled */        /* "" or e.g. "relay connected", for window titles */
int  sshd_mac_active(void);                     /* a client is connected: poll fast */
int  sshd_mac_running(void);                    /* the server is listening */
void sshd_mac_entropy(const void* data, size_t len); /* mix in events, timings */

/* shell output tap: called with UTF-8 bytes written to a session's terminal */
void sshd_mac_output(int session_idx, const char* utf8, size_t len);
/* for shell loops that read keys themselves (y/n prompts, --more--):
   returns a Mac Roman key code for a remote session, or -1 if none */
int  sshd_mac_getkey(int session_idx);
int  sshd_mac_is_remote(int session_idx);
/* session_teardown(): this session is going away (any thread, idempotent) */
void sshd_mac_session_closed(int session_idx);
/* the login's session is about to end by "exit" or Ctrl-D: its client
   gets the last status (otherwise 0) */
void sshd_mac_shell_exit(int session_idx);
/* 1 = the client of this session asked for a pty (an interactive login or
   "ssh -t mac cmd"); a plain "ssh mac cmd" has none */
int  sshd_mac_has_tty(int session_idx);
/* rows of the client's terminal (updated on window changes), 0 = unknown */
int  sshd_mac_rows(int session_idx);
/* 1 = no key can arrive any more (client gone): stop waiting for one */
int  sshd_mac_no_keys(int session_idx);
/* stdin of an exec command ("ssh mac 'rx file' < file"): copies up to max
   bytes, returns the count, 0 = nothing yet, -1 = end of input,
   -2 = this session has no stdin (not an ssh exec), -3 = connection lost */
int  sshd_mac_stdin(int session_idx, unsigned char* buf, size_t max);
/* binary stdout of an exec command, byte for byte (no text conversion):
   0 = sent, -1 = connection gone or stuck, -2 = not an ssh exec */
int  sshd_mac_write_raw(int session_idx, const void* data, size_t len);

/* peek/poke/pcicfg gate (see sshd_mac.c); 0 = refused, reason in why */
int  sshd_mac_hw_allowed(int session_idx, int write, char* why, size_t why_len);
/* a line in the sshd debug log (flushed to disk) */
void sshd_mac_logline(const char* msg);
/* the last error of the server ("" = none), for 'sshd status' and notes */
const char* sshd_mac_last_error(void);
/* 1 = autostart is on and a password or key is set */
int  sshd_mac_wants_server(void);
/* a line in the activity file (and tab): level 0 info, 1 warning, 2 failure */
void sshd_mac_activity(int level, const char* text);
/* the background sshd, from its loop: for 10 minutes after launch, start
   the server again every 10 s while it is not running (boot) */
void sshd_mac_boot_retry(void);

/* the background sshd (SevenTTYd): 2 = a process with its creator runs
   (background only), 1 = it is installed (its marker file exists in the
   Preferences folder), 0 = neither */
int  sshd_daemon_present(void);

/* the "sshd" shell command */
void sshd_mac_command(int session_idx, int argc, char* argv[]);
