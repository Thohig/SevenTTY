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
int  sshd_mac_active(void);                     /* a client is connected: poll fast */
void sshd_mac_entropy(const void* data, size_t len); /* mix in events, timings */

/* shell output tap: called with UTF-8 bytes written to a session's terminal */
void sshd_mac_output(int session_idx, const char* utf8, size_t len);
/* for shell loops that read keys themselves (y/n prompts, --more--):
   returns a Mac Roman key code for a remote session, or -1 if none */
int  sshd_mac_getkey(int session_idx);
int  sshd_mac_is_remote(int session_idx);
/* stdin of an exec command ("ssh mac 'rx file' < file"): copies up to max
   bytes, returns the count, 0 = nothing yet, -1 = end of input,
   -2 = this session has no stdin (not an ssh exec), -3 = connection lost */
int  sshd_mac_stdin(int session_idx, unsigned char* buf, size_t max);
/* exit status of an ssh exec command (default: 0, or 1 when it printed
   "<command>: ..."); the last call or error line wins */
void sshd_mac_set_status(int session_idx, int status);

/* the "sshd" shell command */
void sshd_mac_command(int session_idx, int argc, char* argv[]);
