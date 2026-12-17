/*
 * SevenTTY (based on ssheven by cy384)
 *
 * Copyright (c) 2020 by cy384 <cy384@cy384.com>
 * See LICENSE file for details
 */

#pragma once

void shell_init(int session_idx);
void shell_input(int session_idx, unsigned char c, int modifiers, unsigned char vkeycode);
void shell_prompt(int idx);

/* used by the ssh server (sshd_mac.c) */
void shell_write(int session_idx, const char* s);
void shell_run_command(int session_idx, const char* line);
void shell_next_session_remote(int mode);
void shell_next_session_log(int on);   /* next tab is the sshd activity tab */
unsigned long shell_last_local_key(void);   /* TickCount of the last key typed at the Mac, 0 = none */
unsigned char shell_unicode_to_macroman(unsigned long cp);

/* used by console.c (printf_s) and telnet.c (nc): terminal bytes to the
   vterm and, for ssh-server sessions, to the client; no redirect write.
   judge != 0: the line also counts for the exit-status rule */
void shell_term_out(int session_idx, const char* buf, size_t len, int judge);

/* a line typed by the ssh client of a remote session, for passwords and
   yes/no questions. The prompt and echo go to the client (and the tab),
   never into a redirect file. 1 = a line in buf; 0 = cancelled (Ctrl-C,
   Esc, Ctrl-D on an empty line), client gone, quit, timeout, not a remote
   session, or no pty ("ssh mac cmd" without -t): callers test
   sshd_mac_has_tty() first to say why. buf is wiped unless 1. A lone
   Esc from the client never arrives as a key (the terminal decoder
   waits for the rest of an escape sequence), so over ssh only Ctrl-C
   cancels.
   SRL_WORKER: the caller is a worker thread (no WaitNextEvent).
   timeout_ticks 0 = none. On the main thread a prompt blocks the event
   loop (sshd_mac_idle, other windows), so main-thread callers pass
   SRL_WAIT_TICKS as well. */
#define SRL_SECRET 1   /* no echo */
#define SRL_WORKER 2
#define SRL_WAIT_TICKS (120L * 60)   /* 2 minutes, like LoginGraceTime */
int shell_read_line(int session_idx, const char* prompt, char* buf, int max,
                    int flags, long timeout_ticks);

/* restart/shutdown: called from the main loop and at the end of main() */
void shell_idle(void);              /* lists waiting for a worker, restart */
void shell_power_finish(void);

/* exit status of the last command; lists ("a && b") in progress */
void shell_set_status(int session_idx, int status);
/* session_teardown(): the session is going away (redirect, script, list) */
void shell_session_closed(int session_idx);
int  shell_get_status(int session_idx);
int  shell_chain_pending(int session_idx);

/* at quit: free the membuf DMA buffers */
void shell_hw_shutdown(void);
