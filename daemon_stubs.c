/*
 * SevenTTYd, the background-only sshd: what app.c and console.c give the
 * terminal, without windows, menus or dialogs (DAEMON.md step 4).
 *
 * Only the daemon target compiles this file (with SSHD_DAEMON).  Every
 * session it runs is an ssh login or exec without a window (sshd_mac.c
 * opens them with new_headless_session), so most of these are never
 * reached; they exist because shared code links against them.  Each
 * stub names its callers.  tools/check_daemon_link.sh lists the ones the
 * daemon really links after each build.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef SSHD_DAEMON
#error daemon_stubs.c belongs to the daemon target only
#endif

#include <string.h>
#include <stdio.h>
#include <stdarg.h>

#include "app.h"
#include "console.h"
#include "sshd_mac.h"
#include "daemon.h"

/* no windows: every loop over windows[] is empty */
struct window_context windows[MAX_WINDOWS];
int num_windows = 0;

/* the terminal's preferences as init_prefs() sets them, minus display,
   palette and fonts.  Never read from or written to the terminal's
   preferences file.  Read by the shell (prompt color, scp and ftp
   defaults) and by net.c and telnet.c, which the daemon does not use
   for connections of its own. */
struct preferences prefs;

void daemon_prefs_defaults(void)
{
	memset(&prefs, 0, sizeof(prefs));
	prefs.major_version = APP_VERSION_MAJOR;
	prefs.minor_version = APP_VERSION_MINOR;
	prefs.port[0] = 2;      /* Pascal string "22" */
	prefs.port[1] = '2';
	prefs.port[2] = '2';
	prefs.pubkey_path = "";
	prefs.privkey_path = "";
	prefs.terminal_string = DEFAULT_TERM_STRING;
	prefs.auth_type = USE_PASSWORD;
	prefs.display_mode = FASTEST;
	prefs.fg_color = COLOR_FROM_THEME;
	prefs.bg_color = COLOR_FROM_THEME;
	prefs.font_size = 9;
	prefs.prompt_color = 4;  /* blue, as in the terminal */
	prefs.bold_is_bright = 1;
}

/* shell_wait_event() (update events), and through window_for_session
   much of the shell: no session has a window */
struct window_context* find_window_context(WindowPtr w)
{
	(void)w;
	return NULL;
}

struct window_context* window_for_session(int session_idx)
{
	(void)session_idx;
	return NULL;
}

/* net.c ssh_write_s (an ssh client session, never made here) */
int active_session_global(void)
{
	return -1;
}

/* shell.c cmd_ssh and cmd_telnet: refused for remote sessions before they
   get here; no tabs can be made */
int new_session(struct window_context* wc, enum SESSION_TYPE type)
{
	(void)wc; (void)type;
	return -1;
}

/* shell_close_tab() for a local session (the daemon has none) */
void close_session(int idx)
{
	session_teardown(idx);
}

void close_window(int wid)
{
	(void)wid;
}

int hide_window_of_session(int session_idx)
{
	(void)session_idx;
	return 0;
}

/* end_session() calls it only for a session with a window */
void window_end_session(int idx)
{
	session_teardown(idx);
}

/* shell_wait_event(), ssh_disconnect(): nothing to draw */
void draw_screen(struct window_context* wc, Rect* r)
{
	(void)wc; (void)r;
}

/* telnet.c after a connection ended */
void draw_tab_bar(struct window_context* wc)
{
	(void)wc;
}

/* session_teardown() for SESSION_SSH, an ssh client tab, which the
   daemon never opens (new_session above) */
void ssh_disconnect(int session_idx)
{
	(void)session_idx;
	sshd_mac_logline("ssh_disconnect: no ssh client sessions in the background sshd");
}

/* Dialogs: remote sessions ask the client instead (shell_read_line), so
   these are never reached; 0 = cancel.  shell.c (ftp, scp), net.c
   (known hosts). */
int password_dialog(int dialog_resource)
{
	(void)dialog_resource;
	return 0;
}

int key_dialog(void)
{
	return 0;
}

int scp_auth_dialog(int* use_password)
{
	(void)use_password;
	return 0;
}

int new_host_dialog(const unsigned char* hash_pstr)
{
	(void)hash_pstr;
	return 0;
}

/* net.c's read_thread (the ssh tab's thread, which only app.c starts)
   saves the terminal's preferences after a connection.  The daemon
   never starts it, and scp's ssh_connect_and_auth does not save; this
   keeps the link free of undefined symbols.  It must never write the
   terminal's preferences file: nothing to save.  Returns 1 like a
   successful save. */
int save_prefs(void)
{
	return 1;
}

/* net.c (an ssh client's disconnect message): to the sshd log, since
   there is no front tab */
void printf_i(const char* str, ...)
{
	char buf[256];
	size_t n;
	va_list args;
	va_start(args, str);
	vsnprintf(buf, sizeof(buf), str, args);
	va_end(args);
	n = strlen(buf);
	while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n')) buf[--n] = 0;
	if (n > 0) sshd_mac_logline(buf);
}
