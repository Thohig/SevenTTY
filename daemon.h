/*
 * SevenTTYd, the background-only sshd (DAEMON.md step 4): functions of
 * daemon_main.c and daemon_stubs.c.  Daemon target only.
 */
#pragma once

/* daemon_stubs.c: the prefs global with the terminal's defaults */
void daemon_prefs_defaults(void);

/* daemon_main.c: a Notification Manager note at the Mac (an alert with
   this text), also written to the run log and the sshd log */
void daemon_note(const char* text);
