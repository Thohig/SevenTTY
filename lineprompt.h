/*
 * lineprompt - a small line editor for prompts that read one line from an
 * ssh client (passwords, yes/no). No Toolbox calls: host-tested in
 * tools/test_lineprompt.c. Not the shell's own line editor.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef LINEPROMPT_H
#define LINEPROMPT_H

#define LP_MORE   0   /* keep reading */
#define LP_DONE   1   /* Return or Enter: the line is in buf */
#define LP_CANCEL 2   /* Ctrl-C, Esc, or Ctrl-D on an empty line: buf zeroed */

struct lp_state
{
	char* buf;     /* the line, always NUL-terminated */
	int max;       /* size of buf, including the NUL */
	int len;
	int secret;    /* 1 = echo nothing */
	char echo[24]; /* room for the echo of one key */
};

/* buf must hold max bytes (max >= 1); it is cleared */
void lp_init(struct lp_state* lp, char* buf, int max, int secret);

/* k = (vkeycode << 8) | charcode, as from sshd_mac_getkey() or the
   message of a keyDown event. Returns LP_MORE, LP_DONE or LP_CANCEL;
   *echo gets the text to print for this key (may be "") */
int lp_key(struct lp_state* lp, int k, const char** echo);

#endif
