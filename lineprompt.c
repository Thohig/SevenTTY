/*
 * lineprompt - a small line editor for prompts that read one line from an
 * ssh client (passwords, yes/no). See lineprompt.h.
 *
 * Key codes follow the Mac event layout, (vkeycode << 8) | charcode, and
 * the same rules as shell_input: charcode 3 is numpad Enter when the
 * vkeycode is 0x4C and Ctrl-C otherwise; charcode 4 is the End key when
 * the vkeycode is 0x77 and Ctrl-D otherwise.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <string.h>
#include "lineprompt.h"

#define VK_ENTER  0x4C
#define VK_END    0x77

void lp_init(struct lp_state* lp, char* buf, int max, int secret)
{
	lp->buf = buf;
	lp->max = max;
	lp->len = 0;
	lp->secret = secret;
	lp->echo[0] = 0;
	if (buf && max > 0) memset(buf, 0, (size_t)max);
}

static int lp_cancel(struct lp_state* lp)
{
	if (lp->buf && lp->max > 0) memset(lp->buf, 0, (size_t)lp->max);
	lp->len = 0;
	return LP_CANCEL;
}

int lp_key(struct lp_state* lp, int k, const char** echo)
{
	int c = k & 0xFF;
	int vk = (k >> 8) & 0xFF;

	*echo = "";
	if (lp->buf == NULL || lp->max < 1) return LP_CANCEL;

	/* Return, or numpad Enter (charcode 3 with its own vkeycode) */
	if (c == 13 || (c == 3 && vk == VK_ENTER))
	{
		lp->buf[lp->len] = 0;
		return LP_DONE;
	}
	/* Ctrl-C and Esc cancel; Ctrl-D (not the End key) on an empty line */
	if (c == 3 || c == 27) return lp_cancel(lp);
	if (c == 4)
	{
		if (vk != VK_END && lp->len == 0) return lp_cancel(lp);
		return LP_MORE;
	}
	/* Backspace: one character */
	if (c == 8)
	{
		if (lp->len > 0)
		{
			lp->len--;
			lp->buf[lp->len] = 0;
			if (!lp->secret) *echo = "\b \b";
		}
		return LP_MORE;
	}
	/* Ctrl-U: the whole line */
	if (c == 0x15)
	{
		if (lp->len > 0 && !lp->secret)
		{
			/* cursor back over the line, then erase to the end */
			char digits[12];
			int n = lp->len, nd = 0, o = 0;
			while (n > 0 && nd < (int)sizeof(digits)) { digits[nd++] = (char)('0' + n % 10); n /= 10; }
			lp->echo[o++] = 033;
			lp->echo[o++] = '[';
			while (nd > 0) lp->echo[o++] = digits[--nd];
			lp->echo[o++] = 'D';
			lp->echo[o++] = 033;
			lp->echo[o++] = '[';
			lp->echo[o++] = 'K';
			lp->echo[o] = 0;
			*echo = lp->echo;
		}
		memset(lp->buf, 0, (size_t)lp->max);
		lp->len = 0;
		return LP_MORE;
	}
	/* other control characters, arrows (0x1C-0x1F), forward delete (0x7F) */
	if (c < 32 || c == 0x7F) return LP_MORE;

	if (lp->len < lp->max - 1)
	{
		lp->buf[lp->len++] = (char)c;
		lp->buf[lp->len] = 0;
		if (!lp->secret)
		{
			lp->echo[0] = (char)c;
			lp->echo[1] = 0;
			*echo = lp->echo;
		}
	}
	return LP_MORE;
}
