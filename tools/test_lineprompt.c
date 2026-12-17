/*
 * Host test for lineprompt.c (the prompt line editor).
 *
 *   cc -std=c89 -pedantic -Wall -Wextra -Werror -o test_lineprompt \
 *       tools/test_lineprompt.c lineprompt.c && ./test_lineprompt
 */
#include <stdio.h>
#include <string.h>
#include "../lineprompt.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

#define VK(vk, ch) (((vk) << 8) | (ch))

/* feed a string of plain characters; returns the last result */
static int feed(struct lp_state* lp, const char* s)
{
	const char* echo;
	int r = 0;
	while (*s) r = lp_key(lp, (unsigned char)*s++, &echo);
	return r;
}

static int all_zero(const char* buf, int n)
{
	int i;
	for (i = 0; i < n; i++) if (buf[i]) return 0;
	return 1;
}

int main(void)
{
	struct lp_state lp;
	char buf[8];
	const char* echo;
	int r;

	/* Return ends the line */
	lp_init(&lp, buf, sizeof(buf), 0);
	CHECK(feed(&lp, "yes") == LP_MORE);
	r = lp_key(&lp, 13, &echo);
	CHECK(r == LP_DONE);
	CHECK(strcmp(buf, "yes") == 0);
	CHECK(echo[0] == 0);

	/* echo of a plain character */
	lp_init(&lp, buf, sizeof(buf), 0);
	r = lp_key(&lp, 'a', &echo);
	CHECK(r == LP_MORE && strcmp(echo, "a") == 0);

	/* numpad Enter (charcode 3, vkeycode 0x4C) is Return, not Ctrl-C */
	lp_init(&lp, buf, sizeof(buf), 0);
	feed(&lp, "ok");
	CHECK(lp_key(&lp, VK(0x4C, 3), &echo) == LP_DONE);
	CHECK(strcmp(buf, "ok") == 0);

	/* Ctrl-C (charcode 3, any other vkeycode) cancels and wipes */
	lp_init(&lp, buf, sizeof(buf), 1);
	feed(&lp, "secret");
	CHECK(lp_key(&lp, VK(0x08, 3), &echo) == LP_CANCEL);
	CHECK(all_zero(buf, sizeof(buf)));
	lp_init(&lp, buf, sizeof(buf), 1);
	feed(&lp, "pw");
	CHECK(lp_key(&lp, 3, &echo) == LP_CANCEL);
	CHECK(all_zero(buf, sizeof(buf)));

	/* Esc cancels */
	lp_init(&lp, buf, sizeof(buf), 0);
	feed(&lp, "ab");
	CHECK(lp_key(&lp, 27, &echo) == LP_CANCEL);
	CHECK(all_zero(buf, sizeof(buf)));

	/* Ctrl-D cancels only on an empty line; the End key never does */
	lp_init(&lp, buf, sizeof(buf), 0);
	CHECK(lp_key(&lp, VK(0x77, 4), &echo) == LP_MORE);
	CHECK(lp_key(&lp, 4, &echo) == LP_CANCEL);
	lp_init(&lp, buf, sizeof(buf), 0);
	feed(&lp, "x");
	CHECK(lp_key(&lp, 4, &echo) == LP_MORE);
	CHECK(strcmp(buf, "x") == 0);

	/* backspace at the start does nothing, then removes one character */
	lp_init(&lp, buf, sizeof(buf), 0);
	CHECK(lp_key(&lp, 8, &echo) == LP_MORE && echo[0] == 0);
	feed(&lp, "abc");
	CHECK(lp_key(&lp, 8, &echo) == LP_MORE);
	CHECK(strcmp(echo, "\b \b") == 0);
	CHECK(strcmp(buf, "ab") == 0);
	CHECK(lp.len == 2);

	/* Ctrl-U clears the line; the echo moves back and erases */
	lp_init(&lp, buf, sizeof(buf), 0);
	feed(&lp, "abcd");
	CHECK(lp_key(&lp, 0x15, &echo) == LP_MORE);
	CHECK(strcmp(echo, "\033[4D\033[K") == 0);
	CHECK(lp.len == 0 && all_zero(buf, sizeof(buf)));
	feed(&lp, "z");
	CHECK(lp_key(&lp, 13, &echo) == LP_DONE && strcmp(buf, "z") == 0);

	/* overflow: at most max-1 characters, always NUL-terminated */
	lp_init(&lp, buf, sizeof(buf), 0);
	feed(&lp, "0123456789");
	CHECK(lp.len == (int)sizeof(buf) - 1);
	CHECK(buf[sizeof(buf) - 1] == 0);
	CHECK(strcmp(buf, "0123456") == 0);
	r = lp_key(&lp, 'x', &echo);
	CHECK(r == LP_MORE && echo[0] == 0);

	/* a secret echoes nothing, not even backspace */
	lp_init(&lp, buf, sizeof(buf), 1);
	r = lp_key(&lp, 'p', &echo);
	CHECK(r == LP_MORE && echo[0] == 0);
	r = lp_key(&lp, 8, &echo);
	CHECK(r == LP_MORE && echo[0] == 0);
	feed(&lp, "pw");
	r = lp_key(&lp, 0x15, &echo);
	CHECK(echo[0] == 0);
	CHECK(lp_key(&lp, 13, &echo) == LP_DONE && buf[0] == 0);

	/* arrows, Home, forward delete and other control characters are ignored */
	lp_init(&lp, buf, sizeof(buf), 0);
	feed(&lp, "ab");
	CHECK(lp_key(&lp, VK(0x7B, 0x1C), &echo) == LP_MORE && echo[0] == 0);
	CHECK(lp_key(&lp, VK(0x7C, 0x1D), &echo) == LP_MORE);
	CHECK(lp_key(&lp, VK(0x7E, 0x1E), &echo) == LP_MORE);
	CHECK(lp_key(&lp, VK(0x7D, 0x1F), &echo) == LP_MORE);
	CHECK(lp_key(&lp, VK(0x73, 0x01), &echo) == LP_MORE);
	CHECK(lp_key(&lp, VK(0x75, 0x7F), &echo) == LP_MORE);
	CHECK(lp_key(&lp, 9, &echo) == LP_MORE);
	CHECK(strcmp(buf, "ab") == 0);

	/* a Mac Roman character above 0x7F is kept */
	lp_init(&lp, buf, sizeof(buf), 0);
	r = lp_key(&lp, 0x8A, &echo);
	CHECK(r == LP_MORE && (unsigned char)buf[0] == 0x8A);

	/* a one-byte buffer holds only the NUL */
	{
		char one[1];
		lp_init(&lp, one, 1, 0);
		CHECK(lp_key(&lp, 'a', &echo) == LP_MORE && one[0] == 0);
		CHECK(lp_key(&lp, 13, &echo) == LP_DONE);
	}

	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("lineprompt: all tests passed\n");
	return 0;
}
