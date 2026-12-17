/*
 * Host test for keydecode.c (ssh client bytes to Mac keys).
 *
 *   cc -std=c89 -pedantic -Wall -Wextra -Werror -o test_keydecode \
 *       tools/test_keydecode.c keydecode.c && ./test_keydecode
 */
#include <stdio.h>
#include <string.h>
#include "../keydecode.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

/* a stand-in for shell_unicode_to_macroman: two characters only */
static unsigned char to_mac(unsigned long cp)
{
	if (cp < 0x80) return (unsigned char)cp;
	if (cp == 0xE9) return 0x8E;     /* e acute */
	if (cp == 0x20AC) return 0xDB;   /* euro sign */
	return '?';
}

/* feed len bytes; keys[] gets every key, returns how many */
static int feed(struct keydec* kd, const char* s, int len, int* keys, int max)
{
	int i, n = 0;
	for (i = 0; i < len; i++)
	{
		int k = keydec_byte(kd, (unsigned char)s[i], to_mac);
		if (k >= 0 && n < max) keys[n++] = k;
		else if (k != KD_MORE && k != KD_IGNORE) { printf("bad result %d\n", k); failures++; }
	}
	return n;
}

/* the keys of s from a fresh decoder must be exactly the given ones */
static int keys_are(const char* s, int len, int nexp, const int* exp)
{
	struct keydec kd;
	int got[32], n, i;
	keydec_reset(&kd);
	n = feed(&kd, s, len, got, 32);
	if (n != nexp)
	{
		printf("  %d keys, %d expected:", n, nexp);
		for (i = 0; i < n; i++) printf(" %04x", got[i]);
		printf("\n");
		return 0;
	}
	for (i = 0; i < n; i++) if (got[i] != exp[i]) { printf("  key %d: %04x, %04x expected\n", i, got[i], exp[i]); return 0; }
	return 1;
}

#define KEYS(str, ...) do { static const int e_[] = { __VA_ARGS__ }; \
	CHECK(keys_are(str, (int)sizeof(str) - 1, (int)(sizeof(e_) / sizeof(e_[0])), e_)); } while (0)
#define NOKEYS(str) CHECK(keys_are(str, (int)sizeof(str) - 1, 0, NULL))

int main(void)
{
	/* plain text and control keys */
	KEYS("ab", 'a', 'b');
	KEYS("\r", '\r');
	NOKEYS("\n");
	KEYS("\x7f", 0x08);
	KEYS("\x03", 3);                     /* Ctrl-C: bare charcode 3 */
	KEYS("\x04", 4);                     /* Ctrl-D: bare 4, not End */
	KEYS("\x05", KEY_END);               /* Ctrl-E */
	KEYS("\x01", KEY_HOME);              /* Ctrl-A */
	CHECK((KEY_END & 0xFF) == 4 && (KEY_END >> 8) == 0x77);

	/* arrows, both CSI and SS3 forms */
	KEYS("\033[A\033[B\033[C\033[D", KEY_UP, KEY_DOWN, KEY_RIGHT, KEY_LEFT);
	KEYS("\033OA\033OB\033OC\033OD", KEY_UP, KEY_DOWN, KEY_RIGHT, KEY_LEFT);
	KEYS("\033[H\033[F\033OH\033OF", KEY_HOME, KEY_END, KEY_HOME, KEY_END);
	KEYS("\033[1~\033[7~\033[4~\033[8~\033[3~", KEY_HOME, KEY_HOME, KEY_END, KEY_END, KEY_FWDDEL);
	/* modifiers (ESC [ 1 ; 5 C) still give the arrow */
	KEYS("\033[1;5C", KEY_RIGHT);
	/* unknown sequences give nothing, and what follows is normal */
	KEYS("\033[2~x", 'x');
	KEYS("\033[Zx", 'x');
	KEYS("\033O~x", 'x');
	/* a lost ESC: the next character comes through */
	KEYS("\033x", 'x');
	/* a very long number neither overflows nor matches */
	KEYS("\033[99999999999999999999~y", 'y');
	KEYS("\033[0000000000000000003~", KEY_FWDDEL);

	/* UTF-8 */
	KEYS("\xc3\xa9", 0x8E);
	KEYS("\xe2\x82\xac", 0xDB);
	KEYS("\xf0\x9f\x98\x80", '?');       /* no Mac Roman character */
	KEYS("\xc3x", '?');                  /* lead byte, then no continuation */
	NOKEYS("\x80\xbf");                  /* stray continuation bytes */
	NOKEYS("\xf8\xff");                  /* no such lead byte */
	/* overlong forms and surrogates give '?', never a control key */
	KEYS("\xc0\x83", '?');               /* would be Ctrl-C */
	KEYS("\xe0\x80\x84", '?');           /* would be Ctrl-D */
	KEYS("\xf0\x80\x80\x9b", '?');       /* would be ESC */
	KEYS("\xed\xa0\x80", '?');           /* U+D800 */
	KEYS("\xf4\x90\x80\x80", '?');       /* past U+10FFFF */
	KEYS("\xc3\xa9" "\033[A" "z", 0x8E, KEY_UP, 'z');

	/* reset clears a half sequence */
	{
		struct keydec kd;
		int got[4];
		keydec_reset(&kd);
		feed(&kd, "\033[", 2, got, 4);
		keydec_reset(&kd);
		CHECK(feed(&kd, "A", 1, got, 4) == 1 && got[0] == 'A');
		feed(&kd, "\xe2\x82", 2, got, 4);
		keydec_reset(&kd);
		CHECK(feed(&kd, "B", 1, got, 4) == 1 && got[0] == 'B');
	}

	/* every byte string decodes without trouble (run under sanitizers) */
	{
		struct keydec kd;
		unsigned long x = 12345;
		int i, got[4];
		keydec_reset(&kd);
		for (i = 0; i < 2000000; i++)
		{
			unsigned char b;
			x = x * 1103515245UL + 12345UL;
			b = (unsigned char)(x >> 16);
			if ((x >> 8) & 1) b = (unsigned char)"\033[O;0123456789~ABCDFH\xc3\xe2\xf0\x80\xbf"[(x >> 24) % 26];
			feed(&kd, (const char*)&b, 1, got, 4);
		}
	}

	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("keydecode: all tests passed\n");
	return 0;
}
