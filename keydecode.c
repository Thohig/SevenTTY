/*
 * keydecode - ssh client bytes (UTF-8, VT100 escapes) to Mac keys.
 * See keydecode.h.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include "keydecode.h"

void keydec_reset(struct keydec* kd)
{
	kd->esc_state = 0;
	kd->esc_num = 0;
	kd->utf8_cp = 0;
	kd->utf8_need = 0;
	kd->utf8_len = 0;
}

/* the smallest code point each sequence length may carry: a longer
   (overlong) form, a surrogate or a value past U+10FFFF gives '?', so
   no control character such as Ctrl-C hides in a multi-byte form */
static int utf8_valid(unsigned long cp, int len)
{
	static const unsigned long min[5] = { 0, 0, 0x80, 0x800, 0x10000 };
	if (len < 2 || len > 4 || cp < min[len]) return 0;
	if (cp >= 0xD800 && cp <= 0xDFFF) return 0;
	return cp <= 0x10FFFF;
}

static int csi_final(int b, int num)
{
	switch (b)
	{
	case 'A': return KEY_UP;
	case 'B': return KEY_DOWN;
	case 'C': return KEY_RIGHT;
	case 'D': return KEY_LEFT;
	case 'H': return KEY_HOME;
	case 'F': return KEY_END;
	case '~':
		if (num == 1 || num == 7) return KEY_HOME;
		if (num == 4 || num == 8) return KEY_END;
		if (num == 3) return KEY_FWDDEL;
		return KD_IGNORE;
	}
	return KD_IGNORE;
}

int keydec_byte(struct keydec* kd, unsigned char b, kd_to_mac_fn to_mac)
{
	if (kd->utf8_need > 0)
	{
		if ((b & 0xC0) != 0x80) { kd->utf8_need = 0; return '?'; }
		kd->utf8_cp = (kd->utf8_cp << 6) | (b & 0x3F);
		if (--kd->utf8_need > 0) return KD_MORE;
		if (!utf8_valid(kd->utf8_cp, kd->utf8_len)) return '?';
		return to_mac(kd->utf8_cp);
	}
	switch (kd->esc_state)
	{
	case 1:
		if (b == '[') { kd->esc_state = 2; kd->esc_num = 0; return KD_MORE; }
		if (b == 'O') { kd->esc_state = 3; return KD_MORE; }
		kd->esc_state = 0;
		return b;                 /* lost ESC; deliver the char */
	case 2:
		if (b >= '0' && b <= '9')
		{
			/* stop growing: a long run of digits must not overflow */
			if (kd->esc_num < 10000) kd->esc_num = kd->esc_num * 10 + (b - '0');
			return KD_MORE;
		}
		if (b == ';') return KD_MORE;
		kd->esc_state = 0;
		return csi_final(b, kd->esc_num);
	case 3:
		kd->esc_state = 0;
		return b == '~' ? KD_IGNORE : csi_final(b, 0);
	}
	if (b == 0x1B) { kd->esc_state = 1; return KD_MORE; }
	if (b == 0x7F) return 0x08;           /* terminals send DEL for backspace */
	if (b == 0x05) return KEY_END;        /* ctrl-E = end of line (not ctrl-D!) */
	if (b == 0x01) return KEY_HOME;       /* ctrl-A = start of line */
	if (b == '\n') return KD_IGNORE;      /* CR is the line ending */
	if (b >= 0xC0 && b < 0xE0) { kd->utf8_cp = b & 0x1F; kd->utf8_len = 2; kd->utf8_need = 1; return KD_MORE; }
	if (b >= 0xE0 && b < 0xF0) { kd->utf8_cp = b & 0x0F; kd->utf8_len = 3; kd->utf8_need = 2; return KD_MORE; }
	if (b >= 0xF0 && b < 0xF8) { kd->utf8_cp = b & 0x07; kd->utf8_len = 4; kd->utf8_need = 3; return KD_MORE; }
	if (b >= 0x80) return KD_IGNORE;      /* stray continuation or bad lead byte */
	return b;
}
