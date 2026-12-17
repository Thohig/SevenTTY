/*
 * keydecode - the bytes an ssh client types (UTF-8 and VT100 escapes)
 * turned into Mac keys: (vkeycode << 8) | charcode, the layout of
 * EventRecord.message. No Toolbox calls; host-tested in
 * tools/test_keydecode.c.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef KEYDECODE_H
#define KEYDECODE_H

/* Mac virtual key codes, so the shell can tell End (charcode 4) from
   Ctrl-D and arrows from Ctrl-\ ] ^ _ (see CLAUDE.md, Gotchas) */
#define VK(vk, ch)   (((vk) << 8) | (ch))
#define KEY_UP       VK(0x7E, 0x1E)
#define KEY_DOWN     VK(0x7D, 0x1F)
#define KEY_RIGHT    VK(0x7C, 0x1D)
#define KEY_LEFT     VK(0x7B, 0x1C)
#define KEY_HOME     VK(0x73, 0x01)
#define KEY_END      VK(0x77, 0x04)
#define KEY_FWDDEL   VK(0x75, 0x7F)

#define KD_MORE   (-1)   /* the byte starts or continues a sequence */
#define KD_IGNORE (-2)   /* the byte gives no key */

/* Unicode code point -> Mac Roman character ('?' if there is none) */
typedef unsigned char (*kd_to_mac_fn)(unsigned long cp);

struct keydec
{
	int esc_state;           /* 0 none, 1 after ESC, 2 in CSI, 3 after ESC O */
	int esc_num;             /* the CSI number so far */
	unsigned long utf8_cp;   /* the code point so far */
	int utf8_need;           /* continuation bytes still to come */
	int utf8_len;            /* bytes of the whole sequence */
};

void keydec_reset(struct keydec* kd);

/* one byte from the client: a key, KD_MORE or KD_IGNORE */
int keydec_byte(struct keydec* kd, unsigned char b, kd_to_mac_fn to_mac);

#endif
