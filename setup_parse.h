/*
 * setup_parse - the setup block of a first install (see sshd_mac.c,
 * "setup block", and tools/setup_block.py, which writes it): finding it
 * at the end of the data fork and reading its lines. No Toolbox calls;
 * tools/test_setup_block.py checks it against what setup_block.py
 * writes (with tools/test_setup_parse.c).
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef SETUP_PARSE_H
#define SETUP_PARSE_H

#include <stdint.h>
#include "cfg_file.h"

#define SB_MARK  "#SevenTTY-setup-1"
#define SB_MAX   4096      /* the Mac reads the last SB_MAX bytes */
#define SB_SEED_MAX 128

struct setup_block
{
	char id[24];
	int nkeys;
	uint8_t keys[CFG_MAX_KEYS][32];
	char comment[CFG_MAX_KEYS][48];
	char seed[SB_SEED_MAX + 1];   /* "" if none */
	int autostart;                /* "autostart 1" */
	int startitem;                /* "startitem 1" */
	int password_off;             /* "password -" */
	int hello;                    /* "hello <ipv4> <port>" */
	unsigned long hello_ip;
	unsigned short hello_port;
	int bad_lines;                /* lines that could not be used */
};

/* where the block text starts in the last n bytes of the data fork (just
   after the marker), -1 if there is none. A block is the marker and a
   line break; the bare marker with a NUL is the string in our own code. */
long sb_find(const char* tail, long n);

/* the lines of a block up to "#end" (len bytes at text); 1 if it has an
   id, 0 if not (then nothing is to be applied) */
int sb_parse(const char* text, long len, struct setup_block* b);

#endif
