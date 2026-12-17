/*
 * setup_parse - the setup block of a first install. See setup_parse.h.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <stdio.h>
#include <string.h>
#include "setup_parse.h"

long sb_find(const char* tail, long n)
{
	long ml = (long)strlen(SB_MARK), i;
	for (i = n - ml - 1; i >= 0; i--)
		if (memcmp(tail + i, SB_MARK, (size_t)ml) == 0 && (tail[i + ml] == '\r' || tail[i + ml] == '\n'))
			return i + ml;
	return -1;
}

/* copy at most max-1 characters of s (n long) into out */
static void put(char* out, size_t max, const char* s, size_t n)
{
	if (n > max - 1) n = max - 1;
	memcpy(out, s, n);
	out[n] = 0;
}

static void one_line(struct setup_block* b, const char* line, size_t n)
{
	char buf[512];
	if (n >= sizeof(buf)) { b->bad_lines++; return; }
	memcpy(buf, line, n);
	buf[n] = 0;
	if (strncmp(buf, "id ", 3) == 0)
	{
		if (!b->id[0]) put(b->id, sizeof(b->id), buf + 3, n - 3);
	}
	else if (strncmp(buf, "key ", 4) == 0)
	{
		uint8_t k[32];
		char comment[48];
		int i;
		if (b->nkeys >= CFG_MAX_KEYS || !cfg_parse_pubkey(buf + 4, k, comment, sizeof(comment))) { b->bad_lines++; return; }
		for (i = 0; i < b->nkeys; i++) if (memcmp(b->keys[i], k, 32) == 0) return;
		memcpy(b->keys[b->nkeys], k, 32);
		strcpy(b->comment[b->nkeys], comment);
		b->nkeys++;
	}
	else if (strncmp(buf, "seed ", 5) == 0) put(b->seed, sizeof(b->seed), buf + 5, n - 5);
	else if (strcmp(buf, "autostart 1") == 0) b->autostart = 1;
	else if (strcmp(buf, "startitem 1") == 0) b->startitem = 1;
	else if (strcmp(buf, "password -") == 0) b->password_off = 1;
	else if (strncmp(buf, "hello ", 6) == 0)
	{
		char ip[32];
		unsigned port = 0;
		if (sscanf(buf + 6, "%31s %u", ip, &port) == 2 && port > 0 && port < 65536 &&
		    cfg_parse_ipv4(ip, &b->hello_ip))
		{
			b->hello_port = (unsigned short)port;
			b->hello = 1;
		}
		else b->bad_lines++;
	}
	else if (n > 0) b->bad_lines++;
}

int sb_parse(const char* text, long len, struct setup_block* b)
{
	long i = 0;
	memset(b, 0, sizeof(*b));
	while (i < len && text[i])
	{
		long e = i;
		while (e < len && text[e] && text[e] != '\r' && text[e] != '\n') e++;
		if (e - i == 4 && memcmp(text + i, "#end", 4) == 0) break;
		one_line(b, text + i, (size_t)(e - i));
		i = e;
		while (i < len && (text[i] == '\r' || text[i] == '\n')) i++;
	}
	return b->id[0] != 0;
}
