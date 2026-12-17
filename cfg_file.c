/*
 * cfg_file - the sshd settings file. See cfg_file.h.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cfg_file.h"

void cfg_defaults(struct sshd_cfg* c)
{
	memset(c, 0, sizeof(*c));
	c->port = 22;
	c->log = 1;
	strcpy(c->user, "mac");
}

/* a decimal number of 1 to maxdigits digits and nothing else at s, or
   up to end (a char that must follow it, 0 for the end of the string) */
static int parse_num(const char* s, int maxdigits, char end, unsigned long* v, const char** after)
{
	int n = 0;
	*v = 0;
	while (s[n] >= '0' && s[n] <= '9')
	{
		if (n == maxdigits) return 0;
		*v = *v * 10 + (unsigned long)(s[n] - '0');
		n++;
	}
	if (n == 0 || s[n] != end) return 0;
	if (after) *after = s + n + (end ? 1 : 0);
	return 1;
}

int cfg_parse_ipv4(const char* s, unsigned long* ip)
{
	unsigned long a, b, c, d;
	if (!parse_num(s, 3, '.', &a, &s) || !parse_num(s, 3, '.', &b, &s) ||
	    !parse_num(s, 3, '.', &c, &s) || !parse_num(s, 3, 0, &d, NULL))
		return 0;
	if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
	*ip = (a << 24) | (b << 16) | (c << 8) | d;
	return 1;
}

int cfg_user_ok(const char* u)
{
	size_t n = strlen(u);
	return n > 0 && n < sizeof(((struct sshd_cfg*)0)->user) &&
	       strspn(u, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == n;
}

static int b64val(int c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static void b64enc(const uint8_t* in, int n, char* out)
{
	static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	int i;
	for (i = 0; i + 2 < n; i += 3)
	{
		*out++ = t[in[i] >> 2]; *out++ = t[((in[i] & 3) << 4) | (in[i+1] >> 4)];
		*out++ = t[((in[i+1] & 15) << 2) | (in[i+2] >> 6)]; *out++ = t[in[i+2] & 63];
	}
	if (i < n)
	{
		*out++ = t[in[i] >> 2];
		if (i + 1 < n) { *out++ = t[((in[i] & 3) << 4) | (in[i+1] >> 4)]; *out++ = t[(in[i+1] & 15) << 2]; }
		else { *out++ = t[(in[i] & 3) << 4]; *out++ = '='; }
		*out++ = '=';
	}
	*out = 0;
}

int cfg_parse_pubkey(const char* line, uint8_t key[32], char* comment, size_t clen)
{
	uint8_t blob[64]; int bl = 0, acc = 0, bits = 0;
	const char* p = line;
	if (strncmp(p, "ssh-ed25519 ", 12) != 0) return 0;
	p += 12;
	while (*p && *p != ' ' && *p != '=' && bl < (int)sizeof(blob))
	{
		int v = b64val((unsigned char)*p++);
		if (v < 0) return 0;
		acc = ((acc << 6) | v) & 0xFFFF; bits += 6;
		if (bits >= 8) { bits -= 8; blob[bl++] = (uint8_t)(acc >> bits); }
	}
	/* blob = string "ssh-ed25519" (4+11) + string key (4+32) = 51 bytes */
	if (bl != 51 || blob[0] || blob[1] || blob[2] || blob[3] != 11 ||
	    memcmp(blob + 4, "ssh-ed25519", 11) != 0 ||
	    blob[15] || blob[16] || blob[17] || blob[18] != 32)
		return 0;
	memcpy(key, blob + 19, 32);
	while (*p == '=') p++;
	while (*p == ' ') p++;
	if (comment && clen > 0) { strncpy(comment, p, clen - 1); comment[clen - 1] = 0; }
	return 1;
}

/* "on" for any number but 0, as atoi() read these lines before */
static int flag(const char* s) { return atoi(s) != 0; }

int cfg_parse_line(struct sshd_cfg* c, const char* line)
{
	unsigned long v;
	if (strncmp(line, "port ", 5) == 0)
	{
		/* a damaged port would make OT pick any free port, and nobody
		   could find sshd: keep the one there is */
		if (!parse_num(line + 5, 5, 0, &v, NULL) || v == 0 || v > 65535) return CFGL_BAD;
		c->port = (unsigned short)v;
	}
	else if (strncmp(line, "user ", 5) == 0)
	{
		/* not checked with cfg_user_ok(): a name an older version saved
		   must keep working */
		if (!line[5]) return CFGL_BAD;
		strncpy(c->user, line + 5, sizeof(c->user) - 1);
		c->user[sizeof(c->user) - 1] = 0;
	}
	else if (strncmp(line, "pwhash ", 7) == 0 || strncmp(line, "password ", 9) == 0)
		return CFGL_PASSWORD;
	else if (strncmp(line, "autostart ", 10) == 0) c->autostart = flag(line + 10);
	else if (strncmp(line, "hw ", 3) == 0) c->hw = flag(line + 3);
	else if (strncmp(line, "log ", 4) == 0) c->log = flag(line + 4);
	else if (strcmp(line, "seeded 1") == 0) c->seeded = 1;
	else if (strncmp(line, "setup ", 6) == 0)
	{
		strncpy(c->setupid, line + 6, sizeof(c->setupid) - 1);
		c->setupid[sizeof(c->setupid) - 1] = 0;
	}
	else if (strncmp(line, "relay ", 6) == 0 || strncmp(line, "relay-off ", 10) == 0)
	{
		/* "relay-off" keeps a relay that is turned off; older versions
		   ignore that line, so they do not dial it */
		char ipbuf[24], sec[72];
		unsigned port;
		int on = line[5] == ' ';
		c->relay_on = on;
		if (sscanf(line + (on ? 6 : 10), "%23s %u %71s", ipbuf, &port, sec) == 3 &&
		    cfg_parse_ipv4(ipbuf, &c->relay_ip) && c->relay_ip != 0 && port > 0 && port < 65536)
		{
			c->relay_port = (unsigned short)port;
			strcpy(c->relay_secret, sec);
		}
		else
		{
			c->relay_ip = 0;
			return CFGL_BAD;
		}
	}
	else if (strncmp(line, "key ", 4) == 0)
	{
		if (c->nkeys >= CFG_MAX_KEYS) return CFGL_BAD;
		if (!cfg_parse_pubkey(line + 4, c->keys[c->nkeys], c->key_comment[c->nkeys],
		                      sizeof(c->key_comment[0])))
			return CFGL_BAD;
		c->nkeys++;
	}
	return CFGL_OK;
}

/* append to out (n bytes, *len used); 0 if it does not fit */
static int put(char* out, size_t n, size_t* len, const char* fmt, ...)
{
	va_list ap;
	int r;
	va_start(ap, fmt);
	r = vsnprintf(out + *len, n - *len, fmt, ap);
	va_end(ap);
	if (r < 0 || (size_t)r >= n - *len) return 0;
	*len += (size_t)r;
	return 1;
}

long cfg_format(const struct sshd_cfg* c, char* out, size_t n)
{
	size_t len = 0;
	int i;
	char pl[PWHASH_LINE];

	if (n == 0) return -1;
	if (!put(out, n, &len, "port %u\r", (unsigned)c->port)) return -1;
	if (!put(out, n, &len, "user %s\r", c->user)) return -1;
	if (c->have_pw)
	{
		pwhash_format(&c->pw, pl);
		if (!put(out, n, &len, "%s\r", pl)) return -1;
	}
	if (!put(out, n, &len, "autostart %d\r", c->autostart)) return -1;
	if (!put(out, n, &len, "hw %d\r", c->hw)) return -1;
	if (!put(out, n, &len, "log %d\r", c->log)) return -1;
	if (c->seeded && !put(out, n, &len, "seeded 1\r")) return -1;
	if (c->setupid[0] && !put(out, n, &len, "setup %s\r", c->setupid)) return -1;
	if (c->relay_ip &&
	    !put(out, n, &len, "%s %lu.%lu.%lu.%lu %u %s\r", c->relay_on ? "relay" : "relay-off",
	         c->relay_ip >> 24, (c->relay_ip >> 16) & 255, (c->relay_ip >> 8) & 255,
	         c->relay_ip & 255, (unsigned)c->relay_port, c->relay_secret)) return -1;
	for (i = 0; i < c->nkeys; i++)
	{
		uint8_t blob[51]; char b64[80];
		memset(blob, 0, 4); blob[3] = 11; memcpy(blob + 4, "ssh-ed25519", 11);
		memset(blob + 15, 0, 4); blob[18] = 32; memcpy(blob + 19, c->keys[i], 32);
		b64enc(blob, 51, b64);
		if (!put(out, n, &len, "key ssh-ed25519 %s %s\r", b64, c->key_comment[i])) return -1;
	}
	return (long)len;
}
