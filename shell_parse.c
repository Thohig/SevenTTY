/*
 * shell_parse - parsing parts of the shell. See shell_parse.h.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "shell_parse.h"

int sp_parse_args(char* line, char* argv[], unsigned char lit[], int max_args)
{
	int argc = 0;
	char* p = line;

	while (*p && argc < max_args)
	{
		/* skip whitespace */
		while (*p == ' ' || *p == '\t') p++;
		if (*p == '\0') break;
		if (lit) lit[argc] = (*p == '"' || *p == '\'');

		if (*p == '"' || *p == '\'')
		{
			char q = *p++;
			argv[argc++] = p;
			while (*p && *p != q) p++;
			if (*p == q) *p++ = '\0';
		}
		else
		{
			/* unquoted arg: handle backslash-escaped spaces */
			char* dst = p;
			argv[argc++] = dst;
			while (*p)
			{
				if (*p == '\\' && p[1] == ' ')
				{
					/* escaped space: collapse to literal space */
					*dst++ = ' ';
					p += 2;
				}
				else if (*p == '\\' && (p[1] == '*' || p[1] == '?'))
				{
					/* escaped wildcard: a literal * or ? in a file name */
					*dst++ = p[1];
					p += 2;
					if (lit) lit[argc - 1] = 1;
				}
				else if (*p == ' ' || *p == '\t')
				{
					break; /* unescaped whitespace = end of arg */
				}
				else
				{
					*dst++ = *p++;
				}
			}
			if (*p) { *dst = '\0'; p++; }
			else { *dst = '\0'; }
		}
	}

	while (*p == ' ' || *p == '\t') p++;
	if (*p) return -1;   /* more than max_args */
	return argc;
}

static int same(char a, char b)
{
	return tolower((unsigned char)a) == tolower((unsigned char)b);
}

int sp_glob_match(const char* pattern, const char* str)
{
	/* the last star, and where in str its match ends so far: on a
	   mismatch the star takes one more character. Only the last star
	   needs going back to, so this is linear, not exponential. */
	const char* star = NULL;
	const char* resume = NULL;
	while (*str)
	{
		if (*pattern == '*')
		{
			while (*pattern == '*') pattern++;
			if (!*pattern) return 1;   /* trailing * matches everything */
			star = pattern;
			resume = str;
		}
		else if (*pattern == '?' || (*pattern && same(*pattern, *str)))
		{
			pattern++;
			str++;
		}
		else if (star)
		{
			pattern = star;
			str = ++resume;
		}
		else return 0;
	}
	while (*pattern == '*') pattern++;
	return *pattern == '\0';
}

char sp_chain_next(const char* b, int* pos, char* out, int max)
{
	int i = *pos, o = 0, full = 0;
	char q = 0, op = 0;
	while (b[i])
	{
		char c = b[i];
		if (q) { if (c == q) q = 0; }
		else if (c == '"' || c == '\'') q = c;
		else if (c == '\\' && b[i + 1])
		{
			/* the pair stays together; once out is full nothing more
			   goes in, so a cut command is a prefix of the real one */
			if (!full && o < max - 2) { out[o++] = c; out[o++] = b[i + 1]; }
			else full = 1;
			i += 2;
			continue;
		}
		else if (c == ';') { op = ';'; i++; break; }
		else if ((c == '&' || c == '|') && b[i + 1] == c) { op = c; i += 2; break; }
		if (!full && o < max - 1) out[o++] = c;
		else full = 1;
		i++;
	}
	if (max > 0) out[o] = 0;
	*pos = i;
	return op;
}

int sp_expand_vars(const char* in, char* out, int max, int status,
                   sp_var_fn lookup, void* ctx, char* bad, int badmax)
{
	int o = 0;
	char q = 0;   /* the quote we are inside, as sp_parse_args sees it */
	while (*in)
	{
		char c = *in;
		/* an apostrophe inside "..." is text: echo "don't" $? */
		if (!q && (c == '\'' || c == '"')) q = c;
		else if (q == c) q = 0;
		if (c == '$' && q != '\'' && (in[1] == '?' || strncmp(in + 1, "membuf.", 7) == 0))
		{
			char name[48], val[16];
			int n = 0, k;
			in++;
			if (*in == '?') { snprintf(val, sizeof(val), "%d", status); in++; }
			else
			{
				while ((isalnum((unsigned char)*in) || *in == '_' || *in == '.') && n < (int)sizeof(name) - 1) name[n++] = *in++;
				if (n > 0 && name[n - 1] == '.') { n--; in--; }   /* a trailing dot is punctuation */
				name[n] = 0;
				if (!lookup || lookup(name, val, sizeof(val), ctx))
				{
					if (bad && badmax > 0) { strncpy(bad, name, badmax - 1); bad[badmax - 1] = 0; }
					return SP_VAR_UNKNOWN;
				}
			}
			for (k = 0; val[k]; k++)
			{
				if (o >= max - 1) return SP_VAR_TOO_LONG;
				out[o++] = val[k];
			}
			continue;
		}
		if (o >= max - 1) return SP_VAR_TOO_LONG;
		out[o++] = c;
		in++;
	}
	out[o] = 0;
	return 0;
}

static int digits(const char* s, int hex)
{
	int n = 0;
	for (; *s; s++, n++)
		if (hex ? !isxdigit((unsigned char)*s) : !isdigit((unsigned char)*s)) return -1;
	return n;
}

int sp_parse_hex(const char* s, unsigned long* v)
{
	int n;
	unsigned long x = 0;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
	n = digits(s, 1);
	if (n < 1 || n > 8) return -1;
	for (; *s; s++)
		x = (x << 4) | (unsigned long)(isdigit((unsigned char)*s) ? *s - '0' : tolower((unsigned char)*s) - 'a' + 10);
	*v = x & 0xFFFFFFFFUL;
	return 0;
}

int sp_parse_dec(const char* s, unsigned long* v)
{
	int n = digits(s, 0);
	unsigned long x = 0;
	if (n < 1 || n > 9) return -1;
	for (; *s; s++) x = x * 10 + (unsigned long)(*s - '0');
	*v = x;
	return 0;
}

int sp_parse_size(const char* s, unsigned long* v)
{
	unsigned long x = 0, mul = 1;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return sp_parse_hex(s, v);
	if (!isdigit((unsigned char)*s)) return -1;
	for (; isdigit((unsigned char)*s); s++)
	{
		unsigned long d = (unsigned long)(*s - '0');
		if (x > (0xFFFFFFFFUL - d) / 10) return -1;   /* past 32 bits */
		x = x * 10 + d;
	}
	if (*s == 'k' || *s == 'K') { mul = 1024; s++; }
	else if (*s == 'M' || *s == 'm') { mul = 1024UL * 1024; s++; }
	if (*s) return -1;
	if (x > 0xFFFFFFFFUL / mul) return -1;
	*v = x * mul;
	return 0;
}

int sp_addr_parse(const char* s, unsigned long* addr, int* namelen, unsigned long* off)
{
	const char* plus = strchr(s, '+');
	int n = plus ? (int)(plus - s) : (int)strlen(s);
	if (sp_parse_hex(s, addr) == 0) return SP_ADDR_HEX;
	*off = 0;
	if (plus && sp_parse_hex(plus + 1, off)) return -1;
	if (n < 1) return -1;
	*namelen = n;
	return SP_ADDR_NAME;
}

/* "a/b" -> ":a:b".  HFS has no ".." name: a colon after a name ends it,
   and each further colon is one folder up, so "a/../b" is ":a::b" and
   "../x" is "::x".  "." and empty components are dropped.  A leading /
   means the current folder, not the volume root. */
int sp_slash_path(const char* path, char* out, size_t max)
{
	const char* p = path;
	size_t j = 0;
	if (max < 2) return -1;
	out[j++] = ':';
	while (*p)
	{
		const char* e = p;
		size_t n;
		while (*e && *e != '/') e++;
		n = (size_t)(e - p);
		if (n == 2 && p[0] == '.' && p[1] == '.')
		{
			if (j + (out[j - 1] != ':') + 2 > max) return -1;
			if (out[j - 1] != ':') out[j++] = ':';
			out[j++] = ':';
		}
		else if (n > 0 && !(n == 1 && p[0] == '.'))
		{
			if (j + (out[j - 1] != ':') + n + 1 > max) return -1;
			if (out[j - 1] != ':') out[j++] = ':';
			memcpy(out + j, p, n);
			j += n;
		}
		p = *e ? e + 1 : e;
	}
	out[j] = 0;
	return 0;
}
