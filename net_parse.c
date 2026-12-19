/*
 * net_parse - HTTP and ftp parsing for wget and ftp. See net_parse.h.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "net_parse.h"

int np_http_header_end(const char* buf, int len)
{
	int i;
	for (i = 0; i < len; i++)
	{
		if (buf[i] != '\n') continue;
		if (i + 1 < len && buf[i + 1] == '\n') return i + 2;
		if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n') return i + 3;
	}
	return -1;
}

int np_http_status(const char* h)
{
	const char* p;
	if (strncmp(h, "HTTP/", 5) != 0) return -1;
	p = h + 5;
	while (*p && *p != ' ' && *p != '\r' && *p != '\n') p++;
	while (*p == ' ') p++;
	if (!isdigit((unsigned char)p[0]) || !isdigit((unsigned char)p[1]) || !isdigit((unsigned char)p[2]))
		return -1;
	if (isdigit((unsigned char)p[3])) return -1;
	return (p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0');
}

const char* np_http_header(const char* headers, const char* name)
{
	size_t n = strlen(name);
	const char* p = headers;
	while (*p)
	{
		size_t i;
		for (i = 0; i < n; i++)
			if (!p[i] || tolower((unsigned char)p[i]) != tolower((unsigned char)name[i])) break;
		if (i == n && p[n] == ':')
		{
			const char* v = p + n + 1;
			while (*v == ' ' || *v == '\t') v++;
			return v;
		}
		while (*p && *p != '\n') p++;
		if (*p == '\n') p++;
	}
	return NULL;
}

long np_http_content_length(const char* headers)
{
	const char* v = np_http_header(headers, "content-length");
	long x = 0;
	if (!v || !isdigit((unsigned char)*v)) return -1;
	for (; isdigit((unsigned char)*v); v++)
	{
		if (x > (0x7FFFFFFFL - (*v - '0')) / 10) return -1;
		x = x * 10 + (*v - '0');
	}
	while (*v == ' ' || *v == '\t') v++;
	if (*v && *v != '\r' && *v != '\n') return -1;
	return x;
}

/* append s (n bytes) at *o; 0 if it does not fit */
static int add(char* out, int max, int* o, const char* s, int n)
{
	if (n < 0 || *o + n > max - 1) return 0;
	memcpy(out + *o, s, (size_t)n);
	*o += n;
	out[*o] = 0;
	return 1;
}

int np_http_redirect(const char* loc, const char* host, unsigned port,
                     const char* path, char* out, int max)
{
	char hp[300];
	int n = 0, o = 0, k;
	if (max < 1) return -1;
	out[0] = 0;
	while (loc[n] && loc[n] != '\r' && loc[n] != '\n') n++;
	while (n > 0 && (loc[n - 1] == ' ' || loc[n - 1] == '\t')) n--;
	if (n == 0) return -1;
	if (n >= 2 && loc[0] == '/' && loc[1] == '/')
		return add(out, max, &o, "http:", 5) && add(out, max, &o, loc, n) ? 0 : -1;
	if (strncmp(loc, "http://", 7) == 0 || strncmp(loc, "https://", 8) == 0)
		return add(out, max, &o, loc, n) ? 0 : -1;
	/* another scheme (ftp:, mailto:) is no relative path: refused */
	for (k = 0; k < n && (isalnum((unsigned char)loc[k]) || loc[k] == '+' || loc[k] == '-' || loc[k] == '.'); k++) ;
	if (k > 0 && k < n && loc[k] == ':') return -1;
	k = snprintf(hp, sizeof(hp), "http://%s:%u", host, port);
	if (k < 0 || k >= (int)sizeof(hp) || !add(out, max, &o, hp, k)) return -1;
	if (loc[0] != '/')
	{
		/* relative: the folder of the current path, without its query
		   ("/dir/get?file=a/b" is in /dir/) */
		int plen = 0, last = -1;
		while (path[plen] && path[plen] != '?' && path[plen] != '#')
		{
			if (path[plen] == '/') last = plen;
			plen++;
		}
		if (last >= 0) { if (!add(out, max, &o, path, last + 1)) return -1; }
		else if (!add(out, max, &o, "/", 1)) return -1;
	}
	return add(out, max, &o, loc, n) ? 0 : -1;
}

void np_hfs_name(char* name)
{
	unsigned char* p = (unsigned char*)name;
	size_t n = strlen(name);
	if (n > NP_HFS_NAME) { n = NP_HFS_NAME; name[n] = 0; }
	for (; *p; p++)
		if (*p == ':' || *p < 32 || *p == 127) *p = '-';
	if (name[0] == '.') name[0] = '_';
	if (!name[0]) strcpy(name, "download");
}

void np_download_name(const char* url_path, const char* headers, char* out)
{
	const char* p = headers ? np_http_header(headers, "content-disposition") : NULL;
	int i = 0;
	out[0] = 0;
	if (p)
	{
		/* filename*=UTF-8''name or filename="name" or filename=name */
		const char* fn = NULL;
		const char* s;
		for (s = p; *s && *s != '\r' && *s != '\n'; s++)
			if (strncmp(s, "filename", 8) == 0 && (s == p || s[-1] == ' ' || s[-1] == ';' || s[-1] == '\t'))
			{
				const char* e = s + 8;
				if (*e == '*') e++;
				while (*e == ' ') e++;
				if (*e != '=') continue;
				e++;
				while (*e == ' ') e++;
				if (s[8] == '*')
				{
					const char* q = strstr(e, "''");
					const char* end = e;
					while (*end && *end != ';' && *end != '\r' && *end != '\n') end++;
					if (q && q < end) e = q + 2;
				}
				fn = e;
				if (s[8] == '*') break;   /* filename* wins over filename */
			}
		if (fn)
		{
			char q = 0;
			if (*fn == '"') q = *fn++;
			while (*fn && *fn != '\r' && *fn != '\n' && i < NP_HFS_NAME)
			{
				if (q ? *fn == q : (*fn == ';' || *fn == ' ' || *fn == '\t')) break;
				out[i++] = *fn++;
			}
			out[i] = 0;
			/* a path in the name: only its last part */
			{
				char* last = out;
				char* c;
				for (c = out; *c; c++) if (*c == '/' || *c == '\\') last = c + 1;
				if (last != out) memmove(out, last, strlen(last) + 1);
			}
		}
	}
	if (!out[0])
	{
		const char* base = url_path;
		for (p = url_path; *p && *p != '?' && *p != '#'; p++)
			if (*p == '/') base = p + 1;
		i = 0;
		while (*base && *base != '?' && *base != '#' && i < NP_HFS_NAME) out[i++] = *base++;
		out[i] = 0;
	}
	np_hfs_name(out);
}

int np_ftp_pasv(const char* resp, char* ip_out, unsigned short* port_out)
{
	int v[6], k;
	const char* p = strchr(resp, '(');
	if (!p) return 0;
	p++;
	for (k = 0; k < 6; k++)
	{
		int n = 0, x = 0;
		while (*p == ' ') p++;
		while (isdigit((unsigned char)*p) && n < 3) { x = x * 10 + (*p++ - '0'); n++; }
		if (n == 0 || x > 255 || isdigit((unsigned char)*p)) return 0;
		while (*p == ' ') p++;
		if (*p != (k < 5 ? ',' : ')')) return 0;
		p++;
		v[k] = x;
	}
	if (v[4] == 0 && v[5] == 0) return 0;
	snprintf(ip_out, 16, "%u.%u.%u.%u", (unsigned char)v[0], (unsigned char)v[1],
	         (unsigned char)v[2], (unsigned char)v[3]);
	*port_out = (unsigned short)(v[4] * 256 + v[5]);
	return 1;
}

/* digits from *p up to a non-digit: a port 1..65535; 0 if not */
static int parse_port(const char** p, unsigned short* port)
{
	unsigned long v = 0;
	int n = 0;
	while (isdigit((unsigned char)**p))
	{
		if (++n > 5) return 0;
		v = v * 10 + (unsigned long)(*(*p)++ - '0');
	}
	if (n == 0 || v == 0 || v > 65535) return 0;
	*port = (unsigned short)v;
	return 1;
}

static int copy_part(char* dst, int max, const char* s, int n)
{
	if (n < 0 || n >= max) return 0;
	memcpy(dst, s, (size_t)n);
	dst[n] = 0;
	return 1;
}

int np_ftp_url(const char* url, char* user, int user_max, char* pass, int pass_max,
               char* host, int host_max, unsigned short* port, char* path, int path_max)
{
	const char* p = url;
	const char* scan;
	const char* at = NULL;
	int hn;

	user[0] = pass[0] = host[0] = path[0] = 0;
	*port = 21;
	if (strncmp(p, "ftp://", 6) != 0) return 0;
	p += 6;

	for (scan = p; *scan && *scan != '/'; scan++)
		if (*scan == '@') at = scan;   /* the last @ before the path: a password may hold one */
	if (at)
	{
		const char* colon = memchr(p, ':', (size_t)(at - p));
		if (colon)
		{
			if (colon == p || !copy_part(user, user_max, p, (int)(colon - p))) return 0;
			if (!copy_part(pass, pass_max, colon + 1, (int)(at - colon - 1))) return 0;
		}
		else if (at == p || !copy_part(user, user_max, p, (int)(at - p))) return 0;
		p = at + 1;
	}

	for (hn = 0; p[hn] && p[hn] != '/' && p[hn] != ':'; hn++) ;
	if (hn == 0 || !copy_part(host, host_max, p, hn)) return 0;
	p += hn;
	if (*p == ':' && isdigit((unsigned char)p[1]))
	{
		p++;
		if (!parse_port(&p, port)) return 0;
	}
	if (*p == ':') p++;   /* ftp://host:port:/path */
	if (*p == '/')
	{
		if (!copy_part(path, path_max, p, (int)strlen(p))) return 0;
	}
	else if (*p) return 0;
	else if (!copy_part(path, path_max, "/", 1)) return 0;
	if (!user[0] && !copy_part(user, user_max, "anonymous", 9)) return 0;
	return 1;
}

int np_ftp_spec(const char* arg, char* user, int user_max, char* host, int host_max,
                unsigned short* port, char* path, int path_max)
{
	const char* at;
	const char* colon;
	const char* p;
	unsigned short pv;

	if (strncmp(arg, "ftp://", 6) == 0)
	{
		char pass[256];
		unsigned short up;
		if (!np_ftp_url(arg, user, user_max, pass, sizeof(pass), host, host_max, &up, path, path_max))
			return 0;
		memset(pass, 0, sizeof(pass));
		*port = up;
		return 1;
	}
	at = strchr(arg, '@');
	if (!at || at == arg) return 0;
	colon = strchr(at + 1, ':');
	if (!colon || colon == at + 1) return 0;
	if (!copy_part(user, user_max, arg, (int)(at - arg))) return 0;
	if (!copy_part(host, host_max, at + 1, (int)(colon - at - 1))) return 0;
	p = colon + 1;
	if (isdigit((unsigned char)*p))
	{
		const char* q = p;
		while (isdigit((unsigned char)*q)) q++;
		if (*q == ':')
		{
			/* user@host:port:/path */
			if (!parse_port(&p, &pv)) return 0;
			*port = pv;
			p++;
		}
	}
	return copy_part(path, path_max, p, (int)strlen(p));
}

int np_ftp_reply(const char* line, int len, int* first)
{
	int code;
	if (len >= 4 && line[0] >= '1' && line[0] <= '5' &&
	    isdigit((unsigned char)line[1]) && isdigit((unsigned char)line[2]))
	{
		code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
		if (*first == -1)
		{
			*first = code;
			return line[3] == '-' ? 0 : code;
		}
		if (code == *first && line[3] == ' ') return code;
		return 0;
	}
	if (*first == -1) return -1;
	return 0;
}
