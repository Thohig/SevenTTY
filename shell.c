/*
 * SevenTTY - local shell command interpreter
 *
 * Maps Unix-like commands to classic Mac OS Toolbox equivalents.
 * Runs inside a vterm session tab with no network connection.
 *
 * Copyright (c) 2020 by cy384 <cy384@cy384.com>
 * See LICENSE file for details
 */

#include "app.h"
#include "shell.h"
#include "sshd_mac.h"
#include "macbinary.h"
#include "binhex.h"
#include "rsrcfork.h"
#include "console.h"
#include "debug.h"
#include "net.h"
#include "telnet.h"
#include "runlog.h"
#include "input.h"
#include "lineprompt.h"

#include <Files.h>
#include <Folders.h>
#include <Devices.h>
#include <Video.h>
#include <Gestalt.h>
#include <DateTimeUtils.h>
#include <MacMemory.h>
#include <Processes.h>
#include <TextUtils.h>
#include <Threads.h>
#include <Aliases.h>
#include <AppleEvents.h>
#include <AERegistry.h>
#include <ShutDown.h>
#include <CodeFragments.h>
#include <Components.h>
#include <OSA.h>
#include <AppleScript.h>
#include <MachineExceptions.h>
#include <Timer.h>
#include <NameRegistry.h>
#include <PCI.h>
#include <stdarg.h>

#include <mbedtls/md5.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

/* timeout notifier for blocking OT calls in main thread (ping, host) */
#define OT_TIMEOUT_TICKS  600  /* 10 seconds at 60 ticks/sec */

static unsigned long ot_timeout_deadline = 0;
static ProviderRef ot_timeout_provider = nil;

pascal void shell_ot_timeout_notifier(void* context, OTEventCode event,
                                      OTResult result, void* cookie)
{
	(void)context;
	(void)result;
	(void)cookie;
	if (event == kOTSyncIdleEvent)
	{
		YieldToAnyThread();
		if (ot_timeout_deadline > 0 &&
		    TickCount() > ot_timeout_deadline &&
		    ot_timeout_provider != nil)
		{
			OTCancelSynchronousCalls(ot_timeout_provider, kOTCanceledErr);
		}
	}
}

/* max arguments for a command */
#define MAX_ARGS 64

/* forward declarations */
void shell_prompt(int idx);
static void shell_execute(int idx, char* line);
static void shell_execute_one(int idx, char* line);
static void shell_dispatch(int idx, int argc, char* argv[]);
static void copy_cstr_trunc(char* dst, size_t dst_size, const char* src);
static OSType parse_ostype(const char* s);
static void shell_complete(int idx);
static void ls_show_file(int idx, FSSpec* tspec, int long_fmt);
static void ls_show_dir(int idx, short vRef, long dID, int long_fmt, int show_all);
static int local_shell_worker_active(const struct session* s);

/* ------------------------------------------------------------------ */
/* utility: write a C string into the session's vterm                 */
/* ------------------------------------------------------------------ */

/* Mac Roman bytes 0x80-0xFF to Unicode codepoints.
   Used to convert local shell output to UTF-8 for vterm. */
static int g_next_remote = 0;
static int g_next_log = 0;
static unsigned long g_last_local_key = 0;   /* someone typing at the Mac itself */

static const unsigned short mac_roman_to_unicode[128] = {
	0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1,
	0x00E0, 0x00E2, 0x00E4, 0x00E3, 0x00E5, 0x00E7, 0x00E9, 0x00E8,
	0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3,
	0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC,
	0x2020, 0x00B0, 0x00A2, 0x00A3, 0x00A7, 0x2022, 0x00B6, 0x00DF,
	0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
	0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211,
	0x220F, 0x03C0, 0x222B, 0x00AA, 0x00BA, 0x2126, 0x00E6, 0x00F8,
	0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB,
	0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153,
	0x2013, 0x2014, 0x201C, 0x201D, 0x2018, 0x2019, 0x00F7, 0x25CA,
	0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
	0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1,
	0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF, 0x00CC, 0x00D3, 0x00D4,
	0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC,
	0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7
};

/* ------------------------------------------------------------------ */
/* exit status of the last command (for "&&", "||" and ssh exec)      */
/* ------------------------------------------------------------------ */

/* Without touching every command: a command that prints a line starting
   with its own name and a colon ("cat: file not found") has failed (1);
   one that prints "usage: ..." got wrong arguments (2). Commands whose
   normal output looks like that, or that know better (run, grep, cmp,
   sshd), call shell_set_status() after printing; the last one wins. */
static struct
{
	int status;
	int prev;           /* status before this command ("exit" returns it) */
	char cmd[32];
	char line[48];
	int line_len, line_done;
} st[MAX_SESSIONS];

static void st_judge(int idx)
{
	size_t n = strlen(st[idx].cmd);
	char* l = st[idx].line;
	l[st[idx].line_len] = 0;
	st[idx].line_done = 1;
	if (n == 0 || strcmp(st[idx].cmd, "sshd") == 0) return;   /* sshd sets its own */
	if (strncmp(l, "usage: ", 7) == 0) { st[idx].status = 2; return; }
	if (strncmp(l, st[idx].cmd, n) != 0 || l[n] != ':' || l[n + 1] != ' ') return;
	if (strncmp(l + n + 2, "note:", 5) == 0 || strncmp(l + n + 2, "warning:", 8) == 0) return;
	st[idx].status = 1;
}

static void st_watch(int idx, const char* p, size_t len)
{
	size_t i;
	if (idx < 0 || idx >= MAX_SESSIONS || !st[idx].cmd[0]) return;
	for (i = 0; i < len; i++)
	{
		char c = p[i];
		if (c == '\r' || c == '\n')
		{
			if (!st[idx].line_done && st[idx].line_len > 0) st_judge(idx);
			st[idx].line_len = 0; st[idx].line_done = 0;
			continue;
		}
		if (st[idx].line_done) continue;
		st[idx].line[st[idx].line_len++] = c;
		if (st[idx].line_len == (int)sizeof(st[idx].line) - 1) st_judge(idx);
	}
}

static void st_begin(int idx, const char* cmd)
{
	st[idx].prev = shell_get_status(idx);
	st[idx].status = 0;
	st[idx].line_len = 0;
	st[idx].line_done = 0;
	copy_cstr_trunc(st[idx].cmd, sizeof(st[idx].cmd), cmd);
}

void shell_set_status(int idx, int status)
{
	if (idx < 0 || idx >= MAX_SESSIONS) return;
	/* a line still being collected was printed before this call */
	if (!st[idx].line_done && st[idx].line_len > 0) st_judge(idx);
	st[idx].status = status;
}

int shell_get_status(int idx)
{
	if (idx < 0 || idx >= MAX_SESSIONS) return 0;
	if (!st[idx].line_done && st[idx].line_len > 0) st_judge(idx);   /* last line without newline */
	return st[idx].status;
}

/* terminal output goes to the local vterm and, for ssh-server sessions,
   to the remote client as well */
static void term_write(int idx, VTerm* vt, const char* buf, size_t len)
{
	st_watch(idx, buf, len);
	if (vt) vterm_input_write(vt, buf, len);
	if (sessions[idx].remote) sshd_mac_output(idx, buf, len);
}

/* term_write() for other files: console printf_s and nc's received data.
   buf holds terminal bytes already (no Mac Roman conversion). The caller
   writes the redirect file and tests redir_quiet; judge = 0 keeps the
   bytes away from the exit-status rule (data from an nc peer). */
void shell_term_out(int idx, const char* buf, size_t len, int judge)
{
	VTerm* vt;
	if (idx < 0 || idx >= MAX_SESSIONS || buf == NULL || len == 0) return;
	vt = sessions[idx].vterm;
	if (!vt && !sessions[idx].remote) return;
	if (judge)
	{
		term_write(idx, vt, buf, len);
		return;
	}
	if (vt) vterm_input_write(vt, buf, len);
	if (sessions[idx].remote) sshd_mac_output(idx, buf, len);
}

/* formatted output to a session (console.h): the redirect file, then
   the terminal and the ssh client.  Here rather than in console.c, so
   the background sshd, which has no console.c, shares it. */
void printf_s(int session_idx, const char* str, ...)
{
	char buf[512];
	int len;
	va_list args;
	struct session* s;

	if (session_idx < 0 || session_idx >= MAX_SESSIONS) return;
	s = &sessions[session_idx];
	/* an ssh-server session may have no vterm (headless exec, the daemon) */
	if (s->vterm == NULL && !s->remote) return;

	va_start(args, str);
	len = vsnprintf(buf, sizeof(buf), str, args);
	va_end(args);

	if (len <= 0) return;
	if (len >= (int)sizeof(buf)) len = (int)sizeof(buf) - 1;

	/* write to redirect file if active */
	if (s->redir_refnum != 0)
	{
		long count = len;
		FSWrite(s->redir_refnum, &count, buf);
	}

	/* write to terminal and ssh client (unless quiet redirect) */
	if (!s->redir_quiet)
		shell_term_out(session_idx, buf, (size_t)len, 1);
}

/* Write Mac Roman data to vterm as UTF-8.  Bytes 0x00-0x7F pass through
   unchanged (ASCII = UTF-8).  Bytes 0x80-0xFF are looked up in the Mac
   Roman table and encoded as multi-byte UTF-8. */
static void vt_write_mr(int idx, const char* s, size_t len)
{
	char buf[512];
	int bi = 0;
	size_t i;
	const unsigned char* p = (const unsigned char*)s;
	VTerm* vt = sessions[idx].vterm;

	if (!vt && !sessions[idx].remote) return;

	for (i = 0; i < len; i++)
	{
		unsigned char ch = p[i];
		if (ch < 0x80)
		{
			buf[bi++] = ch;
		}
		else
		{
			unsigned short cp = mac_roman_to_unicode[ch - 0x80];
			if (cp < 0x80)
			{
				buf[bi++] = (char)cp;
			}
			else if (cp < 0x800)
			{
				buf[bi++] = 0xC0 | (cp >> 6);
				buf[bi++] = 0x80 | (cp & 0x3F);
			}
			else
			{
				buf[bi++] = 0xE0 | (cp >> 12);
				buf[bi++] = 0x80 | ((cp >> 6) & 0x3F);
				buf[bi++] = 0x80 | (cp & 0x3F);
			}
		}
		if (bi >= 508)
		{
			term_write(idx, vt, buf, bi);
			bi = 0;
		}
	}
	if (bi > 0)
		term_write(idx, vt, buf, bi);
}

static void redir_write(int idx, const char* s, size_t len)
{
	short ref = sessions[idx].redir_refnum;
	if (ref != 0)
	{
		long count = (long)len;
		FSWrite(ref, &count, s);
	}
}

static void vt_write(int idx, const char* s)
{
	size_t len = strlen(s);
	redir_write(idx, s, len);
	if (!sessions[idx].redir_quiet && (sessions[idx].vterm || sessions[idx].remote))
		vt_write_mr(idx, s, len);
}

static void copy_cstr_trunc(char* dst, size_t dst_size, const char* src)
{
	size_t n;
	if (dst_size == 0) return;
	if (src == NULL) { dst[0] = '\0'; return; }
	n = strlen(src);
	if (n >= dst_size) n = dst_size - 1;
	if (n > 0) memcpy(dst, src, n);
	dst[n] = '\0';
}

static void vt_write_n(int idx, const char* s, size_t n)
{
	redir_write(idx, s, n);
	if (!sessions[idx].redir_quiet && (sessions[idx].vterm || sessions[idx].remote))
		vt_write_mr(idx, s, n);
}

/* printf_s() from console.c once wrote only to the local vterm (so
   "peek: access fault" came back empty with status 0); it now goes
   through shell_term_out(), but passes bytes on unconverted. In the
   shell every formatted line goes the vt_write() way instead: Mac Roman
   to UTF-8, redirect file, client and exit-status rule. */
static void shell_printf(int idx, const char* fmt, ...)
{
	char buf[512];
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (len <= 0) return;
	if (len >= (int)sizeof(buf)) len = (int)sizeof(buf) - 1;
	vt_write_n(idx, buf, (size_t)len);
}
#define printf_s shell_printf

static void vt_char(int idx, char c)
{
	unsigned char uc = (unsigned char)c;
	redir_write(idx, &c, 1);
	if (sessions[idx].redir_quiet) return;
	if (!sessions[idx].vterm && !sessions[idx].remote) return;
	if (uc < 0x80)
	{
		term_write(idx, sessions[idx].vterm, &c, 1);
	}
	else
	{
		char buf[4];
		unsigned short cp = mac_roman_to_unicode[uc - 0x80];
		int len = 0;
		if (cp < 0x80)
		{
			buf[0] = (char)cp;
			len = 1;
		}
		else if (cp < 0x800)
		{
			buf[0] = 0xC0 | (cp >> 6);
			buf[1] = 0x80 | (cp & 0x3F);
			len = 2;
		}
		else
		{
			buf[0] = 0xE0 | (cp >> 12);
			buf[1] = 0x80 | ((cp >> 6) & 0x3F);
			buf[2] = 0x80 | (cp & 0x3F);
			len = 3;
		}
		term_write(idx, sessions[idx].vterm, buf, len);
	}
}

/* simple integer-to-string for printf_s %d (which exists but let's
   have our own for formatting with commas etc.) */
static void vt_print_long(int idx, long val)
{
	char buf[32];
	int neg = 0;
	int i = 30;

	buf[31] = '\0';

	if (val == 0) { vt_write(idx, "0"); return; }
	if (val < 0) { neg = 1; val = -val; }

	while (val > 0 && i > 0)
	{
		buf[i--] = '0' + (val % 10);
		val /= 10;
	}
	if (neg) buf[i--] = '-';

	vt_write(idx, buf + i + 1);
}

/* ------------------------------------------------------------------ */
/* path helpers                                                       */
/* ------------------------------------------------------------------ */

/* get the name of the current directory as a C string */
static void get_dir_name(short vRefNum, long dirID, char* out, int maxlen)
{
	CInfoPBRec pb;
	Str255 name;

	memset(&pb, 0, sizeof(pb));
	name[0] = 0;
	pb.dirInfo.ioNamePtr = name;
	pb.dirInfo.ioVRefNum = vRefNum;
	pb.dirInfo.ioDrDirID = dirID;
	pb.dirInfo.ioFDirIndex = -1;

	if (PBGetCatInfoSync(&pb) == noErr)
	{
		int len = name[0];
		if (len > maxlen - 1) len = maxlen - 1;
		memcpy(out, name + 1, len);
		out[len] = '\0';
	}
	else
	{
		strncpy(out, "???", maxlen);
	}
}

/* build a full HFS path for the current directory */
static void get_full_path(short vRefNum, long dirID, char* out, int maxlen)
{
	/* walk parent chain and build path */
	char parts[32][64];
	int depth = 0;
	CInfoPBRec pb;
	Str255 name;
	long curDir = dirID;
	OSErr err;

	while (depth < 32)
	{
		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.dirInfo.ioNamePtr = name;
		pb.dirInfo.ioVRefNum = vRefNum;
		pb.dirInfo.ioDrDirID = curDir;
		pb.dirInfo.ioFDirIndex = -1;

		err = PBGetCatInfoSync(&pb);
		if (err != noErr) break;

		{
			int len = name[0];
			if (len > 63) len = 63;
			memcpy(parts[depth], name + 1, len);
			parts[depth][len] = '\0';
		}
		depth++;

		if (pb.dirInfo.ioDrDirID == fsRtDirID) break;
		curDir = pb.dirInfo.ioDrParID;
	}

	/* assemble in reverse */
	out[0] = '\0';
	{
		int i;
		for (i = depth - 1; i >= 0; i--)
		{
			if (strlen(out) + strlen(parts[i]) + 2 >= (size_t)maxlen) break;
			strcat(out, parts[i]);
			strcat(out, ":");
		}
	}
}

/* resolve a user-typed path (may use / as separator) to vRefNum+dirID+name.
   returns noErr on success, populates spec. */
static OSErr resolve_path(int idx, const char* path, FSSpec* spec)
{
	struct session* s = &sessions[idx];
	Str255 pname;
	char hfs_path[512];
	int i, j;

	if (path == NULL || path[0] == '\0')
		return fnfErr;

	/* strip leading "./" — HFS has no "." for current directory */
	while (path[0] == '.' && path[1] == '/')
		path += 2;

	/* bare "." means current directory */
	if (path[0] == '.' && path[1] == '\0')
		return FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, "\p", spec);

	/* a path with / is split into components: "a/b" -> ":a:b", and each
	   ".." adds a colon (HFS "::" is the parent), so "../x" -> "::x" and
	   "../../x" -> ":::x".  "." components are dropped.  A leading / keeps
	   its old meaning (the current folder), it is not the volume root. */
	if (strchr(path, '/') != NULL)
	{
		const char* p = path;
		j = 0;
		hfs_path[j++] = ':';
		while (*p && j < 500)
		{
			const char* e = p;
			int n;
			while (*e && *e != '/') e++;
			n = (int)(e - p);
			if (n == 2 && p[0] == '.' && p[1] == '.')
				hfs_path[j++] = ':';
			else if (n > 0 && !(n == 1 && p[0] == '.'))
			{
				if (j + n + 1 >= 510) break;
				if (hfs_path[j - 1] != ':') hfs_path[j++] = ':';
				memcpy(hfs_path + j, p, n);
				j += n;
			}
			p = *e ? e + 1 : e;
		}
		hfs_path[j] = '\0';
	}
	else
	{
		for (i = 0, j = 0; path[i] != '\0' && j < 510; i++)
			hfs_path[j++] = path[i];
		hfs_path[j] = '\0';
	}

	/* handle ".." -> parent */
	if (strcmp(hfs_path, "..") == 0)
		strcpy(hfs_path, "::");

	/* "Disk:" (one colon, at the end) is the root of that disk */
	{
		int plen = strlen(hfs_path);
		if (plen > 1 && hfs_path[0] != ':' && strchr(hfs_path, ':') == hfs_path + plen - 1)
		{
			if (plen > 255) plen = 255;
			pname[0] = plen;
			memcpy(pname + 1, hfs_path, plen);
			if (FSMakeFSSpec(0, 0, pname, spec) == noErr) return noErr;
		}
	}

	/* strip a trailing : unless the path is only colons (":", "::", ...) */
	{
		int plen = strlen(hfs_path);
		if (plen > 1 && hfs_path[plen - 1] == ':' && strspn(hfs_path, ":") != (size_t)plen)
			hfs_path[--plen] = '\0';
	}

	/* "volume:folder:file" (a colon, but not first) is tried relative to
	   the current folder first, as before ("folder:file"), and as a full
	   path when no such folder is here (e.g. "untitled:System Folder") */
	if (hfs_path[0] != ':' && strchr(hfs_path, ':') != NULL)
	{
		OSErr err;
		int len = strlen(hfs_path);
		if (len > 254) len = 254;
		pname[0] = len + 1;
		pname[1] = ':';
		memcpy(pname + 2, hfs_path, len);
		err = FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, spec);
		if (err == noErr || err == fnfErr) return err;
		pname[0] = len;
		memcpy(pname + 1, hfs_path, len);
		return FSMakeFSSpec(0, 0, pname, spec);
	}

	/* convert to pascal string */
	{
		int len = strlen(hfs_path);
		if (len > 255) len = 255;
		pname[0] = len;
		memcpy(pname + 1, hfs_path, len);
	}

	return FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, spec);
}

/* Resolve path and follow Finder aliases.  Like resolve_path but also
   resolves aliases to their targets.  No-op if file is not an alias. */
static OSErr resolve_path_alias(int idx, const char* path, FSSpec* spec)
{
	OSErr err;
	Boolean isFolder, wasAlias;
	err = resolve_path(idx, path, spec);
	if (err != noErr) return err;
	err = ResolveAliasFile(spec, true, &isFolder, &wasAlias);
	return err;
}

/* check if an FSSpec points to a directory */
static int is_directory(FSSpec* spec)
{
	CInfoPBRec pb;
	memset(&pb, 0, sizeof(pb));
	pb.hFileInfo.ioNamePtr = spec->name;
	pb.hFileInfo.ioVRefNum = spec->vRefNum;
	pb.hFileInfo.ioDirID = spec->parID;
	pb.hFileInfo.ioFDirIndex = 0;

	if (PBGetCatInfoSync(&pb) != noErr) return 0;
	return (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
}

/* get the dirID for a directory FSSpec */
static long get_dir_id(FSSpec* spec)
{
	CInfoPBRec pb;
	memset(&pb, 0, sizeof(pb));
	pb.dirInfo.ioNamePtr = spec->name;
	pb.dirInfo.ioVRefNum = spec->vRefNum;
	pb.dirInfo.ioDrDirID = spec->parID;
	pb.dirInfo.ioFDirIndex = 0;

	if (PBGetCatInfoSync(&pb) != noErr) return 0;
	return pb.dirInfo.ioDrDirID;
}

/* ------------------------------------------------------------------ */
/* argument parsing                                                   */
/* ------------------------------------------------------------------ */

/* parse a command line into argc/argv, handling quoting and backslash escapes.
   modifies line in-place to collapse escape sequences.  lit (may be NULL)
   gets 1 for an argument whose * and ? are literal: quoted, or escaped
   as \* and \? */
static int parse_args(char* line, char* argv[], unsigned char lit[], int max_args)
{
	int argc = 0;
	char* p = line;

	while (*p && argc < max_args)
	{
		/* skip whitespace */
		while (*p == ' ' || *p == '\t') p++;
		if (*p == '\0') break;
		if (lit) lit[argc] = (*p == '"' || *p == '\'');

		if (*p == '"')
		{
			/* quoted arg */
			p++;
			argv[argc++] = p;
			while (*p && *p != '"') p++;
			if (*p == '"') *p++ = '\0';
		}
		else if (*p == '\'')
		{
			p++;
			argv[argc++] = p;
			while (*p && *p != '\'') p++;
			if (*p == '\'') *p++ = '\0';
		}
		else
		{
			/* unquoted arg: handle backslash-escaped spaces */
			char* dst = p;
			argv[argc++] = dst;
			while (*p)
			{
				if (*p == '\\' && *(p+1) == ' ')
				{
					/* escaped space: collapse to literal space */
					*dst++ = ' ';
					p += 2;
				}
				else if (*p == '\\' && (*(p+1) == '*' || *(p+1) == '?'))
				{
					/* escaped wildcard: a literal * or ? in a file name */
					*dst++ = *(p+1);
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

/* ------------------------------------------------------------------ */
/* date formatting helper                                             */
/* ------------------------------------------------------------------ */

static void format_date(unsigned long secs, char* out, int maxlen)
{
	DateTimeRec dt;
	static const char* months[] = {
		"Jan","Feb","Mar","Apr","May","Jun",
		"Jul","Aug","Sep","Oct","Nov","Dec"
	};

	SecondsToDate(secs, &dt);

	if (dt.month < 1 || dt.month > 12) dt.month = 1;

	snprintf(out, maxlen, "%s %2d %02d:%02d %d",
		months[dt.month - 1], dt.day,
		dt.hour, dt.minute, dt.year);
}

/* ------------------------------------------------------------------ */
/* type/creator helper                                                */
/* ------------------------------------------------------------------ */

static int lookup_ext_type(const char* filename, OSType* type, OSType* creator);

static void ostype_to_str(OSType t, char* out)
{
	out[0] = (t >> 24) & 0xFF;
	out[1] = (t >> 16) & 0xFF;
	out[2] = (t >> 8)  & 0xFF;
	out[3] = t & 0xFF;
	out[4] = '\0';

	/* replace non-printable with '?' */
	{
		int i;
		for (i = 0; i < 4; i++)
			if (out[i] < 32 || out[i] > 126) out[i] = '?';
	}
}

static OSType str_to_ostype(const char* s)
{
	char buf[4] = { ' ', ' ', ' ', ' ' };
	int i;
	for (i = 0; i < 4 && s[i]; i++) buf[i] = s[i];
	return ((OSType)buf[0] << 24) | ((OSType)buf[1] << 16) |
	       ((OSType)buf[2] << 8) | (OSType)buf[3];
}

/* ------------------------------------------------------------------ */
/* commands                                                           */
/* ------------------------------------------------------------------ */

/* an application: 'APPL', or 'appe' (background-only, as in Extensions) */
static int is_app_type(OSType t)
{
	return t == 'APPL' || t == 'appe';
}

/* return ANSI color escape for a file entry */
static const char* ls_color(int is_dir, int is_locked, int is_invis, OSType ftype)
{
	if (is_dir)                return "\033[1;34m"; /* bold blue */
	if (is_invis)              return "\033[2m";     /* dim */
	if (is_locked)             return "\033[1;31m"; /* bold red */
	if (is_app_type(ftype))    return "\033[1;32m"; /* APPL, appe: bold green */
	return "";
}

/* simple glob match: supports * and ? only, case-insensitive */
static int glob_match(const char* pattern, const char* str)
{
	while (*pattern)
	{
		if (*pattern == '*')
		{
			pattern++;
			if (!*pattern) return 1; /* trailing * matches everything */
			while (*str)
			{
				if (glob_match(pattern, str)) return 1;
				str++;
			}
			return 0;
		}
		else if (*pattern == '?')
		{
			if (!*str) return 0;
			pattern++;
			str++;
		}
		else
		{
			if (tolower((unsigned char)*pattern) != tolower((unsigned char)*str))
				return 0;
			pattern++;
			str++;
		}
	}
	return *str == '\0';
}

/* ls with glob pattern: enumerate directory, filter by pattern */
/* resolve glob base directory + pattern; returns 0 on success */
static int glob_resolve_dir(int idx, const char* target,
	short* out_vRef, long* out_dID, const char** out_pattern)
{
	struct session* s = &sessions[idx];
	const char* last_sep = strrchr(target, ':');
	if (last_sep)
	{
		char dir_path[256];
		int dlen = (int)(last_sep - target);
		if (dlen > 255) dlen = 255;
		memcpy(dir_path, target, dlen);
		dir_path[dlen] = '\0';

		FSSpec dir_spec;
		OSErr e = resolve_path_alias(idx, dir_path, &dir_spec);
		if (e != noErr || !is_directory(&dir_spec)) return -1;
		*out_vRef = dir_spec.vRefNum;
		*out_dID = get_dir_id(&dir_spec);
		*out_pattern = last_sep + 1;
	}
	else
	{
		*out_vRef = s->shell_vRefNum;
		*out_dID = s->shell_dirID;
		*out_pattern = target;
	}
	return 0;
}

/* ls glob: mode 0 = files only, mode 1 = expand dirs with headers */
static void cmd_ls_glob(int idx, const char* target, int long_fmt,
	int show_all, int mode)
{
	short vRef;
	long dID;
	const char* pattern;

	if (glob_resolve_dir(idx, target, &vRef, &dID, &pattern) != 0)
	{
		if (mode == 0)
		{
			vt_write(idx, "ls: cannot access '");
			vt_write(idx, target);
			vt_write(idx, "': not found\r\n");
		}
		return;
	}

	CInfoPBRec pb;
	Str255 name;
	short index;

	for (index = 1; ; index++)
	{
		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = vRef;
		pb.hFileInfo.ioDirID = dID;
		pb.hFileInfo.ioFDirIndex = index;

		if (PBGetCatInfoSync(&pb) != noErr) break;

		char name_c[256];
		{
			int nl = name[0];
			if (nl > 255) nl = 255;
			memcpy(name_c, name + 1, nl);
			name_c[nl] = '\0';
		}

		int is_dir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
		int is_invis = 0;
		if (is_dir)
			is_invis = (pb.dirInfo.ioDrUsrWds.frFlags & kIsInvisible) != 0;
		else
			is_invis = (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) != 0;

		if (!show_all && (is_invis || name_c[0] == '.')) continue;
		if (!glob_match(pattern, name_c)) continue;

		if (mode == 0 && is_dir) continue;  /* files pass: skip dirs */
		if (mode == 1 && !is_dir) continue; /* dirs pass: skip files */

		if (mode == 0)
		{
			/* show as file entry with parent path prefix */
			FSSpec fspec;
			fspec.vRefNum = vRef;
			fspec.parID = dID;
			fspec.name[0] = name[0];
			memcpy(fspec.name + 1, name + 1, name[0]);

			if (long_fmt)
			{
				/* long format: show metadata then prefixed name */
				ls_show_file(idx, &fspec, long_fmt);
			}
			else
			{
				/* short format: prefix with parent path */
				const char* last_sep = strrchr(target, ':');
				if (last_sep)
				{
					char prefix[256];
					int plen = (int)(last_sep - target) + 1;
					if (plen > 255) plen = 255;
					memcpy(prefix, target, plen);
					prefix[plen] = '\0';

					int is_locked2 = (pb.hFileInfo.ioFlAttrib & 0x01) != 0;
					OSType ftype2 = pb.hFileInfo.ioFlFndrInfo.fdType;
					const char* color = ls_color(0, is_locked2, is_invis, ftype2);
					if (*color) vt_write(idx, color);
					vt_write(idx, prefix);
					vt_write(idx, name_c);
					if (*color) vt_write(idx, "\033[0m");
					vt_write(idx, "\r\n");
				}
				else
				{
					ls_show_file(idx, &fspec, 0);
				}
			}
		}
		else
		{
			/* mode 1: expand directory with full path header */
			long sub_dID = pb.dirInfo.ioDrDirID;
			vt_write(idx, "\r\n");
			/* include parent path prefix from glob target */
			{
				const char* last_sep = strrchr(target, ':');
				if (last_sep)
				{
					char prefix[256];
					int plen = (int)(last_sep - target) + 1; /* include the : */
					if (plen > 255) plen = 255;
					memcpy(prefix, target, plen);
					prefix[plen] = '\0';
					vt_write(idx, prefix);
				}
			}
			vt_write(idx, name_c);
			vt_write(idx, ":\r\n");
			ls_show_dir(idx, vRef, sub_dID, long_fmt, show_all);
		}
	}
}

/* check if a glob has any matches of a given type (0=files, 1=dirs) */
static int glob_has_type(int idx, const char* target, int show_all, int want_dir)
{
	short vRef;
	long dID;
	const char* pattern;

	if (glob_resolve_dir(idx, target, &vRef, &dID, &pattern) != 0)
		return 0;

	CInfoPBRec pb;
	Str255 name;
	short index;

	for (index = 1; ; index++)
	{
		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = vRef;
		pb.hFileInfo.ioDirID = dID;
		pb.hFileInfo.ioFDirIndex = index;

		if (PBGetCatInfoSync(&pb) != noErr) break;

		char name_c[256];
		{
			int nl = name[0];
			if (nl > 255) nl = 255;
			memcpy(name_c, name + 1, nl);
			name_c[nl] = '\0';
		}

		int is_dir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
		int is_invis = 0;
		if (is_dir)
			is_invis = (pb.dirInfo.ioDrUsrWds.frFlags & kIsInvisible) != 0;
		else
			is_invis = (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) != 0;

		if (!show_all && (is_invis || name_c[0] == '.')) continue;
		if (!glob_match(pattern, name_c)) continue;

		if (want_dir && is_dir) return 1;
		if (!want_dir && !is_dir) return 1;
	}
	return 0;
}

/* list a single file entry with optional long format */
static void ls_show_file(int idx, FSSpec* tspec, int long_fmt)
{
	CInfoPBRec pb;
	memset(&pb, 0, sizeof(pb));
	pb.hFileInfo.ioNamePtr = tspec->name;
	pb.hFileInfo.ioVRefNum = tspec->vRefNum;
	pb.hFileInfo.ioDirID = tspec->parID;
	pb.hFileInfo.ioFDirIndex = 0;

	if (PBGetCatInfoSync(&pb) != noErr) return;

	int is_dir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
	int is_invis = 0;
	int is_locked = 0;
	OSType ftype = 0;

	if (is_dir)
		is_invis = (pb.dirInfo.ioDrUsrWds.frFlags & kIsInvisible) != 0;
	else
	{
		is_invis = (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) != 0;
		is_locked = (pb.hFileInfo.ioFlAttrib & 0x01) != 0;
		ftype = pb.hFileInfo.ioFlFndrInfo.fdType;
	}

	if (long_fmt)
	{
		char perm[5], type_s[5], crea_s[5], date_s[32];
		char sizebuf[24];

		if (is_dir)
		{
			strcpy(perm, "drw-");
			strcpy(type_s, "fold");
			strcpy(crea_s, "MACS");
			format_date(pb.dirInfo.ioDrMdDat, date_s, sizeof(date_s));
			snprintf(sizebuf, sizeof(sizebuf), "%7d", (int)pb.dirInfo.ioDrNmFls);
		}
		else
		{
			perm[0] = '-';
			perm[1] = 'r';
			perm[2] = is_locked ? '-' : 'w';
			perm[3] = is_invis ? 'i' : '-';
			perm[4] = '\0';
			ostype_to_str(ftype, type_s);
			ostype_to_str(pb.hFileInfo.ioFlFndrInfo.fdCreator, crea_s);
			format_date(pb.hFileInfo.ioFlMdDat, date_s, sizeof(date_s));
			snprintf(sizebuf, sizeof(sizebuf), "%7ld",
				pb.hFileInfo.ioFlLgLen + pb.hFileInfo.ioFlRLgLen);
		}

		vt_write(idx, perm);
		vt_write(idx, "  ");
		vt_write(idx, type_s);
		vt_write(idx, "/");
		vt_write(idx, crea_s);
		vt_write(idx, " ");
		vt_write(idx, sizebuf);
		vt_write(idx, "  ");
		vt_write(idx, date_s);
		vt_write(idx, "  ");
	}

	{
		char name_c[64];
		int len = tspec->name[0];
		if (len > 63) len = 63;
		memcpy(name_c, tspec->name + 1, len);
		name_c[len] = '\0';

		const char* color = ls_color(is_dir, is_locked, is_invis, ftype);
		if (*color) vt_write(idx, color);
		vt_write(idx, name_c);
		if (is_dir) vt_write(idx, "/");
		if (*color) vt_write(idx, "\033[0m");
	}
	vt_write(idx, "\r\n");
}

/* list contents of a directory */
static void ls_show_dir(int idx, short vRef, long dID, int long_fmt, int show_all)
{
	CInfoPBRec pb;
	Str255 name;
	short index;
	int size_width = 7; /* minimum width */

	/* first pass for long format: find max size to auto-size column */
	if (long_fmt)
	{
		for (index = 1; ; index++)
		{
			memset(&pb, 0, sizeof(pb));
			name[0] = 0;
			pb.hFileInfo.ioNamePtr = name;
			pb.hFileInfo.ioVRefNum = vRef;
			pb.hFileInfo.ioDirID = dID;
			pb.hFileInfo.ioFDirIndex = index;

			if (PBGetCatInfoSync(&pb) != noErr) break;

			int is_dir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
			int is_invis = 0;
			if (is_dir)
				is_invis = (pb.dirInfo.ioDrUsrWds.frFlags & kIsInvisible) != 0;
			else
				is_invis = (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) != 0;

			if (!show_all && (is_invis || name[1] == '.')) continue;

			long sz;
			if (is_dir)
				sz = (long)pb.dirInfo.ioDrNmFls;
			else
				sz = pb.hFileInfo.ioFlLgLen + pb.hFileInfo.ioFlRLgLen;

			/* count digits */
			{
				long tmp = sz;
				int digits = 1;
				while (tmp >= 10) { tmp /= 10; digits++; }
				if (digits > size_width) size_width = digits;
			}
		}
	}

	/* main pass: display entries */
	for (index = 1; ; index++)
	{
		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = vRef;
		pb.hFileInfo.ioDirID = dID;
		pb.hFileInfo.ioFDirIndex = index;

		if (PBGetCatInfoSync(&pb) != noErr) break;

		char name_c[256];
		{
			int len = name[0];
			if (len > 255) len = 255;
			memcpy(name_c, name + 1, len);
			name_c[len] = '\0';
		}

		int is_dir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
		int is_invis = 0;

		if (is_dir)
			is_invis = (pb.dirInfo.ioDrUsrWds.frFlags & kIsInvisible) != 0;
		else
			is_invis = (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) != 0;

		if (!show_all && (is_invis || name_c[0] == '.')) continue;

		if (long_fmt)
		{
			char perm[5];
			char type_s[5], crea_s[5], date_s[32];
			char sizebuf[24];
			char fmt[16];

			snprintf(fmt, sizeof(fmt), "%%%dld", size_width);

			if (is_dir)
			{
				strcpy(perm, "drw-");
				strcpy(type_s, "fold");
				strcpy(crea_s, "MACS");
				format_date(pb.dirInfo.ioDrMdDat, date_s, sizeof(date_s));
				snprintf(sizebuf, sizeof(sizebuf), fmt, (long)pb.dirInfo.ioDrNmFls);
			}
			else
			{
				perm[0] = '-';
				perm[1] = 'r';
				perm[2] = (pb.hFileInfo.ioFlAttrib & 0x01) ? '-' : 'w';
				perm[3] = is_invis ? 'i' : '-';
				perm[4] = '\0';

				ostype_to_str(pb.hFileInfo.ioFlFndrInfo.fdType, type_s);
				ostype_to_str(pb.hFileInfo.ioFlFndrInfo.fdCreator, crea_s);
				format_date(pb.hFileInfo.ioFlMdDat, date_s, sizeof(date_s));
				snprintf(sizebuf, sizeof(sizebuf), fmt,
					pb.hFileInfo.ioFlLgLen + pb.hFileInfo.ioFlRLgLen);
			}

			vt_write(idx, perm);
			vt_write(idx, "  ");
			vt_write(idx, type_s);
			vt_write(idx, "/");
			vt_write(idx, crea_s);
			vt_write(idx, " ");
			vt_write(idx, sizebuf);
			vt_write(idx, "  ");
			vt_write(idx, date_s);
			vt_write(idx, "  ");
		}

		{
			int is_locked = !is_dir && (pb.hFileInfo.ioFlAttrib & 0x01);
			OSType ftype = is_dir ? 0 : pb.hFileInfo.ioFlFndrInfo.fdType;
			const char* color = ls_color(is_dir, is_locked, is_invis, ftype);
			if (color[0]) vt_write(idx, color);
			vt_write(idx, name_c);
			if (is_dir) vt_write(idx, "/");
			if (color[0]) vt_write(idx, "\033[0m");
		}

		vt_write(idx, "\r\n");
	}
}

static int is_glob(const char* s)
{
	return strchr(s, '*') != NULL || strchr(s, '?') != NULL;
}

static void cmd_ls(int idx, int argc, char* argv[])
{
	struct session* s = &sessions[idx];
	int long_fmt = 0;
	int show_all = 0;
	int argi;
	int path_count = 0;

	/* parse flags, count paths */
	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-')
		{
			char* f = argv[argi] + 1;
			while (*f)
			{
				if (*f == 'l') long_fmt = 1;
				else if (*f == 'a') show_all = 1;
				f++;
			}
		}
		else
		{
			path_count++;
		}
	}

	if (path_count == 0)
	{
		ls_show_dir(idx, s->shell_vRefNum, s->shell_dirID, long_fmt, show_all);
		return;
	}

	/* PASS 1: errors for nonexistent non-glob paths + no-match globs */
	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-') continue;
		if (is_glob(argv[argi]))
		{
			/* check if glob has any matches at all */
			if (!glob_has_type(idx, argv[argi], show_all, 0) &&
				!glob_has_type(idx, argv[argi], show_all, 1))
			{
				vt_write(idx, "ls: no match for '");
				vt_write(idx, argv[argi]);
				vt_write(idx, "'\r\n");
			}
		}
		else
		{
			FSSpec tspec;
			OSErr e = resolve_path_alias(idx, argv[argi], &tspec);
			if (e != noErr)
			{
				vt_write(idx, "ls: cannot access '");
				vt_write(idx, argv[argi]);
				vt_write(idx, "': not found\r\n");
			}
		}
	}

	/* PASS 2: file results (non-directory) */
	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-') continue;

		if (is_glob(argv[argi]))
		{
			cmd_ls_glob(idx, argv[argi], long_fmt, show_all, 0);
		}
		else
		{
			FSSpec tspec;
			OSErr e = resolve_path_alias(idx, argv[argi], &tspec);
			if (e != noErr) continue;
			if (!is_directory(&tspec))
				ls_show_file(idx, &tspec, long_fmt);
		}
	}

	/* PASS 3: directory results with headers, each preceded by blank line */
	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-') continue;

		if (is_glob(argv[argi]))
		{
			cmd_ls_glob(idx, argv[argi], long_fmt, show_all, 1);
		}
		else
		{
			FSSpec tspec;
			OSErr e = resolve_path_alias(idx, argv[argi], &tspec);
			if (e != noErr) continue;
			if (is_directory(&tspec))
			{
				vt_write(idx, "\r\n");
				vt_write(idx, argv[argi]);
				vt_write(idx, ":\r\n");
				ls_show_dir(idx, tspec.vRefNum, get_dir_id(&tspec),
							long_fmt, show_all);
			}
		}
	}
}

static void cmd_cd(int idx, int argc, char* argv[])
{
	struct session* s = &sessions[idx];

	if (argc < 2)
	{
		/* cd with no args goes to system disk root */
		short vRef;
		long dID;
		if (FindFolder(kOnSystemDisk, kDesktopFolderType, kDontCreateFolder, &vRef, &dID) == noErr)
		{
			s->shell_vRefNum = vRef;
			s->shell_dirID = fsRtDirID;
		}
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[1], &spec);

	/* fnfErr with parID set means the parent exists but name doesn't,
	   but for ".." resolve_path returns "::" which FSMakeFSSpec handles */
	if (e == fnfErr)
	{
		/* check if it resolves to parent via "::" */
		if (strcmp(argv[1], "..") == 0)
		{
			CInfoPBRec pb;
			Str255 name;
			memset(&pb, 0, sizeof(pb));
			name[0] = 0;
			pb.dirInfo.ioNamePtr = name;
			pb.dirInfo.ioVRefNum = s->shell_vRefNum;
			pb.dirInfo.ioDrDirID = s->shell_dirID;
			pb.dirInfo.ioFDirIndex = -1;

			if (PBGetCatInfoSync(&pb) == noErr)
			{
				if (pb.dirInfo.ioDrDirID != fsRtDirID)
				{
					s->shell_dirID = pb.dirInfo.ioDrParID;
				}
			}
			return;
		}

		vt_write(idx, "cd: no such directory: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	if (e != noErr)
	{
		vt_write(idx, "cd: error accessing path\r\n");
		return;
	}

	if (!is_directory(&spec))
	{
		vt_write(idx, "cd: not a directory: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	s->shell_vRefNum = spec.vRefNum;
	s->shell_dirID = get_dir_id(&spec);
}

static void cmd_pwd(int idx, int argc, char* argv[])
{
	struct session* s = &sessions[idx];
	char path[1024];

	get_full_path(s->shell_vRefNum, s->shell_dirID, path, sizeof(path));
	vt_write(idx, path);
	vt_write(idx, "\r\n");
}

static void cmd_cat(int idx, int argc, char* argv[])
{
	if (argc < 2)
	{
		vt_write(idx, "usage: cat <file>\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "cat: file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	short refNum;
	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "cat: cannot open file\r\n");
		return;
	}

	char buf[512];
	long count;

	while (1)
	{
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);

		if (count > 0)
		{
			/* convert \r to \r\n for terminal display */
			long i;
			for (i = 0; i < count; i++)
			{
				if (buf[i] == '\r')
					vt_write(idx, "\r\n");
				else if (buf[i] == '\n')
					; /* skip bare LF (CR already handled) */
				else
					vt_char(idx, buf[i]);
			}
		}

		if (e == eofErr || e != noErr) break;
	}

	FSClose(refNum);
	vt_write(idx, "\r\n");
}

/* mkdir [-p] <name or path> */
static void cmd_mkdir(int idx, int argc, char* argv[])
{
	FSSpec spec;
	long newDirID;
	OSErr e;
	int parents = 0, ai = 1;

	if (argc > 1 && strcmp(argv[1], "-p") == 0) { parents = 1; ai = 2; }
	if (ai >= argc)
	{
		vt_write(idx, "usage: mkdir [-p] <name or path>\r\n");
		return;
	}

	if (parents)
	{
		/* create every missing folder along the path; a "Disk:..." path
		   starts after the disk name, which must exist */
		char prefix[512];
		const char* p = argv[ai];
		size_t i, n = strlen(p), first = 0;
		if (n >= sizeof(prefix)) { vt_write(idx, "mkdir: path too long\r\n"); return; }
		if (p[0] != ':' && p[0] != '/' && strchr(p, ':') != NULL)
			first = (size_t)(strchr(p, ':') - p) + 1;
		for (i = first; i <= n; i++)
		{
			if (i < n && p[i] != '/' && p[i] != ':') continue;
			if (i == 0 || p[i - 1] == ':' || p[i - 1] == '/') continue;   /* empty or ".." colons */
			memcpy(prefix, p, i);
			prefix[i] = 0;
			if (strcmp(prefix + (i >= 2 ? i - 2 : 0), "..") == 0) continue;
			e = resolve_path(idx, prefix, &spec);
			if (e == noErr)
			{
				if (!is_directory(&spec)) { printf_s(idx, "mkdir: %s is a file\r\n", prefix); return; }
				continue;
			}
			if (e != fnfErr || FSpDirCreate(&spec, smSystemScript, &newDirID) != noErr)
			{
				printf_s(idx, "mkdir: cannot create %s\r\n", prefix);
				return;
			}
		}
		return;
	}

	/* same path rules as the other commands ("a/b", "../x", "HD:x") */
	e = resolve_path(idx, argv[ai], &spec);
	if (e == noErr) { vt_write(idx, "mkdir: already exists\r\n"); return; }
	if (e != fnfErr) { vt_write(idx, "mkdir: parent folder not found (mkdir -p creates it)\r\n"); return; }
	e = FSpDirCreate(&spec, smSystemScript, &newDirID);
	if (e != noErr)
		vt_write(idx, "mkdir: failed to create directory\r\n");
}

/* wait for y/n + Enter, pumping events to keep UI alive */
/* for ssh-server sessions: fetch a key typed by the remote client */
/* a remote session whose client is gone: key-waiting loops must give up */
static int shell_remote_gone(int idx)
{
	return sessions[idx].remote && sshd_mac_no_keys(idx);
}

static int shell_remote_event(int idx, EventRecord* evt)
{
	int k;
	if (!sessions[idx].remote) return 0;
	k = sshd_mac_getkey(idx);
	if (k < 0) return 0;
	memset(evt, 0, sizeof(*evt));
	evt->what = keyDown;
	evt->message = (unsigned long)k;  /* (vkeycode << 8) | charcode */
	return 1;
}

/* an update event during a nested loop: redraw that window */
static void shell_handle_update(EventRecord* evt)
{
	WindowPtr evtWin = (WindowPtr)evt->message;
	struct window_context* ewc = find_window_context(evtWin);
	if (ewc)
	{
		SetPort(evtWin);
		BeginUpdate(evtWin);
		draw_screen(ewc, &(evtWin->portRect));
		EndUpdate(evtWin);
	}
}

/* one turn of a nested key loop on the main thread (y/n, --more--,
   shell_read_line). Returns 1 = a key in *evt, 0 = nothing yet,
   -1 = leave now: quit was asked for, or the ssh client is gone.
   High-level events are taken and dispatched as in the main loop: the
   handlers (app.c) ignore oapp/odoc/pdoc, and ae_quit sets
   exit_requested, so the reply goes back and the Finder's Shut Down does
   not wait on us. Leaving an odoc at the head of the queue would hide a
   quit behind it. A remote session takes keys only from its client: keys typed at
   the Mac are dropped. Waits with WaitNextEvent, so other processes get
   time as well. */
static int shell_wait_event(int idx, EventRecord* evt)
{
	EventRecord hl;

	if (exit_requested) return -1;
	if (shell_remote_gone(idx)) return -1;
	if (shell_remote_event(idx, evt)) return 1;
	if (EventAvail(highLevelEventMask, &hl) && hl.what == kHighLevelEvent)
	{
		if (WaitNextEvent(highLevelEventMask, &hl, 0, NULL) &&
		    hl.what == kHighLevelEvent)
			AEProcessAppleEvent(&hl);
		if (exit_requested) return -1;
	}
	if (WaitNextEvent(everyEvent & ~highLevelEventMask, evt, 10, NULL))
	{
		if (evt->what == updateEvt) shell_handle_update(evt);
		else if (evt->what == keyDown && !sessions[idx].remote) return 1;
	}
	YieldToAnyThread();
	return 0;
}

/* prompt text and echo of shell_read_line: Mac Roman to UTF-8, to the
   session's terminal and client only. Not vt_write: a redirect
   ("scp ... > log") must not swallow the prompt, and a prompt line such
   as "scp: ..." must not count for the exit status (judge = 0) */
static void srl_out(int idx, const char* s)
{
	char u[96];
	int n = 0;
	const unsigned char* p = (const unsigned char*)s;
	for (; *p; p++)
	{
		unsigned short cp = *p < 0x80 ? *p : mac_roman_to_unicode[*p - 0x80];
		if (cp < 0x80) u[n++] = (char)cp;
		else if (cp < 0x800)
		{
			u[n++] = (char)(0xC0 | (cp >> 6));
			u[n++] = (char)(0x80 | (cp & 0x3F));
		}
		else
		{
			u[n++] = (char)(0xE0 | (cp >> 12));
			u[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
			u[n++] = (char)(0x80 | (cp & 0x3F));
		}
		if (n > (int)sizeof(u) - 4) { shell_term_out(idx, u, (size_t)n, 0); n = 0; }
	}
	if (n > 0) shell_term_out(idx, u, (size_t)n, 0);
}

/* Read one line from the ssh client of a remote session (see shell.h).
   Main thread: waits through shell_wait_event, which leaves on quit or
   when the client is gone; sshd_mac_idle does not run meanwhile, so no
   one else takes the keys. Worker thread (SRL_WORKER): sets key_reader,
   so sshd_mac_idle leaves the keys in the buffer, and polls
   sshd_mac_getkey with YieldToAnyThread (only the main thread may call
   WaitNextEvent). Every way out goes through the end of the function,
   which clears key_reader again. */
int shell_read_line(int idx, const char* prompt, char* buf, int max,
                    int flags, long timeout_ticks)
{
	struct lp_state lp;
	int r = LP_MORE;
	int worker = (flags & SRL_WORKER) != 0;
	unsigned long t0;

	if (idx < 0 || idx >= MAX_SESSIONS || buf == NULL || max < 1) return 0;
	buf[0] = 0;
	/* local sessions keep their dialogs; without a pty the client would
	   echo a password, and the keys would come from the command's stdin */
	if (!sessions[idx].remote || !sshd_mac_has_tty(idx)) return 0;

	lp_init(&lp, buf, max, (flags & SRL_SECRET) != 0);
	/* before the prompt: srl_out can yield when the channel is full, and
	   sshd_mac_idle must not take the answer's keys meanwhile */
	if (worker) sessions[idx].key_reader = 1;
	srl_out(idx, prompt ? prompt : "");
	t0 = TickCount();

	while (r == LP_MORE)
	{
		const char* echo;
		int k;

		if (timeout_ticks > 0 && (long)(TickCount() - t0) > timeout_ticks) break;
		if (worker)
		{
			if (exit_requested || sshd_mac_no_keys(idx) ||
			    sessions[idx].thread_command == EXIT)
				break;
			k = sshd_mac_getkey(idx);
			if (k < 0) { YieldToAnyThread(); continue; }
		}
		else
		{
			EventRecord evt;
			int w = shell_wait_event(idx, &evt);
			if (w < 0) break;
			if (w == 0) continue;
			k = (int)(evt.message & 0xFFFF);
		}
		r = lp_key(&lp, k, &echo);
		if (echo[0]) srl_out(idx, echo);
	}

	if (worker) sessions[idx].key_reader = 0;
	srl_out(idx, "\r\n");
	if (r != LP_DONE)
	{
		memset(buf, 0, (size_t)max);
		return 0;
	}
	return 1;
}

static int shell_confirm(int idx)
{
	EventRecord evt;
	char answer = 0; /* 0=no input yet, 'y' or 'n' */

	while (1)
	{
		int r = shell_wait_event(idx, &evt);
		char c;
		if (r < 0)
		{
			/* quit asked for, or the client is gone: answer no */
			vt_write(idx, "n\r\n");
			return 0;
		}
		if (r == 0) continue;
		c = evt.message & charCodeMask;
		if (c == 13 || c == 3) /* Return or Enter */
		{
			if (answer == 'y') { vt_write(idx, "\r\n"); return 1; }
			if (answer == 'n') { vt_write(idx, "\r\n"); return 0; }
			/* no valid input yet, default to no */
			vt_write(idx, "n\r\n");
			return 0;
		}
		else if (c == 27) /* Escape = cancel */
		{
			vt_write(idx, "n\r\n");
			return 0;
		}
		else if (c == 'y' || c == 'Y')
		{
			answer = 'y';
			vt_write(idx, "y");
		}
		else if (c == 'n' || c == 'N')
		{
			answer = 'n';
			vt_write(idx, "n");
		}
		else if (c == 8 || c == 127) /* backspace/delete */
		{
			if (answer)
			{
				vt_write(idx, "\b \b");
				answer = 0;
			}
		}
	}
}

/* simple --more-- pager: returns 0 to continue, 1 if user quit (q/Esc),
   quit was asked for or the client is gone */
static int shell_more_prompt(int idx)
{
	EventRecord evt;
	vt_write(idx, "\033[7m--more--\033[0m");
	while (1)
	{
		int r = shell_wait_event(idx, &evt);
		char c;
		if (r == 0) continue;
		/* erase the --more-- prompt */
		vt_write(idx, "\r\033[K");
		if (r < 0) return 1;
		c = evt.message & charCodeMask;
		if (c == 'q' || c == 'Q' || c == 27) /* q or Escape = quit */
			return 1;
		return 0; /* any other key = next page */
	}
}

/* paginated write: outputs lines with --more-- prompt every screenful */
static void shell_paged_write(int idx, const char** lines, int nlines)
{
	int page_size = 22;
	int line_count = 0;
	int i;
	/* ssh exec ("ssh mac help | grep x") has no terminal to page on */
	int paged = sessions[idx].remote != 2;

	/* leave room for the prompt; a remote session pages by the height of
	   the client's terminal, not of the Mac's window */
	if (sessions[idx].remote)
	{
		int rows = sshd_mac_rows(idx);
		if (rows > 3) page_size = rows - 2;
	}
	else
	{
		struct window_context* wc = window_for_session(idx);
		if (wc) page_size = wc->size_y - 2;
	}
	if (page_size < 1) page_size = 1;

	for (i = 0; i < nlines && !exit_requested; i++)
	{
		vt_write(idx, lines[i]);
		vt_write(idx, "\r\n");
		line_count++;

		if (paged && line_count >= page_size && i + 1 < nlines)
		{
			if (shell_more_prompt(idx))
				return; /* user pressed q */
			line_count = 0;
		}
	}
}

/* rm [-i] [-f] <file ...>: delete files (not folders: rmdir or trash).
   Wildcards are expanded by the shell; "rm *" needs -f (see glob_prepare). */
static void cmd_rm(int idx, int argc, char* argv[])
{
	int i;
	int interactive = 0;
	int start = 1;

	while (start < argc && argv[start][0] == '-' && argv[start][1])
	{
		if (strcmp(argv[start], "-i") == 0) interactive = 1;
		else if (strcmp(argv[start], "-f") == 0) ;
		else { printf_s(idx, "rm: unknown option %s\r\n", argv[start]); return; }
		start++;
	}

	if (start >= argc)
	{
		vt_write(idx, "usage: rm [-i] [-f] <file ...>\r\n");
		return;
	}

	for (i = start; i < argc; i++)
	{
		FSSpec spec;
		OSErr e = resolve_path(idx, argv[i], &spec);
		if (e != noErr)
		{
			printf_s(idx, "rm: not found: %s\r\n", argv[i]);
			continue;
		}
		if (is_directory(&spec))
		{
			printf_s(idx, "rm: %s is a folder (use rmdir or trash)\r\n", argv[i]);
			continue;
		}

		if (interactive)
		{
			vt_write(idx, "rm: delete ");
			vt_write(idx, argv[i]);
			vt_write(idx, "? (y/n) ");
			if (!shell_confirm(idx)) continue;
		}

		e = FSpDelete(&spec);
		if (e == fLckdErr)
			printf_s(idx, "rm: locked: %s\r\n", argv[i]);
		else if (e == fBsyErr)
			printf_s(idx, "rm: busy: %s\r\n", argv[i]);
		else if (e != noErr)
			printf_s(idx, "rm: delete failed: %s (error %d)\r\n", argv[i], (int)e);
	}
}

static void cmd_rmdir(int idx, int argc, char* argv[])
{
	if (argc < 2)
	{
		vt_write(idx, "usage: rmdir <dir>\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "rmdir: not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	if (!is_directory(&spec))
	{
		vt_write(idx, "rmdir: not a directory\r\n");
		return;
	}

	e = FSpDelete(&spec);
	if (e == fBsyErr)
		vt_write(idx, "rmdir: directory not empty\r\n");
	else if (e != noErr)
		vt_write(idx, "rmdir: failed\r\n");
}

static void cmd_touch(int idx, int argc, char* argv[])
{
	if (argc < 2)
	{
		vt_write(idx, "usage: touch <file>\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[1], &spec);

	if (e == fnfErr)
	{
		/* create the file */
		e = FSpCreate(&spec, '????', 'TEXT', smSystemScript);
		if (e != noErr)
			vt_write(idx, "touch: create failed\r\n");
	}
	else if (e == noErr)
	{
		/* file exists, update modification date */
		CInfoPBRec pb;
		memset(&pb, 0, sizeof(pb));
		pb.hFileInfo.ioNamePtr = spec.name;
		pb.hFileInfo.ioVRefNum = spec.vRefNum;
		pb.hFileInfo.ioDirID = spec.parID;
		pb.hFileInfo.ioFDirIndex = 0;

		if (PBGetCatInfoSync(&pb) == noErr)
		{
			unsigned long now;
			GetDateTime(&now);
			pb.hFileInfo.ioFlMdDat = now;
			pb.hFileInfo.ioDirID = spec.parID;
			PBSetCatInfoSync(&pb);
		}
	}
}

/* say why a File Manager move or rename failed */
static void move_error(int idx, const char* cmd, OSErr e)
{
	if (e == dupFNErr) printf_s(idx, "%s: a file or folder with that name is already there\r\n", cmd);
	else if (e == badMovErr) printf_s(idx, "%s: cannot move a folder into itself\r\n", cmd);
	else if (e == fBsyErr) printf_s(idx, "%s: it is in use (open or running)\r\n", cmd);
	else if (e == fLckdErr || e == vLckdErr || e == wPrErr) printf_s(idx, "%s: locked\r\n", cmd);
	else printf_s(idx, "%s: failed (error %d)\r\n", cmd, (int)e);
}

/* mv <source> <new name | folder | path>: rename, move into a folder, or
   both.  Moves stay on one disk (the File Manager cannot move between
   disks: use cp and rm there). */
static void cmd_mv(int idx, int argc, char* argv[])
{
	FSSpec src, dst, dir;
	OSErr e;

	if (argc != 3)
	{
		vt_write(idx, "usage: mv <source> <new name | folder | path>\r\n");
		return;
	}
	if (resolve_path(idx, argv[1], &src) != noErr)
	{
		vt_write(idx, "mv: source not found\r\n");
		return;
	}
	e = resolve_path(idx, argv[2], &dst);
	if (e == noErr && is_directory(&dst))
	{
		/* into an existing folder, keeping the name */
		if (dst.vRefNum != src.vRefNum) { vt_write(idx, "mv: that is another disk (use cp and rm)\r\n"); return; }
		e = FSpCatMove(&src, &dst);
		if (e != noErr) move_error(idx, "mv", e);
		return;
	}
	if (e == noErr) { vt_write(idx, "mv: destination already exists\r\n"); return; }
	if (e != fnfErr) { vt_write(idx, "mv: destination folder not found\r\n"); return; }
	if (dst.vRefNum != src.vRefNum) { vt_write(idx, "mv: that is another disk (use cp and rm)\r\n"); return; }

	if (dst.parID == src.parID)
	{
		e = FSpRename(&src, dst.name);           /* same folder: rename */
		if (e != noErr) move_error(idx, "mv", e);
		return;
	}
	/* another folder: move, then rename if the name changes */
	e = FSMakeFSSpec(dst.vRefNum, dst.parID, "\p", &dir);
	if (e == noErr) e = FSpCatMove(&src, &dir);
	if (e != noErr) { move_error(idx, "mv", e); return; }
	if (!EqualString(src.name, dst.name, true, true))
	{
		FSSpec moved;
		if (FSMakeFSSpec(dst.vRefNum, dst.parID, src.name, &moved) != noErr ||
		    (e = FSpRename(&moved, dst.name)) != noErr)
			printf_s(idx, "mv: moved, but could not rename it to %s\r\n", argv[2]);
	}
}

/* trash <file or folder> ...: move into the Trash of its disk.  Works for
   folders with contents and can be undone from the Finder. */
static void cmd_trash(int idx, int argc, char* argv[])
{
	int i;
	short sys_vref;
	long sys_dir;

	if (argc < 2)
	{
		vt_write(idx, "usage: trash <file or folder> ...\r\n");
		return;
	}
	FindFolder(kOnSystemDisk, kSystemFolderType, kDontCreateFolder, &sys_vref, &sys_dir);
	for (i = 1; i < argc; i++)
	{
		FSSpec src, tdir;
		short tv;
		long tid;
		OSErr e;

		if (resolve_path(idx, argv[i], &src) != noErr)
		{
			printf_s(idx, "trash: not found: %s\r\n", argv[i]);
			continue;
		}
		if (is_directory(&src) && src.vRefNum == sys_vref && get_dir_id(&src) == sys_dir)
		{
			vt_write(idx, "trash: not the System Folder\r\n");
			continue;
		}
		e = FindFolder(src.vRefNum, kTrashFolderType, kCreateFolder, &tv, &tid);
		if (e == noErr) e = FSMakeFSSpec(tv, tid, "\p", &tdir);
		if (e == noErr && src.parID == tid) { printf_s(idx, "trash: already in the Trash: %s\r\n", argv[i]); continue; }
		if (e == noErr) e = FSpCatMove(&src, &tdir);
		if (e == dupFNErr)
		{
			/* the Trash has one with that name: rename this one "name 2", "name 3", ... */
			Str255 cand;
			FSSpec probe;
			int n, base = src.name[0] > 27 ? 27 : src.name[0];
			for (n = 2; n < 100; n++)
			{
				int len;
				char num[8];
				len = snprintf(num, sizeof(num), " %d", n);
				memcpy(cand + 1, src.name + 1, base);
				memcpy(cand + 1 + base, num, len);
				cand[0] = (unsigned char)(base + len);
				if (FSMakeFSSpec(tv, tid, cand, &probe) == fnfErr &&
				    FSMakeFSSpec(src.vRefNum, src.parID, cand, &probe) == fnfErr)
					break;
			}
			e = n < 100 ? FSpRename(&src, cand) : dupFNErr;
			if (e == noErr)
			{
				FSMakeFSSpec(src.vRefNum, src.parID, cand, &src);
				e = FSpCatMove(&src, &tdir);
			}
		}
		if (e != noErr) move_error(idx, "trash", e);
	}
}

static void cmd_cp(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: cp <source> <dest>\r\n");
		return;
	}

	FSSpec src_spec, dst_spec;
	OSErr e = resolve_path_alias(idx, argv[1], &src_spec);
	if (e != noErr)
	{
		vt_write(idx, "cp: source not found\r\n");
		return;
	}

	/* get source FInfo */
	FInfo finfo;
	e = FSpGetFInfo(&src_spec, &finfo);
	if (e != noErr)
	{
		vt_write(idx, "cp: cannot read source info\r\n");
		return;
	}

	/* create dest */
	e = resolve_path(idx, argv[2], &dst_spec);
	if (e != noErr && e != fnfErr)
	{
		vt_write(idx, "cp: invalid destination\r\n");
		return;
	}

	/* "cp file folder": copy into the folder under the source's name */
	if (e == noErr && is_directory(&dst_spec))
	{
		long dir = get_dir_id(&dst_spec);
		e = FSMakeFSSpec(dst_spec.vRefNum, dir, src_spec.name, &dst_spec);
		if (e != noErr && e != fnfErr)
		{
			vt_write(idx, "cp: invalid destination\r\n");
			return;
		}
	}
	if (dst_spec.vRefNum == src_spec.vRefNum && dst_spec.parID == src_spec.parID &&
	    EqualString(dst_spec.name, src_spec.name, false, true))
	{
		vt_write(idx, "cp: source and destination are the same file\r\n");
		return;
	}

	e = FSpCreate(&dst_spec, finfo.fdCreator, finfo.fdType, smSystemScript);
	if (e == dupFNErr)
	{
		/* dest exists, overwrite */
	}
	else if (e != noErr)
	{
		vt_write(idx, "cp: create failed\r\n");
		return;
	}

	/* copy data fork */
	{
		short srcRef, dstRef;
		e = FSpOpenDF(&src_spec, fsRdPerm, &srcRef);
		if (e != noErr) { vt_write(idx, "cp: cannot open source\r\n"); return; }

		e = FSpOpenDF(&dst_spec, fsWrPerm, &dstRef);
		if (e != noErr) { FSClose(srcRef); vt_write(idx, "cp: cannot open dest\r\n"); return; }

		char buf[4096];
		long count;
		while (1)
		{
			count = sizeof(buf);
			e = FSRead(srcRef, &count, buf);
			if (count > 0) FSWrite(dstRef, &count, buf);
			if (e == eofErr || e != noErr) break;
		}

		FSClose(srcRef);
		FSClose(dstRef);
	}

	/* copy resource fork */
	{
		short srcRef, dstRef;
		if (FSpOpenRF(&src_spec, fsRdPerm, &srcRef) == noErr)
		{
			if (FSpOpenRF(&dst_spec, fsWrPerm, &dstRef) == noErr)
			{
				char buf[4096];
				long count;
				while (1)
				{
					count = sizeof(buf);
					e = FSRead(srcRef, &count, buf);
					if (count > 0) FSWrite(dstRef, &count, buf);
					if (e == eofErr || e != noErr) break;
				}
				FSClose(dstRef);
			}
			FSClose(srcRef);
		}
	}
}

/* copy len bytes from offset off of src into dst (both open); 0 = ok */
static int unbin_copy(short src, long off, unsigned long len, short dst)
{
	char buf[4096];
	if (SetFPos(src, fsFromStart, off) != noErr) return -1;
	while (len > 0)
	{
		long n = len < sizeof(buf) ? (long)len : (long)sizeof(buf);
		long want = n;
		if (FSRead(src, &n, buf) != noErr || n != want) return -1;
		if (FSWrite(dst, &n, buf) != noErr || n != want) return -1;
		len -= (unsigned long)n;
	}
	return 0;
}

/* unbin <file.bin> [name]: extract a MacBinary file into a real Mac file
   with data fork, resource fork, type, creator and Finder flags.
   Never overwrites: the target must not exist (a running app can't be
   replaced anyway, so new versions get new names). */
static void cmd_unbin(int idx, int argc, char* argv[])
{
	FSSpec in_spec, out_spec;
	short in_ref = 0, out_ref = 0;
	long eof = 0, n = 128;
	unsigned char hdr[128];
	macbin_info mi;
	const char* err;
	char name[32];
	Str255 pname;
	OSErr e;
	int created = 0, ok = 0;

	if (argc < 2) { vt_write(idx, "usage: unbin <file.bin> [new name]\r\n"); return; }

	if (resolve_path(idx, argv[1], &in_spec) != noErr) { vt_write(idx, "unbin: file not found\r\n"); return; }
	if (FSpOpenDF(&in_spec, fsRdPerm, &in_ref) != noErr) { vt_write(idx, "unbin: cannot open file\r\n"); return; }
	if (GetEOF(in_ref, &eof) != noErr || eof < 128 ||
	    FSRead(in_ref, &n, hdr) != noErr || n != 128)
	{
		FSClose(in_ref);
		vt_write(idx, "unbin: file too short\r\n");
		return;
	}
	err = macbin_parse(hdr, (unsigned long)eof, &mi);
	if (err) { FSClose(in_ref); printf_s(idx, "unbin: %s\r\n", err); return; }

	/* name: argument, else input name without ".bin", else header name */
	if (argc > 2) copy_cstr_trunc(name, sizeof(name), argv[2]);
	else
	{
		int l = in_spec.name[0];
		/* Pascal string: chars are name[1..l], so ".bin" is name[l-3..l] */
		if (l > 4 && in_spec.name[l - 3] == '.' && (in_spec.name[l - 2] | 0x20) == 'b' &&
		    (in_spec.name[l - 1] | 0x20) == 'i' && (in_spec.name[l] | 0x20) == 'n')
		{
			l -= 4;
			if (l > 31) l = 31;
			memcpy(name, in_spec.name + 1, l);
			name[l] = '\0';
		}
		else copy_cstr_trunc(name, sizeof(name), mi.name);
	}
	{
		int i, l = strlen(name);
		for (i = 0; i < l; i++) if (name[i] == ':') name[i] = '-';
		pname[0] = (unsigned char)l;
		memcpy(pname + 1, name, l);
	}
	if (pname[0] == 0) { FSClose(in_ref); vt_write(idx, "unbin: empty name\r\n"); return; }

	/* in the same folder as the .bin */
	e = FSMakeFSSpec(in_spec.vRefNum, in_spec.parID, pname, &out_spec);
	if (e == noErr) { FSClose(in_ref); printf_s(idx, "unbin: '%s' already exists\r\n", name); return; }
	if (e != fnfErr) { FSClose(in_ref); vt_write(idx, "unbin: bad target name\r\n"); return; }

	if (FSpCreate(&out_spec, mi.creator, mi.type, smSystemScript) != noErr)
	{
		FSClose(in_ref);
		vt_write(idx, "unbin: cannot create file\r\n");
		return;
	}
	created = 1;

	if (FSpOpenDF(&out_spec, fsRdWrPerm, &out_ref) == noErr)
	{
		ok = unbin_copy(in_ref, (long)mi.data_off, mi.data_len, out_ref) == 0;
		FSClose(out_ref);
	}
	if (ok && mi.rsrc_len > 0)
	{
		ok = 0;
		if (FSpOpenRF(&out_spec, fsRdWrPerm, &out_ref) == noErr)
		{
			ok = unbin_copy(in_ref, (long)mi.rsrc_off, mi.rsrc_len, out_ref) == 0;
			FSClose(out_ref);
		}
	}
	FSClose(in_ref);

	if (ok)
	{
		FInfo fi;
		if (FSpGetFInfo(&out_spec, &fi) == noErr)
		{
			fi.fdType = mi.type;
			fi.fdCreator = mi.creator;
			/* keep the file's own flags, but let the Finder re-place it and
			   re-read its bundle (kHasBeenInited, kIsOnDesk off) */
			fi.fdFlags = (unsigned short)(mi.finder_flags & ~(0x0100 | 0x0001));
			fi.fdLocation.h = fi.fdLocation.v = 0;
			fi.fdFldr = 0;
			FSpSetFInfo(&out_spec, &fi);
		}
		printf_s(idx, "%s: data %lu + rsrc %lu bytes, type '%.4s' creator '%.4s'\r\n",
		         name, mi.data_len, mi.rsrc_len, (char*)&mi.type, (char*)&mi.creator);
	}
	else
	{
		if (created) FSpDelete(&out_spec);
		vt_write(idx, "unbin: write failed (disk full?), nothing created\r\n");
	}
}

static void cmd_echo(int idx, int argc, char* argv[])
{
	int i;
	for (i = 1; i < argc; i++)
	{
		if (i > 1) vt_write(idx, " ");
		vt_write(idx, argv[i]);
	}
	vt_write(idx, "\r\n");
}

static void cmd_clear(int idx, int argc, char* argv[])
{
	vt_write(idx, "\033[2J\033[H");
}

static void cmd_getinfo(int idx, int argc, char* argv[])
{
	if (argc < 2)
	{
		vt_write(idx, "usage: getinfo <file|dir>\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "getinfo: not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	CInfoPBRec pb;
	memset(&pb, 0, sizeof(pb));
	pb.hFileInfo.ioNamePtr = spec.name;
	pb.hFileInfo.ioVRefNum = spec.vRefNum;
	pb.hFileInfo.ioDirID = spec.parID;
	pb.hFileInfo.ioFDirIndex = 0;

	if (PBGetCatInfoSync(&pb) != noErr)
	{
		vt_write(idx, "getinfo: cannot get info\r\n");
		return;
	}

	int is_dir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;

	/* name */
	{
		char name_c[256];
		int len = spec.name[0];
		if (len > 255) len = 255;
		memcpy(name_c, spec.name + 1, len);
		name_c[len] = '\0';
		vt_write(idx, "Name:     ");
		vt_write(idx, name_c);
		vt_write(idx, "\r\n");
	}

	vt_write(idx, "Kind:     ");
	vt_write(idx, is_dir ? "Folder" : "File");
	vt_write(idx, "\r\n");

	if (!is_dir)
	{
		char type_s[5], crea_s[5];
		ostype_to_str(pb.hFileInfo.ioFlFndrInfo.fdType, type_s);
		ostype_to_str(pb.hFileInfo.ioFlFndrInfo.fdCreator, crea_s);

		vt_write(idx, "Type:     ");
		vt_write(idx, type_s);
		vt_write(idx, "\r\nCreator:  ");
		vt_write(idx, crea_s);
		vt_write(idx, "\r\n");

		vt_write(idx, "Data:     ");
		vt_print_long(idx, pb.hFileInfo.ioFlLgLen);
		vt_write(idx, " bytes\r\n");

		vt_write(idx, "Resource: ");
		vt_print_long(idx, pb.hFileInfo.ioFlRLgLen);
		vt_write(idx, " bytes\r\n");

		vt_write(idx, "Locked:   ");
		vt_write(idx, (pb.hFileInfo.ioFlAttrib & 0x01) ? "Yes" : "No");
		vt_write(idx, "\r\n");

		vt_write(idx, "Invisible:");
		vt_write(idx, (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) ? " Yes" : " No");
		vt_write(idx, "\r\n");

		{
			char date_s[32];
			format_date(pb.hFileInfo.ioFlCrDat, date_s, sizeof(date_s));
			vt_write(idx, "Created:  ");
			vt_write(idx, date_s);
			vt_write(idx, "\r\n");

			format_date(pb.hFileInfo.ioFlMdDat, date_s, sizeof(date_s));
			vt_write(idx, "Modified: ");
			vt_write(idx, date_s);
			vt_write(idx, "\r\n");
		}

		/* Finder label color */
		{
			int label = (pb.hFileInfo.ioFlFndrInfo.fdFlags >> 1) & 0x07;
			static const char* label_names[] = {
				"None", "Orange", "Red", "Pink",
				"Blue", "Purple", "Green", "Gray"
			};
			vt_write(idx, "Label:    ");
			vt_write(idx, label_names[label]);
			vt_write(idx, "\r\n");
		}
	}
	else
	{
		vt_write(idx, "Items:    ");
		vt_print_long(idx, pb.dirInfo.ioDrNmFls);
		vt_write(idx, "\r\n");

		{
			char date_s[32];
			format_date(pb.dirInfo.ioDrCrDat, date_s, sizeof(date_s));
			vt_write(idx, "Created:  ");
			vt_write(idx, date_s);
			vt_write(idx, "\r\n");

			format_date(pb.dirInfo.ioDrMdDat, date_s, sizeof(date_s));
			vt_write(idx, "Modified: ");
			vt_write(idx, date_s);
			vt_write(idx, "\r\n");
		}
	}
}

static void cmd_chown(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: chown TYPE:CREATOR <file>\r\n");
		vt_write(idx, "  sets file type and creator codes (4 chars each)\r\n");
		return;
	}

	/* parse TYPE:CREATOR */
	char* colon = strchr(argv[1], ':');
	if (!colon)
	{
		vt_write(idx, "chown: format is TYPE:CREATOR (e.g. TEXT:ttxt)\r\n");
		return;
	}
	*colon = '\0';
	char* type_str = argv[1];
	char* crea_str = colon + 1;

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[2], &spec);
	if (e != noErr)
	{
		vt_write(idx, "chown: file not found\r\n");
		return;
	}

	FInfo finfo;
	e = FSpGetFInfo(&spec, &finfo);
	if (e != noErr)
	{
		vt_write(idx, "chown: cannot get file info\r\n");
		return;
	}

	finfo.fdType = str_to_ostype(type_str);
	finfo.fdCreator = str_to_ostype(crea_str);

	e = FSpSetFInfo(&spec, &finfo);
	if (e != noErr)
		vt_write(idx, "chown: failed to set type/creator\r\n");
}

static void cmd_settype(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: settype TYPE <file>\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[2], &spec);
	if (e != noErr) { vt_write(idx, "settype: file not found\r\n"); return; }

	FInfo finfo;
	e = FSpGetFInfo(&spec, &finfo);
	if (e != noErr) { vt_write(idx, "settype: cannot read info\r\n"); return; }

	finfo.fdType = str_to_ostype(argv[1]);
	FSpSetFInfo(&spec, &finfo);
}

static void cmd_fixtype(int idx, int argc, char* argv[])
{
	struct session* s = &sessions[idx];
	int argi, fixed = 0, skipped = 0;

	if (argc < 2)
	{
		vt_write(idx, "usage: fixtype <file ...>\r\n");
		vt_write(idx, "  sets type/creator from extension\r\n");
		return;
	}

	for (argi = 1; argi < argc; argi++)
	{
		if (is_glob(argv[argi]))
		{
			CInfoPBRec pb;
			Str255 name;
			short gi;

			for (gi = 1; ; gi++)
			{
				char name_c[256];
				int nl;
				OSType ftype, fcreator;
				FSSpec fspec;
				FInfo finfo;

				memset(&pb, 0, sizeof(pb));
				pb.hFileInfo.ioNamePtr = name;
				pb.hFileInfo.ioVRefNum = s->shell_vRefNum;
				pb.hFileInfo.ioDirID = s->shell_dirID;
				pb.hFileInfo.ioFDirIndex = gi;

				if (PBGetCatInfoSync(&pb) != noErr) break;

				nl = name[0];
				if (nl > 255) nl = 255;
				memcpy(name_c, name + 1, nl);
				name_c[nl] = '\0';

				if (pb.hFileInfo.ioFlAttrib & ioDirMask) continue;
				if (!glob_match(argv[argi], name_c)) continue;

				if (!lookup_ext_type(name_c, &ftype, &fcreator))
				{
					skipped++;
					continue;
				}

				fspec.vRefNum = s->shell_vRefNum;
				fspec.parID = s->shell_dirID;
				fspec.name[0] = name[0];
				memcpy(fspec.name + 1, name + 1, name[0]);

				if (FSpGetFInfo(&fspec, &finfo) != noErr) { skipped++; continue; }
				finfo.fdType = ftype;
				finfo.fdCreator = fcreator;
				if (FSpSetFInfo(&fspec, &finfo) == noErr)
				{
					char tb[5], cb[5];
					ostype_to_str(ftype, tb);
					ostype_to_str(fcreator, cb);
					printf_s(idx, "  %s -> '%s'/'%s'\r\n", name_c, tb, cb);
					fixed++;
				}
				else
					skipped++;
			}
		}
		else
		{
			FSSpec spec;
			FInfo finfo;
			OSType ftype, fcreator;

			if (resolve_path_alias(idx, argv[argi], &spec) != noErr)
			{
				printf_s(idx, "fixtype: %s: not found\r\n", argv[argi]);
				skipped++;
				continue;
			}

			if (!lookup_ext_type(argv[argi], &ftype, &fcreator))
			{
				printf_s(idx, "fixtype: %s: unknown extension\r\n", argv[argi]);
				skipped++;
				continue;
			}

			if (FSpGetFInfo(&spec, &finfo) != noErr) { skipped++; continue; }
			finfo.fdType = ftype;
			finfo.fdCreator = fcreator;
			if (FSpSetFInfo(&spec, &finfo) == noErr)
			{
				char tb[5], cb[5];
				ostype_to_str(ftype, tb);
				ostype_to_str(fcreator, cb);
				printf_s(idx, "  %s -> '%s'/'%s'\r\n", argv[argi], tb, cb);
				fixed++;
			}
			else
				skipped++;
		}
	}

	printf_s(idx, "%d fixed", fixed);
	if (skipped > 0)
		printf_s(idx, ", %d skipped", skipped);
	vt_write(idx, "\r\n");
}

static void cmd_setcreator(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: setcreator CREA <file>\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[2], &spec);
	if (e != noErr) { vt_write(idx, "setcreator: file not found\r\n"); return; }

	FInfo finfo;
	e = FSpGetFInfo(&spec, &finfo);
	if (e != noErr) { vt_write(idx, "setcreator: cannot read info\r\n"); return; }

	finfo.fdCreator = str_to_ostype(argv[1]);
	FSpSetFInfo(&spec, &finfo);
}

static void cmd_chmod(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: chmod +w|-w <file>  (unlock/lock)\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[2], &spec);
	if (e != noErr) { vt_write(idx, "chmod: file not found\r\n"); return; }

	if (strcmp(argv[1], "-w") == 0)
		e = FSpSetFLock(&spec);
	else if (strcmp(argv[1], "+w") == 0)
		e = FSpRstFLock(&spec);
	else
	{
		vt_write(idx, "chmod: use +w (unlock) or -w (lock)\r\n");
		return;
	}

	if (e != noErr)
		vt_write(idx, "chmod: operation failed\r\n");
}

static void cmd_chattr(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: chattr [+-][li] <file>\r\n");
		vt_write(idx, "  l = locked, i = invisible\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[2], &spec);
	if (e != noErr) { vt_write(idx, "chattr: file not found\r\n"); return; }

	FInfo finfo;
	e = FSpGetFInfo(&spec, &finfo);
	if (e != noErr) { vt_write(idx, "chattr: cannot read info\r\n"); return; }

	char* flags = argv[1];
	int adding = 1; /* +flag or -flag */
	int i;

	for (i = 0; flags[i]; i++)
	{
		if (flags[i] == '+') adding = 1;
		else if (flags[i] == '-') adding = 0;
		else if (flags[i] == 'l')
		{
			if (adding)
				FSpSetFLock(&spec);
			else
				FSpRstFLock(&spec);
		}
		else if (flags[i] == 'i')
		{
			if (adding)
				finfo.fdFlags |= kIsInvisible;
			else
				finfo.fdFlags &= ~kIsInvisible;
		}
	}

	FSpSetFInfo(&spec, &finfo);
}

static void cmd_label(int idx, int argc, char* argv[])
{
	if (argc < 3)
	{
		vt_write(idx, "usage: label <0-7> <file>\r\n");
		vt_write(idx, "  0=None 1=Orange 2=Red 3=Pink\r\n");
		vt_write(idx, "  4=Blue 5=Purple 6=Green 7=Gray\r\n");
		return;
	}

	int lab = atoi(argv[1]);
	if (lab < 0 || lab > 7)
	{
		vt_write(idx, "label: value must be 0-7\r\n");
		return;
	}

	FSSpec spec;
	OSErr e = resolve_path_alias(idx, argv[2], &spec);
	if (e != noErr) { vt_write(idx, "label: file not found\r\n"); return; }

	FInfo finfo;
	e = FSpGetFInfo(&spec, &finfo);
	if (e != noErr) { vt_write(idx, "label: cannot read info\r\n"); return; }

	/* label is bits 1-3 of fdFlags */
	finfo.fdFlags = (finfo.fdFlags & ~0x0E) | ((lab & 0x07) << 1);
	FSpSetFInfo(&spec, &finfo);
}

/* format bytes as human-readable string: "1.5 MB", "320 KB", etc. */
static void fmt_human(char* buf, int bufsz, long bytes)
{
	if (bytes >= 1024L * 1024L * 1024L)
		snprintf(buf, bufsz, "%ld.%ld GB",
			bytes / (1024L * 1024L * 1024L),
			/* tenths, counted in KB: (rem * 10) in bytes would overflow a 32-bit long */
			((bytes / 1024L) % (1024L * 1024L)) * 10 / (1024L * 1024L));
	else if (bytes >= 1024L * 1024L)
		snprintf(buf, bufsz, "%ld.%ld MB",
			bytes / (1024L * 1024L),
			(bytes % (1024L * 1024L)) * 10 / (1024L * 1024L));
	else
		snprintf(buf, bufsz, "%ld KB", bytes / 1024L);
}

/* format a size given in KB: "38.1 GB", "1.5 MB", "320 KB" */
static void fmt_human_kb(char* buf, int bufsz, unsigned long kb)
{
	if (kb >= 1024UL * 1024UL)
		snprintf(buf, bufsz, "%lu.%lu GB",
			kb / (1024UL * 1024UL), (kb % (1024UL * 1024UL)) * 10UL / (1024UL * 1024UL));
	else if (kb >= 1024UL)
		snprintf(buf, bufsz, "%lu.%lu MB", kb / 1024UL, (kb % 1024UL) * 10UL / 1024UL);
	else
		snprintf(buf, bufsz, "%lu KB", kb);
}

static void df_line(int idx, const char* label, unsigned long kb, int mode)
{
	char buf[32];

	vt_write(idx, label);
	if (mode == 2)
		fmt_human_kb(buf, sizeof(buf), kb);
	else if (mode == 1)
		snprintf(buf, sizeof(buf), "%lu MB", kb / 1024UL);
	else
		snprintf(buf, sizeof(buf), "%lu KB", kb);
	vt_write(idx, buf);
	vt_write(idx, "\r\n");
}

static void cmd_df(int idx, int argc, char* argv[])
{
	struct session* s = &sessions[idx];
	XVolumeParam xpb;
	HParamBlockRec pb;
	Str255 name;
	int mode = 0; /* 0=KB, 1=MB, 2=human */
	unsigned long total_kb, free_kb;

	if (argc > 1 && strcmp(argv[1], "-m") == 0) mode = 1;
	if (argc > 1 && strcmp(argv[1], "-h") == 0) mode = 2;

	/* PBXGetVolInfo gives 64-bit byte counts; PBHGetVInfo is capped at
	   2 GB, so a big disk looked 2 GB and empty. Fall back to it on
	   systems without the call. */
	memset(&xpb, 0, sizeof(xpb));
	name[0] = 0;
	xpb.ioNamePtr = name;
	xpb.ioVRefNum = s->shell_vRefNum;
	xpb.ioVolIndex = 0;
	xpb.ioXVersion = 0;

	if (PBXGetVolInfoSync(&xpb) == noErr)
	{
		total_kb = (unsigned long)(xpb.ioVTotalBytes / 1024);
		free_kb  = (unsigned long)(xpb.ioVFreeBytes / 1024);
	}
	else
	{
		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.volumeParam.ioNamePtr = name;
		pb.volumeParam.ioVRefNum = s->shell_vRefNum;
		pb.volumeParam.ioVolIndex = 0;

		if (PBHGetVInfoSync(&pb) != noErr)
		{
			vt_write(idx, "df: cannot get volume info\r\n");
			return;
		}
		/* block size is a multiple of 512, not always of 1024 */
		total_kb = (unsigned long)pb.volumeParam.ioVNmAlBlks *
		           ((unsigned long)pb.volumeParam.ioVAlBlkSiz / 512UL) / 2UL;
		free_kb  = (unsigned long)pb.volumeParam.ioVFrBlk *
		           ((unsigned long)pb.volumeParam.ioVAlBlkSiz / 512UL) / 2UL;
	}

	/* volume name */
	{
		char vname[256];
		int len = name[0];
		memcpy(vname, name + 1, len);
		vname[len] = '\0';

		vt_write(idx, "Volume:    ");
		vt_write(idx, vname);
		vt_write(idx, "\r\n");
	}

	df_line(idx, "Total:     ", total_kb, mode);
	df_line(idx, "Used:      ", total_kb - free_kb, mode);
	df_line(idx, "Available: ", free_kb, mode);
}

static void cmd_date(int idx, int argc, char* argv[])
{
	unsigned long secs;
	GetDateTime(&secs);

	DateTimeRec dt;
	SecondsToDate(secs, &dt);

	static const char* days[] = {
		"Sun","Mon","Tue","Wed","Thu","Fri","Sat"
	};
	static const char* months[] = {
		"Jan","Feb","Mar","Apr","May","Jun",
		"Jul","Aug","Sep","Oct","Nov","Dec"
	};

	if (dt.dayOfWeek < 1 || dt.dayOfWeek > 7) dt.dayOfWeek = 1;
	if (dt.month < 1 || dt.month > 12) dt.month = 1;

	char buf[64];
	snprintf(buf, sizeof(buf), "%s %s %2d %02d:%02d:%02d %d\r\n",
		days[dt.dayOfWeek - 1],
		months[dt.month - 1],
		dt.day, dt.hour, dt.minute, dt.second, dt.year);

	vt_write(idx, buf);
}

static void cmd_uname(int idx, int argc, char* argv[])
{
	long cpu_type = 0;
	long sys_version = 0;
	long machine = 0;

	Gestalt(gestaltNativeCPUtype, &cpu_type);
	Gestalt(gestaltSystemVersion, &sys_version);
	Gestalt(gestaltMachineType, &machine);

	vt_write(idx, "Mac OS ");

	/* decode system version BCD */
	{
		int major = (sys_version >> 8) & 0xFF;
		int minor = (sys_version >> 4) & 0x0F;
		int patch = sys_version & 0x0F;
		char buf[16];
		snprintf(buf, sizeof(buf), "%d.%d.%d", major, minor, patch);
		vt_write(idx, buf);
	}

	/* CPU */
	vt_write(idx, " ");
	if (cpu_type >= 0x100)
		vt_write(idx, "PowerPC");
	else if (cpu_type >= gestaltCPU68040)
		vt_write(idx, "MC68040");
	else if (cpu_type >= gestaltCPU68030)
		vt_write(idx, "MC68030");
	else if (cpu_type >= gestaltCPU68020)
		vt_write(idx, "MC68020");
	else
		vt_write(idx, "MC680x0");

	vt_write(idx, "\r\n");
}

static void cmd_free(int idx, int argc, char* argv[])
{
	long app_total, app_free, app_largest;
	long sys_total, sys_free;
	long temp_free;
	char buf[128];
	int mode = 0; /* 0=KB, 1=MB, 2=human */
	long divisor;
	const char* unit;
	THz appZone;
	THz sysZone;

	if (argc > 1 && strcmp(argv[1], "-m") == 0) mode = 1;
	if (argc > 1 && strcmp(argv[1], "-h") == 0) mode = 2;

	appZone = ApplicationZone();
	sysZone = SystemZone();

	app_total = (long)appZone->bkLim - (long)(Ptr)appZone;
	app_free = FreeMem();
	app_largest = MaxBlock();

	sys_total = (long)sysZone->bkLim - (long)(Ptr)sysZone;
	sys_free = FreeMemSys();

	temp_free = TempFreeMem();

	if (mode == 2)
	{
		char h1[32], h2[32], h3[32];

		vt_write(idx, "              Total      Free   Largest\r\n");

		fmt_human(h1, sizeof(h1), app_total);
		fmt_human(h2, sizeof(h2), app_free);
		fmt_human(h3, sizeof(h3), app_largest);
		snprintf(buf, sizeof(buf), "App heap:  %9s %9s %9s\r\n", h1, h2, h3);
		vt_write(idx, buf);

		fmt_human(h1, sizeof(h1), sys_total);
		fmt_human(h2, sizeof(h2), sys_free);
		snprintf(buf, sizeof(buf), "Sys heap:  %9s %9s\r\n", h1, h2);
		vt_write(idx, buf);

		fmt_human(h1, sizeof(h1), temp_free);
		snprintf(buf, sizeof(buf), "Temp mem:            %9s\r\n", h1);
		vt_write(idx, buf);
	}
	else
	{
		divisor = mode ? (1024L * 1024L) : 1024L;
		unit = mode ? "MB" : "KB";

		vt_write(idx, "              Total      Free   Largest\r\n");

		snprintf(buf, sizeof(buf), "App heap:  %7ld %s %7ld %s %7ld %s\r\n",
			app_total / divisor, unit, app_free / divisor, unit, app_largest / divisor, unit);
		vt_write(idx, buf);

		snprintf(buf, sizeof(buf), "Sys heap:  %7ld %s %7ld %s\r\n",
			sys_total / divisor, unit, sys_free / divisor, unit);
		vt_write(idx, buf);

		snprintf(buf, sizeof(buf), "Temp mem:            %7ld %s\r\n",
			temp_free / divisor, unit);
		vt_write(idx, buf);
	}
}

static void cmd_ps(int idx, int argc, char* argv[])
{
	ProcessSerialNumber psn;
	ProcessSerialNumber my_psn;
	ProcessInfoRec info;
	Str255 name;
	char cname[256];
	char buf[320];
	int pid = 0;
	char type_str[5];
	char crea_str[5];
	int longfmt = 0;
	int i;

	for (i = 1; i < argc; i++)
	{
		if (strcmp(argv[i], "-l") == 0) longfmt = 1;
		else
		{
			vt_write(idx, "usage: ps [-l]\r\n");
			return;
		}
	}

	MacGetCurrentProcess(&my_psn);

	vt_write(idx, "  PID   SIZE     TYPE CREA  NAME\r\n");

	psn.highLongOfPSN = kNoProcess;
	psn.lowLongOfPSN = kNoProcess;

	while (GetNextProcess(&psn) == noErr)
	{
		Boolean is_me = false;

		pid++;

		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(ProcessInfoRec);
		info.processName = name;
		info.processAppSpec = NULL;

		if (GetProcessInformation(&psn, &info) != noErr)
			continue;

		SameProcess(&psn, &my_psn, &is_me);

		/* Pascal string to C string */
		{
			int len = name[0];
			if (len > 255) len = 255;
			memcpy(cname, name + 1, len);
			cname[len] = '\0';
		}

		/* OSType to 4-char string */
		type_str[0] = (info.processType >> 24) & 0xFF;
		type_str[1] = (info.processType >> 16) & 0xFF;
		type_str[2] = (info.processType >> 8) & 0xFF;
		type_str[3] = info.processType & 0xFF;
		type_str[4] = '\0';

		crea_str[0] = (info.processSignature >> 24) & 0xFF;
		crea_str[1] = (info.processSignature >> 16) & 0xFF;
		crea_str[2] = (info.processSignature >> 8) & 0xFF;
		crea_str[3] = info.processSignature & 0xFF;
		crea_str[4] = '\0';

		snprintf(buf, sizeof(buf), "%s%4d %6ld KB  %s %s  %s%s\r\n",
			is_me ? "\033[1m" : "",
			pid,
			info.processSize / 1024,
			type_str,
			crea_str,
			cname,
			is_me ? "\033[0m" : "");
		vt_write(idx, buf);

		/* -l: partition address and size for peek, free memory, launch tick, mode */
		if (longfmt)
		{
			snprintf(buf, sizeof(buf),
				"      loc 0x%08lX  size 0x%08lX  free 0x%08lX  launch %lu  mode 0x%08lX\r\n",
				(unsigned long)info.processLocation,
				(unsigned long)info.processSize,
				(unsigned long)info.processFreeMem,
				(unsigned long)info.processLaunchDate,
				(unsigned long)info.processMode);
			vt_write(idx, buf);
		}
	}
}

static void cmd_open(int idx, int argc, char* argv[]);   /* with the application helpers */

static void cmd_ssh(int idx, int argc, char* argv[])
{
	/* an ssh login would open a tab and the connect dialog at the Mac,
	   where nobody may be; refuse before prefs is touched */
	if (sessions[idx].remote)
	{
		vt_write(idx, "ssh: opens a window at the Mac; not available over ssh (scp works)\r\n");
		shell_set_status(idx, 1);
		return;
	}
	/* parse: ssh [user@]host[:port] */
	if (argc > 1)
	{
		char arg[256];
		strncpy(arg, argv[1], sizeof(arg) - 1);
		arg[255] = '\0';

		char* user = NULL;
		char* host = arg;
		char* port = NULL;

		/* split user@host */
		char* at = strchr(arg, '@');
		if (at)
		{
			*at = '\0';
			user = arg;
			host = at + 1;
		}

		/* split host:port */
		char* colon = strchr(host, ':');
		if (colon)
		{
			*colon = '\0';
			port = colon + 1;
		}

		/* fill in prefs as pascal strings */
		if (user)
		{
			int ulen = strlen(user);
			if (ulen > 254) ulen = 254;
			prefs.username[0] = ulen;
			memcpy(prefs.username + 1, user, ulen);
		}

		{
			int hlen = strlen(host);
			if (hlen > 254) hlen = 254;
			prefs.hostname[0] = hlen;
			memcpy(prefs.hostname + 1, host, hlen);
		}

		if (port)
		{
			int plen = strlen(port);
			if (plen > 254) plen = 254;
			prefs.port[0] = plen;
			memcpy(prefs.port + 1, port, plen);
		}
		else
		{
			/* default port 22 */
			prefs.port[0] = 2;
			prefs.port[1] = '2';
			prefs.port[2] = '2';
		}

	}

	/* intro_dialog() will build the combined "hostname:port" C string */
	{
		struct window_context* wc = window_for_session(idx);
		if (wc) new_session(wc, SESSION_SSH);
	}
}

static void cmd_telnet(int idx, int argc, char* argv[])
{
	/* telnet host [port] */
	struct window_context* wc;
	int new_idx;

	/* a telnet tab would open at the Mac, out of the client's reach */
	if (sessions[idx].remote)
	{
		vt_write(idx, "telnet: opens a window at the Mac; not available over ssh (nc works)\r\n");
		shell_set_status(idx, 1);
		return;
	}
	if (argc < 2)
	{
		vt_write(idx, "usage: telnet <host> [port]\r\n");
		return;
	}

	wc = window_for_session(idx);
	if (wc == NULL) return;

	new_idx = new_session(wc, SESSION_TELNET);
	if (new_idx < 0) return;

	/* set host/port BEFORE starting the connection thread */
	strncpy(sessions[new_idx].telnet_host, argv[1],
	        sizeof(sessions[new_idx].telnet_host) - 1);
	sessions[new_idx].telnet_host[255] = '\0';

	if (argc >= 3)
		sessions[new_idx].telnet_port = (unsigned short)atoi(argv[2]);
	else
		sessions[new_idx].telnet_port = 23;

	snprintf(sessions[new_idx].tab_label,
	         sizeof(sessions[new_idx].tab_label),
	         "telnet %s", argv[1]);

	if (telnet_connect(new_idx) == 0)
		telnet_disconnect(new_idx);
}

/* nc_told: a key at the Mac (cancel or Ctrl-C/D) already printed the
   end of this nc and a prompt, so nc_finish stays silent.
   nc_done_at: tick when shell_idle first saw a DONE nc thread it could
   not reap (0 = not yet); see shell_idle */
static char nc_told[MAX_SESSIONS];
static unsigned long nc_done_at[MAX_SESSIONS];

static void cmd_nc(int idx, int argc, char* argv[])
{
	/* nc host port — runs inline in the current session */
	struct session* s = &sessions[idx];

	if (argc < 3)
	{
		vt_write(idx, "usage: nc <host> <port>\r\n");
		return;
	}

	strncpy(s->telnet_host, argv[1], sizeof(s->telnet_host) - 1);
	s->telnet_host[255] = '\0';
	s->telnet_port = (unsigned short)atoi(argv[2]);

	nc_told[idx] = 0;
	nc_done_at[idx] = 0;
	if (nc_inline_connect(idx) == 0)
	{
		nc_inline_disconnect(idx);
		vt_write(idx, "nc: connection failed\r\n");
	}
}

/* ------------------------------------------------------------------ */
/* network diagnostic commands                                        */
/* ------------------------------------------------------------------ */

static int is_ip_address(const char* s)
{
	/* quick check: all chars are digits or dots */
	int dots = 0;
	const char* p;
	if (*s == '\0') return 0;
	for (p = s; *p; p++)
	{
		if (*p == '.') dots++;
		else if (*p < '0' || *p > '9') return 0;
	}
	return dots == 3;
}

static void cmd_host(int idx, int argc, char* argv[])
{
	/* DNS lookup using OT Internet Services */
	InetSvcRef inet_svc;
	InetHostInfo host_info;
	OSStatus err;
	int i;
	char ip_str[16];

	if (argc < 2)
	{
		vt_write(idx, "usage: host <hostname|ip>\r\n");
		return;
	}

	/* reverse lookup if it's an IP address */
	if (is_ip_address(argv[1]))
	{
		InetHost addr;
		InetDomainName name;

		if (InitOpenTransport() != noErr)
		{
			vt_write(idx, "host: Open Transport not available\r\n");
			return;
		}
		err = OTInetStringToHost(argv[1], &addr);
		if (err != noErr)
		{
			printf_s(idx, "host: invalid address \"%s\"\r\n", argv[1]);
			return;
		}

		inet_svc = OTOpenInternetServices(kDefaultInternetServicesPath, 0, &err);
		if (err != noErr || inet_svc == NULL)
		{
			printf_s(idx, "host: failed to open internet services (err=%d)\r\n", (int)err);
			return;
		}

		OTSetSynchronous(inet_svc);
		OTSetBlocking(inet_svc);
		OTInstallNotifier(inet_svc, shell_ot_timeout_notifier, nil);
		OTUseSyncIdleEvents(inet_svc, true);

		printf_s(idx, "Reverse lookup %s... ", argv[1]);

		ot_timeout_provider = inet_svc;
		ot_timeout_deadline = TickCount() + OT_TIMEOUT_TICKS;

		err = OTInetAddressToName(inet_svc, addr, name);

		ot_timeout_deadline = 0;
		ot_timeout_provider = nil;

		if (err == noErr)
			printf_s(idx, "%s\r\n", name);
		else if (err == kOTCanceledErr)
			vt_write(idx, "timed out\r\n");
		else
			printf_s(idx, "failed (err=%d)\r\n", (int)err);

		OTCloseProvider(inet_svc);
		return;
	}

	if (InitOpenTransport() != noErr)
	{
		vt_write(idx, "host: Open Transport not available\r\n");
		return;
	}

	inet_svc = OTOpenInternetServices(kDefaultInternetServicesPath, 0, &err);
	if (err != noErr || inet_svc == NULL)
	{
		printf_s(idx, "host: failed to open internet services (err=%d)\r\n", (int)err);
		return;
	}

	OTSetSynchronous(inet_svc);
	OTSetBlocking(inet_svc);
	OTInstallNotifier(inet_svc, shell_ot_timeout_notifier, nil);
	OTUseSyncIdleEvents(inet_svc, true);

	printf_s(idx, "Resolving \"%s\"... ", argv[1]);

	ot_timeout_provider = inet_svc;
	ot_timeout_deadline = TickCount() + OT_TIMEOUT_TICKS;

	err = OTInetStringToAddress(inet_svc, argv[1], &host_info);

	ot_timeout_deadline = 0;
	ot_timeout_provider = nil;

	if (err == kOTCanceledErr)
	{
		vt_write(idx, "timed out\r\n");
	}
	else if (err != noErr)
	{
		printf_s(idx, "failed (err=%d)\r\n", (int)err);
	}
	else
	{
		vt_write(idx, "\r\n");
		for (i = 0; i < kMaxHostAddrs; i++)
		{
			if (host_info.addrs[i] == 0) break;
			OTInetHostToString(host_info.addrs[i], ip_str);
			printf_s(idx, "  %s has address %s\r\n", host_info.name, ip_str);
		}
	}

	OTCloseProvider(inet_svc);
}

static void cmd_ifconfig(int idx, int argc, char* argv[])
{
	/* show network interface info */
	InetInterfaceInfo info;
	OSStatus err;
	SInt32 i;
	char ip_str[16];

	(void)argc;
	(void)argv;

	if (InitOpenTransport() != noErr)
	{
		vt_write(idx, "ifconfig: Open Transport not available\r\n");
		return;
	}

	for (i = 0; ; i++)
	{
		err = OTInetGetInterfaceInfo(&info, i);
		if (err != noErr) break;

		printf_s(idx, "Interface %d:\r\n", (int)i);

		OTInetHostToString(info.fAddress, ip_str);
		printf_s(idx, "  address:   %s\r\n", ip_str);

		OTInetHostToString(info.fNetmask, ip_str);
		printf_s(idx, "  netmask:   %s\r\n", ip_str);

		OTInetHostToString(info.fBroadcastAddr, ip_str);
		printf_s(idx, "  broadcast: %s\r\n", ip_str);

		OTInetHostToString(info.fDefaultGatewayAddr, ip_str);
		printf_s(idx, "  gateway:   %s\r\n", ip_str);

		OTInetHostToString(info.fDNSAddr, ip_str);
		printf_s(idx, "  dns:       %s\r\n", ip_str);

		vt_write(idx, "\r\n");
	}

	if (i == 0)
		vt_write(idx, "No network interfaces found.\r\n");
}

static void cmd_ping(int idx, int argc, char* argv[])
{
	/* TCP connect test — measures DNS + TCP handshake time */
	EndpointRef ep;
	OSStatus err;
	TCall sndCall;
	DNSAddress hostDNSAddress;
	char hostport[280];
	long start_ticks, elapsed;
	unsigned short port;

	if (argc < 2)
	{
		vt_write(idx, "usage: ping <host> [port]  (TCP connect test, default port 80)\r\n");
		return;
	}

	port = (argc >= 3) ? (unsigned short)atoi(argv[2]) : 80;
	snprintf(hostport, sizeof(hostport), "%s:%d", argv[1], (int)port);

	if (InitOpenTransport() != noErr)
	{
		vt_write(idx, "ping: Open Transport not available\r\n");
		return;
	}

	ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, nil, &err);
	if (err != noErr)
	{
		printf_s(idx, "ping: failed to open endpoint (err=%d)\r\n", (int)err);
		return;
	}

	OTSetSynchronous(ep);
	OTSetBlocking(ep);
	OTInstallNotifier(ep, shell_ot_timeout_notifier, nil);
	OTUseSyncIdleEvents(ep, true);

	err = OTBind(ep, nil, nil);
	if (err != noErr)
	{
		printf_s(idx, "ping: bind failed (err=%d)\r\n", (int)err);
		OTCloseProvider(ep);
		return;
	}

	OTMemzero(&sndCall, sizeof(TCall));
	sndCall.addr.buf = (UInt8 *) &hostDNSAddress;
	sndCall.addr.len = OTInitDNSAddress(&hostDNSAddress, hostport);

	printf_s(idx, "Connecting to %s... ", hostport);

	ot_timeout_provider = ep;
	ot_timeout_deadline = TickCount() + OT_TIMEOUT_TICKS;

	start_ticks = TickCount();
	err = OTConnect(ep, &sndCall, nil);
	elapsed = TickCount() - start_ticks;

	ot_timeout_deadline = 0;
	ot_timeout_provider = nil;

	if (err == noErr)
	{
		printf_s(idx, "connected (%ld ticks, ~%ldms)\r\n",
		         elapsed, elapsed * 1000 / 60);
		OTSndOrderlyDisconnect(ep);
	}
	else if (err == kOTCanceledErr)
	{
		vt_write(idx, "timed out\r\n");
	}
	else
	{
		printf_s(idx, "failed (err=%d, %ld ticks)\r\n", (int)err, elapsed);
	}

	OTUnbind(ep);
	OTCloseProvider(ep);
}

static void cmd_colors(int idx, int argc, char* argv[])
{
	int i;
	char buf[80];

	/* palette hex dump */
	vt_write(idx, "  Palette (hex RGB):\r\n");
	for (i = 0; i < 16; i++)
	{
		snprintf(buf, sizeof(buf), "    %2d: %02X%02X%02X\r\n",
			i,
			prefs.palette[i].red >> 8,
			prefs.palette[i].green >> 8,
			prefs.palette[i].blue >> 8);
		vt_write(idx, buf);
	}
	snprintf(buf, sizeof(buf), "    fg: %04X%04X%04X  bg: %04X%04X%04X\r\n",
		prefs.theme_fg.red, prefs.theme_fg.green, prefs.theme_fg.blue,
		prefs.theme_bg.red, prefs.theme_bg.green, prefs.theme_bg.blue);
	vt_write(idx, buf);
	snprintf(buf, sizeof(buf), "  orig_fg: %04X%04X%04X  orig_bg: %04X%04X%04X\r\n",
		prefs.orig_theme_fg.red, prefs.orig_theme_fg.green, prefs.orig_theme_fg.blue,
		prefs.orig_theme_bg.red, prefs.orig_theme_bg.green, prefs.orig_theme_bg.blue);
	vt_write(idx, buf);
	snprintf(buf, sizeof(buf), "  fg_ovr: %d  bg_ovr: %d  loaded: %d\r\n",
		prefs.fg_color, prefs.bg_color, prefs.theme_loaded);
	vt_write(idx, buf);
	snprintf(buf, sizeof(buf), "  theme: %s\r\n", prefs.theme_name);
	vt_write(idx, buf);
	vt_write(idx, "\r\n");

	/* normal colors 0-7: SGR 40-47 background blocks */
	vt_write(idx, "  Normal colors:\r\n  ");
	for (i = 0; i < 8; i++)
	{
		char esc[32];
		snprintf(esc, sizeof(esc), "\033[%dm %2d  \033[0m", 40 + i, i);
		vt_write(idx, esc);
	}
	vt_write(idx, "\r\n");
	/* bright colors 8-15: SGR 100-107 */
	vt_write(idx, "  Bright colors:\r\n  ");
	for (i = 0; i < 8; i++)
	{
		char esc[32];
		snprintf(esc, sizeof(esc), "\033[%dm %2d  \033[0m", 100 + i, 8 + i);
		vt_write(idx, esc);
	}
	vt_write(idx, "\r\n\r\n");
	/* foreground text samples */
	vt_write(idx, "  Foreground text:\r\n  ");
	for (i = 0; i < 8; i++)
	{
		char esc[32];
		if (i >= 2)
			snprintf(esc, sizeof(esc), "\033[%dmColor%-2d \033[0m", 30 + i, i);
		else
			snprintf(esc, sizeof(esc), "\033[%dmColor%d \033[0m", 30 + i, i);
		vt_write(idx, esc);
	}
	vt_write(idx, "\r\n  ");
	for (i = 0; i < 8; i++)
	{
		char esc[32];
		if (i >= 2)
			snprintf(esc, sizeof(esc), "\033[%dmColor%-2d \033[0m", 90 + i, 8 + i);
		else
			snprintf(esc, sizeof(esc), "\033[%dmColor%d \033[0m", 90 + i, 8 + i);
		vt_write(idx, esc);
	}
	vt_write(idx, "\r\n");
}

/* ------------------------------------------------------------------ */
/* CRC32 (standard, same polynomial as zlib/cksfv)                    */
/* ------------------------------------------------------------------ */

static unsigned long crc32_table[256];
static int crc32_table_ready = 0;

static void crc32_init_table(void)
{
	unsigned long poly = 0xEDB88320UL;
	int i, j;
	for (i = 0; i < 256; i++)
	{
		unsigned long c = (unsigned long)i;
		for (j = 0; j < 8; j++)
		{
			if (c & 1)
				c = poly ^ (c >> 1);
			else
				c = c >> 1;
		}
		crc32_table[i] = c;
	}
	crc32_table_ready = 1;
}

static unsigned long crc32_update(unsigned long crc, const unsigned char* buf, long len)
{
	long i;
	if (!crc32_table_ready) crc32_init_table();
	for (i = 0; i < len; i++)
		crc = crc32_table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
	return crc;
}

/* ------------------------------------------------------------------ */
/* hash commands: md5sum, sha1sum, sha256sum, sha512sum, crc32        */
/* ------------------------------------------------------------------ */

enum hash_type { HASH_MD5, HASH_SHA1, HASH_SHA256, HASH_SHA512, HASH_CRC32 };

static void cmd_hash(int idx, int argc, char** argv, enum hash_type type)
{
	const char* name;
	unsigned char digest[64];
	int digest_len;
	mbedtls_md5_context md5_ctx;
	mbedtls_sha1_context sha1_ctx;
	mbedtls_sha256_context sha256_ctx;
	mbedtls_sha512_context sha512_ctx;
	unsigned long crc;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	char hex[129];
	int i;

	switch (type)
	{
		case HASH_MD5:    name = "md5sum"; break;
		case HASH_SHA1:   name = "sha1sum"; break;
		case HASH_SHA256: name = "sha256sum"; break;
		case HASH_SHA512: name = "sha512sum"; break;
		case HASH_CRC32:  name = "crc32"; break;
		default:          name = "hash"; break;
	}

	if (argc < 2)
	{
		vt_write(idx, "usage: ");
		vt_write(idx, name);
		vt_write(idx, " <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, name);
		vt_write(idx, ": file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, name);
		vt_write(idx, ": cannot open file\r\n");
		return;
	}

	/* init */
	switch (type)
	{
		case HASH_MD5:    mbedtls_md5_init(&md5_ctx);     mbedtls_md5_starts(&md5_ctx);       break;
		case HASH_SHA1:   mbedtls_sha1_init(&sha1_ctx);   mbedtls_sha1_starts(&sha1_ctx);     break;
		case HASH_SHA256: mbedtls_sha256_init(&sha256_ctx); mbedtls_sha256_starts(&sha256_ctx, 0); break;
		case HASH_SHA512: mbedtls_sha512_init(&sha512_ctx); mbedtls_sha512_starts(&sha512_ctx, 0); break;
		case HASH_CRC32:  crc = 0xFFFFFFFFUL; break;
	}

	/* read and update */
	while (1)
	{
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		if (count > 0)
		{
			switch (type)
			{
				case HASH_MD5:    mbedtls_md5_update(&md5_ctx, buf, count);       break;
				case HASH_SHA1:   mbedtls_sha1_update(&sha1_ctx, buf, count);     break;
				case HASH_SHA256: mbedtls_sha256_update(&sha256_ctx, buf, count); break;
				case HASH_SHA512: mbedtls_sha512_update(&sha512_ctx, buf, count); break;
				case HASH_CRC32:  crc = crc32_update(crc, buf, count);            break;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	FSClose(refNum);

	/* finish */
	switch (type)
	{
		case HASH_MD5:
			mbedtls_md5_finish(&md5_ctx, digest);
			mbedtls_md5_free(&md5_ctx);
			digest_len = 16;
			break;
		case HASH_SHA1:
			mbedtls_sha1_finish(&sha1_ctx, digest);
			mbedtls_sha1_free(&sha1_ctx);
			digest_len = 20;
			break;
		case HASH_SHA256:
			mbedtls_sha256_finish(&sha256_ctx, digest);
			mbedtls_sha256_free(&sha256_ctx);
			digest_len = 32;
			break;
		case HASH_SHA512:
			mbedtls_sha512_finish(&sha512_ctx, digest);
			mbedtls_sha512_free(&sha512_ctx);
			digest_len = 64;
			break;
		case HASH_CRC32:
			crc ^= 0xFFFFFFFFUL;
			digest[0] = (unsigned char)(crc >> 24);
			digest[1] = (unsigned char)(crc >> 16);
			digest[2] = (unsigned char)(crc >> 8);
			digest[3] = (unsigned char)(crc);
			digest_len = 4;
			break;
		default:
			digest_len = 0;
			break;
	}

	/* format hex string */
	for (i = 0; i < digest_len; i++)
	{
		static const char hx[] = "0123456789abcdef";
		hex[i * 2]     = hx[(digest[i] >> 4) & 0x0F];
		hex[i * 2 + 1] = hx[digest[i] & 0x0F];
	}
	hex[digest_len * 2] = '\0';

	vt_write(idx, hex);
	vt_write(idx, "  ");
	vt_write(idx, argv[1]);
	vt_write(idx, "\r\n");
}

static void cmd_md5sum(int idx, int argc, char** argv)    { cmd_hash(idx, argc, argv, HASH_MD5); }
static void cmd_sha1sum(int idx, int argc, char** argv)   { cmd_hash(idx, argc, argv, HASH_SHA1); }
static void cmd_sha256sum(int idx, int argc, char** argv) { cmd_hash(idx, argc, argv, HASH_SHA256); }
static void cmd_sha512sum(int idx, int argc, char** argv) { cmd_hash(idx, argc, argv, HASH_SHA512); }
static void cmd_crc32(int idx, int argc, char** argv)     { cmd_hash(idx, argc, argv, HASH_CRC32); }

/* ------------------------------------------------------------------ */
/* wc - line/word/byte count                                          */
/* ------------------------------------------------------------------ */

static void cmd_wc(int idx, int argc, char** argv)
{
	int show_lines = 0, show_words = 0, show_bytes = 0;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	long lines = 0, words = 0, bytes = 0;
	int in_word = 0;
	int prev_cr = 0;
	long i;
	char num[16];

	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-' && argv[argi][1] != '\0')
		{
			const char* f = &argv[argi][1];
			while (*f)
			{
				if (*f == 'l') show_lines = 1;
				else if (*f == 'w') show_words = 1;
				else if (*f == 'c') show_bytes = 1;
				f++;
			}
		}
		else
		{
			filename = argv[argi];
		}
	}

	if (!filename)
	{
		vt_write(idx, "usage: wc [-lwc] <file>\r\n");
		return;
	}

	/* no flags = show all */
	if (!show_lines && !show_words && !show_bytes)
	{
		show_lines = 1;
		show_words = 1;
		show_bytes = 1;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "wc: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "wc: cannot open file\r\n");
		return;
	}

	while (1)
	{
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		if (count > 0)
		{
			bytes += count;
			for (i = 0; i < count; i++)
			{
				unsigned char c = buf[i];

				/* count lines: \n, or \r not followed by \n */
				if (c == '\n')
				{
					lines++;
					prev_cr = 0;
				}
				else
				{
					if (prev_cr) lines++;
					prev_cr = (c == '\r');
				}

				/* count words: transitions from whitespace to non-whitespace */
				if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
					in_word = 0;
				else if (!in_word)
				{
					words++;
					in_word = 1;
				}
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	/* trailing CR counts as a line */
	if (prev_cr) lines++;

	FSClose(refNum);

	if (show_lines)
	{
		snprintf(num, sizeof(num), "%7ld", lines);
		vt_write(idx, num);
	}
	if (show_words)
	{
		snprintf(num, sizeof(num), "%8ld", words);
		vt_write(idx, num);
	}
	if (show_bytes)
	{
		snprintf(num, sizeof(num), "%8ld", bytes);
		vt_write(idx, num);
	}
	vt_write(idx, " ");
	vt_write(idx, filename);
	vt_write(idx, "\r\n");
}

/* ------------------------------------------------------------------ */
/* rot13 - ROT13 encode/decode file                                   */
/* ------------------------------------------------------------------ */

static void cmd_rot13(int idx, int argc, char** argv)
{
	FSSpec spec;
	OSErr e;
	short refNum;
	char buf[512];
	long count, i;

	if (argc < 2)
	{
		vt_write(idx, "usage: rot13 <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "rot13: file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "rot13: cannot open file\r\n");
		return;
	}

	while (1)
	{
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		if (count > 0)
		{
			for (i = 0; i < count; i++)
			{
				char c = buf[i];
				if (c >= 'A' && c <= 'Z')
					c = 'A' + ((c - 'A' + 13) % 26);
				else if (c >= 'a' && c <= 'z')
					c = 'a' + ((c - 'a' + 13) % 26);

				if (c == '\r')
					vt_write(idx, "\r\n");
				else if (c == '\n')
					; /* skip bare LF (CR already handled) */
				else
					vt_char(idx, c);
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	FSClose(refNum);
	vt_write(idx, "\r\n");
}

/* ------------------------------------------------------------------ */
/* grep - fixed-string search in files                                */
/* ------------------------------------------------------------------ */

/* case-insensitive strstr */
static const char* stristr(const char* haystack, const char* needle)
{
	size_t nlen;
	if (!*needle) return haystack;
	nlen = strlen(needle);
	while (*haystack)
	{
		size_t i;
		int match = 1;
		for (i = 0; i < nlen; i++)
		{
			if (haystack[i] == '\0') return NULL;
			if (tolower((unsigned char)haystack[i]) != tolower((unsigned char)needle[i]))
			{
				match = 0;
				break;
			}
		}
		if (match) return haystack;
		haystack++;
	}
	return NULL;
}

static void cmd_grep(int idx, int argc, char** argv)
{
	int opt_i = 0, opt_v = 0, opt_n = 0, opt_c = 0;
	const char* pattern = NULL;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	/* line assembly buffer */
	char line[1024];
	int line_len = 0;
	long line_num = 0;
	long match_count = 0;
	char num[16];
	int prev_cr = 0;

	/* parse flags */
	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-' && argv[argi][1] != '\0')
		{
			const char* f = &argv[argi][1];
			while (*f)
			{
				if (*f == 'i') opt_i = 1;
				else if (*f == 'v') opt_v = 1;
				else if (*f == 'n') opt_n = 1;
				else if (*f == 'c') opt_c = 1;
				f++;
			}
		}
		else if (!pattern)
			pattern = argv[argi];
		else if (!filename)
			filename = argv[argi];
	}

	if (!pattern || !filename)
	{
		vt_write(idx, "usage: grep [-ivnc] <pattern> <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "grep: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "grep: cannot open file\r\n");
		return;
	}

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];

			/* skip \n that follows \r from previous buffer */
			if (prev_cr && c == '\n')
			{
				prev_cr = 0;
				continue;
			}
			prev_cr = 0;

			/* end of line? (\r, \n, or \r\n) */
			if (c == '\r' || c == '\n')
			{
				const char* found;
				int matched;

				/* skip \n after \r within same buffer */
				if (c == '\r')
				{
					if (i + 1 < count && buf[i + 1] == '\n')
						i++;
					else if (i + 1 == count)
						prev_cr = 1;
				}

				line[line_len] = '\0';
				line_num++;

				found = opt_i ? stristr(line, pattern) : strstr(line, pattern);
				matched = found ? 1 : 0;
				if (opt_v) matched = !matched;

				if (matched)
				{
					match_count++;
					if (!opt_c)
					{
						if (opt_n)
						{
							snprintf(num, sizeof(num), "%ld:", line_num);
							vt_write(idx, num);
						}
						vt_write(idx, line);
						vt_write(idx, "\r\n");
					}
				}

				line_len = 0;
			}
			else
			{
				if (line_len < (int)sizeof(line) - 1)
					line[line_len++] = c;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	/* handle last line without trailing newline */
	if (line_len > 0)
	{
		const char* found;
		int matched;
		line[line_len] = '\0';
		line_num++;

		found = opt_i ? stristr(line, pattern) : strstr(line, pattern);
		matched = found ? 1 : 0;
		if (opt_v) matched = !matched;

		if (matched)
		{
			match_count++;
			if (!opt_c)
			{
				if (opt_n)
				{
					snprintf(num, sizeof(num), "%ld:", line_num);
					vt_write(idx, num);
				}
				vt_write(idx, line);
				vt_write(idx, "\r\n");
			}
		}
	}

	if (opt_c)
	{
		snprintf(num, sizeof(num), "%ld", match_count);
		vt_write(idx, num);
		vt_write(idx, "\r\n");
	}

	FSClose(refNum);
	if (match_count == 0) shell_set_status(idx, 1);   /* as grep: 1 = no match */
}

/* ------------------------------------------------------------------ */
/* head / tail - show first/last N lines of a file                    */
/* ------------------------------------------------------------------ */

static void cmd_head(int idx, int argc, char** argv)
{
	int num_lines = 10;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	int cur_line = 0;

	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-' && argv[argi][1] >= '0' && argv[argi][1] <= '9')
			num_lines = atoi(&argv[argi][1]);
		else if (strcmp(argv[argi], "-n") == 0 && argi + 1 < argc)
			num_lines = atoi(argv[++argi]);
		else
			filename = argv[argi];
	}

	if (!filename)
	{
		vt_write(idx, "usage: head [-n N] <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "head: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "head: cannot open file\r\n");
		return;
	}

	while (cur_line < num_lines)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count && cur_line < num_lines; i++)
		{
			unsigned char c = buf[i];
			if (c == '\r')
			{
				vt_write(idx, "\r\n");
				cur_line++;
				/* skip \n after \r */
				if (i + 1 < count && buf[i + 1] == '\n')
					i++;
			}
			else if (c == '\n')
			{
				vt_write(idx, "\r\n");
				cur_line++;
			}
			else
			{
				vt_char(idx, c);
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	FSClose(refNum);
}

static void cmd_tail(int idx, int argc, char** argv)
{
	int num_lines = 10;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	/* ring buffer of line start offsets */
	#define TAIL_MAX 256
	long offsets[TAIL_MAX + 1]; /* stores start-of-line file offsets */
	int off_head = 0; /* next write slot */
	int off_count = 0;
	long file_pos = 0;

	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-' && argv[argi][1] >= '0' && argv[argi][1] <= '9')
			num_lines = atoi(&argv[argi][1]);
		else if (strcmp(argv[argi], "-n") == 0 && argi + 1 < argc)
			num_lines = atoi(argv[++argi]);
		else
			filename = argv[argi];
	}

	if (num_lines < 0) num_lines = 0;
	if (num_lines > TAIL_MAX) num_lines = TAIL_MAX;

	if (!filename)
	{
		vt_write(idx, "usage: tail [-n N] <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "tail: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "tail: cannot open file\r\n");
		return;
	}

	/* first pass: record line-start offsets in a ring buffer */
	offsets[0] = 0; /* file starts at a line */
	off_count = 1;
	off_head = 1;

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];
			file_pos++;
			if (c == '\r')
			{
				/* skip \n after \r */
				if (i + 1 < count && buf[i + 1] == '\n')
				{
					i++;
					file_pos++;
				}
				offsets[off_head] = file_pos;
				off_head = (off_head + 1) % (TAIL_MAX + 1);
				if (off_count < TAIL_MAX + 1) off_count++;
			}
			else if (c == '\n')
			{
				offsets[off_head] = file_pos;
				off_head = (off_head + 1) % (TAIL_MAX + 1);
				if (off_count < TAIL_MAX + 1) off_count++;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	/* if last recorded offset == file size, it's a phantom empty line after
	   a trailing newline — remove it so tail -n 1 doesn't show nothing */
	if (off_count > 1)
	{
		int last = (off_head - 1 + (TAIL_MAX + 1)) % (TAIL_MAX + 1);
		if (offsets[last] == file_pos)
		{
			off_head = last;
			off_count--;
		}
	}

	/* seek to the right line and output */
	if (num_lines == 0)
	{
		FSClose(refNum);
		return;
	}
	{
		long seek_off;
		int start_idx;

		if (off_count <= num_lines)
			seek_off = 0;
		else
		{
			start_idx = (off_head - num_lines + (TAIL_MAX + 1)) % (TAIL_MAX + 1);
			seek_off = offsets[start_idx];
		}

		SetFPos(refNum, fsFromStart, seek_off);

		while (1)
		{
			long i;
			count = sizeof(buf);
			e = FSRead(refNum, &count, buf);
			for (i = 0; i < count; i++)
			{
				unsigned char c = buf[i];
				if (c == '\r')
				{
					vt_write(idx, "\r\n");
					if (i + 1 < count && buf[i + 1] == '\n')
						i++;
				}
				else if (c == '\n')
				{
					vt_write(idx, "\r\n");
				}
				else
				{
					vt_char(idx, c);
				}
			}
			if (e == eofErr || e != noErr) break;
		}
	}

	FSClose(refNum);
	#undef TAIL_MAX
}

/* ------------------------------------------------------------------ */
/* hexdump - hex + ASCII dump of a file                               */
/* ------------------------------------------------------------------ */

static void cmd_hexdump(int idx, int argc, char** argv)
{
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[16];
	long count;
	long offset = 0;
	char hex[8];
	int i;

	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] != '-')
		{
			filename = argv[argi];
			break;
		}
	}

	if (!filename)
	{
		vt_write(idx, "usage: hexdump <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "hexdump: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "hexdump: cannot open file\r\n");
		return;
	}

	while (1)
	{
		count = 16;
		e = FSRead(refNum, &count, buf);
		if (count <= 0) break;

		/* offset */
		snprintf(hex, sizeof(hex), "%07lx", offset);
		vt_write(idx, hex);
		vt_write(idx, "  ");

		/* hex bytes */
		for (i = 0; i < 16; i++)
		{
			if (i < count)
			{
				static const char hx[] = "0123456789abcdef";
				char h[3];
				h[0] = hx[(buf[i] >> 4) & 0x0F];
				h[1] = hx[buf[i] & 0x0F];
				h[2] = '\0';
				vt_write(idx, h);
			}
			else
			{
				vt_write(idx, "  ");
			}
			if (i == 7)
				vt_write(idx, "  ");
			else
				vt_write(idx, " ");
		}

		vt_write(idx, " |");

		/* ASCII */
		for (i = 0; i < count; i++)
		{
			if (buf[i] >= 0x20 && buf[i] <= 0x7E)
				vt_char(idx, buf[i]);
			else
				vt_char(idx, '.');
		}

		vt_write(idx, "|\r\n");
		offset += count;

		if (e == eofErr || e != noErr) break;
	}

	/* final offset line (like hexdump -C) */
	snprintf(hex, sizeof(hex), "%07lx", offset);
	vt_write(idx, hex);
	vt_write(idx, "\r\n");

	FSClose(refNum);
}

/* ------------------------------------------------------------------ */
/* strings - extract printable strings from a file                    */
/* ------------------------------------------------------------------ */

static void cmd_strings(int idx, int argc, char** argv)
{
	int min_len = 4;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	char cur[256];
	int cur_len = 0;

	for (argi = 1; argi < argc; argi++)
	{
		if (argv[argi][0] == '-' && argv[argi][1] == 'n' && argi + 1 < argc)
			min_len = atoi(argv[++argi]);
		else if (argv[argi][0] == '-' && argv[argi][1] >= '0' && argv[argi][1] <= '9')
			min_len = atoi(&argv[argi][1]);
		else
			filename = argv[argi];
	}

	if (min_len < 1) min_len = 1;

	if (!filename)
	{
		vt_write(idx, "usage: strings [-n N] <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "strings: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "strings: cannot open file\r\n");
		return;
	}

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];
			if (c >= 0x20 && c <= 0x7E)
			{
				if (cur_len < (int)sizeof(cur) - 1)
					cur[cur_len++] = c;
			}
			else
			{
				if (cur_len >= min_len)
				{
					cur[cur_len] = '\0';
					vt_write(idx, cur);
					vt_write(idx, "\r\n");
				}
				cur_len = 0;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	/* flush last string */
	if (cur_len >= min_len)
	{
		cur[cur_len] = '\0';
		vt_write(idx, cur);
		vt_write(idx, "\r\n");
	}

	FSClose(refNum);
}

/* ------------------------------------------------------------------ */
/* uptime - show time since boot                                      */
/* ------------------------------------------------------------------ */

static void cmd_uptime(int idx, int argc, char** argv)
{
	unsigned long ticks = TickCount();
	unsigned long secs = ticks / 60;
	unsigned long days = secs / 86400;
	unsigned long hours = (secs % 86400) / 3600;
	unsigned long mins = (secs % 3600) / 60;
	char buf[64];

	(void)argc;
	(void)argv;

	if (days > 0)
		snprintf(buf, sizeof(buf), "up %lu day%s, %lu:%02lu\r\n",
		         days, days == 1 ? "" : "s", hours, mins);
	else
		snprintf(buf, sizeof(buf), "up %lu:%02lu\r\n", hours, mins);
	vt_write(idx, buf);
}

/* ------------------------------------------------------------------ */
/* cal - display calendar for current month                           */
/* ------------------------------------------------------------------ */

static const char* cal_month_names[] = {
	"", "January", "February", "March", "April",
	"May", "June", "July", "August", "September",
	"October", "November", "December"
};
static const int cal_mdays[] = {0,31,28,31,30,31,30,31,31,30,31,30,31};

static int cal_days_in_month(int month, int year)
{
	int d = cal_mdays[month];
	if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0))
		d = 29;
	return d;
}

static int cal_dow_first(int month, int year)
{
	int y = year, m = month, z;
	if (m < 3) { m += 12; y--; }
	z = (1 + (13 * (m + 1)) / 5 + y + y / 4 - y / 100 + y / 400) % 7;
	return (z + 6) % 7; /* 0=Sun */
}

/* render one month into a grid: rows x 20 chars.
   grid[row] is a 22-char buffer. Returns number of rows used.
   today_row/today_col: set to the grid position of today's date (col = char offset). */
static int cal_render_month(int month, int year, int today,
                            char grid[8][22], int* today_row, int* today_col)
{
	int dow = cal_dow_first(month, year);
	int dim = cal_days_in_month(month, year);
	int row = 0, col, day;
	char hdr[22];
	int hlen, pad;

	*today_row = -1;
	*today_col = -1;

	/* row 0: centered month name */
	snprintf(hdr, sizeof(hdr), "%s %d", cal_month_names[month], year);
	hlen = strlen(hdr);
	pad = (20 - hlen) / 2;
	if (pad < 0) pad = 0;
	memset(grid[row], ' ', 20);
	grid[row][20] = '\0';
	memcpy(grid[row] + pad, hdr, hlen);
	row++;

	/* row 1: day-of-week header */
	strcpy(grid[row], "Su Mo Tu We Th Fr Sa");
	row++;

	/* init day grid row */
	memset(grid[row], ' ', 20);
	grid[row][20] = '\0';

	day = 1;
	col = dow;
	while (day <= dim)
	{
		grid[row][col * 3]     = (day >= 10) ? ('0' + day / 10) : ' ';
		grid[row][col * 3 + 1] = '0' + day % 10;

		if (day == today)
		{
			*today_row = row;
			*today_col = col * 3;
		}

		col++;
		if (col == 7 && day < dim)
		{
			col = 0;
			row++;
			memset(grid[row], ' ', 20);
			grid[row][20] = '\0';
		}
		day++;
	}
	row++;
	return row;
}

static void cmd_cal(int idx, int argc, char** argv)
{
	unsigned long secs;
	DateTimeRec dt;
	int year, month;
	char buf[32];

	GetDateTime(&secs);
	SecondsToDate(secs, &dt);

	if (argc >= 2)
	{
		int val = atoi(argv[1]);
		if (argc == 2 && val > 12 && val <= 9999)
		{
			/* cal <year> — show full year, 3 months per row */
			int row_group;
			char line[128];

			year = val;

			/* year header */
			snprintf(buf, sizeof(buf), "%d", year);
			{
				int blen = strlen(buf);
				int pad = (64 - blen) / 2;
				int i;
				for (i = 0; i < pad; i++) line[i] = ' ';
				memcpy(line + pad, buf, blen);
				line[pad + blen] = '\0';
			}
			vt_write(idx, line);
			vt_write(idx, "\r\n\r\n");

			for (row_group = 0; row_group < 4; row_group++)
			{
				char g0[8][22], g1[8][22], g2[8][22];
				int r0, r1, r2, maxr, r;
				int t0r, t0c, t1r, t1c, t2r, t2c;
				int m0 = row_group * 3 + 1;
				int m1 = m0 + 1;
				int m2 = m0 + 2;

				r0 = cal_render_month(m0, year,
					(year == dt.year && m0 == dt.month) ? dt.day : 0, g0, &t0r, &t0c);
				r1 = cal_render_month(m1, year,
					(year == dt.year && m1 == dt.month) ? dt.day : 0, g1, &t1r, &t1c);
				r2 = cal_render_month(m2, year,
					(year == dt.year && m2 == dt.month) ? dt.day : 0, g2, &t2r, &t2c);

				maxr = r0;
				if (r1 > maxr) maxr = r1;
				if (r2 > maxr) maxr = r2;

				/* pad shorter grids with blank rows */
				for (r = r0; r < maxr; r++)
				{
					memset(g0[r], ' ', 20);
					g0[r][20] = '\0';
				}
				for (r = r1; r < maxr; r++)
				{
					memset(g1[r], ' ', 20);
					g1[r][20] = '\0';
				}
				for (r = r2; r < maxr; r++)
				{
					memset(g2[r], ' ', 20);
					g2[r][20] = '\0';
				}

				for (r = 0; r < maxr; r++)
				{
					/* emit each month column, highlighting today */
					char* grids[3];
					int trows[3], tcols[3];
					int gi;
					grids[0] = g0[r]; grids[1] = g1[r]; grids[2] = g2[r];
					trows[0] = t0r; trows[1] = t1r; trows[2] = t2r;
					tcols[0] = t0c; tcols[1] = t1c; tcols[2] = t2c;

					for (gi = 0; gi < 3; gi++)
					{
						if (gi > 0) vt_write(idx, "  ");
						if (trows[gi] == r && tcols[gi] >= 0)
						{
							/* print chars before today */
							char tmp[22];
							int tc = tcols[gi];
							memcpy(tmp, grids[gi], tc);
							tmp[tc] = '\0';
							vt_write(idx, tmp);
							/* today in reverse */
							tmp[0] = grids[gi][tc];
							tmp[1] = grids[gi][tc + 1];
							tmp[2] = '\0';
							vt_write(idx, "\033[7m");
							vt_write(idx, tmp);
							vt_write(idx, "\033[0m");
							/* rest of row */
							if (tc + 2 < 20)
							{
								memcpy(tmp, grids[gi] + tc + 2, 20 - tc - 2);
								tmp[20 - tc - 2] = '\0';
								vt_write(idx, tmp);
							}
						}
						else
						{
							char tmp[22];
							memcpy(tmp, grids[gi], 20);
							tmp[20] = '\0';
							vt_write(idx, tmp);
						}
					}
					vt_write(idx, "\r\n");
				}
				if (row_group < 3)
					vt_write(idx, "\r\n");
			}
			return;
		}

		/* cal <month> [year] */
		month = val;
		if (month < 1 || month > 12)
		{
			vt_write(idx, "cal: invalid month\r\n");
			return;
		}
		year = (argc >= 3) ? atoi(argv[2]) : dt.year;
	}
	else
	{
		year = dt.year;
		month = dt.month;
	}

	/* single month display */
	{
		int dow = cal_dow_first(month, year);
		int dim = cal_days_in_month(month, year);
		int day, s;

		snprintf(buf, sizeof(buf), "   %s %d", cal_month_names[month], year);
		vt_write(idx, buf);
		vt_write(idx, "\r\n");
		vt_write(idx, "Su Mo Tu We Th Fr Sa\r\n");

		for (s = 0; s < dow; s++)
			vt_write(idx, "   ");

		for (day = 1; day <= dim; day++)
		{
			if (day == dt.day && month == dt.month && year == dt.year)
				snprintf(buf, sizeof(buf), "\033[7m%2d\033[0m", day);
			else
				snprintf(buf, sizeof(buf), "%2d", day);
			vt_write(idx, buf);

			if ((dow + day) % 7 == 0)
				vt_write(idx, "\r\n");
			else
				vt_write(idx, " ");
		}

		if ((dow + dim) % 7 != 0)
			vt_write(idx, "\r\n");
	}
}

/* ------------------------------------------------------------------ */
/* history - show shell command history                                */
/* ------------------------------------------------------------------ */

static void cmd_history(int idx, int argc, char** argv)
{
	struct session* s = &sessions[idx];
	int total = s->shell_history_count;
	int avail = total < SHELL_HISTORY_SIZE ? total : SHELL_HISTORY_SIZE;
	int start = total - avail;
	int i;
	char num[16];

	(void)argc;
	(void)argv;

	if (s->shell_history == NULL) return;

	for (i = 0; i < avail; i++)
	{
		int hi = (start + i) % SHELL_HISTORY_SIZE;
		snprintf(num, sizeof(num), "%4d  ", start + i + 1);
		vt_write(idx, num);
		vt_write(idx, s->shell_history[hi]);
		vt_write(idx, "\r\n");
	}
}

/* ------------------------------------------------------------------ */
/* basename / dirname - path component extraction                     */
/* ------------------------------------------------------------------ */

static void cmd_basename(int idx, int argc, char** argv)
{
	const char* p;
	const char* last;

	if (argc < 2)
	{
		vt_write(idx, "usage: basename <path>\r\n");
		return;
	}

	/* find last separator (/ or :) */
	p = argv[1];
	last = p;
	while (*p)
	{
		if (*p == '/' || *p == ':')
			last = p + 1;
		p++;
	}
	vt_write(idx, last);
	vt_write(idx, "\r\n");
}

static void cmd_dirname(int idx, int argc, char** argv)
{
	const char* p;
	int last_sep = -1;
	int i;

	if (argc < 2)
	{
		vt_write(idx, "usage: dirname <path>\r\n");
		return;
	}

	p = argv[1];
	for (i = 0; p[i]; i++)
	{
		if (p[i] == '/' || p[i] == ':')
			last_sep = i;
	}

	if (last_sep < 0)
		vt_write(idx, ".");
	else if (last_sep == 0)
		vt_char(idx, p[0]);
	else
		vt_write_n(idx, p, last_sep);

	vt_write(idx, "\r\n");
}


/* ------------------------------------------------------------------ */
/* nl - number lines                                                  */
/* ------------------------------------------------------------------ */

static void cmd_nl(int idx, int argc, char** argv)
{
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	long line_num = 1;
	int at_start = 1;
	char num[16];

	if (argc < 2)
	{
		vt_write(idx, "usage: nl <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "nl: file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "nl: cannot open file\r\n");
		return;
	}

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];

			if (at_start)
			{
				snprintf(num, sizeof(num), "%6ld\t", line_num);
				vt_write(idx, num);
				at_start = 0;
			}

			if (c == '\r')
			{
				vt_write(idx, "\r\n");
				line_num++;
				at_start = 1;
				if (i + 1 < count && buf[i + 1] == '\n')
					i++;
			}
			else if (c == '\n')
			{
				vt_write(idx, "\r\n");
				line_num++;
				at_start = 1;
			}
			else
			{
				vt_char(idx, c);
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	FSClose(refNum);
	if (!at_start)
		vt_write(idx, "\r\n");
}

/* ------------------------------------------------------------------ */
/* cmp - compare two files byte-by-byte                               */
/* ------------------------------------------------------------------ */

static void cmd_cmp(int idx, int argc, char** argv)
{
	FSSpec spec1, spec2;
	OSErr e1, e2;
	short ref1, ref2;
	unsigned char buf1[512], buf2[512];
	long c1, c2, count;
	long offset = 0;
	long line = 1;

	if (argc < 3)
	{
		vt_write(idx, "usage: cmp <file1> <file2>\r\n");
		return;
	}

	e1 = resolve_path_alias(idx, argv[1], &spec1);
	if (e1 != noErr)
	{
		vt_write(idx, "cmp: file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e2 = resolve_path_alias(idx, argv[2], &spec2);
	if (e2 != noErr)
	{
		vt_write(idx, "cmp: file not found: ");
		vt_write(idx, argv[2]);
		vt_write(idx, "\r\n");
		return;
	}

	e1 = FSpOpenDF(&spec1, fsRdPerm, &ref1);
	if (e1 != noErr)
	{
		vt_write(idx, "cmp: cannot open ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e2 = FSpOpenDF(&spec2, fsRdPerm, &ref2);
	if (e2 != noErr)
	{
		FSClose(ref1);
		vt_write(idx, "cmp: cannot open ");
		vt_write(idx, argv[2]);
		vt_write(idx, "\r\n");
		return;
	}

	while (1)
	{
		long i;
		c1 = sizeof(buf1);
		c2 = sizeof(buf2);
		e1 = FSRead(ref1, &c1, buf1);
		e2 = FSRead(ref2, &c2, buf2);
		count = c1 < c2 ? c1 : c2;

		for (i = 0; i < count; i++)
		{
			if (buf1[i] != buf2[i])
			{
				char msg[80];
				snprintf(msg, sizeof(msg),
				         "%s %s differ: byte %ld, line %ld\r\n",
				         argv[1], argv[2], offset + i + 1, line);
				vt_write(idx, msg);
				shell_set_status(idx, 1);
				FSClose(ref1);
				FSClose(ref2);
				return;
			}
			if (buf1[i] == '\n' || buf1[i] == '\r')
				line++;
			offset++;
		}

		if (c1 != c2)
		{
			vt_write(idx, "cmp: EOF on ");
			vt_write(idx, c1 < c2 ? argv[1] : argv[2]);
			vt_write(idx, "\r\n");
			break;
		}

		if ((e1 == eofErr || e1 != noErr) && (e2 == eofErr || e2 != noErr))
			break;
	}

	FSClose(ref1);
	FSClose(ref2);
}

/* ------------------------------------------------------------------ */
/* seq - print number sequence                                        */
/* ------------------------------------------------------------------ */

static void cmd_seq(int idx, int argc, char** argv)
{
	long first = 1, inc = 1, last;
	long i;
	char num[16];

	if (argc < 2)
	{
		vt_write(idx, "usage: seq [first [inc]] last\r\n");
		return;
	}

	if (argc == 2)
	{
		last = atol(argv[1]);
	}
	else if (argc == 3)
	{
		first = atol(argv[1]);
		last = atol(argv[2]);
	}
	else
	{
		first = atol(argv[1]);
		inc = atol(argv[2]);
		last = atol(argv[3]);
	}

	if (inc == 0) { vt_write(idx, "seq: zero increment\r\n"); return; }

	if (inc > 0)
	{
		for (i = first; i <= last; i += inc)
		{
			snprintf(num, sizeof(num), "%ld", i);
			vt_write(idx, num);
			vt_write(idx, "\r\n");
		}
	}
	else
	{
		for (i = first; i >= last; i += inc)
		{
			snprintf(num, sizeof(num), "%ld", i);
			vt_write(idx, num);
			vt_write(idx, "\r\n");
		}
	}
}

/* ------------------------------------------------------------------ */
/* rev - reverse each line of a file                                  */
/* ------------------------------------------------------------------ */

static void cmd_rev(int idx, int argc, char** argv)
{
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	char line[1024];
	int line_len = 0;

	if (argc < 2)
	{
		vt_write(idx, "usage: rev <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "rev: file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "rev: cannot open file\r\n");
		return;
	}

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];
			if (c == '\r' || c == '\n')
			{
				int j;
				if (c == '\r' && i + 1 < count && buf[i + 1] == '\n')
					i++;
				for (j = line_len - 1; j >= 0; j--)
					vt_char(idx, line[j]);
				vt_write(idx, "\r\n");
				line_len = 0;
			}
			else
			{
				if (line_len < (int)sizeof(line) - 1)
					line[line_len++] = c;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	/* flush last line */
	if (line_len > 0)
	{
		int j;
		for (j = line_len - 1; j >= 0; j--)
			vt_char(idx, line[j]);
		vt_write(idx, "\r\n");
	}

	FSClose(refNum);
}

/* ------------------------------------------------------------------ */
/* line ending converters: dos2unix, unix2dos, mac2unix, unix2mac     */
/* ------------------------------------------------------------------ */

enum lineconv_mode { LC_DOS2UNIX, LC_UNIX2DOS, LC_MAC2UNIX, LC_UNIX2MAC };

static void cmd_lineconv(int idx, int argc, char** argv, enum lineconv_mode mode)
{
	const char* name;
	FSSpec spec;
	OSErr e;
	short refNum;
	long fsize, wpos;
	unsigned char* data;
	unsigned char* out;
	long out_len = 0;
	long i;

	switch (mode)
	{
		case LC_DOS2UNIX: name = "dos2unix"; break;
		case LC_UNIX2DOS: name = "unix2dos"; break;
		case LC_MAC2UNIX: name = "mac2unix"; break;
		case LC_UNIX2MAC: name = "unix2mac"; break;
		default:          name = "lineconv"; break;
	}

	if (argc < 2)
	{
		vt_write(idx, "usage: ");
		vt_write(idx, name);
		vt_write(idx, " <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, name);
		vt_write(idx, ": file not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdWrPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, name);
		vt_write(idx, ": cannot open file\r\n");
		return;
	}

	/* get file size */
	GetEOF(refNum, &fsize);
	if (fsize == 0 || fsize > 262144L)
	{
		if (fsize > 262144L)
		{
			vt_write(idx, name);
			vt_write(idx, ": file too large (256K max)\r\n");
		}
		FSClose(refNum);
		return;
	}

	data = (unsigned char*)NewPtr(fsize);
	if (!data)
	{
		vt_write(idx, name);
		vt_write(idx, ": out of memory\r\n");
		FSClose(refNum);
		return;
	}

	/* worst case: every byte becomes 2 (LF→CRLF) */
	out = (unsigned char*)NewPtr(fsize * 2);
	if (!out)
	{
		DisposePtr((Ptr)data);
		vt_write(idx, name);
		vt_write(idx, ": out of memory\r\n");
		FSClose(refNum);
		return;
	}

	/* read entire file */
	{
		long rcount = fsize;
		FSRead(refNum, &rcount, data);
	}

	/* convert */
	for (i = 0; i < fsize; i++)
	{
		switch (mode)
		{
			case LC_DOS2UNIX:
				/* CRLF → LF (strip CR before LF) */
				if (data[i] == '\r' && i + 1 < fsize && data[i + 1] == '\n')
					; /* skip CR, the LF will be written next iteration */
				else
					out[out_len++] = data[i];
				break;

			case LC_UNIX2DOS:
				/* LF → CRLF (add CR before LF, skip if already CRLF) */
				if (data[i] == '\n' && (i == 0 || data[i - 1] != '\r'))
				{
					out[out_len++] = '\r';
					out[out_len++] = '\n';
				}
				else
					out[out_len++] = data[i];
				break;

			case LC_MAC2UNIX:
				/* CR → LF (but not CR that's part of CRLF) */
				if (data[i] == '\r')
				{
					if (i + 1 < fsize && data[i + 1] == '\n')
						out[out_len++] = data[i]; /* keep CR in CRLF */
					else
						out[out_len++] = '\n';
				}
				else
					out[out_len++] = data[i];
				break;

			case LC_UNIX2MAC:
				/* LF → CR (but not LF that's part of CRLF) */
				if (data[i] == '\n')
				{
					if (i > 0 && data[i - 1] == '\r')
						out[out_len++] = data[i]; /* keep LF in CRLF */
					else
						out[out_len++] = '\r';
				}
				else
					out[out_len++] = data[i];
				break;
		}
	}

	/* write back */
	SetFPos(refNum, fsFromStart, 0);
	wpos = out_len;
	FSWrite(refNum, &wpos, out);
	SetEOF(refNum, out_len);

	FSClose(refNum);
	DisposePtr((Ptr)data);
	DisposePtr((Ptr)out);
}

static void cmd_dos2unix(int idx, int argc, char** argv) { cmd_lineconv(idx, argc, argv, LC_DOS2UNIX); }
static void cmd_unix2dos(int idx, int argc, char** argv) { cmd_lineconv(idx, argc, argv, LC_UNIX2DOS); }
static void cmd_mac2unix(int idx, int argc, char** argv) { cmd_lineconv(idx, argc, argv, LC_MAC2UNIX); }
static void cmd_unix2mac(int idx, int argc, char** argv) { cmd_lineconv(idx, argc, argv, LC_UNIX2MAC); }

/* ------------------------------------------------------------------ */
/* fold - wrap lines to a given width                                 */
/* ------------------------------------------------------------------ */

static void cmd_fold(int idx, int argc, char** argv)
{
	int width = 80;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	int col = 0;

	for (argi = 1; argi < argc; argi++)
	{
		if (strcmp(argv[argi], "-w") == 0 && argi + 1 < argc)
			width = atoi(argv[++argi]);
		else if (argv[argi][0] == '-' && argv[argi][1] == 'w')
			width = atoi(&argv[argi][2]);
		else
			filename = argv[argi];
	}

	if (width < 1) width = 80;

	if (!filename)
	{
		vt_write(idx, "usage: fold [-w N] <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "fold: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "fold: cannot open file\r\n");
		return;
	}

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];
			if (c == '\r')
			{
				vt_write(idx, "\r\n");
				col = 0;
				if (i + 1 < count && buf[i + 1] == '\n')
					i++;
			}
			else if (c == '\n')
			{
				vt_write(idx, "\r\n");
				col = 0;
			}
			else
			{
				if (col >= width)
				{
					vt_write(idx, "\r\n");
					col = 0;
				}
				vt_char(idx, c);
				col++;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	FSClose(refNum);
	if (col > 0) vt_write(idx, "\r\n");
}

/* ------------------------------------------------------------------ */
/* xxd - hex dump with optional reverse mode                          */
/* ------------------------------------------------------------------ */

static void cmd_xxd(int idx, int argc, char** argv)
{
	int reverse = 0;
	const char* filename = NULL;
	int argi;
	FSSpec spec;
	OSErr e;
	short refNum;

	for (argi = 1; argi < argc; argi++)
	{
		if (strcmp(argv[argi], "-r") == 0)
			reverse = 1;
		else
			filename = argv[argi];
	}

	if (!filename)
	{
		vt_write(idx, "usage: xxd [-r] <file>\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "xxd: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	if (!reverse)
	{
		/* forward: xxd-style hex dump */
		unsigned char buf[16];
		long count;
		long offset = 0;
		char hex[12];
		int i;

		e = FSpOpenDF(&spec, fsRdPerm, &refNum);
		if (e != noErr) { vt_write(idx, "xxd: cannot open file\r\n"); return; }

		while (1)
		{
			count = 16;
			e = FSRead(refNum, &count, buf);
			if (count <= 0) break;

			snprintf(hex, sizeof(hex), "%08lx: ", offset);
			vt_write(idx, hex);

			for (i = 0; i < 16; i++)
			{
				if (i < count)
				{
					static const char hx[] = "0123456789abcdef";
					char h[3];
					h[0] = hx[(buf[i] >> 4) & 0x0F];
					h[1] = hx[buf[i] & 0x0F];
					h[2] = '\0';
					vt_write(idx, h);
				}
				else
					vt_write(idx, "  ");

				if (i % 2 == 1) vt_write(idx, " ");
			}

			vt_write(idx, " ");

			for (i = 0; i < count; i++)
			{
				if (buf[i] >= 0x20 && buf[i] <= 0x7E)
					vt_char(idx, buf[i]);
				else
					vt_char(idx, '.');
			}

			vt_write(idx, "\r\n");
			offset += count;

			if (e == eofErr || e != noErr) break;
		}

		FSClose(refNum);
	}
	else
	{
		/* reverse: parse xxd output back to binary */
		/* read xxd text, write binary to <file>.bin */
		unsigned char buf[512];
		long count;
		FSSpec out_spec;
		short out_ref;
		Str255 out_name;

		e = FSpOpenDF(&spec, fsRdPerm, &refNum);
		if (e != noErr) { vt_write(idx, "xxd: cannot open file\r\n"); return; }

		/* build output filename: <name>.bin */
		{
			int slen;
			memcpy(out_name, spec.name, spec.name[0] + 1);
			slen = out_name[0];
			if (slen + 4 <= 31)
			{
				out_name[slen + 1] = '.';
				out_name[slen + 2] = 'b';
				out_name[slen + 3] = 'i';
				out_name[slen + 4] = 'n';
				out_name[0] = slen + 4;
			}
		}

		e = FSMakeFSSpec(spec.vRefNum, spec.parID, out_name, &out_spec);
		if (e == fnfErr)
			HCreate(spec.vRefNum, spec.parID, out_name, '????', '????');

		e = FSpOpenDF(&out_spec, fsRdWrPerm, &out_ref);
		if (e != noErr)
		{
			FSClose(refNum);
			vt_write(idx, "xxd: cannot create output file\r\n");
			return;
		}
		SetEOF(out_ref, 0);

		/* parse line by line */
		{
			char line[256];
			int line_len = 0;

			while (1)
			{
				long i;
				count = sizeof(buf);
				e = FSRead(refNum, &count, buf);
				for (i = 0; i < count; i++)
				{
					if (buf[i] == '\r' || buf[i] == '\n')
					{
						if (buf[i] == '\r' && i + 1 < count && buf[i + 1] == '\n')
							i++;

						/* parse hex after the colon */
						if (line_len > 0)
						{
							char* p = line;
							char* colon;
							unsigned char outbuf[16];
							long out_count = 0;

							line[line_len] = '\0';
							colon = strchr(p, ':');
							if (colon) p = colon + 1;

							while (*p)
							{
								int hi, lo, sp;
								/* skip spaces; two or more consecutive = ASCII column separator */
								sp = 0;
								while (*p == ' ') { p++; sp++; }
								if (*p == '\0' || sp >= 2) break;

								hi = -1; lo = -1;
								if (*p >= '0' && *p <= '9') hi = *p - '0';
								else if (*p >= 'a' && *p <= 'f') hi = *p - 'a' + 10;
								else if (*p >= 'A' && *p <= 'F') hi = *p - 'A' + 10;
								else break;
								p++;

								if (*p >= '0' && *p <= '9') lo = *p - '0';
								else if (*p >= 'a' && *p <= 'f') lo = *p - 'a' + 10;
								else if (*p >= 'A' && *p <= 'F') lo = *p - 'A' + 10;
								else break;
								p++;

								if (hi >= 0 && lo >= 0)
									outbuf[out_count++] = (unsigned char)((hi << 4) | lo);
							}

							if (out_count > 0)
								FSWrite(out_ref, &out_count, outbuf);
						}
						line_len = 0;
					}
					else
					{
						if (line_len < (int)sizeof(line) - 1)
							line[line_len++] = buf[i];
					}
				}
				if (e == eofErr || e != noErr) break;
			}
		}

		FSClose(out_ref);
		FSClose(refNum);

		/* print output filename */
		{
			char name_buf[32];
			int ni;
			for (ni = 0; ni < out_name[0]; ni++)
				name_buf[ni] = out_name[ni + 1];
			name_buf[out_name[0]] = '\0';
			vt_write(idx, "wrote: ");
			vt_write(idx, name_buf);
			vt_write(idx, "\r\n");
		}
	}
}

/* ------------------------------------------------------------------ */
/* cut - extract fields from lines                                    */
/* ------------------------------------------------------------------ */

static void cmd_cut(int idx, int argc, char** argv)
{
	char delim = '\t';
	const char* field_spec = NULL;
	const char* filename = NULL;
	int argi;
	/* parse field spec into a bitmask (fields 1-32) */
	unsigned long field_mask = 0;
	FSSpec spec;
	OSErr e;
	short refNum;
	unsigned char buf[512];
	long count;
	char line[1024];
	int line_len = 0;

	for (argi = 1; argi < argc; argi++)
	{
		if (strcmp(argv[argi], "-d") == 0 && argi + 1 < argc)
		{
			delim = argv[++argi][0];
		}
		else if (argv[argi][0] == '-' && argv[argi][1] == 'd')
		{
			delim = argv[argi][2];
		}
		else if (strcmp(argv[argi], "-f") == 0 && argi + 1 < argc)
		{
			field_spec = argv[++argi];
		}
		else if (argv[argi][0] == '-' && argv[argi][1] == 'f')
		{
			field_spec = &argv[argi][2];
		}
		else
		{
			filename = argv[argi];
		}
	}

	if (!field_spec || !filename)
	{
		vt_write(idx, "usage: cut -d<delim> -f<fields> <file>\r\n");
		vt_write(idx, "  fields: 1,3,5-7\r\n");
		return;
	}

	/* parse field spec: comma-separated, supports N-M ranges */
	{
		const char* p = field_spec;
		while (*p)
		{
			long a = 0, b = 0;
			while (*p >= '0' && *p <= '9') { a = a * 10 + (*p - '0'); p++; }
			if (*p == '-')
			{
				p++;
				while (*p >= '0' && *p <= '9') { b = b * 10 + (*p - '0'); p++; }
				if (b == 0) b = 32;
			}
			else
			{
				b = a;
			}
			if (a < 1) a = 1;
			if (b > 32) b = 32;
			{
				long f;
				for (f = a; f <= b; f++)
					field_mask |= (1UL << (f - 1));
			}
			if (*p == ',') p++;
		}
	}

	if (field_mask == 0)
	{
		vt_write(idx, "cut: invalid field spec\r\n");
		return;
	}

	e = resolve_path_alias(idx, filename, &spec);
	if (e != noErr)
	{
		vt_write(idx, "cut: file not found: ");
		vt_write(idx, filename);
		vt_write(idx, "\r\n");
		return;
	}

	e = FSpOpenDF(&spec, fsRdPerm, &refNum);
	if (e != noErr)
	{
		vt_write(idx, "cut: cannot open file\r\n");
		return;
	}

	while (1)
	{
		long i;
		count = sizeof(buf);
		e = FSRead(refNum, &count, buf);
		for (i = 0; i < count; i++)
		{
			unsigned char c = buf[i];
			if (c == '\r' || c == '\n')
			{
				if (c == '\r' && i + 1 < count && buf[i + 1] == '\n')
					i++;

				/* process line */
				line[line_len] = '\0';
				{
					int field_num = 1;
					int first_out = 1;
					const char* p = line;

					while (*p || field_num <= 32)
					{
						const char* fstart = p;
						const char* fend;
						/* find end of field */
						while (*p && *p != delim) p++;
						fend = p;
						if (*p == delim) p++;

						if (field_num <= 32 && (field_mask & (1UL << (field_num - 1))))
						{
							if (!first_out)
								vt_char(idx, delim);
							vt_write_n(idx, fstart, fend - fstart);
							first_out = 0;
						}
						field_num++;
						if (*fend == '\0') break;
					}
				}
				vt_write(idx, "\r\n");
				line_len = 0;
			}
			else
			{
				if (line_len < (int)sizeof(line) - 1)
					line[line_len++] = c;
			}
		}
		if (e == eofErr || e != noErr) break;
	}

	/* handle last line */
	if (line_len > 0)
	{
		line[line_len] = '\0';
		{
			int field_num = 1;
			int first_out = 1;
			const char* p = line;

			while (*p || field_num <= 32)
			{
				const char* fstart = p;
				const char* fend;
				while (*p && *p != delim) p++;
				fend = p;
				if (*p == delim) p++;

				if (field_num <= 32 && (field_mask & (1UL << (field_num - 1))))
				{
					if (!first_out)
						vt_char(idx, delim);
					vt_write_n(idx, fstart, fend - fstart);
					first_out = 0;
				}
				field_num++;
				if (*fend == '\0') break;
			}
		}
		vt_write(idx, "\r\n");
	}

	FSClose(refNum);
}

/* ------------------------------------------------------------------ */
/* wget - HTTP file download with Mac type/creator detection          */
/* ------------------------------------------------------------------ */

/* extension -> type/creator mapping for common Mac files */
struct ext_typecreator {
	const char* ext;
	OSType type;
	OSType creator;
};

static const struct ext_typecreator ext_map[] = {
	/* archives */
	{ "sit",   'SIT!', 'SITx' },
	{ "sea",   'APPL', 'aust' },
	{ "hqx",   'TEXT', 'SITx' },
	{ "bin",   'mBIN', 'SITx' },
	{ "zip",   'ZIP ', 'SITx' },
	{ "gz",    'Gzip', 'SITx' },
	{ "tar",   'TARF', 'SITx' },
	{ "tgz",   'Gzip', 'SITx' },
	{ "z",     'ZIVU', 'SITx' },
	{ "uu",    'TEXT', 'SITx' },
	{ "cpt",   'PACT', 'CPCT' },
	{ "dd",    'DDf1', 'DDsk' },
	/* disk images */
	{ "img",   'rohd', 'ddsk' },
	{ "dsk",   'dImg', 'ddsk' },
	{ "dmg",   'dImg', 'ddsk' },
	{ "smi",   'APPL', 'ddsk' },
	{ "toast", 'CDr3', 'TOAS' },
	{ "iso",   'rodh', 'ddsk' },
	/* text */
	{ "txt",   'TEXT', 'ttxt' },
	{ "text",  'TEXT', 'ttxt' },
	{ "htm",   'TEXT', 'MOSS' },
	{ "html",  'TEXT', 'MOSS' },
	{ "css",   'TEXT', 'ttxt' },
	{ "js",    'TEXT', 'ttxt' },
	{ "xml",   'TEXT', 'ttxt' },
	{ "csv",   'TEXT', 'ttxt' },
	{ "c",     'TEXT', 'ttxt' },
	{ "h",     'TEXT', 'ttxt' },
	/* images */
	{ "gif",   'GIFf', 'ogle' },
	{ "jpg",   'JPEG', 'ogle' },
	{ "jpeg",  'JPEG', 'ogle' },
	{ "png",   'PNGf', 'ogle' },
	{ "bmp",   'BMPf', 'ogle' },
	{ "tif",   'TIFF', 'ogle' },
	{ "tiff",  'TIFF', 'ogle' },
	{ "pict",  'PICT', 'ogle' },
	/* audio */
	{ "aif",   'AIFF', 'SCPL' },
	{ "aiff",  'AIFF', 'SCPL' },
	{ "wav",   'WAVE', 'SCPL' },
	{ "mp3",   'MPG3', 'TVOD' },
	{ "mid",   'Midi', 'TVOD' },
	{ "midi",  'Midi', 'TVOD' },
	/* documents */
	{ "pdf",   'PDF ', 'CARO' },
	{ "doc",   'W8BN', 'MSWD' },
	{ "xls",   'XLS8', 'XCEL' },
	{ "ppt",   'SLD8', 'PPT3' },
	{ "rtf",   'TEXT', 'MSWD' },
	/* applications */
	{ "rsrc",  'rsrc', 'RSED' },
	{ "rom",   'ROM ', 'ttxt' },
	{ NULL, 0, 0 }
};

/* case-insensitive extension lookup */
static int lookup_ext_type(const char* filename, OSType* type, OSType* creator)
{
	const char* dot;
	const struct ext_typecreator* m;
	char ext[16];
	int i, len;

	/* find last dot */
	dot = NULL;
	{
		const char* p = filename;
		while (*p) { if (*p == '.') dot = p; p++; }
	}
	if (!dot) return 0;
	dot++; /* skip the dot */

	len = strlen(dot);
	if (len == 0 || len > 15) return 0;
	for (i = 0; i < len; i++)
		ext[i] = tolower((unsigned char)dot[i]);
	ext[len] = '\0';

	for (m = ext_map; m->ext; m++)
	{
		if (strcmp(ext, m->ext) == 0)
		{
			*type = m->type;
			*creator = m->creator;
			return 1;
		}
	}
	return 0;
}

/* check for MacBinary header and extract type/creator */
static int check_macbinary(const unsigned char* hdr, int hdr_len,
                           OSType* type, OSType* creator, long* data_len, long* rsrc_len)
{
	int name_len;

	if (hdr_len < 128) return 0;

	/* MacBinary I/II/III checks */
	if (hdr[0] != 0) return 0;        /* version must be 0 */
	name_len = hdr[1];
	if (name_len < 1 || name_len > 63) return 0;
	if (hdr[74] != 0) return 0;       /* must be zero */
	if (hdr[82] != 0) return 0;       /* must be zero */

	/* data fork length (bytes 83-86, big-endian) */
	*data_len = ((long)hdr[83] << 24) | ((long)hdr[84] << 16) |
	            ((long)hdr[85] << 8) | (long)hdr[86];
	/* resource fork length (bytes 87-90) */
	*rsrc_len = ((long)hdr[87] << 24) | ((long)hdr[88] << 16) |
	            ((long)hdr[89] << 8) | (long)hdr[90];

	/* sanity: lengths should be reasonable */
	if (*data_len < 0 || *rsrc_len < 0) return 0;
	if (*data_len > 16777216L || *rsrc_len > 16777216L) return 0;

	/* type (bytes 65-68) and creator (bytes 69-72) */
	*type    = ((OSType)hdr[65] << 24) | ((OSType)hdr[66] << 16) |
	           ((OSType)hdr[67] << 8) | (OSType)hdr[68];
	*creator = ((OSType)hdr[69] << 24) | ((OSType)hdr[70] << 16) |
	           ((OSType)hdr[71] << 8) | (OSType)hdr[72];

	return 1;
}

/* find a header value (case-insensitive); returns pointer into hdr or NULL */
static const char* http_header_find(const char* headers, const char* name)
{
	int name_len = strlen(name);
	const char* p = headers;
	while (*p)
	{
		/* start of a line */
		int i;
		int match = 1;
		for (i = 0; i < name_len; i++)
		{
			if (p[i] == '\0' ||
			    tolower((unsigned char)p[i]) != tolower((unsigned char)name[i]))
			{
				match = 0;
				break;
			}
		}
		if (match && p[name_len] == ':')
		{
			const char* val = p + name_len + 1;
			while (*val == ' ') val++;
			return val;
		}
		/* advance to next line */
		while (*p && *p != '\n') p++;
		if (*p == '\n') p++;
	}
	return NULL;
}

/* extract filename from URL path or Content-Disposition header */
static void extract_filename(const char* url_path, const char* headers,
                             char* out, int maxlen)
{
	const char* p;
	const char* name_start;

	/* try Content-Disposition first */
	p = http_header_find(headers, "content-disposition");
	if (p)
	{
		const char* fn = strstr(p, "filename=");
		if (!fn) fn = strstr(p, "filename*=");
		if (fn)
		{
			fn = strchr(fn, '=') + 1;
			if (*fn == '"') fn++;
			{
				int i = 0;
				while (*fn && *fn != '"' && *fn != '\r' && *fn != '\n' && i < maxlen - 1)
					out[i++] = *fn++;
				out[i] = '\0';
				if (i > 0) return;
			}
		}
	}

	/* fall back to URL path */
	name_start = url_path;
	p = url_path;
	while (*p)
	{
		if (*p == '/') name_start = p + 1;
		p++;
	}

	{
		int i = 0;
		while (*name_start && *name_start != '?' && *name_start != '#' && i < maxlen - 1)
			out[i++] = *name_start++;
		out[i] = '\0';
	}

	if (out[0] == '\0')
		strncpy(out, "download", maxlen - 1);
}

/* ---- TLS support for HTTPS ---- */

#include <mbedtls/ssl.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>

/* I/O callbacks for mbedtls over Open Transport */
static int wget_tls_send(void* ctx, const unsigned char* buf, size_t len)
{
	OTResult r;
	EndpointRef ep = (EndpointRef)ctx;
	r = OTSnd(ep, (void*)buf, len, 0);
	if (r == kOTFlowErr) return MBEDTLS_ERR_SSL_WANT_WRITE;
	if (r < 0) return MBEDTLS_ERR_NET_SEND_FAILED;
	return (int)r;
}

static int wget_tls_recv(void* ctx, unsigned char* buf, size_t len)
{
	OTResult r;
	EndpointRef ep = (EndpointRef)ctx;
	r = OTRcv(ep, buf, len, nil);
	if (r == kOTNoDataErr) return MBEDTLS_ERR_SSL_WANT_READ;
	if (r == kOTLookErr)
	{
		/* check for orderly disconnect */
		OTResult ev = OTLook(ep);
		if (ev == T_ORDREL)
		{
			OTRcvOrderlyDisconnect(ep);
			return 0; /* clean EOF */
		}
		return MBEDTLS_ERR_NET_RECV_FAILED;
	}
	if (r == 0) return 0; /* clean EOF */
	if (r < 0) return MBEDTLS_ERR_NET_RECV_FAILED;
	return (int)r;
}

static long wget_percent(long total_written, long content_length)
{
	if (content_length <= 0) return 0;
	if (total_written <= 0) return 0;
	if (total_written >= content_length) return 100;

	/* Avoid overflow from total_written * 100 on 32-bit long. */
	if (content_length >= 100)
	{
		long unit = content_length / 100;
		long pct = total_written / unit;
		if (pct > 100) pct = 100;
		return pct;
	}

	return (total_written * 100L) / content_length;
}

static int transfer_progress_step(int idx,
                                  long total_written,
                                  long content_length,
                                  long* next_progress_bytes,
                                  int* progress_live,
                                  int show_progress,
                                  int uploading)
{
	char pbuf[96];
	const long step = 524288L; /* 512 KB: lower UI overhead, higher throughput */
	const char* verb = uploading ? "Uploading" : "Downloading";

	if (total_written < *next_progress_bytes)
		return 0;

	*next_progress_bytes = total_written + step;

	if (!show_progress)
		return 1;

	if (content_length > 0)
	{
		long pct = wget_percent(total_written, content_length);
		snprintf(pbuf, sizeof(pbuf),
		         "\r%s %ld / %ld bytes (%ld%%)",
		         verb, total_written, content_length, pct);
	}
	else
	{
		snprintf(pbuf, sizeof(pbuf), "\r%s %ld bytes", verb, total_written);
	}

	vt_write(idx, pbuf);
	vt_write(idx, "\033[K");
	*progress_live = 1;
	return 1;
}

static void cmd_wget_run(int idx, const char* initial_url, int no_progress)
{
	const char* url = initial_url;
	char host[256];
	char path[512];
	unsigned short port;
	int use_tls = 0;
	EndpointRef ep;
	OSStatus err;
	TCall sndCall;
	DNSAddress hostDNSAddress;
	char hostport[280];
	char request[1024];
	int req_len;
	/* TLS state */
	mbedtls_ssl_context ssl;
	mbedtls_ssl_config ssl_conf;
	mbedtls_ctr_drbg_context ctr_drbg;
	mbedtls_entropy_context entropy;
	int tls_initialized = 0;
	/* response parsing */
	char resp_buf[4096]; /* header accumulation buffer */
	int resp_len = 0;
	int header_done = 0;
	int status_code = 0;
	long content_length = -1;
	char headers_str[2048];
	/* file output */
	char filename[64];
	char local_name[32]; /* HFS 31 char limit */
	Str255 pname;
	FSSpec out_spec;
	short out_ref = 0;
	struct session* s = &sessions[idx];
	long total_written = 0;
	int progress_live = 0;
	/* type/creator */
	OSType ftype = 'BINA';
	OSType fcreator = '????';
	/* MacBinary detection */
	unsigned char first_bytes[128];
	int first_bytes_len = 0;
	int checked_macbinary = 0;
	int download_ok = 0;
	/* redirect */
	int redirect_count = 0;
	char redirect_url[512];
	unsigned long download_start_tick = 0;
	unsigned long download_elapsed_ticks = 0;

retry_redirect:
	/* parse URL */
	{
		const char* p = url;
		int hi = 0;

		if (strncmp(p, "https://", 8) == 0)
		{
			use_tls = 1;
			port = 443;
			p += 8;
		}
		else if (strncmp(p, "http://", 7) == 0)
		{
			use_tls = 0;
			port = 80;
			p += 7;
		}
		else
		{
			use_tls = 0;
			port = 80;
		}

		/* extract host[:port] */
		host[0] = '\0';
		while (*p && *p != '/' && *p != ':' && hi < (int)sizeof(host) - 1)
			host[hi++] = *p++;
		host[hi] = '\0';

		if (*p == ':')
		{
			unsigned long pv = 0;
			int ndigits = 0;
			p++;
			while (*p >= '0' && *p <= '9')
			{
				pv = pv * 10 + (*p - '0');
				ndigits++;
				p++;
			}
			if (ndigits == 0 || pv == 0 || pv > 65535)
			{
				vt_write(idx, "wget: invalid port\r\n");
				return;
			}
			port = (unsigned short)pv;
		}

		/* path (default /) */
		if (*p == '/')
			strncpy(path, p, sizeof(path) - 1);
		else
			strcpy(path, "/");
		path[sizeof(path) - 1] = '\0';
	}

	if (host[0] == '\0')
	{
		vt_write(idx, "wget: invalid URL\r\n");
		return;
	}

	/* connect */
	if (InitOpenTransport() != noErr)
	{
		vt_write(idx, "wget: Open Transport not available\r\n");
		return;
	}

	ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, nil, &err);
	if (err != noErr)
	{
		printf_s(idx, "wget: failed to open endpoint (err=%d)\r\n", (int)err);
		return;
	}
	s->endpoint = ep;

	OTSetSynchronous(ep);
	OTSetBlocking(ep);
	OTInstallNotifier(ep, shell_ot_timeout_notifier, nil);
	OTUseSyncIdleEvents(ep, true);

	err = OTBind(ep, nil, nil);
	if (err != noErr)
	{
		printf_s(idx, "wget: bind failed (err=%d)\r\n", (int)err);
		OTCloseProvider(ep);
		s->endpoint = kOTInvalidEndpointRef;
		return;
	}

	snprintf(hostport, sizeof(hostport), "%s:%d", host, (int)port);

	OTMemzero(&sndCall, sizeof(TCall));
	sndCall.addr.buf = (UInt8*) &hostDNSAddress;
	sndCall.addr.len = OTInitDNSAddress(&hostDNSAddress, hostport);

	printf_s(idx, "Connecting to %s%s... ",
	         use_tls ? "(TLS) " : "", hostport);

	ot_timeout_provider = ep;
	ot_timeout_deadline = TickCount() + OT_TIMEOUT_TICKS;

	err = OTConnect(ep, &sndCall, nil);

	ot_timeout_deadline = 0;
	ot_timeout_provider = nil;

	if (err != noErr)
	{
		if (err == kOTCanceledErr)
			vt_write(idx, "timed out\r\n");
		else
			printf_s(idx, "failed (err=%d)\r\n", (int)err);
		OTUnbind(ep);
		OTCloseProvider(ep);
		s->endpoint = kOTInvalidEndpointRef;
		return;
	}

	vt_write(idx, "connected.\r\n");

	/* switch to non-blocking for handshake and recv */
	OTSetNonBlocking(ep);
	OTUseSyncIdleEvents(ep, false);

	/* TLS handshake if HTTPS */
	if (use_tls)
	{
		int ret;
		unsigned long hs_deadline = TickCount() + 1800; /* 30 sec */

		vt_write(idx, "TLS handshake... ");

		mbedtls_ssl_init(&ssl);
		mbedtls_ssl_config_init(&ssl_conf);
		mbedtls_ctr_drbg_init(&ctr_drbg);
		mbedtls_entropy_init(&entropy);

		mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, NULL, 0);

		mbedtls_ssl_config_defaults(&ssl_conf,
		                            MBEDTLS_SSL_IS_CLIENT,
		                            MBEDTLS_SSL_TRANSPORT_STREAM,
		                            MBEDTLS_SSL_PRESET_DEFAULT);

		/* skip cert verification (no CA store on classic Mac) */
		mbedtls_ssl_conf_authmode(&ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
		mbedtls_ssl_conf_rng(&ssl_conf, mbedtls_ctr_drbg_random, &ctr_drbg);

		/* force TLS 1.2 max — 1.3 is unreliable on 68K */
		mbedtls_ssl_conf_max_tls_version(&ssl_conf, MBEDTLS_SSL_VERSION_TLS1_2);
		mbedtls_ssl_conf_min_tls_version(&ssl_conf, MBEDTLS_SSL_VERSION_TLS1_2);

		mbedtls_ssl_setup(&ssl, &ssl_conf);
		mbedtls_ssl_set_hostname(&ssl, host);

		/* set I/O callbacks */
		mbedtls_ssl_set_bio(&ssl, (void*)ep, wget_tls_send, wget_tls_recv, NULL);

		/* handshake (may need multiple round-trips) */
		while ((ret = mbedtls_ssl_handshake(&ssl)) != 0)
		{
			if (s->thread_command == EXIT || !s->in_use)
			{
				vt_write(idx, "cancelled\r\n");
				mbedtls_ssl_free(&ssl);
				mbedtls_ssl_config_free(&ssl_conf);
				mbedtls_ctr_drbg_free(&ctr_drbg);
				mbedtls_entropy_free(&entropy);
				OTSndOrderlyDisconnect(ep);
				OTUnbind(ep);
				OTCloseProvider(ep);
				s->endpoint = kOTInvalidEndpointRef;
				return;
			}

			if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
			{
				if (TickCount() > hs_deadline)
				{
					vt_write(idx, "timed out\r\n");
					mbedtls_ssl_free(&ssl);
					mbedtls_ssl_config_free(&ssl_conf);
					mbedtls_ctr_drbg_free(&ctr_drbg);
					mbedtls_entropy_free(&entropy);
					OTSndOrderlyDisconnect(ep);
					OTUnbind(ep);
					OTCloseProvider(ep);
					s->endpoint = kOTInvalidEndpointRef;
					return;
				}
				YieldToAnyThread();
				continue;
			}
			printf_s(idx, "failed (err=-0x%04x)\r\n", (unsigned int)-ret);
			mbedtls_ssl_free(&ssl);
			mbedtls_ssl_config_free(&ssl_conf);
			mbedtls_ctr_drbg_free(&ctr_drbg);
			mbedtls_entropy_free(&entropy);
			OTSndOrderlyDisconnect(ep);
			OTUnbind(ep);
			OTCloseProvider(ep);
			s->endpoint = kOTInvalidEndpointRef;
			return;
		}

		vt_write(idx, "ok.\r\n");
		tls_initialized = 1;
	}

	/* send HTTP request */
	snprintf(request, sizeof(request),
	         "GET %s HTTP/1.0\r\n"
	         "Host: %s\r\n"
	         "User-Agent: SevenTTY/1.1\r\n"
	         "Connection: close\r\n"
	         "\r\n",
	         path, host);
	req_len = strlen(request);

	{
		int send_ok = 0;
		if (use_tls)
		{
			int sent = 0;
			while (sent < req_len)
			{
				if (s->thread_command == EXIT || !s->in_use) break;
				int ret = mbedtls_ssl_write(&ssl,
				          (unsigned char*)request + sent, req_len - sent);
				if (ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
				    ret == MBEDTLS_ERR_SSL_WANT_READ) { YieldToAnyThread(); continue; }
				if (ret <= 0) break;
				sent += ret;
			}
			send_ok = (sent == req_len);
		}
		else
		{
			int sent = 0;
			while (sent < req_len)
			{
				if (s->thread_command == EXIT || !s->in_use) break;
				OTResult r = OTSnd(ep, request + sent, req_len - sent, 0);
				if (r == kOTFlowErr) { YieldToAnyThread(); continue; }
				if (r < 0) break;
				sent += r;
			}
			send_ok = (sent == req_len);
		}

		if (!send_ok)
		{
			vt_write(idx, "wget: send failed\r\n");
			if (tls_initialized)
			{
				mbedtls_ssl_close_notify(&ssl);
				mbedtls_ssl_free(&ssl);
				mbedtls_ssl_config_free(&ssl_conf);
				mbedtls_ctr_drbg_free(&ctr_drbg);
				mbedtls_entropy_free(&entropy);
			}
			OTSndOrderlyDisconnect(ep);
			OTUnbind(ep);
			OTCloseProvider(ep);
			s->endpoint = kOTInvalidEndpointRef;
			return;
		}
	}

	printf_s(idx, "GET %s\r\n", path);

	/* already non-blocking from after connect */
	resp_len = 0;
	header_done = 0;
	headers_str[0] = '\0';

	{
		long next_progress_bytes = 524288L;
		long bytes_since_yield = 0;
		const long yield_step = 524288L; /* 512KB */
		unsigned long recv_deadline = TickCount() + 1800; /* 30 sec inactivity timeout */
		download_start_tick = TickCount();
		while (1)
		{
			int r;
			char buf[32768];
			unsigned long now = TickCount();

			if (s->thread_command == EXIT || !s->in_use)
			{
				vt_write(idx, "\r\nwget: cancelled\r\n");
				break;
			}

			if (now > recv_deadline)
			{
				vt_write(idx, "\r\nwget: receive timed out\r\n");
				break;
			}

			if (use_tls)
			{
				r = mbedtls_ssl_read(&ssl, (unsigned char*)buf, sizeof(buf));
				if (r == MBEDTLS_ERR_SSL_WANT_READ ||
				    r == MBEDTLS_ERR_SSL_WANT_WRITE)
				{ YieldToAnyThread(); continue; }
				if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == 0)
				{ download_ok = 1; break; }
				if (r < 0) break;
			}
			else
			{
				OTResult otr = OTRcv(ep, buf, sizeof(buf), nil);
				if (otr == kOTNoDataErr) { YieldToAnyThread(); continue; }
				if (otr == kOTLookErr)
				{
					OTResult ev = OTLook(ep);
					if (ev == T_ORDREL)
					{
						OTRcvOrderlyDisconnect(ep);
						download_ok = 1;
					}
					break;
				}
				if (otr == 0) { download_ok = 1; break; }
				if (otr < 0) break;
				r = (int)otr;
			}

			recv_deadline = TickCount() + 1800; /* reset on data received */

			if (!header_done)
			{
				/* accumulate into resp_buf to find end of headers */
				int copy = r;
				int overflow = 0; /* bytes from buf that didn't fit in resp_buf */
				if (resp_len + copy > (int)sizeof(resp_buf) - 1)
				{
					copy = (int)sizeof(resp_buf) - 1 - resp_len;
					overflow = r - copy;
				}
				if (copy <= 0)
				{
					vt_write(idx, "\r\nwget: response headers too large\r\n");
					break;
				}
				memcpy(resp_buf + resp_len, buf, copy);
				resp_len += copy;
				resp_buf[resp_len] = '\0';

				/* look for \r\n\r\n */
				{
					char* end = strstr(resp_buf, "\r\n\r\n");
					if (end)
					{
						int header_len = (end - resp_buf) + 4;
						int body_start = header_len;
						int body_bytes = resp_len - body_start;

						/* parse status line */
						{
							const char* sp = strchr(resp_buf, ' ');
							if (sp) status_code = atoi(sp + 1);
						}

						/* copy headers for later inspection */
						{
							int hcopy = header_len;
							if (hcopy > (int)sizeof(headers_str) - 1)
								hcopy = (int)sizeof(headers_str) - 1;
							memcpy(headers_str, resp_buf, hcopy);
							headers_str[hcopy] = '\0';
						}

						/* handle redirects */
						if (status_code >= 300 && status_code < 400)
						{
							const char* loc = http_header_find(headers_str, "location");
							if (loc && redirect_count < 5)
							{
								int li = 0;
								while (*loc && *loc != '\r' && *loc != '\n' && li < (int)sizeof(redirect_url) - 1)
									redirect_url[li++] = *loc++;
								redirect_url[li] = '\0';

								/* handle relative redirects */
								if (redirect_url[0] == '/' && redirect_url[1] == '/')
								{
									/* scheme-relative: //host/path */
									char abs_url[800];
									snprintf(abs_url, sizeof(abs_url), "%s%s",
									         use_tls ? "https:" : "http:",
									         redirect_url);
									strncpy(redirect_url, abs_url, sizeof(redirect_url) - 1);
									redirect_url[sizeof(redirect_url) - 1] = '\0';
								}
								else if (redirect_url[0] == '/')
								{
									/* absolute path: /path */
									char abs_url[800];
									snprintf(abs_url, sizeof(abs_url), "%s%s:%d%s",
									         use_tls ? "https://" : "http://",
									         host, (int)port, redirect_url);
									strncpy(redirect_url, abs_url, sizeof(redirect_url) - 1);
									redirect_url[sizeof(redirect_url) - 1] = '\0';
								}
								else if (strncmp(redirect_url, "http://", 7) != 0 &&
								         strncmp(redirect_url, "https://", 8) != 0)
								{
									/* bare relative: foo/bar -> resolve against current path */
									char abs_url[800];
									char base_path[512];
									char* last_slash;
									strncpy(base_path, path, sizeof(base_path) - 1);
									base_path[sizeof(base_path) - 1] = '\0';
									last_slash = strrchr(base_path, '/');
									if (last_slash) last_slash[1] = '\0';
									else strcpy(base_path, "/");
									snprintf(abs_url, sizeof(abs_url), "%s%s:%d%s%s",
									         use_tls ? "https://" : "http://",
									         host, (int)port, base_path, redirect_url);
									strncpy(redirect_url, abs_url, sizeof(redirect_url) - 1);
									redirect_url[sizeof(redirect_url) - 1] = '\0';
								}

								printf_s(idx, "Redirect %d -> %s\r\n", status_code, redirect_url);

								if (tls_initialized)
								{
									mbedtls_ssl_close_notify(&ssl);
									mbedtls_ssl_free(&ssl);
									mbedtls_ssl_config_free(&ssl_conf);
									mbedtls_ctr_drbg_free(&ctr_drbg);
									mbedtls_entropy_free(&entropy);
									tls_initialized = 0;
								}

								OTSndOrderlyDisconnect(ep);
								OTUnbind(ep);
								OTCloseProvider(ep);
								s->endpoint = kOTInvalidEndpointRef;

								url = redirect_url;
								redirect_count++;
								resp_len = 0;
								goto retry_redirect;
							}
						}

						if (status_code != 200)
						{
							printf_s(idx, "HTTP %d\r\n", status_code);
							break;
						}

						/* get content-length */
						{
							const char* cl = http_header_find(headers_str, "content-length");
							if (cl) content_length = atol(cl);
						}

						/* figure out filename */
						extract_filename(path, headers_str, filename, sizeof(filename));

						/* truncate to 31 chars for HFS */
						{
							int nlen = strlen(filename);
							if (nlen > 31) nlen = 31;
							memcpy(local_name, filename, nlen);
							local_name[nlen] = '\0';
						}

						printf_s(idx, "Saving to: %s", local_name);
						if (content_length >= 0)
							printf_s(idx, " (%ld bytes)", content_length);
						vt_write(idx, "\r\n");

						/* create output file */
						{
							int nlen = strlen(local_name);
							pname[0] = nlen;
							memcpy(pname + 1, local_name, nlen);
						}

						/* delete if exists */
						{
							FSSpec tmp;
							if (FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, &tmp) == noErr)
								HDelete(s->shell_vRefNum, s->shell_dirID, pname);
						}

						HCreate(s->shell_vRefNum, s->shell_dirID, pname, ftype, fcreator);
						FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, &out_spec);

						err = FSpOpenDF(&out_spec, fsRdWrPerm, &out_ref);
						if (err != noErr)
						{
							vt_write(idx, "wget: cannot create output file\r\n");
							break;
						}

						header_done = 1;

						/* write any body data already received */
						if (body_bytes > 0)
						{
							unsigned char* body_data = (unsigned char*)(resp_buf + body_start);
							long wcount = body_bytes;

							/* save first bytes for MacBinary check */
							if (first_bytes_len < 128)
							{
								int grab = 128 - first_bytes_len;
								if (grab > body_bytes) grab = body_bytes;
								memcpy(first_bytes + first_bytes_len, body_data, grab);
								first_bytes_len += grab;
							}

							FSWrite(out_ref, &wcount, body_data);
							total_written += wcount;
							bytes_since_yield += wcount;
							if (transfer_progress_step(idx, total_written, content_length,
							                           &next_progress_bytes, &progress_live,
							                           !no_progress, 0) ||
							    bytes_since_yield >= yield_step)
							{
								YieldToAnyThread();
								bytes_since_yield = 0;
							}
						}

						/* write overflow bytes that didn't fit in resp_buf */
						if (overflow > 0)
						{
							unsigned char* ovf_data = (unsigned char*)(buf + copy);
							long wcount = overflow;

							if (first_bytes_len < 128)
							{
								int grab = 128 - first_bytes_len;
								if (grab > overflow) grab = overflow;
								memcpy(first_bytes + first_bytes_len, ovf_data, grab);
								first_bytes_len += grab;
							}

							FSWrite(out_ref, &wcount, ovf_data);
							total_written += wcount;
							bytes_since_yield += wcount;
							if (transfer_progress_step(idx, total_written, content_length,
							                           &next_progress_bytes, &progress_live,
							                           !no_progress, 0) ||
							    bytes_since_yield >= yield_step)
							{
								YieldToAnyThread();
								bytes_since_yield = 0;
							}
						}
					}
				}
			}
			else
			{
				/* body data */
				long wcount = r;

				/* save first bytes for MacBinary check */
				if (first_bytes_len < 128)
				{
					int grab = 128 - first_bytes_len;
					if (grab > r) grab = r;
					memcpy(first_bytes + first_bytes_len, buf, grab);
					first_bytes_len += grab;
				}

				FSWrite(out_ref, &wcount, buf);
				total_written += wcount;
				bytes_since_yield += wcount;

				if (transfer_progress_step(idx, total_written, content_length,
				                           &next_progress_bytes, &progress_live,
				                           !no_progress, 0) ||
				    bytes_since_yield >= yield_step)
				{
					YieldToAnyThread();
					bytes_since_yield = 0;
				}
			}
		}
		download_elapsed_ticks = TickCount() - download_start_tick;
	} /* recv_deadline scope */

	if (progress_live)
		vt_write(idx, "\r\n");

	/* clean up TLS */
	if (tls_initialized)
	{
		mbedtls_ssl_close_notify(&ssl);
		mbedtls_ssl_free(&ssl);
		mbedtls_ssl_config_free(&ssl_conf);
		mbedtls_ctr_drbg_free(&ctr_drbg);
		mbedtls_entropy_free(&entropy);
	}

	/* clean up connection */
	OTSndOrderlyDisconnect(ep);
	OTUnbind(ep);
	OTCloseProvider(ep);
	s->endpoint = kOTInvalidEndpointRef;

	if (out_ref)
	{
		FSClose(out_ref);

		/* detect type/creator */

		/* first: check for MacBinary header */
		if (first_bytes_len >= 128)
		{
			OSType mb_type, mb_creator;
			long mb_data, mb_rsrc;
			if (check_macbinary(first_bytes, first_bytes_len,
			                    &mb_type, &mb_creator, &mb_data, &mb_rsrc))
			{
				/* the bytes on disk are still MacBinary-encoded: typing the file as
				   the embedded type (e.g. APPL) makes a broken app that can crash
				   when opened.  BINA/SITx opens in StuffIt; 'unbin' extracts it. */
				(void)mb_type; (void)mb_creator;
				ftype = 'BINA';
				fcreator = 'SITx';
				checked_macbinary = 1;
				{
					char tb[5], cb[5];
					memcpy(tb, &mb_type, 4); tb[4] = '\0';
					memcpy(cb, &mb_creator, 4); cb[4] = '\0';
					printf_s(idx, "\r\nMacBinary detected: type='%s' creator='%s' (extract with: unbin <file>)\r\n",
					         tb, cb);
				}
			}
		}

		/* second: try extension mapping */
		if (!checked_macbinary)
		{
			if (lookup_ext_type(filename, &ftype, &fcreator))
			{
				char tb[5], cb[5];
				memcpy(tb, &ftype, 4); tb[4] = '\0';
				memcpy(cb, &fcreator, 4); cb[4] = '\0';
				printf_s(idx, "\r\nType from extension: '%s'/'%s'\r\n", tb, cb);
			}
		}

		/* set type/creator */
		{
			FInfo finfo;
			if (FSpGetFInfo(&out_spec, &finfo) == noErr)
			{
				finfo.fdType = ftype;
				finfo.fdCreator = fcreator;
				FSpSetFInfo(&out_spec, &finfo);
			}
		}

		if (download_ok && content_length >= 0 && total_written < content_length)
			download_ok = 0;

		if (download_ok)
			printf_s(idx, "\r\n%ld bytes saved to %s\r\n", total_written, local_name);
		else
			printf_s(idx, "\r\n%ld bytes saved to %s (INCOMPLETE)\r\n",
			         total_written, local_name);

		if (download_elapsed_ticks > 0)
		{
			long kb = total_written / 1024L;
			long kbps = (kb * 60L) / (long)download_elapsed_ticks;
			printf_s(idx, "Average speed: %ld KB/s\r\n", kbps);
		}
	}
	else if (status_code == 200)
	{
		vt_write(idx, "wget: no data received\r\n");
	}

}

/* ------------------------------------------------------------------ */
/* FTP client support                                                 */
/* ------------------------------------------------------------------ */

/* TCP connect helper: create, bind, connect an OT TCP endpoint.
   Uses the same notifier and setup as tcp_init_connection (telnet/nc)
   which is proven to work for FTP via nc.
   Returns endpoint or kOTInvalidEndpointRef on failure. */
static EndpointRef ftp_tcp_connect(int idx, const char* host,
                                   unsigned short port)
{
	EndpointRef ep;
	OSStatus err;
	TCall sndCall;
	DNSAddress hostDNSAddress;
	char hostport[280];

	if (InitOpenTransport() != noErr)
	{
		vt_write(idx, "ftp: Open Transport not available\r\n");
		return kOTInvalidEndpointRef;
	}

	ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, nil, &err);
	if (err != noErr)
	{
		printf_s(idx, "ftp: failed to open endpoint (err=%d)\r\n", (int)err);
		return kOTInvalidEndpointRef;
	}

	OTSetSynchronous(ep);
	OTSetBlocking(ep);
	OTInstallNotifier(ep, shell_ot_timeout_notifier, nil);
	OTUseSyncIdleEvents(ep, true);

	err = OTBind(ep, nil, nil);
	if (err != noErr)
	{
		printf_s(idx, "ftp: bind failed (err=%d)\r\n", (int)err);
		OTCloseProvider(ep);
		return kOTInvalidEndpointRef;
	}

	snprintf(hostport, sizeof(hostport), "%s:%d", host, (int)port);

	OTMemzero(&sndCall, sizeof(TCall));
	sndCall.addr.buf = (UInt8*)&hostDNSAddress;
	sndCall.addr.len = OTInitDNSAddress(&hostDNSAddress, hostport);

	ot_timeout_provider = ep;
	ot_timeout_deadline = TickCount() + 1800;

	err = OTConnect(ep, &sndCall, nil);

	ot_timeout_deadline = 0;
	ot_timeout_provider = nil;

	if (err == kOTLookErr)
	{
		OTResult ev = OTLook(ep);
		if (ev == T_DISCONNECT)
			OTRcvDisconnect(ep, nil);
		printf_s(idx, "connection refused\r\n");
		OTUnbind(ep);
		OTCloseProvider(ep);
		return kOTInvalidEndpointRef;
	}

	if (err != noErr)
	{
		if (err == kOTCanceledErr)
			vt_write(idx, "timed out\r\n");
		else
			printf_s(idx, "failed (err=%d)\r\n", (int)err);
		OTUnbind(ep);
		OTCloseProvider(ep);
		return kOTInvalidEndpointRef;
	}

	YieldToAnyThread();

	/* switch to non-blocking for send/recv */
	OTUseSyncIdleEvents(ep, false);
	OTSetNonBlocking(ep);

	return ep;
}

/* close and invalidate a TCP endpoint */
static void ftp_tcp_close(EndpointRef ep)
{
	if (ep != kOTInvalidEndpointRef)
	{
		OTSndOrderlyDisconnect(ep);
		OTUnbind(ep);
		OTCloseProvider(ep);
	}
}

/* send a string on a non-blocking OT endpoint with yield loop */
static int ftp_send_str(int idx, EndpointRef ep, const char* str)
{
	struct session* s = &sessions[idx];
	int len = strlen(str);
	int sent = 0;
	unsigned long deadline = TickCount() + 1800;

	while (sent < len)
	{
		OTResult r;
		if (s->thread_command == EXIT || !s->in_use) return -1;
		if (TickCount() > deadline) return -1;
		r = OTSnd(ep, (void*)(str + sent), len - sent, 0);
		if (r == kOTFlowErr) { YieldToAnyThread(); continue; }
		if (r < 0) return -1;
		sent += r;
	}
	return 0;
}

/* read a line (up to \n) from a non-blocking OT endpoint.
   accumulates into buf[*buf_pos ..], returns total line length
   including \n, or -1 on error/timeout/cancel. */
static int ftp_recv_line(int idx, EndpointRef ep,
                         char* buf, int buf_size, int* buf_pos)
{
	struct session* s = &sessions[idx];
	unsigned long deadline = TickCount() + 1800;
	OTFlags ot_flags;

	while (1)
	{
		int i;
		OTResult r;

		if (s->thread_command == EXIT || !s->in_use)
			return -1;
		if (TickCount() > deadline)
		{
			printf_s(idx, "\r\n[ftp_recv: 30s timeout, buf_pos=%d]\r\n",
			         *buf_pos);
			return -1;
		}

		/* check if we already have a complete line */
		for (i = 0; i < *buf_pos; i++)
		{
			if (buf[i] == '\n')
				return i + 1;
		}

		if (*buf_pos >= buf_size - 1)
			return -1; /* overflow */

		ot_flags = 0;
		r = OTRcv(ep, buf + *buf_pos, buf_size - 1 - *buf_pos, &ot_flags);
		if (r == kOTNoDataErr) { YieldToAnyThread(); continue; }
		if (r == kOTLookErr)
		{
			OTResult ev = OTLook(ep);
			printf_s(idx, "\r\n[ftp_recv: OTLookErr, ev=%d]\r\n", (int)ev);
			if (ev == T_ORDREL) OTRcvOrderlyDisconnect(ep);
			return -1;
		}
		if (r <= 0)
		{
			printf_s(idx, "\r\n[ftp_recv: OTRcv=%d]\r\n", (int)r);
			return -1;
		}
		*buf_pos += r;
		deadline = TickCount() + 1800;
	}
}

/* send an FTP command and read the response.
   if cmd is NULL, just read the greeting/response.
   returns the 3-digit response code, or -1 on error.
   resp_buf receives the full (possibly multiline) response text. */
static int ftp_command(int idx, EndpointRef ctrl_ep,
                       const char* cmd,
                       char* resp_buf, int resp_buf_size)
{
	char line_buf[512];
	int line_pos = 0;
	int first_code = -1;
	int resp_total = 0;

	resp_buf[0] = '\0';

	/* send command */
	if (cmd != NULL)
	{
		char cmd_line[600];
		snprintf(cmd_line, sizeof(cmd_line), "%s\r\n", cmd);
		if (ftp_send_str(idx, ctrl_ep, cmd_line) < 0)
			return -2; /* send failed */
	}

	/* read response lines */
	line_pos = 0;
	while (1)
	{
		int line_len;
		int code;
		char* line_start;

		line_len = ftp_recv_line(idx, ctrl_ep, line_buf, sizeof(line_buf), &line_pos);
		if (line_len < 0)
			return -1;

		/* copy to response buffer (best-effort; overflow is OK) */
		if (resp_total + line_len < resp_buf_size - 1)
		{
			memcpy(resp_buf + resp_total, line_buf, line_len);
			resp_total += line_len;
			resp_buf[resp_total] = '\0';
		}

		/* parse 3-digit code from line_buf BEFORE shifting it */
		line_start = line_buf;
		if (line_len >= 4 && line_start[0] >= '1' && line_start[0] <= '5' &&
		    line_start[1] >= '0' && line_start[1] <= '9' &&
		    line_start[2] >= '0' && line_start[2] <= '9')
		{
			code = (line_start[0] - '0') * 100 +
			       (line_start[1] - '0') * 10 +
			       (line_start[2] - '0');

			if (first_code == -1)
			{
				first_code = code;
				/* multiline: "NNN-" means keep reading */
				if (line_start[3] != '-')
					return first_code; /* single-line response */
			}
			else if (code == first_code && line_start[3] == ' ')
			{
				/* terminating line of multiline response */
				return first_code;
			}
			/* else: continuation line of multiline, keep reading */
		}
		else if (first_code == -1)
		{
			/* no valid code on first line */
			return -1;
		}
		/* else: text-only continuation line in multiline, keep reading */

		/* shift remaining data in line_buf for next recv */
		if (line_len < line_pos)
		{
			memmove(line_buf, line_buf + line_len, line_pos - line_len);
			line_pos -= line_len;
		}
		else
		{
			line_pos = 0;
		}
	}
}

/* parse PASV response: "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"
   extracts IP and port. returns 1 on success, 0 on parse failure. */
static int ftp_parse_pasv(const char* resp,
                          char* ip_out, unsigned short* port_out)
{
	const char* p;
	int h1, h2, h3, h4, p1, p2;
	int n;

	/* find the opening paren */
	p = strchr(resp, '(');
	if (!p) return 0;
	p++;

	n = sscanf(p, "%d,%d,%d,%d,%d,%d", &h1, &h2, &h3, &h4, &p1, &p2);
	if (n != 6) return 0;

	if (h1 < 0 || h1 > 255 || h2 < 0 || h2 > 255 ||
	    h3 < 0 || h3 > 255 || h4 < 0 || h4 > 255 ||
	    p1 < 0 || p1 > 255 || p2 < 0 || p2 > 255) return 0;

	snprintf(ip_out, 64, "%d.%d.%d.%d", h1, h2, h3, h4);
	*port_out = (unsigned short)(p1 * 256 + p2);
	return 1;
}

/* log in to FTP server. returns 1 on success, 0 on failure. */
static int ftp_login(int idx, EndpointRef ctrl_ep,
                     const char* user, const char* pass)
{
	char cmd[300];
	char resp[512];
	int code;

	snprintf(cmd, sizeof(cmd), "USER %s", user);
	code = ftp_command(idx, ctrl_ep, cmd, resp, sizeof(resp));
	if (code < 0)
	{
		printf_s(idx, "ftp: USER command failed (code %d)\r\n", code);
		return 0;
	}

	if (code == 230) return 1; /* logged in without password */

	if (code == 331)
	{
		/* password required */
		snprintf(cmd, sizeof(cmd), "PASS %s", pass);
		code = ftp_command(idx, ctrl_ep, cmd, resp, sizeof(resp));
		if (code == 230) return 1;
		printf_s(idx, "ftp: PASS rejected (%d)\r\n", code);
		return 0;
	}

	printf_s(idx, "ftp: USER rejected (%d)\r\n", code);
	return 0;
}

/* open a PASV data connection. sends PASV, parses response, connects.
   uses control_host for the data connection (NAT-safe).
   returns data endpoint or kOTInvalidEndpointRef. */
static EndpointRef ftp_open_data(int idx, EndpointRef ctrl_ep,
                                 const char* control_host)
{
	char resp[512];
	char pasv_ip[64];
	unsigned short data_port;
	int code;

	code = ftp_command(idx, ctrl_ep, "PASV", resp, sizeof(resp));
	if (code != 227)
	{
		printf_s(idx, "ftp: PASV failed (%d)\r\n", code);
		return kOTInvalidEndpointRef;
	}

	if (!ftp_parse_pasv(resp, pasv_ip, &data_port))
	{
		vt_write(idx, "ftp: could not parse PASV response\r\n");
		return kOTInvalidEndpointRef;
	}

	/* always use control host (NAT-friendly) */
	if (strcmp(pasv_ip, control_host) != 0)
	{
		printf_s(idx, "ftp: note: PASV IP %s differs from control %s, using control\r\n",
		         pasv_ip, control_host);
	}

	return ftp_tcp_connect(idx, control_host, data_port);
}

/* parse ftp://[user[:pass]@]host[:port]/path
   returns 1 on success. missing user defaults to "anonymous",
   missing password left empty (caller decides). */
static int ftp_parse_url(const char* url,
                         char* user, int user_max,
                         char* pass, int pass_max,
                         char* host, int host_max,
                         unsigned short* port,
                         char* path, int path_max)
{
	const char* p = url;
	const char* at;
	int hi;

	user[0] = '\0';
	pass[0] = '\0';
	host[0] = '\0';
	*port = 21;
	path[0] = '\0';

	if (strncmp(p, "ftp://", 6) != 0)
		return 0;
	p += 6;

	/* check for user[:pass]@ */
	at = NULL;
	{
		const char* scan = p;
		while (*scan && *scan != '/' && *scan != '@') scan++;
		if (*scan == '@') at = scan;
	}

	if (at != NULL)
	{
		/* user[:pass] before @ */
		const char* colon = NULL;
		const char* scan = p;
		while (scan < at) { if (*scan == ':') { colon = scan; break; } scan++; }

		if (colon != NULL)
		{
			int ulen = colon - p;
			int plen = at - (colon + 1);
			if (ulen <= 0 || ulen >= user_max) return 0;
			if (plen < 0 || plen >= pass_max) return 0;
			memcpy(user, p, ulen); user[ulen] = '\0';
			memcpy(pass, colon + 1, plen); pass[plen] = '\0';
		}
		else
		{
			int ulen = at - p;
			if (ulen <= 0 || ulen >= user_max) return 0;
			memcpy(user, p, ulen); user[ulen] = '\0';
		}
		p = at + 1;
	}

	/* host[:port] */
	hi = 0;
	while (*p && *p != '/' && *p != ':' && hi < host_max - 1)
		host[hi++] = *p++;
	host[hi] = '\0';

	if (*p == ':')
	{
		unsigned long pv = 0;
		int ndigits = 0;
		p++;
		while (*p >= '0' && *p <= '9')
		{
			pv = pv * 10 + (*p - '0');
			ndigits++;
			p++;
		}
		if (ndigits == 0 || pv == 0 || pv > 65535) return 0;
		*port = (unsigned short)pv;
	}

	/* skip optional colon between port and path (ftp://host:port:/path) */
	if (*p == ':') p++;

	/* path */
	if (*p == '/')
	{
		strncpy(path, p, path_max - 1);
		path[path_max - 1] = '\0';
	}
	else
	{
		strcpy(path, "/");
	}

	if (host[0] == '\0') return 0;

	/* default user */
	if (user[0] == '\0')
		strncpy(user, "anonymous", user_max - 1);

	return 1;
}

/* extract basename from a Mac path (strip colon-delimited prefixes)
   or Unix path (strip slash-delimited prefixes), truncate for HFS. */
static void ftp_basename(const char* path, char* out, int out_max)
{
	const char* p = path;
	const char* base = path;

	while (*p)
	{
		if (*p == ':' || *p == '/') base = p + 1;
		p++;
	}

	{
		int len = strlen(base);
		if (len > 31) len = 31; /* HFS limit */
		if (len >= out_max) len = out_max - 1;
		memcpy(out, base, len);
		out[len] = '\0';
	}
}

/* check if a remote path is "directory-like" (ends with / ~ . ..) */
static int ftp_is_dir_target(const char* path)
{
	int len = strlen(path);
	if (len == 0) return 1; /* empty = server default dir */
	if (path[len - 1] == '/') return 1;
	if (strcmp(path, "~") == 0 || strcmp(path, ".") == 0 ||
	    strcmp(path, "..") == 0) return 1;
	if (len >= 2 && strcmp(path + len - 2, "~/") == 0) return 1;
	return 0;
}

/* FTP download: RETR a file over a PASV data connection.
   control endpoint must be logged in and ready.
   returns 1 on success, 0 on failure. */
static int ftp_download(int idx, EndpointRef ctrl_ep,
                        const char* remote_path, int no_progress)
{
	struct session* s = &sessions[idx];
	char resp[512];
	char cmd[600];
	int code;
	EndpointRef data_ep = kOTInvalidEndpointRef;
	long content_length = -1;
	long total_written = 0;
	long next_progress_bytes = 524288L;
	long bytes_since_yield = 0;
	const long yield_step = 524288L;
	int progress_live = 0;
	int download_ok = 0;
	unsigned long recv_deadline;
	unsigned long download_start_tick, download_elapsed_ticks;
	/* file output */
	char filename[64];
	char local_name[32];
	Str255 pname;
	FSSpec out_spec;
	short out_ref = 0;
	OSType ftype = 'BINA';
	OSType fcreator = '????';
	unsigned char first_bytes[128];
	int first_bytes_len = 0;
	int checked_macbinary = 0;

	/* set TYPE I (binary) */
	code = ftp_command(idx, ctrl_ep, "TYPE I", resp, sizeof(resp));
	if (code != 200)
	{
		printf_s(idx, "ftp: TYPE I failed (%d)\r\n", code);
		return 0;
	}

	/* try SIZE (optional) */
	snprintf(cmd, sizeof(cmd), "SIZE %s", remote_path);
	code = ftp_command(idx, ctrl_ep, cmd, resp, sizeof(resp));
	if (code == 213)
	{
		const char* sp = resp + 4; /* skip "213 " */
		while (*sp == ' ') sp++;
		content_length = atol(sp);
		if (content_length < 0) content_length = -1;
	}

	/* extract filename from remote path */
	ftp_basename(remote_path, filename, sizeof(filename));
	if (filename[0] == '\0')
		strcpy(filename, "download");

	/* truncate to 31 chars for HFS */
	{
		int nlen = strlen(filename);
		if (nlen > 31) nlen = 31;
		memcpy(local_name, filename, nlen);
		local_name[nlen] = '\0';
	}

	printf_s(idx, "Saving to: %s", local_name);
	if (content_length >= 0)
		printf_s(idx, " (%ld bytes)", content_length);
	vt_write(idx, "\r\n");

	/* open data connection */
	data_ep = ftp_open_data(idx, ctrl_ep, s->ftp_host);
	if (data_ep == kOTInvalidEndpointRef) return 0;

	/* send RETR */
	snprintf(cmd, sizeof(cmd), "RETR %s", remote_path);
	s->endpoint = ctrl_ep; /* for cancellation */
	code = ftp_command(idx, ctrl_ep, cmd, resp, sizeof(resp));
	if (code != 150 && code != 125)
	{
		printf_s(idx, "ftp: RETR failed (%d)\r\n", code);
		ftp_tcp_close(data_ep);
		return 0;
	}

	/* create output file */
	{
		int nlen = strlen(local_name);
		pname[0] = nlen;
		memcpy(pname + 1, local_name, nlen);
	}

	/* delete if exists */
	{
		FSSpec tmp;
		if (FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, &tmp) == noErr)
			HDelete(s->shell_vRefNum, s->shell_dirID, pname);
	}

	HCreate(s->shell_vRefNum, s->shell_dirID, pname, ftype, fcreator);
	FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, &out_spec);

	{
		OSStatus ferr = FSpOpenDF(&out_spec, fsRdWrPerm, &out_ref);
		if (ferr != noErr)
		{
			vt_write(idx, "ftp: cannot create output file\r\n");
			ftp_tcp_close(data_ep);
			return 0;
		}
	}

	/* receive data */
	s->endpoint = data_ep; /* cancellation targets data channel now */
	recv_deadline = TickCount() + 1800;
	download_start_tick = TickCount();
	download_elapsed_ticks = 0;

	while (1)
	{
		OTResult r;
		OTFlags ot_flags = 0;
		char buf[32768];

		if (s->thread_command == EXIT || !s->in_use)
		{
			vt_write(idx, "\r\nftp: cancelled\r\n");
			break;
		}

		if (TickCount() > recv_deadline)
		{
			vt_write(idx, "\r\nftp: receive timed out\r\n");
			break;
		}

		r = OTRcv(data_ep, buf, sizeof(buf), &ot_flags);
		if (r == kOTNoDataErr) { YieldToAnyThread(); continue; }
		if (r == kOTLookErr)
		{
			OTResult ev = OTLook(data_ep);
			if (ev == T_ORDREL)
			{
				OTRcvOrderlyDisconnect(data_ep);
				download_ok = 1;
			}
			break;
		}
		if (r == 0) { download_ok = 1; break; }
		if (r < 0) break;

		recv_deadline = TickCount() + 1800;

		/* save first bytes for MacBinary check */
		if (first_bytes_len < 128)
		{
			int grab = 128 - first_bytes_len;
			if (grab > r) grab = (int)r;
			memcpy(first_bytes + first_bytes_len, buf, grab);
			first_bytes_len += grab;
		}

		{
			long wcount = r;
			FSWrite(out_ref, &wcount, buf);
			total_written += wcount;
			bytes_since_yield += wcount;
		}

		if (transfer_progress_step(idx, total_written, content_length,
		                           &next_progress_bytes, &progress_live,
		                           !no_progress, 0) ||
		    bytes_since_yield >= yield_step)
		{
			YieldToAnyThread();
			bytes_since_yield = 0;
		}
	}
	download_elapsed_ticks = TickCount() - download_start_tick;

	if (progress_live)
		vt_write(idx, "\r\n");

	/* close data connection */
	ftp_tcp_close(data_ep);
	s->endpoint = ctrl_ep; /* restore for further commands / cleanup */

	/* read transfer-complete response (226) */
	if (download_ok)
	{
		code = ftp_command(idx, ctrl_ep, NULL, resp, sizeof(resp));
		/* 226 = ok, but don't fail the download over missing reply */
	}

	/* close file */
	FSClose(out_ref);

	/* detect type/creator */
	if (first_bytes_len >= 128)
	{
		OSType mb_type, mb_creator;
		long mb_data, mb_rsrc;
		if (check_macbinary(first_bytes, first_bytes_len,
		                    &mb_type, &mb_creator, &mb_data, &mb_rsrc))
		{
			/* the bytes on disk are still MacBinary-encoded: typing the file as
			   the embedded type (e.g. APPL) makes a broken app that can crash
			   when opened.  BINA/SITx opens in StuffIt; 'unbin' extracts it. */
			(void)mb_type; (void)mb_creator;
			ftype = 'BINA';
			fcreator = 'SITx';
			checked_macbinary = 1;
			{
				char tb[5], cb[5];
				memcpy(tb, &mb_type, 4); tb[4] = '\0';
				memcpy(cb, &mb_creator, 4); cb[4] = '\0';
				printf_s(idx, "MacBinary detected: type='%s' creator='%s' (extract with: unbin <file>)\r\n",
				         tb, cb);
			}
		}
	}

	if (!checked_macbinary)
	{
		if (lookup_ext_type(filename, &ftype, &fcreator))
		{
			char tb[5], cb[5];
			memcpy(tb, &ftype, 4); tb[4] = '\0';
			memcpy(cb, &fcreator, 4); cb[4] = '\0';
			printf_s(idx, "Type from extension: '%s'/'%s'\r\n", tb, cb);
		}
	}

	{
		FInfo finfo;
		if (FSpGetFInfo(&out_spec, &finfo) == noErr)
		{
			finfo.fdType = ftype;
			finfo.fdCreator = fcreator;
			FSpSetFInfo(&out_spec, &finfo);
		}
	}

	if (download_ok && content_length >= 0 && total_written < content_length)
		download_ok = 0;

	if (download_ok)
		printf_s(idx, "%ld bytes saved to %s\r\n", total_written, local_name);
	else
		printf_s(idx, "%ld bytes saved to %s (INCOMPLETE)\r\n",
		         total_written, local_name);

	if (download_elapsed_ticks > 0)
	{
		long kb = total_written / 1024L;
		long kbps = (kb * 60L) / (long)download_elapsed_ticks;
		printf_s(idx, "Average speed: %ld KB/s\r\n", kbps);
	}

	return download_ok;
}

/* FTP upload: STOR a local file over a PASV data connection.
   returns 1 on success, 0 on failure. */
static int ftp_upload(int idx, EndpointRef ctrl_ep,
                      const char* remote_path, FSSpec* local_spec,
                      long file_size, int no_progress)
{
	struct session* s = &sessions[idx];
	char resp[512];
	char cmd[600];
	int code;
	EndpointRef data_ep = kOTInvalidEndpointRef;
	short in_ref = 0;
	long total_sent = 0;
	long next_progress_bytes = 524288L;
	long bytes_since_yield = 0;
	const long yield_step = 524288L;
	int progress_live = 0;
	int upload_ok = 0;
	unsigned long upload_start_tick, upload_elapsed_ticks;
	OSStatus ferr;

	/* set TYPE I (binary) */
	code = ftp_command(idx, ctrl_ep, "TYPE I", resp, sizeof(resp));
	if (code != 200)
	{
		printf_s(idx, "ftp: TYPE I failed (%d)\r\n", code);
		return 0;
	}

	/* open local file */
	ferr = FSpOpenDF(local_spec, fsRdPerm, &in_ref);
	if (ferr != noErr)
	{
		printf_s(idx, "ftp: cannot open local file (err=%d)\r\n", (int)ferr);
		return 0;
	}

	printf_s(idx, "Uploading %ld bytes to %s\r\n", file_size, remote_path);

	/* open data connection */
	data_ep = ftp_open_data(idx, ctrl_ep, s->ftp_host);
	if (data_ep == kOTInvalidEndpointRef)
	{
		FSClose(in_ref);
		return 0;
	}

	/* send STOR */
	snprintf(cmd, sizeof(cmd), "STOR %s", remote_path);
	s->endpoint = ctrl_ep;
	code = ftp_command(idx, ctrl_ep, cmd, resp, sizeof(resp));
	if (code != 150 && code != 125)
	{
		printf_s(idx, "ftp: STOR failed (%d)\r\n", code);
		ftp_tcp_close(data_ep);
		FSClose(in_ref);
		return 0;
	}

	/* send file data */
	s->endpoint = data_ep;
	upload_start_tick = TickCount();
	upload_elapsed_ticks = 0;

	while (total_sent < file_size)
	{
		char buf[32768];
		long to_read = file_size - total_sent;
		long count;

		if (s->thread_command == EXIT || !s->in_use)
		{
			vt_write(idx, "\r\nftp: cancelled\r\n");
			break;
		}

		if (to_read > (long)sizeof(buf)) to_read = (long)sizeof(buf);
		count = to_read;
		ferr = FSRead(in_ref, &count, buf);
		if (ferr != noErr && ferr != eofErr) break;
		if (count == 0) break;

		/* send to data channel */
		{
			int sent = 0;
			unsigned long send_deadline = TickCount() + 1800;
			while (sent < count)
			{
				OTResult r;
				if (s->thread_command == EXIT || !s->in_use) goto upload_done;
				if (TickCount() > send_deadline) goto upload_done;
				r = OTSnd(data_ep, buf + sent, count - sent, 0);
				if (r == kOTFlowErr) { YieldToAnyThread(); continue; }
				if (r < 0) goto upload_done;
				sent += r;
				send_deadline = TickCount() + 1800;
			}
		}

		total_sent += count;
		bytes_since_yield += count;

		if (transfer_progress_step(idx, total_sent, file_size,
		                           &next_progress_bytes, &progress_live,
		                           !no_progress, 1) ||
		    bytes_since_yield >= yield_step)
		{
			YieldToAnyThread();
			bytes_since_yield = 0;
		}
	}

	if (total_sent >= file_size) upload_ok = 1;

upload_done:
	upload_elapsed_ticks = TickCount() - upload_start_tick;

	if (progress_live)
		vt_write(idx, "\r\n");

	/* close data connection (signals end of data to server) */
	ftp_tcp_close(data_ep);
	s->endpoint = ctrl_ep;

	/* close local file */
	FSClose(in_ref);

	/* read transfer-complete response (226) */
	if (upload_ok)
	{
		code = ftp_command(idx, ctrl_ep, NULL, resp, sizeof(resp));
	}

	if (upload_ok)
		printf_s(idx, "%ld bytes uploaded\r\n", total_sent);
	else
		printf_s(idx, "%ld bytes uploaded (INCOMPLETE)\r\n", total_sent);

	if (upload_elapsed_ticks > 0)
	{
		long kb = total_sent / 1024L;
		long kbps = (kb * 60L) / (long)upload_elapsed_ticks;
		printf_s(idx, "Average speed: %ld KB/s\r\n", kbps);
	}

	return upload_ok;
}

/* FTP directory listing: LIST over PASV.
   returns 1 on success, 0 on failure. */
static int ftp_list(int idx, EndpointRef ctrl_ep, const char* remote_path)
{
	struct session* s = &sessions[idx];
	char resp[512];
	char cmd[600];
	int code;
	EndpointRef data_ep = kOTInvalidEndpointRef;
	unsigned long recv_deadline;

	/* open data connection */
	data_ep = ftp_open_data(idx, ctrl_ep, s->ftp_host);
	if (data_ep == kOTInvalidEndpointRef) return 0;

	/* send LIST */
	if (remote_path[0] != '\0' && strcmp(remote_path, "/") != 0)
		snprintf(cmd, sizeof(cmd), "LIST %s", remote_path);
	else
		strcpy(cmd, "LIST");

	s->endpoint = ctrl_ep;
	code = ftp_command(idx, ctrl_ep, cmd, resp, sizeof(resp));
	if (code != 150 && code != 125)
	{
		printf_s(idx, "ftp: LIST failed (%d)\r\n", code);
		ftp_tcp_close(data_ep);
		return 0;
	}

	/* receive listing data */
	s->endpoint = data_ep;
	recv_deadline = TickCount() + 1800;

	while (1)
	{
		OTResult r;
		OTFlags ot_flags = 0;
		char buf[4096];

		if (s->thread_command == EXIT || !s->in_use) break;
		if (TickCount() > recv_deadline) break;

		r = OTRcv(data_ep, buf, sizeof(buf) - 1, &ot_flags);
		if (r == kOTNoDataErr) { YieldToAnyThread(); continue; }
		if (r == kOTLookErr)
		{
			OTResult ev = OTLook(data_ep);
			if (ev == T_ORDREL) OTRcvOrderlyDisconnect(data_ep);
			break;
		}
		if (r <= 0) break;

		recv_deadline = TickCount() + 1800;

		/* output to terminal, converting \n to \r\n */
		{
			int i;
			for (i = 0; i < r; i++)
			{
				if (buf[i] == '\n')
					vt_write(idx, "\r\n");
				else
					vt_char(idx, buf[i]);
			}
		}

		YieldToAnyThread();
	}

	ftp_tcp_close(data_ep);
	s->endpoint = ctrl_ep;

	/* read transfer-complete response (226) */
	code = ftp_command(idx, ctrl_ep, NULL, resp, sizeof(resp));

	return 1;
}

/* run a complete FTP download session (for wget ftp:// integration).
   called inline from wget_worker_thread. */
static void ftp_wget_download(int idx, const char* url, int no_progress)
{
	struct session* s = &sessions[idx];
	char user[256], pass[256], host[256], path[512];
	unsigned short port;
	EndpointRef ctrl_ep = kOTInvalidEndpointRef;
	char resp[512];
	int code;

	if (!ftp_parse_url(url, user, sizeof(user), pass, sizeof(pass),
	                   host, sizeof(host), &port, path, sizeof(path)))
	{
		vt_write(idx, "wget: invalid FTP URL\r\n");
		return;
	}

	/* save host for PASV data connections */
	copy_cstr_trunc(s->ftp_host, sizeof(s->ftp_host), host);

	/* credential defaults */
	if (strcmp(user, "anonymous") == 0 && pass[0] == '\0')
		strcpy(pass, "seventty@local");

	if (pass[0] != '\0' && strcmp(user, "anonymous") != 0)
	{
		/* warn about password in URL */
		{
			const char* at = strchr(url + 6, '@');
			const char* colon = strchr(url + 6, ':');
			if (colon && at && colon < at)
				vt_write(idx, "ftp: warning: password visible in URL\r\n");
		}
	}

	/* non-anonymous with no password: prompt not supported in wget flow,
	   error out */
	if (strcmp(user, "anonymous") != 0 && pass[0] == '\0')
	{
		vt_write(idx, "wget: FTP password required but not provided in URL\r\n");
		vt_write(idx, "  Use: wget ftp://user:pass@host/path\r\n");
		vt_write(idx, "  Or use the ftp command for prompted auth.\r\n");
		return;
	}

	printf_s(idx, "Connecting to %s:%d... ", host, (int)port);
	ctrl_ep = ftp_tcp_connect(idx, host, port);
	if (ctrl_ep == kOTInvalidEndpointRef) return;
	vt_write(idx, "connected.\r\n");

	s->endpoint = ctrl_ep;

	/* read greeting */
	code = ftp_command(idx, ctrl_ep, NULL, resp, sizeof(resp));
	if (code != 220)
	{
		printf_s(idx, "ftp: unexpected greeting (%d)\r\n", code);
		ftp_tcp_close(ctrl_ep);
		s->endpoint = kOTInvalidEndpointRef;
		return;
	}

	/* login */
	printf_s(idx, "Logging in as %s... ", user);
	if (!ftp_login(idx, ctrl_ep, user, pass))
	{
		ftp_command(idx, ctrl_ep, "QUIT", resp, sizeof(resp));
		ftp_tcp_close(ctrl_ep);
		s->endpoint = kOTInvalidEndpointRef;
		return;
	}
	vt_write(idx, "ok.\r\n");

	/* download */
	ftp_download(idx, ctrl_ep, path, no_progress);

	/* logout */
	ftp_command(idx, ctrl_ep, "QUIT", resp, sizeof(resp));
	ftp_tcp_close(ctrl_ep);
	s->endpoint = kOTInvalidEndpointRef;
}

/* parse user@host[:port]:/path (SCP-like spec) for FTP.
   returns 1 if matches, 0 otherwise. */
static int ftp_parse_spec(const char* arg,
                          char* user, int user_max,
                          char* host, int host_max,
                          unsigned short* port,
                          char* remote_path, int path_max)
{
	const char* at;
	const char* colon;
	const char* second_colon;
	int ulen, hlen;

	/* also accept ftp:// URLs */
	if (strncmp(arg, "ftp://", 6) == 0)
	{
		char pass_tmp[256];
		return ftp_parse_url(arg, user, user_max, pass_tmp, sizeof(pass_tmp),
		                     host, host_max, port, remote_path, path_max);
	}

	at = strchr(arg, '@');
	if (at == NULL) return 0;

	colon = strchr(at + 1, ':');
	if (colon == NULL) return 0;

	/* user */
	ulen = at - arg;
	if (ulen <= 0 || ulen >= user_max) return 0;
	memcpy(user, arg, ulen);
	user[ulen] = '\0';

	/* check for port: user@host:port:/path */
	second_colon = strchr(colon + 1, ':');
	if (second_colon != NULL && second_colon > colon + 1)
	{
		const char* p;
		int all_digits = 1;

		for (p = colon + 1; p < second_colon; p++)
		{
			if (*p < '0' || *p > '9') { all_digits = 0; break; }
		}

		if (all_digits)
		{
			*port = (unsigned short)atoi(colon + 1);
			colon = second_colon;
		}
	}

	/* host */
	hlen = colon - (at + 1);
	/* if port was found, hlen was calculated before colon advancement */
	{
		const char* host_end = strchr(at + 1, ':');
		hlen = host_end - (at + 1);
	}
	if (hlen <= 0 || hlen >= host_max) return 0;
	memcpy(host, at + 1, hlen);
	host[hlen] = '\0';

	/* remote path: everything after the (final) colon */
	strncpy(remote_path, colon + 1, path_max - 1);
	remote_path[path_max - 1] = '\0';

	return 1;
}

/* FTP worker thread: dispatches get/put/ls based on ftp_direction */
static void* ftp_worker_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];
	EndpointRef ctrl_ep = kOTInvalidEndpointRef;
	char resp[512];
	int code;
	char pass[256];

	copy_cstr_trunc(pass, sizeof(pass), s->ftp_password);

	/* credential defaults */
	if (s->ftp_user[0] == '\0')
		strcpy(s->ftp_user, "anonymous");
	if (strcmp(s->ftp_user, "anonymous") == 0 && pass[0] == '\0')
		strcpy(pass, "seventty@local");

	/* connect */
	printf_s(idx, "Connecting to %s:%d... ", s->ftp_host, (int)s->ftp_port);
	ctrl_ep = ftp_tcp_connect(idx, s->ftp_host, s->ftp_port);
	if (ctrl_ep == kOTInvalidEndpointRef) goto ftp_worker_done;
	vt_write(idx, "connected.\r\n");

	s->endpoint = ctrl_ep;

	/* read greeting */
	code = ftp_command(idx, ctrl_ep, NULL, resp, sizeof(resp));
	if (code != 220)
	{
		printf_s(idx, "ftp: unexpected greeting (%d)\r\n", code);
		goto ftp_worker_cleanup;
	}

	/* login */
	printf_s(idx, "Logging in as %s... ", s->ftp_user);
	if (!ftp_login(idx, ctrl_ep, s->ftp_user, pass))
		goto ftp_worker_cleanup;
	vt_write(idx, "ok.\r\n");

	/* dispatch */
	if (s->ftp_direction == 0)
	{
		/* get */
		ftp_download(idx, ctrl_ep, s->ftp_remote_path, s->ftp_no_progress);
	}
	else if (s->ftp_direction == 1)
	{
		/* put */
		if (s->ftp_glob_pattern[0] != '\0')
		{
			/* glob upload: enumerate matching files */
			CInfoPBRec pb;
			Str255 name;
			int upload_count = 0;

			memset(&pb, 0, sizeof(pb));
			pb.hFileInfo.ioNamePtr = name;
			pb.hFileInfo.ioVRefNum = s->ftp_glob_vRefNum;
			pb.hFileInfo.ioFDirIndex = 1;

			while (1)
			{
				char name_c[64];
				int nlen;
				char remote_full[600];

				if (s->thread_command == EXIT || !s->in_use) break;

				pb.hFileInfo.ioDirID = s->ftp_glob_dirID;

				if (PBGetCatInfoSync(&pb) != noErr) break;

				nlen = name[0];
				if (nlen > 63) nlen = 63;
				memcpy(name_c, name + 1, nlen);
				name_c[nlen] = '\0';

				/* skip directories */
				if (pb.hFileInfo.ioFlAttrib & 0x10)
				{
					pb.hFileInfo.ioFDirIndex++;
					continue;
				}

				/* match glob */
				if (!glob_match(s->ftp_glob_pattern, name_c))
				{
					pb.hFileInfo.ioFDirIndex++;
					continue;
				}

				/* build remote path: dir + basename */
				snprintf(remote_full, sizeof(remote_full), "%s%s",
				         s->ftp_remote_path, name_c);

				/* resolve local FSSpec */
				{
					Str255 pn;
					FSSpec fspec;
					long fsize;
					pn[0] = nlen;
					memcpy(pn + 1, name_c, nlen);
					FSMakeFSSpec(s->ftp_glob_vRefNum, s->ftp_glob_dirID,
					             pn, &fspec);
					fsize = pb.hFileInfo.ioFlLgLen; /* data fork size */

					printf_s(idx, "\r\n--- %s ---\r\n", name_c);
					ftp_upload(idx, ctrl_ep, remote_full, &fspec,
					           fsize, s->ftp_no_progress);
					upload_count++;
				}

				pb.hFileInfo.ioFDirIndex++;
			}

			printf_s(idx, "\r\n%d file(s) uploaded\r\n", upload_count);
		}
		else
		{
			/* single file upload */
			ftp_upload(idx, ctrl_ep, s->ftp_remote_path,
			           &s->ftp_local_spec, s->ftp_local_file_size,
			           s->ftp_no_progress);
		}
	}
	else if (s->ftp_direction == 2)
	{
		/* ls */
		ftp_list(idx, ctrl_ep, s->ftp_remote_path);
	}

ftp_worker_cleanup:
	ftp_command(idx, ctrl_ep, "QUIT", resp, sizeof(resp));
	ftp_tcp_close(ctrl_ep);
	s->endpoint = kOTInvalidEndpointRef;

ftp_worker_done:
	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;

	if (s->in_use && s->type == SESSION_LOCAL)
		shell_prompt(idx);

	return 0;
}

/* ------------------------------------------------------------------ */
/* ftp command entry point                                            */
/* ------------------------------------------------------------------ */

static void cmd_ftp(int idx, int argc, char** argv)
{
	struct session* s = &sessions[idx];
	ThreadID tid = kNoThreadID;
	OSErr err = noErr;
	int no_progress = 0;
	int argi = 1;
	const char* subcmd;

	if (argc < 2)
	{
		vt_write(idx, "usage: ftp get|put|ls [-n] <args>\r\n");
		vt_write(idx, "  ftp get user@host:/path/file.txt\r\n");
		vt_write(idx, "  ftp put localfile user@host:/path/\r\n");
		vt_write(idx, "  ftp put *.txt user@host:/dir/\r\n");
		vt_write(idx, "  ftp ls  user@host:/path/\r\n");
		return;
	}

	subcmd = argv[argi++];

	/* parse optional -n */
	if (argi < argc &&
	    (strcmp(argv[argi], "-n") == 0 || strcmp(argv[argi], "--no-progress") == 0))
	{
		no_progress = 1;
		argi++;
	}

	/* check for conflicting workers */
	if (s->worker_mode == WORKER_NC)
	{
		vt_write(idx, "ftp: unavailable while nc session is active\r\n");
		return;
	}

	if (s->thread_state == DONE && s->thread_id != kNoThreadID)
	{
		session_reap_thread(idx, 0);
		if (s->thread_id != kNoThreadID)
		{
			vt_write(idx, "ftp: previous worker thread could not be reclaimed\r\n");
			return;
		}
	}

	if (local_shell_worker_active(s))
	{
		vt_write(idx, "ftp: another local command is already running\r\n");
		return;
	}

	/* clear FTP state */
	s->ftp_host[0] = '\0';
	s->ftp_user[0] = '\0';
	s->ftp_password[0] = '\0';
	s->ftp_port = 21;
	s->ftp_remote_path[0] = '\0';
	s->ftp_local_path[0] = '\0';
	s->ftp_local_file_size = 0;
	s->ftp_direction = 0;
	s->ftp_no_progress = no_progress ? 1 : 0;
	s->ftp_glob_pattern[0] = '\0';
	s->ftp_glob_vRefNum = 0;
	s->ftp_glob_dirID = 0;

	if (strcmp(subcmd, "get") == 0)
	{
		/* ftp get user@host:/path or ftp get ftp://... */
		if (argi >= argc)
		{
			vt_write(idx, "usage: ftp get [-n] user@host:/path\r\n");
			return;
		}

		if (!ftp_parse_spec(argv[argi],
		                    s->ftp_user, sizeof(s->ftp_user),
		                    s->ftp_host, sizeof(s->ftp_host),
		                    &s->ftp_port,
		                    s->ftp_remote_path, sizeof(s->ftp_remote_path)))
		{
			vt_write(idx, "ftp: invalid remote spec\r\n");
			vt_write(idx, "  Expected: user@host:/path or ftp://...\r\n");
			return;
		}

		/* check for password in ftp:// URL */
		if (strncmp(argv[argi], "ftp://", 6) == 0)
		{
			char tmp_pass[256];
			char tmp_user[256], tmp_host[256], tmp_path[512];
			unsigned short tmp_port;
			ftp_parse_url(argv[argi], tmp_user, sizeof(tmp_user),
			              tmp_pass, sizeof(tmp_pass),
			              tmp_host, sizeof(tmp_host),
			              &tmp_port, tmp_path, sizeof(tmp_path));
			if (tmp_pass[0] != '\0')
				copy_cstr_trunc(s->ftp_password, sizeof(s->ftp_password), tmp_pass);
		}

		s->ftp_direction = 0;
	}
	else if (strcmp(subcmd, "put") == 0)
	{
		/* ftp put localfile user@host:/path
		   ftp put *.txt user@host:/dir/ */
		const char* local_arg;
		const char* remote_arg;

		if (argi + 1 >= argc)
		{
			vt_write(idx, "usage: ftp put [-n] <localfile> user@host:/path\r\n");
			return;
		}

		local_arg = argv[argi];
		remote_arg = argv[argi + 1];

		if (!ftp_parse_spec(remote_arg,
		                    s->ftp_user, sizeof(s->ftp_user),
		                    s->ftp_host, sizeof(s->ftp_host),
		                    &s->ftp_port,
		                    s->ftp_remote_path, sizeof(s->ftp_remote_path)))
		{
			vt_write(idx, "ftp: invalid remote spec\r\n");
			return;
		}

		if (is_glob(local_arg))
		{
			/* glob upload */
			if (!ftp_is_dir_target(s->ftp_remote_path))
			{
				vt_write(idx, "ftp: glob put requires directory-like remote target (ending with /)\r\n");
				return;
			}

			copy_cstr_trunc(s->ftp_glob_pattern, sizeof(s->ftp_glob_pattern),
			                local_arg);
			s->ftp_glob_vRefNum = s->shell_vRefNum;
			s->ftp_glob_dirID = s->shell_dirID;
		}
		else
		{
			/* single file */
			FSSpec fspec;
			CInfoPBRec pb;
			Str255 fname;
			OSErr ferr;

			ferr = resolve_path_alias(idx, local_arg, &fspec);
			if (ferr != noErr)
			{
				printf_s(idx, "ftp: %s: not found\r\n", local_arg);
				return;
			}

			/* get file size */
			memset(&pb, 0, sizeof(pb));
			fname[0] = fspec.name[0];
			memcpy(fname + 1, fspec.name + 1, fspec.name[0]);
			pb.hFileInfo.ioNamePtr = fname;
			pb.hFileInfo.ioVRefNum = fspec.vRefNum;
			pb.hFileInfo.ioDirID = fspec.parID;
			pb.hFileInfo.ioFDirIndex = 0;

			ferr = PBGetCatInfoSync(&pb);
			if (ferr != noErr || (pb.hFileInfo.ioFlAttrib & 0x10))
			{
				printf_s(idx, "ftp: %s: cannot read file info\r\n", local_arg);
				return;
			}

			s->ftp_local_spec = fspec;
			s->ftp_local_file_size = pb.hFileInfo.ioFlLgLen;

			/* if remote target is directory-like, append basename */
			if (ftp_is_dir_target(s->ftp_remote_path))
			{
				char bname[64];
				ftp_basename(local_arg, bname, sizeof(bname));
				/* ensure trailing slash on remote path */
				{
					int rlen = strlen(s->ftp_remote_path);
					if (rlen > 0 && s->ftp_remote_path[rlen - 1] != '/')
					{
						if (rlen < (int)sizeof(s->ftp_remote_path) - 1)
						{
							s->ftp_remote_path[rlen] = '/';
							s->ftp_remote_path[rlen + 1] = '\0';
						}
					}
				}
				{
					int rlen = strlen(s->ftp_remote_path);
					int blen = strlen(bname);
					if (rlen + blen < (int)sizeof(s->ftp_remote_path) - 1)
					{
						memcpy(s->ftp_remote_path + rlen, bname, blen);
						s->ftp_remote_path[rlen + blen] = '\0';
					}
				}
			}
		}

		/* check for password in ftp:// URL */
		if (strncmp(remote_arg, "ftp://", 6) == 0)
		{
			char tmp_pass[256];
			char tmp_user[256], tmp_host[256], tmp_path[512];
			unsigned short tmp_port;
			ftp_parse_url(remote_arg, tmp_user, sizeof(tmp_user),
			              tmp_pass, sizeof(tmp_pass),
			              tmp_host, sizeof(tmp_host),
			              &tmp_port, tmp_path, sizeof(tmp_path));
			if (tmp_pass[0] != '\0')
				copy_cstr_trunc(s->ftp_password, sizeof(s->ftp_password), tmp_pass);
		}

		s->ftp_direction = 1;
	}
	else if (strcmp(subcmd, "ls") == 0)
	{
		/* ftp ls user@host:/path/ */
		if (argi >= argc)
		{
			vt_write(idx, "usage: ftp ls user@host:/path/\r\n");
			return;
		}

		if (!ftp_parse_spec(argv[argi],
		                    s->ftp_user, sizeof(s->ftp_user),
		                    s->ftp_host, sizeof(s->ftp_host),
		                    &s->ftp_port,
		                    s->ftp_remote_path, sizeof(s->ftp_remote_path)))
		{
			vt_write(idx, "ftp: invalid remote spec\r\n");
			return;
		}

		/* check for password in ftp:// URL */
		if (strncmp(argv[argi], "ftp://", 6) == 0)
		{
			char tmp_pass[256];
			char tmp_user[256], tmp_host[256], tmp_path[512];
			unsigned short tmp_port;
			ftp_parse_url(argv[argi], tmp_user, sizeof(tmp_user),
			              tmp_pass, sizeof(tmp_pass),
			              tmp_host, sizeof(tmp_host),
			              &tmp_port, tmp_path, sizeof(tmp_path));
			if (tmp_pass[0] != '\0')
				copy_cstr_trunc(s->ftp_password, sizeof(s->ftp_password), tmp_pass);
		}

		s->ftp_direction = 2;
	}
	else
	{
		printf_s(idx, "ftp: unknown subcommand '%s'\r\n", subcmd);
		vt_write(idx, "usage: ftp get|put|ls [-n] <args>\r\n");
		return;
	}

	/* prompt for password if needed (non-anonymous, no password yet) */
	if (strcmp(s->ftp_user, "anonymous") != 0 && s->ftp_password[0] == '\0' &&
	    s->remote)
	{
		/* over ssh: in the client's terminal, without echo */
		if (!sshd_mac_has_tty(idx))
		{
			vt_write(idx, "ftp: needs a terminal for the password: use ssh -t, "
			              "or put it in an ftp:// URL\r\n");
			shell_set_status(idx, 1);
			return;
		}
		if (!shell_read_line(idx, "password: ", s->ftp_password,
		                     sizeof(s->ftp_password), SRL_SECRET, SRL_WAIT_TICKS))
		{
			vt_write(idx, "ftp: cancelled\r\n");
			shell_set_status(idx, 130);
			return;
		}
	}
	else if (strcmp(s->ftp_user, "anonymous") != 0 && s->ftp_password[0] == '\0')
	{
		int pw_ok = password_dialog(DLOG_PASSWORD);
		if (!pw_ok)
		{
			vt_write(idx, "ftp: cancelled\r\n");
			return;
		}
		/* password_dialog fills prefs.password as pascal string */
		{
			int plen = (unsigned char)prefs.password[0];
			if (plen > (int)sizeof(s->ftp_password) - 1)
				plen = (int)sizeof(s->ftp_password) - 1;
			memcpy(s->ftp_password, prefs.password + 1, plen);
			s->ftp_password[plen] = '\0';
		}
	}

	/* spawn worker thread */
	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;

	err = NewThread(kCooperativeThread, ftp_worker_thread,
	                (void*)(long)idx, THREAD_STACK_WORKER,
	                kCreateIfNeeded, NULL, &tid);
	if (err != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		printf_s(idx, "ftp: failed to create worker thread (err=%d)\r\n", (int)err);
		return;
	}

	s->thread_id = tid;
	s->worker_mode = WORKER_FTP;
}

static int local_shell_worker_active(const struct session* s)
{
	return (s->type == SESSION_LOCAL &&
	        s->worker_mode != WORKER_NC &&
	        s->thread_id != kNoThreadID &&
	        s->thread_state != DONE &&
	        s->thread_state != UNINITIALIZED);
}

static void* wget_worker_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];

	/* check for ftp:// URL */
	if (strncmp(s->wget_url, "ftp://", 6) == 0)
		ftp_wget_download(idx, s->wget_url, s->wget_no_progress ? 1 : 0);
	else
		cmd_wget_run(idx, s->wget_url, s->wget_no_progress ? 1 : 0);

	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;

	if (s->in_use && s->type == SESSION_LOCAL && s->worker_mode != WORKER_NC)
		shell_prompt(idx);

	return 0;
}

static void cmd_wget(int idx, int argc, char** argv)
{
	struct session* s = &sessions[idx];
	ThreadID tid = kNoThreadID;
	OSErr err = noErr;
	int argi = 1;
	int no_progress = 0;

	if (argc < 2)
	{
		vt_write(idx, "usage: wget [-n] <url>\r\n");
		return;
	}

	if (strcmp(argv[argi], "-n") == 0 || strcmp(argv[argi], "--no-progress") == 0)
	{
		no_progress = 1;
		argi++;
	}

	if (argi >= argc)
	{
		vt_write(idx, "usage: wget [-n] <url>\r\n");
		return;
	}

	if (argi + 1 < argc)
	{
		vt_write(idx, "wget: too many arguments\r\n");
		vt_write(idx, "usage: wget [-n] <url>\r\n");
		return;
	}

	if (s->worker_mode == WORKER_NC)
	{
		vt_write(idx, "wget: unavailable while nc session is active\r\n");
		return;
	}

	if (s->thread_state == DONE && s->thread_id != kNoThreadID)
	{
		session_reap_thread(idx, 0);
		if (s->thread_id != kNoThreadID)
		{
			vt_write(idx, "wget: previous worker thread could not be reclaimed\r\n");
			return;
		}
	}

	if (local_shell_worker_active(s))
	{
		vt_write(idx, "wget: another local command is already running\r\n");
		return;
	}

	strncpy(s->wget_url, argv[argi], sizeof(s->wget_url) - 1);
	s->wget_url[sizeof(s->wget_url) - 1] = '\0';
	s->wget_no_progress = no_progress ? 1 : 0;

	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;

	err = NewThread(kCooperativeThread, wget_worker_thread,
	                (void*)(long)idx, THREAD_STACK_WORKER,
	                kCreateIfNeeded, NULL, &tid);
	if (err != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		printf_s(idx, "wget: failed to create worker thread (err=%d)\r\n", (int)err);
		return;
	}

	s->thread_id = tid;
	s->worker_mode = WORKER_WGET;
}

/* ------------------------------------------------------------------ */
/* applications: find, launch with documents, quit                    */
/* ------------------------------------------------------------------ */

/* running process by name (case-insensitive) or 4-char creator;
   1 = found (psn, name filled) */
static int find_process(const char* want, ProcessSerialNumber* psn, char* name_out, int name_max)
{
	ProcessInfoRec info;
	Str255 name, pwant;
	int pass, n = strlen(want);
	if (n > 255) n = 255;
	pwant[0] = (unsigned char)n;
	memcpy(pwant + 1, want, n);
	/* pass 0: by name, pass 1: by creator */
	for (pass = 0; pass < 2; pass++)
	{
		psn->highLongOfPSN = 0;
		psn->lowLongOfPSN = kNoProcess;
		while (GetNextProcess(psn) == noErr)
		{
			memset(&info, 0, sizeof(info));
			info.processInfoLength = sizeof(info);
			info.processName = name;
			if (GetProcessInformation(psn, &info) != noErr) continue;
			if ((pass == 0 && EqualString(name, pwant, false, true)) ||
			    (pass == 1 && n == 4 && info.processSignature == parse_ostype(want)))
			{
				int l = name[0] < name_max - 1 ? name[0] : name_max - 1;
				memcpy(name_out, name + 1, l);
				name_out[l] = 0;
				return 1;
			}
		}
	}
	return 0;
}

/* is `app` already running? */
static int find_running_app(const FSSpec* app, ProcessSerialNumber* psn)
{
	ProcessInfoRec info;
	FSSpec spec;
	psn->highLongOfPSN = 0;
	psn->lowLongOfPSN = kNoProcess;
	while (GetNextProcess(psn) == noErr)
	{
		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(info);
		info.processAppSpec = &spec;
		if (GetProcessInformation(psn, &info) != noErr) continue;
		if (spec.vRefNum == app->vRefNum && spec.parID == app->parID &&
		    EqualString(spec.name, app->name, false, true))
			return 1;
	}
	return 0;
}

/* the application for documents of `creator`, from the desktop database
   of any mounted volume */
static OSErr find_app_for_creator(OSType creator, FSSpec* app)
{
	HParamBlockRec vpb;
	short i;
	for (i = 1; ; i++)
	{
		DTPBRec dt;
		Str255 name;
		memset(&vpb, 0, sizeof(vpb));
		vpb.volumeParam.ioVolIndex = i;
		if (PBHGetVInfoSync(&vpb) != noErr) return fnfErr;
		memset(&dt, 0, sizeof(dt));
		dt.ioVRefNum = vpb.volumeParam.ioVRefNum;
		if (PBDTGetPath(&dt) != noErr) continue;
		name[0] = 0;
		dt.ioNamePtr = name;
		dt.ioFileCreator = creator;
		dt.ioIndex = 0;
		if (PBDTGetAPPLSync(&dt) != noErr) continue;
		if (FSMakeFSSpec(vpb.volumeParam.ioVRefNum, dt.ioAPPLParID, name, app) == noErr)
			return noErr;
	}
}

/* an 'odoc' event for docs, addressed to the process psn (or, before a
   launch, to the application's signature) */
static OSErr make_odoc(const FSSpec* docs, int ndocs, const ProcessSerialNumber* psn, OSType sig, AppleEvent* ev)
{
	AEAddressDesc target;
	AEDescList list;
	OSErr e;
	int i;
	if (psn) e = AECreateDesc(typeProcessSerialNumber, psn, sizeof(*psn), &target);
	else e = AECreateDesc(typeApplSignature, &sig, sizeof(sig), &target);
	if (e != noErr) return e;
	e = AECreateAppleEvent(kCoreEventClass, kAEOpenDocuments, &target,
	                       kAutoGenerateReturnID, kAnyTransactionID, ev);
	AEDisposeDesc(&target);
	if (e != noErr) return e;
	e = AECreateList(NULL, 0, false, &list);
	for (i = 0; e == noErr && i < ndocs; i++)
	{
		AliasHandle alias;
		e = NewAlias(NULL, &docs[i], &alias);
		if (e == noErr)
		{
			HLock((Handle)alias);
			e = AEPutPtr(&list, i + 1, typeAlias, *alias, GetHandleSize((Handle)alias));
			DisposeHandle((Handle)alias);
		}
	}
	if (e == noErr) e = AEPutParamDesc(ev, keyDirectObject, &list);
	AEDisposeDesc(&list);
	if (e != noErr) AEDisposeDesc(ev);
	return e;
}

/* Launch `app` (or, if it runs already, bring it forward) and give it the
   documents. psn_out gets the process. Errors are printed with cmd. */
static OSErr launch_app(int idx, const char* cmd, FSSpec* app, const FSSpec* docs, int ndocs,
                        ProcessSerialNumber* psn_out)
{
	LaunchParamBlockRec lpb;
	AppleEvent ev;
	AEDesc params;
	FInfo finfo;
	OSErr e;

	if (FSpGetFInfo(app, &finfo) != noErr || !is_app_type(finfo.fdType))
	{
		printf_s(idx, "%s: not an application\r\n", cmd);
		return paramErr;
	}

	if (find_running_app(app, psn_out))
	{
		SetFrontProcess(psn_out);
		if (ndocs == 0) return noErr;
		e = make_odoc(docs, ndocs, psn_out, 0, &ev);
		if (e == noErr)
		{
			AppleEvent reply;
			e = AESend(&ev, &reply, kAENoReply, kAENormalPriority, kAEDefaultTimeout, NULL, NULL);
			AEDisposeDesc(&ev);
		}
		if (e != noErr) printf_s(idx, "%s: cannot send the documents (error %d)\r\n", cmd, (int)e);
		return e;
	}

	memset(&lpb, 0, sizeof(lpb));
	params.dataHandle = NULL;
	if (ndocs > 0)
	{
		e = make_odoc(docs, ndocs, NULL, finfo.fdCreator, &ev);
		if (e == noErr)
		{
			e = AECoerceDesc(&ev, typeAppParameters, &params);
			AEDisposeDesc(&ev);
		}
		if (e != noErr) { printf_s(idx, "%s: cannot pass the documents (error %d)\r\n", cmd, (int)e); return e; }
		HLock(params.dataHandle);
		lpb.launchAppParameters = (AppParametersPtr)*params.dataHandle;
	}
	lpb.launchBlockID = extendedBlock;
	lpb.launchEPBLength = extendedBlockLen;
	lpb.launchAppSpec = app;
	lpb.launchControlFlags = launchContinue | launchNoFileFlags;
	e = LaunchApplication(&lpb);
	if (params.dataHandle) AEDisposeDesc(&params);
	if (e != noErr)
	{
		printf_s(idx, "%s: launch failed (error %d%s)\r\n", cmd, (int)e,
		         e == memFullErr ? ", not enough memory" : "");
		return e;
	}
	*psn_out = lpb.launchProcessSN;
	return noErr;
}

/* resolves the documents in argv[first..argc-1]; returns how many, or -1 */
#define MAX_DOCS 8
static int resolve_docs(int idx, const char* cmd, int argc, char* argv[], int first, FSSpec* docs)
{
	int i, n = 0;
	for (i = first; i < argc; i++)
	{
		if (n == MAX_DOCS) { printf_s(idx, "%s: at most %d documents\r\n", cmd, MAX_DOCS); return -1; }
		if (resolve_path_alias(idx, argv[i], &docs[n]) != noErr)
		{
			printf_s(idx, "%s: file not found: %s\r\n", cmd, argv[i]);
			return -1;
		}
		n++;
	}
	return n;
}

/* open <application> [document ...] | open [-a <application>] <document ...>
   Without -a a document opens in its creator's application. */
static void cmd_open(int idx, int argc, char* argv[])
{
	FSSpec app, docs[MAX_DOCS];
	ProcessSerialNumber psn;
	FInfo finfo;
	int ndocs;

	if (argc < 2 || (strcmp(argv[1], "-a") == 0 && argc < 3))
	{
		vt_write(idx, "usage: open <application> [document ...]   or   open [-a <application>] <document ...>\r\n");
		return;
	}
	if (strcmp(argv[1], "-a") == 0)
	{
		if (resolve_path_alias(idx, argv[2], &app) != noErr) { printf_s(idx, "open: application not found: %s\r\n", argv[2]); return; }
		ndocs = resolve_docs(idx, "open", argc, argv, 3, docs);
	}
	else
	{
		if (resolve_path_alias(idx, argv[1], &app) != noErr) { printf_s(idx, "open: file not found: %s\r\n", argv[1]); return; }
		if (FSpGetFInfo(&app, &finfo) != noErr) { vt_write(idx, "open: cannot get file info\r\n"); return; }
		if (is_app_type(finfo.fdType)) ndocs = resolve_docs(idx, "open", argc, argv, 2, docs);
		else
		{
			ndocs = resolve_docs(idx, "open", argc, argv, 1, docs);
			if (ndocs < 0) return;
			if (find_app_for_creator(finfo.fdCreator, &app) != noErr)
			{
				printf_s(idx, "open: no application for creator '%.4s' (use open -a)\r\n", (char*)&finfo.fdCreator);
				return;
			}
		}
	}
	if (ndocs < 0) return;
	launch_app(idx, "open", &app, docs, ndocs, &psn);
}

/* quit <name|CREA> [-w seconds]: ask an application to quit, as the
   Finder does at shutdown (works for apps without Apple event support
   too; the Process Manager chooses Quit in their menu) */
static void start_wait_worker(int idx, const ProcessSerialNumber* psn, const char* name, long timeout_s);
static int worker_free(int idx, const char* cmd);

static void cmd_quit_app(int idx, int argc, char* argv[])
{
	ProcessSerialNumber psn, me;
	Boolean same = false;
	AEAddressDesc target;
	AppleEvent ev, reply;
	char name[64];
	long wait_s = -1;
	OSErr e;

	if (argc == 4 && strcmp(argv[2], "-w") == 0) wait_s = atol(argv[3]);
	else if (argc != 2) { vt_write(idx, "usage: quit <application name or creator> [-w seconds]\r\n"); return; }

	if (wait_s >= 0 && worker_free(idx, "quit")) return;
	if (!find_process(argv[1], &psn, name, sizeof(name)))
	{
		printf_s(idx, "quit: no running application '%s' ('ps' lists them)\r\n", argv[1]);
		return;
	}
	MacGetCurrentProcess(&me);
	SameProcess(&psn, &me, &same);
	if (same) { vt_write(idx, "quit: that is SevenTTY itself (use 'sshd quit' or 'exit')\r\n"); return; }

	e = AECreateDesc(typeProcessSerialNumber, &psn, sizeof(psn), &target);
	if (e == noErr)
	{
		e = AECreateAppleEvent(kCoreEventClass, kAEQuitApplication, &target,
		                       kAutoGenerateReturnID, kAnyTransactionID, &ev);
		AEDisposeDesc(&target);
		if (e == noErr)
		{
			e = AESend(&ev, &reply, kAENoReply, kAENormalPriority, kAEDefaultTimeout, NULL, NULL);
			AEDisposeDesc(&ev);
		}
	}
	if (e != noErr) { printf_s(idx, "quit: cannot send quit to %s (error %d)\r\n", name, (int)e); return; }
	if (wait_s < 0) { printf_s(idx, "asked %s to quit\r\n", name); return; }
	start_wait_worker(idx, &psn, name, wait_s);
}

/* ------------------------------------------------------------------ */
/* run - launch an application and wait until it quits                */
/* ------------------------------------------------------------------ */

static ProcessSerialNumber run_psn[MAX_SESSIONS];
static unsigned long run_started[MAX_SESSIONS];
static unsigned long run_timeout[MAX_SESSIONS];   /* ticks, 0 = none */
static char run_name[MAX_SESSIONS][64];

static void* run_worker_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];
	unsigned long last_check = 0;
	char buf[128];
	const char* result = NULL;

	for (;;)
	{
		if (s->thread_command == EXIT || !s->in_use)
		{
			result = "stopped waiting, application still running";
			break;
		}
		if (TickCount() - last_check >= 30)
		{
			ProcessInfoRec info;
			OSErr e;
			last_check = TickCount();
			memset(&info, 0, sizeof(info));
			info.processInfoLength = sizeof(info);
			e = GetProcessInformation(&run_psn[idx], &info);
			if (e != noErr) break;    /* procNotFound: it quit */
			if (run_timeout[idx] && TickCount() - run_started[idx] >= run_timeout[idx])
			{
				result = "timeout, application still running";
				break;
			}
		}
		YieldToAnyThread();
	}

	if (s->in_use)
	{
		unsigned long secs = (TickCount() - run_started[idx]) / 60;
		if (result)
			snprintf(buf, sizeof(buf), "%s: %s (%lu s)\r\n", run_name[idx], result, secs);
		else
			snprintf(buf, sizeof(buf), "%s quit after %lu s\r\n", run_name[idx], secs);
		vt_write(idx, buf);
		/* 0 = it quit, 124 = timeout (as GNU timeout), 130 = stopped waiting */
		shell_set_status(idx, !result ? 0 : (s->thread_command == EXIT || !s->in_use) ? 130 : 124);
	}

	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;

	if (s->in_use && s->type == SESSION_LOCAL)
		shell_prompt(idx);

	return 0;
}

/* waits in a worker thread until psn is gone (run, quit -w) */
static void start_wait_worker(int idx, const ProcessSerialNumber* psn, const char* name, long timeout_s)
{
	struct session* s = &sessions[idx];
	ThreadID tid = kNoThreadID;
	OSErr e;

	run_psn[idx] = *psn;
	run_started[idx] = TickCount();
	run_timeout[idx] = (unsigned long)timeout_s * 60;
	copy_cstr_trunc(run_name[idx], sizeof(run_name[idx]), name);

	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;
	e = NewThread(kCooperativeThread, run_worker_thread, (void*)(long)idx, THREAD_STACK_WORKER,
	              kCreateIfNeeded, NULL, &tid);
	if (e != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		printf_s(idx, "%s is running, but cannot wait for it (err=%d)\r\n", name, (int)e);
		shell_set_status(idx, 1);
		return;
	}
	s->thread_id = tid;
	s->worker_mode = WORKER_RUN;
}

/* checks before starting a worker; 0 = ok */
static int worker_free(int idx, const char* cmd)
{
	struct session* s = &sessions[idx];
	if (s->worker_mode == WORKER_NC) { printf_s(idx, "%s: unavailable while nc session is active\r\n", cmd); return -1; }
	if (s->thread_state == DONE && s->thread_id != kNoThreadID)
	{
		session_reap_thread(idx, 0);
		if (s->thread_id != kNoThreadID) { printf_s(idx, "%s: previous worker thread could not be reclaimed\r\n", cmd); return -1; }
	}
	if (local_shell_worker_active(s)) { printf_s(idx, "%s: another local command is already running\r\n", cmd); return -1; }
	return 0;
}

/* run [-t seconds] <application> [document ...] */
static void cmd_run(int idx, int argc, char* argv[])
{
	FSSpec app, docs[MAX_DOCS];
	ProcessSerialNumber psn;
	long timeout_s = 0;
	int argi = 1, ndocs;
	char name[64];

	if (argi + 1 < argc && strcmp(argv[argi], "-t") == 0)
	{
		timeout_s = atol(argv[argi + 1]);
		argi += 2;
	}
	if (argi >= argc || timeout_s < 0)
	{
		vt_write(idx, "usage: run [-t seconds] <application> [document ...]\r\n");
		return;
	}
	if (worker_free(idx, "run")) return;
	if (resolve_path_alias(idx, argv[argi], &app) != noErr) { vt_write(idx, "run: application not found\r\n"); return; }
	ndocs = resolve_docs(idx, "run", argc, argv, argi + 1, docs);
	if (ndocs < 0) return;
	if (launch_app(idx, "run", &app, docs, ndocs, &psn) != noErr) return;

	{
		int n = app.name[0] < 63 ? app.name[0] : 63;
		memcpy(name, app.name + 1, n);
		name[n] = 0;
	}
	start_wait_worker(idx, &psn, name, timeout_s);
	if (local_shell_worker_active(&sessions[idx]))
		printf_s(idx, "%s started, waiting (Ctrl-C stops waiting)\r\n", name);
}

/* ------------------------------------------------------------------ */
/* restart / shutdown                                                 */
/* ------------------------------------------------------------------ */

/* The command only schedules the request. Two seconds later the main
   loop quits SevenTTY (shell_power_idle), so an ssh client gets its
   answer and sshd closes cleanly; then main() calls shell_power_finish,
   which asks the Finder to restart or shut down. */
static OSType power_request = 0;      /* kAERestart, kAEShutDown or 0 */
static unsigned long power_at = 0;

static void cmd_power(int idx, int argc, char* argv[], OSType what)
{
	if (argc > 1 && strcmp(argv[1], "-c") == 0)
	{
		if (power_request) vt_write(idx, "cancelled\r\n");
		else vt_write(idx, "nothing to cancel\r\n");
		power_request = 0;
		return;
	}
	if (argc > 1)
	{
		vt_write(idx, what == kAERestart ? "usage: restart [-c]\r\n" : "usage: shutdown [-c]\r\n");
		return;
	}
	power_request = what;
	power_at = TickCount() + 120;
	vt_write(idx, what == kAERestart
	         ? "restarting in 2 seconds (SevenTTY quits first; 'restart -c' cancels)\r\n"
	         : "shutting down in 2 seconds (SevenTTY quits first; 'shutdown -c' cancels)\r\n");
}

static void shell_chain_idle(void);
static void nc_finish(int idx);
void shell_idle(void)
{
	int i;
	/* nc whose connection closed (or never opened): finish it here, not
	   at the next key, so ssh exec and lists like "nc a b; ls" go on.
	   Main thread only; after nc_finish worker_mode is WORKER_NONE
	   unless the thread could not be reclaimed */
	for (i = 0; i < MAX_SESSIONS; i++)
	{
		struct session* s = &sessions[i];
		if (!s->in_use || s->type != SESSION_LOCAL ||
		    s->worker_mode != WORKER_NC || s->thread_state != DONE) continue;
		if (s->thread_id != kNoThreadID)
		{
			session_reap_thread(i, 0);
			if (s->thread_id != kNoThreadID)
			{
				/* try again next pass; after 2 s nc_finish forces the
				   reap and warns, as a key used to, so an ssh exec
				   client is not left waiting */
				if (nc_done_at[i] == 0) nc_done_at[i] = TickCount() | 1;
				if ((unsigned long)(TickCount() - nc_done_at[i]) < 120) continue;
			}
		}
		nc_done_at[i] = 0;
		nc_finish(i);
		if (s->worker_mode == WORKER_NC)
			nc_done_at[i] = TickCount() | 1;   /* still stuck: retry in 2 s */
	}
	shell_chain_idle();
	if (power_request && !exit_requested && (long)(TickCount() - power_at) >= 0)
		exit_requested = 1;
}

void shell_power_finish(void)
{
	AEAddressDesc finder;
	AppleEvent ev, reply;
	OSType sig = 'MACS';
	OSErr e;

	if (!power_request || !exit_requested) return;

	e = AECreateDesc(typeApplSignature, &sig, sizeof(sig), &finder);
	if (e == noErr)
	{
		e = AECreateAppleEvent(kAEFinderEvents, power_request, &finder,
		                       kAutoGenerateReturnID, kAnyTransactionID, &ev);
		if (e == noErr)
		{
			e = AESend(&ev, &reply, kAENoReply, kAENormalPriority,
			           kAEDefaultTimeout, NULL, NULL);
			AEDisposeDesc(&ev);
		}
		AEDisposeDesc(&finder);
	}

	/* no Finder (or it refused): ask the Shutdown Manager directly */
	if (e != noErr)
	{
		if (power_request == kAERestart) ShutDwnStart();
		else ShutDwnPower();
	}
}

/* ------------------------------------------------------------------ */
/* ext - turn extensions and control panels on or off                 */
/* ------------------------------------------------------------------ */

/* Moves items between the enabled folder and its "(Disabled)" twin, the
   same thing Extensions Manager does. The folders are found with
   FindFolder, so the localized names (Tillägg (Avstängda)) don't matter. */
static const struct { const char* tag; OSType on; OSType off; } ext_kinds[] = {
	{ "ext",  kExtensionFolderType,    kExtensionDisabledFolderType },
	{ "cp",   kControlPanelFolderType, kControlPanelDisabledFolderType },
	{ "strt", kStartupFolderType,      kStartupItemsDisabledFolderType },
	{ "shdn", kShutdownFolderType,     kShutdownItemsDisabledFolderType },
};
#define EXT_NKINDS (sizeof(ext_kinds) / sizeof(ext_kinds[0]))

static OSErr ext_folder(OSType type, Boolean create, short* vref, long* dirid)
{
	return FindFolder(kOnSystemDisk, type, create ? kCreateFolder : kDontCreateFolder, vref, dirid);
}

/* find an item by name (case-insensitive) in a folder; fills its exact name */
static int ext_find(short vref, long dirid, ConstStr255Param want, Str255 found)
{
	CInfoPBRec pb;
	short i;
	for (i = 1; ; i++)
	{
		memset(&pb, 0, sizeof(pb));
		found[0] = 0;
		pb.hFileInfo.ioNamePtr = found;
		pb.hFileInfo.ioVRefNum = vref;
		pb.hFileInfo.ioDirID = dirid;
		pb.hFileInfo.ioFDirIndex = i;
		if (PBGetCatInfoSync(&pb) != noErr) return 0;
		if (EqualString(found, want, false, true)) return 1;
	}
}

static void ext_list_folder(int idx, const char* tag, int enabled, short vref, long dirid)
{
	CInfoPBRec pb;
	Str255 name;
	char line[300];
	short i;
	for (i = 1; ; i++)
	{
		memset(&pb, 0, sizeof(pb));
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = vref;
		pb.hFileInfo.ioDirID = dirid;
		pb.hFileInfo.ioFDirIndex = i;
		if (PBGetCatInfoSync(&pb) != noErr) break;
		if (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) continue;
		name[name[0] + 1] = 0;
		snprintf(line, sizeof(line), "%-3s %-4s %s\r\n", enabled ? "on" : "off", tag, (char*)name + 1);
		vt_write(idx, line);
	}
}

static void cmd_ext(int idx, int argc, char* argv[])
{
	int k, want_on;
	Str255 want, found;
	char buf[320];

	if (argc == 1 || (argc == 2 && strcmp(argv[1], "list") == 0))
	{
		for (k = 0; k < (int)EXT_NKINDS; k++)
		{
			short vref; long dirid;
			if (ext_folder(ext_kinds[k].on, false, &vref, &dirid) == noErr)
				ext_list_folder(idx, ext_kinds[k].tag, 1, vref, dirid);
			if (ext_folder(ext_kinds[k].off, false, &vref, &dirid) == noErr)
				ext_list_folder(idx, ext_kinds[k].tag, 0, vref, dirid);
		}
		return;
	}
	if (argc != 3 || (strcmp(argv[1], "on") != 0 && strcmp(argv[1], "off") != 0))
	{
		vt_write(idx, "usage: ext [list] | ext on|off <name>\r\n");
		return;
	}
	want_on = strcmp(argv[1], "on") == 0;
	{
		int n = strlen(argv[2]);
		if (n > 255) n = 255;
		want[0] = n;
		memcpy(want + 1, argv[2], n);
	}

	for (k = 0; k < (int)EXT_NKINDS; k++)
	{
		short src_vref, dst_vref;
		long src_dir, dst_dir;
		CMovePBRec mpb;
		OSErr e;

		OSType src = want_on ? ext_kinds[k].off : ext_kinds[k].on;
		OSType dst = want_on ? ext_kinds[k].on : ext_kinds[k].off;

		if (ext_folder(src, false, &src_vref, &src_dir) != noErr) continue;
		if (!ext_find(src_vref, src_dir, want, found)) continue;

		e = ext_folder(dst, true, &dst_vref, &dst_dir);
		if (e == noErr && dst_vref != src_vref) e = diffVolErr;
		if (e == noErr)
		{
			memset(&mpb, 0, sizeof(mpb));
			mpb.ioNamePtr = found;
			mpb.ioVRefNum = src_vref;
			mpb.ioDirID = src_dir;
			mpb.ioNewName = NULL;
			mpb.ioNewDirID = dst_dir;
			e = PBCatMoveSync(&mpb);
		}
		found[found[0] + 1] = 0;
		if (e == dupFNErr)
			snprintf(buf, sizeof(buf), "ext: '%s' exists in both folders, nothing moved\r\n", (char*)found + 1);
		else if (e != noErr)
			snprintf(buf, sizeof(buf), "ext: cannot move '%s' (error %d)\r\n", (char*)found + 1, (int)e);
		else
			snprintf(buf, sizeof(buf), "%s %s: %s (takes effect after restart)\r\n",
			         ext_kinds[k].tag, want_on ? "on" : "off", (char*)found + 1);
		vt_write(idx, buf);
		return;
	}

	/* not in the source folders: already in the wanted state? */
	for (k = 0; k < (int)EXT_NKINDS; k++)
	{
		short vref; long dirid;
		if (ext_folder(want_on ? ext_kinds[k].on : ext_kinds[k].off, false, &vref, &dirid) == noErr &&
		    ext_find(vref, dirid, want, found))
		{
			found[found[0] + 1] = 0;
			snprintf(buf, sizeof(buf), "ext: '%s' is already %s\r\n", (char*)found + 1, want_on ? "on" : "off");
			vt_write(idx, buf);
			shell_set_status(idx, 0);   /* already as asked: not an error */
			return;
		}
	}
	snprintf(buf, sizeof(buf), "ext: '%s' not found ('ext list' shows all)\r\n", argv[2]);
	vt_write(idx, buf);
}

/* ------------------------------------------------------------------ */
/* debinhex, and stdin over ssh: rx, unbin -, debinhex -              */
/* ------------------------------------------------------------------ */

/* Writes a BinHex file into a new Mac file. The file is created when the
   header has been checked, in folder (vref, dirid), named after the
   header unless a name was given. */
struct hqx_out
{
	int idx;
	short vref; long dirid;
	char name[32];            /* "" = take the name from the header */
	FSSpec spec;
	short df, rf;
	int created;
	binhex_info info;
};

static int hqx_on_header(void* ctx, const binhex_info* info)
{
	struct hqx_out* o = (struct hqx_out*)ctx;
	Str255 pname;
	OSErr e;
	int i, l;

	o->info = *info;
	if (!o->name[0]) copy_cstr_trunc(o->name, sizeof(o->name), info->name);
	l = strlen(o->name);
	for (i = 0; i < l; i++) if (o->name[i] == ':') o->name[i] = '-';
	pname[0] = (unsigned char)l;
	memcpy(pname + 1, o->name, l);

	e = FSMakeFSSpec(o->vref, o->dirid, pname, &o->spec);
	if (e == noErr) { printf_s(o->idx, "debinhex: '%s' already exists\r\n", o->name); return 1; }
	if (e != fnfErr || l == 0) { vt_write(o->idx, "debinhex: bad target name\r\n"); return 1; }
	if (FSpCreate(&o->spec, info->creator, info->type, smSystemScript) != noErr)
	{
		vt_write(o->idx, "debinhex: cannot create file\r\n");
		return 1;
	}
	o->created = 1;
	if (FSpOpenDF(&o->spec, fsRdWrPerm, &o->df) != noErr) o->df = 0;
	if (o->df && info->rsrc_len > 0 && FSpOpenRF(&o->spec, fsRdWrPerm, &o->rf) != noErr) o->rf = 0;
	if (!o->df || (info->rsrc_len > 0 && !o->rf))
	{
		vt_write(o->idx, "debinhex: cannot open the new file\r\n");
		return 1;   /* hqx_done closes what was opened and deletes the file */
	}
	return 0;
}

static int hqx_on_fork(void* ctx, int fork, const unsigned char* data, unsigned long len)
{
	struct hqx_out* o = (struct hqx_out*)ctx;
	short ref = fork ? o->rf : o->df;
	long n = (long)len;
	if (!ref) return 1;
	return FSWrite(ref, &n, data) != noErr || n != (long)len;
}

/* close the forks; on success set the Finder info, else delete the file */
static void hqx_done(struct hqx_out* o, const binhex_dec* d, int ok)
{
	if (o->df) FSClose(o->df);
	if (o->rf) FSClose(o->rf);
	o->df = o->rf = 0;
	if (ok)
	{
		FInfo fi;
		if (FSpGetFInfo(&o->spec, &fi) == noErr)
		{
			fi.fdType = o->info.type;
			fi.fdCreator = o->info.creator;
			/* as unbin: no kHasBeenInited / kIsOnDesk, Finder places it */
			fi.fdFlags = (unsigned short)(o->info.finder_flags & ~(0x0100 | 0x0001));
			fi.fdLocation.h = fi.fdLocation.v = 0;
			fi.fdFldr = 0;
			FSpSetFInfo(&o->spec, &fi);
		}
		printf_s(o->idx, "%s: data %lu + rsrc %lu bytes, type '%.4s' creator '%.4s'\r\n",
		         o->name, o->info.data_len, o->info.rsrc_len,
		         (char*)&o->info.type, (char*)&o->info.creator);
		return;
	}
	if (o->created) FSpDelete(&o->spec);
	o->created = 0;
	if (d && d->err && strcmp(d->err, "stopped") != 0)
		printf_s(o->idx, "debinhex: %s, nothing created\r\n", d->err);
}

static void hqx_begin(struct hqx_out* o, binhex_dec* d, int idx, short vref, long dirid, const char* name)
{
	binhex_callbacks cb;
	memset(o, 0, sizeof(*o));
	o->idx = idx;
	o->vref = vref;
	o->dirid = dirid;
	if (name) copy_cstr_trunc(o->name, sizeof(o->name), name);
	cb.ctx = o;
	cb.on_header = hqx_on_header;
	cb.on_fork = hqx_on_fork;
	bh_init(d, &cb);
}

/* debinhex <file.hqx> [name]: like unbin, but for BinHex 4.0 */
static void cmd_debinhex_file(int idx, int argc, char* argv[])
{
	FSSpec in_spec;
	short in_ref;
	static unsigned char buf[4096];
	static struct hqx_out o;
	static binhex_dec d;
	int r = 0;

	if (resolve_path(idx, argv[1], &in_spec) != noErr) { vt_write(idx, "debinhex: file not found\r\n"); return; }
	if (FSpOpenDF(&in_spec, fsRdPerm, &in_ref) != noErr) { vt_write(idx, "debinhex: cannot open file\r\n"); return; }

	hqx_begin(&o, &d, idx, in_spec.vRefNum, in_spec.parID, argc > 2 ? argv[2] : NULL);
	while (r == 0)
	{
		long n = sizeof(buf);
		OSErr e = FSRead(in_ref, &n, buf);
		if (n > 0) r = bh_feed(&d, buf, (unsigned long)n);
		if (r == 0 && e == eofErr) { r = bh_finish(&d); break; }
		if (r == 0 && e != noErr) { d.err = "read error"; r = -1; }
	}
	FSClose(in_ref);
	hqx_done(&o, &d, r == 1);
}

/* stdin receiver: a worker thread, because data arrives while sshd runs */
enum { RX_RAW, RX_UNBIN, RX_HQX };
#define RX_TEMP_NAME "SevenTTY stdin.tmp"
static char rx_temp_path[300];  /* RX_UNBIN: the temp file, maybe with a folder path */

static struct
{
	int mode;
	FSSpec spec;              /* RX_RAW / RX_UNBIN: the file being written */
	short ref;
	unsigned long bytes;
	char unbin_name[32];      /* RX_UNBIN: optional name for the result */
	struct hqx_out hqx;       /* RX_HQX */
	binhex_dec dec;
} rxs;                        /* sshd serves one login at a time */

static void* rx_worker_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];
	static unsigned char buf[4096];
	const char* err = NULL;
	int done = 0, hqx_r = 0;

	while (!done)
	{
		int n;
		if (s->thread_command == EXIT || !s->in_use) { err = "cancelled"; break; }
		n = sshd_mac_stdin(idx, buf, sizeof(buf));
		if (n == 0) { YieldToAnyThread(); continue; }
		if (n == -1) break;                                  /* end of input */
		if (n < 0) { err = "connection lost"; break; }

		rxs.bytes += (unsigned long)n;
		if (rxs.mode == RX_HQX)
		{
			hqx_r = bh_feed(&rxs.dec, buf, (unsigned long)n);
			if (hqx_r < 0) done = 1;
			/* on 1 (complete) keep reading: the client waits until we take all of stdin */
		}
		else
		{
			long w = n;
			if (FSWrite(rxs.ref, &w, buf) != noErr || w != n) { err = "write failed (disk full?)"; break; }
		}
	}

	if (rxs.mode == RX_HQX)
	{
		if (!err && hqx_r == 0) hqx_r = bh_finish(&rxs.dec);
		if (err && !rxs.dec.err) rxs.dec.err = err;
		if (s->in_use) hqx_done(&rxs.hqx, &rxs.dec, !err && hqx_r == 1);
		else hqx_done(&rxs.hqx, NULL, 0);
	}
	else
	{
		FSClose(rxs.ref);
		if (err)
		{
			FSpDelete(&rxs.spec);
			if (s->in_use) printf_s(idx, "rx: %s, nothing created\r\n", err);
		}
		else if (rxs.mode == RX_RAW)
		{
			if (s->in_use) printf_s(idx, "%.*s: %lu bytes\r\n", rxs.spec.name[0], (char*)rxs.spec.name + 1, rxs.bytes);
		}
		else
		{
			char* uargv[3];
			uargv[0] = "unbin";
			uargv[1] = rx_temp_path;
			uargv[2] = rxs.unbin_name;
			if (s->in_use) cmd_unbin(idx, rxs.unbin_name[0] ? 3 : 2, uargv);
			FSpDelete(&rxs.spec);
		}
	}

	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;
	if (s->in_use && s->type == SESSION_LOCAL)
		shell_prompt(idx);
	return 0;
}

/* starts the receiver for `idx`; the target file (RX_RAW, RX_UNBIN) or the
   decoder (RX_HQX) must be set up in rxs already. 0 = started. */
static int rx_start(int idx, const char* cmd)
{
	struct session* s = &sessions[idx];
	ThreadID tid = kNoThreadID;
	OSErr e;

	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;
	e = NewThread(kCooperativeThread, rx_worker_thread, (void*)(long)idx,
	              THREAD_STACK_WORKER, kCreateIfNeeded, NULL, &tid);
	if (e != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		printf_s(idx, "%s: failed to create worker thread (err=%d)\r\n", cmd, (int)e);
		return -1;
	}
	s->thread_id = tid;
	s->worker_mode = WORKER_RX;
	return 0;
}

/* checks shared by rx, unbin - and debinhex -; 0 = ok to receive */
static int rx_check(int idx, const char* cmd)
{
	struct session* s = &sessions[idx];
	unsigned char probe;
	int r = sshd_mac_stdin(idx, &probe, 0);
	if (r == -2)
	{
		printf_s(idx, "%s: stdin only works over ssh, e.g.  ssh mac '%s ...' < file\r\n", cmd, cmd);
		return -1;
	}
	if (r == -3) return -1;
	if (s->thread_state == DONE && s->thread_id != kNoThreadID)
	{
		session_reap_thread(idx, 0);
		if (s->thread_id != kNoThreadID) { printf_s(idx, "%s: previous worker thread could not be reclaimed\r\n", cmd); return -1; }
	}
	if (local_shell_worker_active(s)) { printf_s(idx, "%s: another local command is already running\r\n", cmd); return -1; }
	return 0;
}

/* create `path` for writing; refuses to overwrite unless replace is set */
static int rx_create(int idx, const char* cmd, const char* path, OSType type, OSType creator, int replace)
{
	OSErr e = resolve_path(idx, path, &rxs.spec);
	if (e == noErr && !replace) { printf_s(idx, "%s: '%s' already exists\r\n", cmd, path); return -1; }
	if (e == noErr) FSpDelete(&rxs.spec);
	else if (e != fnfErr) { printf_s(idx, "%s: bad path '%s'\r\n", cmd, path); return -1; }
	if (FSpCreate(&rxs.spec, creator, type, smSystemScript) != noErr ||
	    FSpOpenDF(&rxs.spec, fsWrPerm, &rxs.ref) != noErr)
	{
		FSpDelete(&rxs.spec);
		printf_s(idx, "%s: cannot create '%s'\r\n", cmd, path);
		return -1;
	}
	rxs.bytes = 0;
	return 0;
}

static OSType parse_ostype(const char* s)
{
	unsigned char t[4] = { ' ', ' ', ' ', ' ' };
	int i;
	for (i = 0; i < 4 && s[i]; i++) t[i] = (unsigned char)s[i];
	return ((OSType)t[0] << 24) | ((OSType)t[1] << 16) | ((OSType)t[2] << 8) | t[3];
}

/* rx [-t TYPE] [-c CREA] <file>: save stdin as a new file (data fork) */
static void cmd_rx(int idx, int argc, char* argv[])
{
	OSType type = 0, creator = 0;
	int argi = 1;
	while (argi + 1 < argc && argv[argi][0] == '-')
	{
		if (strcmp(argv[argi], "-t") == 0) type = parse_ostype(argv[argi + 1]);
		else if (strcmp(argv[argi], "-c") == 0) creator = parse_ostype(argv[argi + 1]);
		else break;
		argi += 2;
	}
	if (argi + 1 != argc)
	{
		vt_write(idx, "usage: rx [-t TYPE] [-c CREA] <file>   (ssh mac 'rx file' < file)\r\n");
		return;
	}
	if (rx_check(idx, "rx")) return;
	{
		/* missing type/creator: from the extension (as wget), else TEXT/ttxt */
		OSType et = 'TEXT', ec = 'ttxt';
		lookup_ext_type(argv[argi], &et, &ec);
		if (!type) type = et;
		if (!creator) creator = ec;
	}
	if (rx_create(idx, "rx", argv[argi], type, creator, 0)) return;
	rxs.mode = RX_RAW;
	if (rx_start(idx, "rx")) { FSClose(rxs.ref); FSpDelete(&rxs.spec); }
}

/* unbin - [path]: receive MacBinary on stdin, then unpack it. The temp
   file goes in the target folder, because unbin writes next to its input. */

static void cmd_unbin_stdin(int idx, int argc, char* argv[])
{
	const char* leaf = "";
	if (rx_check(idx, "unbin")) return;
	rx_temp_path[0] = 0;
	if (argc > 2)
	{
		const char* a = argv[2];
		const char* sep = NULL;
		const char* p;
		for (p = a; *p; p++) if (*p == '/' || *p == ':') sep = p;
		leaf = sep ? sep + 1 : a;
		if (sep && (size_t)(sep - a + 1) < sizeof(rx_temp_path) - sizeof(RX_TEMP_NAME))
		{
			memcpy(rx_temp_path, a, sep - a + 1);
			rx_temp_path[sep - a + 1] = 0;
		}
		else if (sep) { vt_write(idx, "unbin: path too long\r\n"); return; }
		if (!*leaf) { vt_write(idx, "unbin: give a file name, not a folder\r\n"); return; }
	}
	strcat(rx_temp_path, RX_TEMP_NAME);
	/* a leftover temp file from a crash may be replaced */
	if (rx_create(idx, "unbin", rx_temp_path, 'mBIN', 'SITx', 1)) return;
	rxs.mode = RX_UNBIN;
	copy_cstr_trunc(rxs.unbin_name, sizeof(rxs.unbin_name), leaf);
	if (rx_start(idx, "unbin")) { FSClose(rxs.ref); FSpDelete(&rxs.spec); }
}

static void cmd_debinhex(int idx, int argc, char* argv[])
{
	if (argc < 2 || argc > 3)
	{
		vt_write(idx, "usage: debinhex <file.hqx> [new name]   or   debinhex - [new name] (stdin over ssh)\r\n");
		return;
	}
	if (strcmp(argv[1], "-") != 0) { cmd_debinhex_file(idx, argc, argv); return; }

	if (rx_check(idx, "debinhex")) return;
	if (argc > 2)
	{
		/* a path: its folder and last name */
		FSSpec spec;
		char leaf[32];
		OSErr e = resolve_path(idx, argv[2], &spec);
		if (e == noErr) { printf_s(idx, "debinhex: '%s' already exists\r\n", argv[2]); return; }
		if (e != fnfErr) { printf_s(idx, "debinhex: bad path '%s'\r\n", argv[2]); return; }
		{
			int l = spec.name[0];
			if (l > 31) l = 31;
			memcpy(leaf, spec.name + 1, l);
			leaf[l] = 0;
		}
		hqx_begin(&rxs.hqx, &rxs.dec, idx, spec.vRefNum, spec.parID, leaf);
	}
	else
	{
		/* the header's name, in the current folder */
		struct session* s = &sessions[idx];
		hqx_begin(&rxs.hqx, &rxs.dec, idx, s->shell_vRefNum, s->shell_dirID, NULL);
	}
	rxs.mode = RX_HQX;
	rxs.bytes = 0;
	rx_start(idx, "debinhex");
}

/* ------------------------------------------------------------------ */
/* tx, macbin: a file to stdout over ssh, byte for byte               */
/* ------------------------------------------------------------------ */

/* send one fork (len bytes) and pad it to a multiple of `pad` (0 = none).
   Once bytes have gone out, errors only set the status: printing text
   would corrupt the binary stream. */
static int raw_send_fork(int idx, FSSpec* spec, int rsrc, unsigned long len, int pad)
{
	static unsigned char buf[4096];
	short ref = 0;
	unsigned long sent = 0;
	if (len > 0)
	{
		OSErr e = rsrc ? FSpOpenRF(spec, fsRdPerm, &ref) : FSpOpenDF(spec, fsRdPerm, &ref);
		if (e != noErr) return -1;
		while (sent < len)
		{
			long n = (len - sent) < sizeof(buf) ? (long)(len - sent) : (long)sizeof(buf);
			long want = n;
			if (FSRead(ref, &n, buf) != noErr || n != want) { FSClose(ref); return -1; }
			if (sshd_mac_write_raw(idx, buf, (size_t)n) != 0) { FSClose(ref); return -1; }
			sent += (unsigned long)n;
		}
		FSClose(ref);
	}
	if (pad && (len % pad))
	{
		memset(buf, 0, sizeof(buf));
		if (sshd_mac_write_raw(idx, buf, pad - (len % pad)) != 0) return -1;
	}
	return 0;
}

/* file info for tx/macbin; 0 = ok (error printed otherwise) */
static int raw_file_info(int idx, const char* cmd, const char* path, FSSpec* spec, CInfoPBRec* pb)
{
	unsigned char probe = 0;
	if (sshd_mac_write_raw(idx, &probe, 0) == -2)
	{
		printf_s(idx, "%s: only over ssh, e.g.  ssh mac '%s file' > file\r\n", cmd, cmd);
		return -1;
	}
	if (resolve_path_alias(idx, path, spec) != noErr) { printf_s(idx, "%s: file not found: %s\r\n", cmd, path); return -1; }
	memset(pb, 0, sizeof(*pb));
	pb->hFileInfo.ioNamePtr = spec->name;
	pb->hFileInfo.ioVRefNum = spec->vRefNum;
	pb->hFileInfo.ioDirID = spec->parID;
	if (PBGetCatInfoSync(pb) != noErr) { printf_s(idx, "%s: cannot read file info\r\n", cmd); return -1; }
	if (pb->hFileInfo.ioFlAttrib & ioDirMask) { printf_s(idx, "%s: %s is a folder\r\n", cmd, path); return -1; }
	return 0;
}

/* tx [-r] <file>: the data fork (or with -r the resource fork) to stdout */
static void cmd_tx(int idx, int argc, char* argv[])
{
	FSSpec spec;
	CInfoPBRec pb;
	int rsrc = argc == 3 && strcmp(argv[1], "-r") == 0;
	if (argc != 2 + rsrc) { vt_write(idx, "usage: tx [-r] <file>   (ssh mac 'tx file' > file)\r\n"); return; }
	if (raw_file_info(idx, "tx", argv[1 + rsrc], &spec, &pb)) return;
	if (raw_send_fork(idx, &spec, rsrc, rsrc ? pb.hFileInfo.ioFlRLgLen : pb.hFileInfo.ioFlLgLen, 0))
		shell_set_status(idx, 1);
}

/* macbin <file>: MacBinary II to stdout, with type, creator, dates and
   resource fork (unpack on macOS with: macbinary decode file.bin) */
static void cmd_macbin(int idx, int argc, char* argv[])
{
	FSSpec spec;
	CInfoPBRec pb;
	macbin_info mi;
	unsigned char hdr[128];
	int n;
	if (argc != 2) { vt_write(idx, "usage: macbin <file>   (ssh mac 'macbin file' > file.bin)\r\n"); return; }
	if (raw_file_info(idx, "macbin", argv[1], &spec, &pb)) return;

	memset(&mi, 0, sizeof(mi));
	n = spec.name[0];
	if (n > 63) n = 63;
	memcpy(mi.name, spec.name + 1, n);
	mi.name[n] = 0;
	mi.type = pb.hFileInfo.ioFlFndrInfo.fdType;
	mi.creator = pb.hFileInfo.ioFlFndrInfo.fdCreator;
	/* not "on desk", not "inited": the receiver's Finder places it anew */
	mi.finder_flags = pb.hFileInfo.ioFlFndrInfo.fdFlags & ~(0x0001 | 0x0100);
	mi.data_len = (unsigned long)pb.hFileInfo.ioFlLgLen;
	mi.rsrc_len = (unsigned long)pb.hFileInfo.ioFlRLgLen;
	mi.created = pb.hFileInfo.ioFlCrDat;
	mi.modified = pb.hFileInfo.ioFlMdDat;
	macbin_make_header(&mi, hdr);

	if (sshd_mac_write_raw(idx, hdr, 128) != 0 ||
	    raw_send_fork(idx, &spec, 0, mi.data_len, 128) ||
	    raw_send_fork(idx, &spec, 1, mi.rsrc_len, 128))
		shell_set_status(idx, 1);
}

/* ------------------------------------------------------------------ */
/* optional system libraries, looked up at run time                   */
/* ------------------------------------------------------------------ */

/* Linking AppleScriptLib, PCILib or NameRegistryLib directly would stop
   SevenTTY from launching on a Mac without them (the 8200 has no PCI).
   NULL = not available. */
static void* lib_symbol(const char* lib, const char* sym)
{
	CFragConnectionID conn;
	Ptr main_addr, addr;
	CFragSymbolClass cls;
	Str255 err, plib, psym;
	int n;
	n = strlen(lib); plib[0] = (unsigned char)n; memcpy(plib + 1, lib, n);
	n = strlen(sym); psym[0] = (unsigned char)n; memcpy(psym + 1, sym, n);
	if (GetSharedLibrary(plib, kPowerPCCFragArch, kReferenceCFrag, &conn, &main_addr, err) != noErr)
		return NULL;
	if (FindSymbol(conn, psym, &addr, &cls) != noErr) return NULL;
	return addr;
}

/* text with CR, LF or CRLF line ends, written with CRLF */
static void write_text_lines(int idx, const char* p, long len)
{
	long i, start = 0;
	for (i = 0; i < len; i++)
	{
		if (p[i] == '\r' || p[i] == '\n')
		{
			if (i > start) vt_write_n(idx, p + start, (size_t)(i - start));
			vt_write(idx, "\r\n");
			if (p[i] == '\r' && i + 1 < len && p[i + 1] == '\n') i++;
			start = i + 1;
		}
	}
	if (len > start) { vt_write_n(idx, p + start, (size_t)(len - start)); vt_write(idx, "\r\n"); }
}

/* ------------------------------------------------------------------ */
/* osa - run AppleScript                                              */
/* ------------------------------------------------------------------ */

typedef OSAError (*osa_compile_execute_fn)(ComponentInstance, const AEDesc*, OSAID, long, OSAID*);
typedef OSAError (*osa_display_fn)(ComponentInstance, OSAID, DescType, long, AEDesc*);
typedef OSAError (*osa_script_error_fn)(ComponentInstance, OSType, DescType, AEDesc*);
typedef OSAError (*osa_dispose_fn)(ComponentInstance, OSAID);

/* stdin of an ssh exec, up to max bytes, read here in the main thread:
   the server thread keeps receiving while we yield. -1 = error */
static long read_stdin_all(int idx, char* buf, long max)
{
	long got = 0;
	unsigned long idle_since = TickCount();
	for (;;)
	{
		int n = sshd_mac_stdin(idx, (unsigned char*)buf + got, (size_t)(max - got));
		if (n > 0) { got += n; idle_since = TickCount(); if (got == max) return got; continue; }
		if (n == -1) return got;
		if (n < -1) return -1;
		if (TickCount() - idle_since > 60 * 60) return -1;   /* nothing for a minute */
		YieldToAnyThread();
	}
}

/* osa <script words ...> | osa -f <file> | osa - (script on stdin over ssh) */
static void cmd_osa(int idx, int argc, char* argv[])
{
	static osa_compile_execute_fn compile_execute;
	static osa_display_fn display;
	static osa_script_error_fn script_error;
	static osa_dispose_fn dispose;
	enum { MAX_SCRIPT = 32768 };
	char* src;
	long len = 0, i;
	ComponentInstance as;
	AEDesc source, text;
	OSAID result = kOSANullScript;
	OSAError err;

	if (argc < 2)
	{
		vt_write(idx, "usage: osa <AppleScript ...> | osa -f <file> | osa -   (script on stdin over ssh)\r\n");
		return;
	}
	if (!compile_execute)
	{
		compile_execute = (osa_compile_execute_fn)lib_symbol("AppleScriptLib", "OSACompileExecute");
		display = (osa_display_fn)lib_symbol("AppleScriptLib", "OSADisplay");
		script_error = (osa_script_error_fn)lib_symbol("AppleScriptLib", "OSAScriptError");
		dispose = (osa_dispose_fn)lib_symbol("AppleScriptLib", "OSADispose");
	}
	if (!compile_execute || !display || !script_error || !dispose)
	{
		vt_write(idx, "osa: AppleScriptLib not found (is AppleScript installed?)\r\n");
		compile_execute = NULL;
		return;
	}

	src = NewPtr(MAX_SCRIPT);
	if (!src) { vt_write(idx, "osa: out of memory\r\n"); return; }

	if (strcmp(argv[1], "-") == 0)
	{
		if (sshd_mac_stdin(idx, (unsigned char*)src, 0) == -2)
		{
			vt_write(idx, "osa: '-' reads the script from stdin, only over ssh\r\n");
			DisposePtr(src);
			return;
		}
		len = read_stdin_all(idx, src, MAX_SCRIPT);
		if (len < 0) { vt_write(idx, "osa: could not read the script from stdin\r\n"); DisposePtr(src); return; }
	}
	else if (strcmp(argv[1], "-f") == 0 && argc == 3)
	{
		FSSpec spec;
		short ref;
		if (resolve_path_alias(idx, argv[2], &spec) != noErr || FSpOpenDF(&spec, fsRdPerm, &ref) != noErr)
		{
			printf_s(idx, "osa: cannot open %s\r\n", argv[2]);
			DisposePtr(src);
			return;
		}
		len = MAX_SCRIPT;
		FSRead(ref, &len, src);
		FSClose(ref);
	}
	else
	{
		for (i = 1; i < argc; i++)
		{
			long l = strlen(argv[i]);
			if (len + l + 1 >= MAX_SCRIPT) break;
			if (i > 1) src[len++] = ' ';
			memcpy(src + len, argv[i], l);
			len += l;
		}
	}
	/* classic AppleScript wants CR line ends */
	{
		long o = 0;
		for (i = 0; i < len; i++)
		{
			if (src[i] == '\r' && i + 1 < len && src[i + 1] == '\n') continue;
			src[o++] = src[i] == '\n' ? '\r' : src[i];
		}
		len = o;
	}

	as = OpenDefaultComponent(kOSAComponentType, kAppleScriptSubtype);
	if (!as) { vt_write(idx, "osa: AppleScript is not available\r\n"); DisposePtr(src); return; }

	err = AECreateDesc(typeChar, src, len, &source);
	DisposePtr(src);
	if (err == noErr)
	{
		err = compile_execute(as, &source, kOSANullScript, kOSAModeNull, &result);
		AEDisposeDesc(&source);
	}

	if (err == noErr)
	{
		if (result != kOSANullScript && display(as, result, typeChar, kOSAModeNull, &text) == noErr)
		{
			HLock(text.dataHandle);
			write_text_lines(idx, *text.dataHandle, GetHandleSize(text.dataHandle));
			AEDisposeDesc(&text);
		}
	}
	else
	{
		long num = err;
		if (script_error(as, kOSAErrorMessage, typeChar, &text) == noErr)
		{
			Size n = GetHandleSize(text.dataHandle);
			HLock(text.dataHandle);
			vt_write(idx, "osa: ");
			vt_write_n(idx, *text.dataHandle, (size_t)n);
			AEDisposeDesc(&text);
		}
		else vt_write(idx, "osa: script failed");
		if (script_error(as, kOSAErrorNumber, typeLongInteger, &text) == noErr)
		{
			HLock(text.dataHandle);
			memcpy(&num, *text.dataHandle, sizeof(num));
			AEDisposeDesc(&text);
		}
		printf_s(idx, " (%ld)\r\n", num);
	}
	if (result != kOSANullScript) dispose(as, result);
	CloseComponent(as);
}

/* ------------------------------------------------------------------ */
/* screenshot - the main screen as a 24-bit BMP                       */
/* ------------------------------------------------------------------ */

/* BMP rather than PICT: opens on any Mac, old or new, and is written a
   row at a time straight from screen memory, with no large buffer. */
static void put_le32(unsigned char* p, unsigned long v)
{
	p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

static void cmd_screenshot_raw(int idx, int argc, char* argv[]);

static void cmd_screenshot(int idx, int argc, char* argv[])
{
	static unsigned char row[3 * 2048 + 4];
	unsigned char hdr[54];
	GDHandle gd = GetMainDevice();
	PixMapHandle pm;
	CTabHandle ct;
	int w, h, depth, y, x, to_stdout;
	long rowbytes, out_row;
	Ptr base;
	short ref = 0;
	FSSpec spec;
	OSErr e;

	if (argc >= 2 && strcmp(argv[1], "-raw") == 0) { cmd_screenshot_raw(idx, argc, argv); return; }
	if (argc != 2) { vt_write(idx, "usage: screenshot <file.bmp> | screenshot -   (BMP to stdout over ssh) | screenshot -raw [-n N] -\r\n"); return; }
	to_stdout = strcmp(argv[1], "-") == 0;

	pm = (**gd).gdPMap;
	HLock((Handle)pm);
	w = (**pm).bounds.right - (**pm).bounds.left;
	h = (**pm).bounds.bottom - (**pm).bounds.top;
	depth = (**pm).pixelSize;
	rowbytes = (**pm).rowBytes & 0x3FFF;
	base = (**pm).baseAddr;
	ct = (**pm).pmTable;
	if (w <= 0 || h <= 0 || w > 2048 || (depth != 1 && depth != 2 && depth != 4 && depth != 8 && depth != 16 && depth != 32))
	{
		HUnlock((Handle)pm);
		printf_s(idx, "screenshot: unsupported screen (%dx%d, %d bits)\r\n", w, h, depth);
		return;
	}
	out_row = (3L * w + 3) & ~3L;

	memset(hdr, 0, sizeof(hdr));
	hdr[0] = 'B'; hdr[1] = 'M';
	put_le32(hdr + 2, 54 + out_row * h);
	put_le32(hdr + 10, 54);
	put_le32(hdr + 14, 40);
	put_le32(hdr + 18, (unsigned long)w);
	put_le32(hdr + 22, (unsigned long)h);
	hdr[26] = 1; hdr[28] = 24;
	put_le32(hdr + 34, out_row * h);
	put_le32(hdr + 38, 2835); put_le32(hdr + 42, 2835);   /* 72 dpi */

	if (to_stdout)
	{
		if (sshd_mac_write_raw(idx, hdr, 0) == -2)
		{
			HUnlock((Handle)pm);
			vt_write(idx, "screenshot: '-' writes to stdout, only over ssh\r\n");
			return;
		}
	}
	else
	{
		e = resolve_path(idx, argv[1], &spec);
		if (e == noErr) { HUnlock((Handle)pm); printf_s(idx, "screenshot: '%s' already exists\r\n", argv[1]); return; }
		if (e != fnfErr || FSpCreate(&spec, 'ogle', 'BMPf', smSystemScript) != noErr ||
		    FSpOpenDF(&spec, fsWrPerm, &ref) != noErr)
		{
			HUnlock((Handle)pm);
			printf_s(idx, "screenshot: cannot create '%s'\r\n", argv[1]);
			return;
		}
	}

	e = noErr;
	{
		long n = 54;
		if (to_stdout) e = sshd_mac_write_raw(idx, hdr, 54) ? ioErr : noErr;
		else e = FSWrite(ref, &n, hdr);
	}
	/* BMP rows go bottom-up */
	for (y = h - 1; y >= 0 && e == noErr; y--)
	{
		const unsigned char* src = (const unsigned char*)base + (long)y * rowbytes;
		unsigned char* d = row;
		for (x = 0; x < w; x++)
		{
			unsigned int r, g, b;
			if (depth == 32)
			{
				const unsigned char* p = src + 4L * x;   /* xRGB */
				r = p[1]; g = p[2]; b = p[3];
			}
			else if (depth == 16)
			{
				unsigned int v = ((unsigned int)src[2 * x] << 8) | src[2 * x + 1];   /* x RRRRR GGGGG BBBBB */
				r = (v >> 10) & 31; g = (v >> 5) & 31; b = v & 31;
				r = (r << 3) | (r >> 2); g = (g << 3) | (g >> 2); b = (b << 3) | (b >> 2);
			}
			else
			{
				long bit = (long)x * depth;
				unsigned int v = (src[bit >> 3] >> (8 - depth - (bit & 7))) & ((1 << depth) - 1);
				if (ct && v <= (unsigned int)(**ct).ctSize)
				{
					RGBColor c = (**ct).ctTable[v].rgb;
					r = c.red >> 8; g = c.green >> 8; b = c.blue >> 8;
				}
				else r = g = b = v ? 0 : 255;
			}
			*d++ = (unsigned char)b; *d++ = (unsigned char)g; *d++ = (unsigned char)r;
		}
		while ((d - row) < out_row) *d++ = 0;
		if (to_stdout) e = sshd_mac_write_raw(idx, row, (size_t)out_row) ? ioErr : noErr;
		else { long n = out_row; e = FSWrite(ref, &n, row); }
	}
	HUnlock((Handle)pm);

	if (!to_stdout)
	{
		FSClose(ref);
		if (e != noErr) { FSpDelete(&spec); vt_write(idx, "screenshot: write failed (disk full?)\r\n"); return; }
		printf_s(idx, "%s: %dx%d, %d-bit screen\r\n", argv[1], w, h, depth);
	}
	else if (e != noErr) shell_set_status(idx, 1);
}

/* the n-th screen device (0 = first in the device list), NULL if none */
static GDHandle screen_device(int n)
{
	GDHandle gd = GetDeviceList();
	while (gd && n-- > 0) gd = GetNextDevice(gd);
	return gd;
}

/* screeninfo [-d]: every screen device as QuickDraw sees it (read only).
   -d also asks each video driver for its current mode (cscGetCurMode),
   the same status call the Monitors control panel makes. */
static void cmd_screeninfo(int idx, int argc, char* argv[])
{
	int drv = argc == 2 && strcmp(argv[1], "-d") == 0;
	GDHandle gd, main_gd = GetMainDevice();
	int n = 0;
	if (argc > 2 || (argc == 2 && !drv)) { vt_write(idx, "usage: screeninfo [-d]\r\n"); return; }
	for (gd = GetDeviceList(); gd; gd = GetNextDevice(gd), n++)
	{
		PixMapHandle pm = (**gd).gdPMap;
		CTabHandle ct;
		Rect r = (**gd).gdRect;
		const char* type = (**gd).gdType == 0 ? "clut" : (**gd).gdType == 1 ? "fixed" : (**gd).gdType == 2 ? "direct" : "?";
		printf_s(idx, "%d%s rect %d,%d,%d,%d  ref %d  mode 0x%lX  type %s  flags 0x%04X\r\n",
		         n, gd == main_gd ? " main" : "", r.left, r.top, r.right, r.bottom,
		         (**gd).gdRefNum, (unsigned long)(**gd).gdMode, type, (unsigned short)(**gd).gdFlags);
		if (!pm) continue;
		ct = (**pm).pmTable;
		printf_s(idx, "  base 0x%08lX  rowBytes %u  depth %d  cmp %dx%d  pixelType %d  bounds %d,%d,%d,%d  ctab %d entries seed %ld\r\n",
		         (unsigned long)(**pm).baseAddr, (unsigned)((**pm).rowBytes & 0x3FFF), (**pm).pixelSize,
		         (**pm).cmpCount, (**pm).cmpSize, (**pm).pixelType,
		         (**pm).bounds.left, (**pm).bounds.top, (**pm).bounds.right, (**pm).bounds.bottom,
		         ct ? (**ct).ctSize + 1 : 0, ct ? (long)(**ct).ctSeed : 0L);
		if (drv && (**gd).gdRefNum != 0)
		{
			CntrlParam pb;
			VDSwitchInfoRec sw;
			OSErr e;
			memset(&pb, 0, sizeof(pb));
			memset(&sw, 0, sizeof(sw));
			pb.ioCRefNum = (**gd).gdRefNum;
			pb.csCode = cscGetCurMode;
			*(Ptr*)&pb.csParam[0] = (Ptr)&sw;
			e = PBStatusSync((ParmBlkPtr)&pb);
			if (e == noErr)
				printf_s(idx, "  driver: mode 0x%X  displayMode %lu  page %ld  base 0x%08lX\r\n",
				         (unsigned)sw.csMode, (unsigned long)sw.csData, (long)sw.csPage, (unsigned long)sw.csBaseAddr);
			else
				printf_s(idx, "  driver: cscGetCurMode error %d\r\n", e);
		}
	}
}

/* screenshot -raw [-n N] -: the screen device's pixel memory byte for byte
   (rowBytes x height, as QuickDraw describes it) to stdout over ssh */
static void cmd_screenshot_raw(int idx, int argc, char* argv[])
{
	int devn = -1, y, h;
	GDHandle gd;
	PixMapHandle pm;
	long rowbytes;
	Ptr base;
	if (argc == 3 && strcmp(argv[2], "-") == 0) ;
	else if (argc == 5 && strcmp(argv[2], "-n") == 0 && strcmp(argv[4], "-") == 0) devn = atoi(argv[3]);
	else { vt_write(idx, "usage: screenshot -raw [-n device] -   (see screeninfo)\r\n"); return; }
	gd = devn < 0 ? GetMainDevice() : screen_device(devn);
	if (!gd || !(**gd).gdPMap) { vt_write(idx, "screenshot: no such screen device\r\n"); shell_set_status(idx, 1); return; }
	pm = (**gd).gdPMap;
	rowbytes = (**pm).rowBytes & 0x3FFF;
	h = (**pm).bounds.bottom - (**pm).bounds.top;
	base = (**pm).baseAddr;
	if (sshd_mac_write_raw(idx, base, 0) == -2) { vt_write(idx, "screenshot: -raw writes to stdout, only over ssh\r\n"); return; }
	for (y = 0; y < h; y++)
		if (sshd_mac_write_raw(idx, base + (long)y * rowbytes, (size_t)rowbytes) != 0) { shell_set_status(idx, 1); return; }
}

/* ------------------------------------------------------------------ */
/* tail -f                                                            */
/* ------------------------------------------------------------------ */

static FSSpec follow_spec[MAX_SESSIONS];
static long follow_pos[MAX_SESSIONS];

static void* follow_worker_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];
	static char buf[1024];
	unsigned long last = 0;
	short ref = 0;

	if (FSpOpenDF(&follow_spec[idx], fsRdPerm, &ref) != noErr) ref = 0;
	while (ref && s->in_use && s->thread_command != EXIT)
	{
		long eof = 0;
		if (TickCount() - last < 30) { YieldToAnyThread(); continue; }
		last = TickCount();
		if (GetEOF(ref, &eof) != noErr) break;
		if (eof < follow_pos[idx]) follow_pos[idx] = 0;      /* the file was emptied */
		while (follow_pos[idx] < eof && s->in_use && s->thread_command != EXIT)
		{
			long n = eof - follow_pos[idx], i, start = 0;
			if (n > (long)sizeof(buf)) n = sizeof(buf);
			if (SetFPos(ref, fsFromStart, follow_pos[idx]) != noErr || FSRead(ref, &n, buf) != noErr || n <= 0) break;
			follow_pos[idx] += n;
			for (i = 0; i < n; i++)
				if (buf[i] == '\r' || buf[i] == '\n')
				{
					if (i > start) vt_write_n(idx, buf + start, (size_t)(i - start));
					if (buf[i] == '\r' || i == 0 || buf[i - 1] != '\r') vt_write(idx, "\r\n");
					start = i + 1;
				}
			if (n > start) vt_write_n(idx, buf + start, (size_t)(n - start));
		}
	}
	if (ref) FSClose(ref);
	else if (s->in_use) vt_write(idx, "tail: cannot open the file to follow\r\n");

	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;
	if (s->in_use && s->type == SESSION_LOCAL) shell_prompt(idx);
	return 0;
}

/* tail ... -f <file>: the usual tail, then follow the file (Ctrl-C stops) */
static void cmd_tail(int idx, int argc, char** argv);
static void cmd_tail_maybe_follow(int idx, int argc, char** argv)
{
	struct session* s = &sessions[idx];
	char* args[MAX_ARGS];
	int i, n = 0, follow = 0;
	const char* file = NULL;
	ThreadID tid = kNoThreadID;
	for (i = 0; i < argc && n < MAX_ARGS; i++)
	{
		if (i > 0 && strcmp(argv[i], "-f") == 0) { follow = 1; continue; }
		args[n++] = argv[i];
		if (i > 0 && argv[i][0] != '-' && !(i > 1 && strcmp(argv[i - 1], "-n") == 0)) file = argv[i];
	}
	if (!follow) { cmd_tail(idx, argc, argv); return; }
	if (!file) { vt_write(idx, "usage: tail [-n N] -f <file>\r\n"); return; }
	if (worker_free(idx, "tail")) return;
	if (resolve_path_alias(idx, file, &follow_spec[idx]) != noErr) { printf_s(idx, "tail: file not found: %s\r\n", file); return; }

	cmd_tail(idx, n, args);
	{
		short ref;
		long eof = 0;
		if (FSpOpenDF(&follow_spec[idx], fsRdPerm, &ref) == noErr) { GetEOF(ref, &eof); FSClose(ref); }
		follow_pos[idx] = eof;
	}
	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;
	if (NewThread(kCooperativeThread, follow_worker_thread, (void*)(long)idx, THREAD_STACK_WORKER,
	              kCreateIfNeeded, NULL, &tid) != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		vt_write(idx, "tail: cannot follow (no thread)\r\n");
		return;
	}
	s->thread_id = tid;
	s->worker_mode = WORKER_RUN;   /* slow polling, like run */
}

/* ------------------------------------------------------------------ */
/* date -s                                                            */
/* ------------------------------------------------------------------ */

/* date -s "YYYY-MM-DD HH:MM[:SS]" (local time) | date -s @<unix seconds> */
static void cmd_date(int idx, int argc, char* argv[]);
static void cmd_date_maybe_set(int idx, int argc, char* argv[])
{
	unsigned long secs;
	char when[64];
	int i;
	if (argc < 2 || strcmp(argv[1], "-s") != 0) { cmd_date(idx, argc, argv); return; }
	if (argc < 3) { vt_write(idx, "usage: date -s \"YYYY-MM-DD HH:MM[:SS]\" | date -s @<unix seconds>\r\n"); return; }
	/* "date -s 2026-11-29 16:40" arrives as two words */
	when[0] = 0;
	for (i = 2; i < argc; i++)
	{
		if (i > 2) strncat(when, " ", sizeof(when) - strlen(when) - 1);
		strncat(when, argv[i], sizeof(when) - strlen(when) - 1);
	}
	if (when[0] == '@')
	{
		/* Unix time is UTC; the Mac clock runs on local time */
		MachineLocation loc;
		long delta;
		ReadLocation(&loc);
		delta = loc.u.gmtDelta & 0x00FFFFFF;
		if (delta & 0x00800000) delta |= 0xFF000000;   /* sign-extend 24 bits */
		secs = strtoul(when + 1, NULL, 10) + 2082844800UL + (unsigned long)delta;
	}
	else
	{
		DateTimeRec dt;
		int Y, M, D, hh, mm, ss = 0;
		if (sscanf(when, "%d-%d-%d %d:%d:%d", &Y, &M, &D, &hh, &mm, &ss) < 5 ||
		    Y < 1904 || Y > 2039 || M < 1 || M > 12 || D < 1 || D > 31 || hh > 23 || mm > 59 || ss > 59)
		{
			vt_write(idx, "date: use \"YYYY-MM-DD HH:MM[:SS]\" or @<unix seconds>\r\n");
			return;
		}
		memset(&dt, 0, sizeof(dt));
		dt.year = Y; dt.month = M; dt.day = D; dt.hour = hh; dt.minute = mm; dt.second = ss;
		DateToSeconds(&dt, &secs);
	}
	if (SetDateTime(secs) != noErr) { vt_write(idx, "date: cannot set the clock\r\n"); return; }
	cmd_date(idx, 1, argv);
}

/* ------------------------------------------------------------------ */
/* gestalt                                                            */
/* ------------------------------------------------------------------ */

static void cmd_gestalt(int idx, int argc, char* argv[])
{
	static const struct { const char* sel; const char* what; } common[] = {
		{ "sysv", "system version (BCD)" }, { "mach", "machine type" },
		{ "cput", "CPU type" },             { "ram ", "physical RAM" },
		{ "lram", "logical RAM" },          { "vm  ", "virtual memory" },
		{ "rom ", "ROM size" },             { "romv", "ROM version" },
		{ "qd  ", "QuickDraw version" },    { "otvr", "Open Transport version" },
		{ "ascv", "AppleScript version" },  { "thds", "Thread Manager" },
		{ "fpu ", "FPU" },                  { "pclb", "PCI support" },
		{ "bclk", "bus clock (Hz)" },       { "pclk", "CPU clock (Hz)" },
	};
	char line[96];
	long v;
	int i;
	if (argc == 1)
	{
		for (i = 0; i < (int)(sizeof(common) / sizeof(common[0])); i++)
		{
			if (Gestalt(parse_ostype(common[i].sel), &v) == noErr)
				snprintf(line, sizeof(line), "'%s'  0x%08lX  %11ld  %s\r\n", common[i].sel, (unsigned long)v, v, common[i].what);
			else
				snprintf(line, sizeof(line), "'%s'  (not defined)            %s\r\n", common[i].sel, common[i].what);
			vt_write(idx, line);
		}
		return;
	}
	for (i = 1; i < argc; i++)
	{
		OSErr e;
		if (strlen(argv[i]) > 4) { printf_s(idx, "gestalt: selector is 4 characters: '%s'\r\n", argv[i]); continue; }
		e = Gestalt(parse_ostype(argv[i]), &v);
		if (e != noErr) { printf_s(idx, "gestalt: '%s' not defined (%d)\r\n", argv[i], (int)e); continue; }
		snprintf(line, sizeof(line), "'%-4s'  0x%08lX  %ld\r\n", argv[i], (unsigned long)v, v);
		vt_write(idx, line);
	}
}

/* ------------------------------------------------------------------ */
/* rlist, rget - read a resource fork without the Resource Manager    */
/* ------------------------------------------------------------------ */

/* opens the fork and reads the header and the map; 0 = ok (error printed) */
static int rsrc_load(int idx, const char* cmd, const char* path, short* ref, rsrc_header* h, Ptr* map)
{
	FSSpec spec;
	unsigned char hdr[16];
	long eof = 0, n = 16;
	const char* err;

	*map = NULL;
	if (resolve_path_alias(idx, path, &spec) != noErr) { printf_s(idx, "%s: file not found: %s\r\n", cmd, path); return -1; }
	if (FSpOpenRF(&spec, fsRdPerm, ref) != noErr) { printf_s(idx, "%s: cannot open the resource fork\r\n", cmd); return -1; }
	GetEOF(*ref, &eof);
	if (eof >= 16 && FSRead(*ref, &n, hdr) != noErr) eof = 0;
	err = rsrc_parse_header(hdr, (unsigned long)eof, h);
	if (err) { FSClose(*ref); printf_s(idx, "%s: %s\r\n", cmd, err); return -1; }
	*map = NewPtr((Size)h->map_len);
	if (!*map) { FSClose(*ref); printf_s(idx, "%s: resource map too large for memory\r\n", cmd); return -1; }
	n = (long)h->map_len;
	if (SetFPos(*ref, fsFromStart, (long)h->map_off) != noErr || FSRead(*ref, &n, *map) != noErr || n != (long)h->map_len)
	{
		DisposePtr(*map); *map = NULL; FSClose(*ref);
		printf_s(idx, "%s: cannot read the resource map\r\n", cmd);
		return -1;
	}
	return 0;
}

static unsigned long rsrc_size(short ref, unsigned long off)
{
	unsigned char b[4];
	long n = 4;
	if (SetFPos(ref, fsFromStart, (long)off) != noErr || FSRead(ref, &n, b) != noErr || n != 4) return 0;
	return ((unsigned long)b[0] << 24) | ((unsigned long)b[1] << 16) | ((unsigned long)b[2] << 8) | b[3];
}

/* rlist <file> [TYPE]: type, id, size, attributes, name */
static void cmd_rlist(int idx, int argc, char* argv[])
{
	short ref;
	rsrc_header h;
	Ptr map;
	int t, i, nt;
	char line[320];
	if (argc < 2 || argc > 3) { vt_write(idx, "usage: rlist <file> [TYPE]\r\n"); return; }
	if (rsrc_load(idx, "rlist", argv[1], &ref, &h, &map)) return;
	nt = rsrc_type_count((unsigned char*)map, h.map_len);
	if (nt < 0) vt_write(idx, "rlist: broken resource map\r\n");
	for (t = 0; t < nt; t++)
	{
		unsigned long type; int count;
		if (rsrc_type_at((unsigned char*)map, h.map_len, t, &type, &count)) break;
		if (argc == 3 && type != parse_ostype(argv[2])) continue;
		for (i = 0; i < count; i++)
		{
			rsrc_entry r;
			char ty[5];
			if (rsrc_entry_at((unsigned char*)map, h.map_len, &h, t, i, &r)) { vt_write(idx, "rlist: broken resource entry\r\n"); break; }
			ty[0] = (char)(type >> 24); ty[1] = (char)(type >> 16); ty[2] = (char)(type >> 8); ty[3] = (char)type; ty[4] = 0;
			snprintf(line, sizeof(line), "'%s' %6d %8lu  %c%c%c%c  %s\r\n", ty, r.id, rsrc_size(ref, r.data_off),
			         (r.attrs & 0x40) ? 's' : '-', (r.attrs & 0x20) ? 'u' : '-',   /* sys heap, purgeable */
			         (r.attrs & 0x10) ? 'l' : '-', (r.attrs & 0x08) ? 'p' : '-',   /* locked, protected */
			         r.name);
			vt_write(idx, line);
		}
	}
	DisposePtr(map);
	FSClose(ref);
}

/* rget <file> TYPE id [-o out]: one resource's bytes to stdout over ssh, or to a file */
static void cmd_rget(int idx, int argc, char* argv[])
{
	short ref, out = 0;
	rsrc_header h;
	Ptr map;
	int t, i, nt, want_id, found = 0;
	unsigned long want_type;
	FSSpec ospec;
	static unsigned char buf[4096];

	if (!(argc == 4 || (argc == 6 && strcmp(argv[4], "-o") == 0)))
	{
		vt_write(idx, "usage: rget <file> TYPE id [-o out]   (without -o: to stdout over ssh)\r\n");
		return;
	}
	if (argc == 4 && sshd_mac_write_raw(idx, buf, 0) == -2) { vt_write(idx, "rget: without -o only over ssh\r\n"); return; }
	if (argc == 6)
	{
		OSErr e = resolve_path(idx, argv[5], &ospec);
		if (e == noErr) { printf_s(idx, "rget: '%s' already exists\r\n", argv[5]); return; }
		if (e != fnfErr) { printf_s(idx, "rget: bad path '%s'\r\n", argv[5]); return; }
	}
	want_type = parse_ostype(argv[2]);
	want_id = atoi(argv[3]);
	if (rsrc_load(idx, "rget", argv[1], &ref, &h, &map)) return;

	nt = rsrc_type_count((unsigned char*)map, h.map_len);
	for (t = 0; t < nt && !found; t++)
	{
		unsigned long type; int count;
		if (rsrc_type_at((unsigned char*)map, h.map_len, t, &type, &count) || type != want_type) continue;
		for (i = 0; i < count && !found; i++)
		{
			rsrc_entry r;
			unsigned long len, done = 0;
			if (rsrc_entry_at((unsigned char*)map, h.map_len, &h, t, i, &r) || r.id != want_id) continue;
			found = 1;
			len = rsrc_size(ref, r.data_off);
			if (r.data_off + 4 + len > h.data_off + h.data_len) { vt_write(idx, "rget: broken resource length\r\n"); break; }
			if (argc == 6)
			{
				if (FSpCreate(&ospec, '????', '????', smSystemScript) != noErr || FSpOpenDF(&ospec, fsWrPerm, &out) != noErr)
				{
					printf_s(idx, "rget: cannot create '%s'\r\n", argv[5]);
					break;
				}
			}
			SetFPos(ref, fsFromStart, (long)(r.data_off + 4));
			while (done < len)
			{
				long n = (len - done) < sizeof(buf) ? (long)(len - done) : (long)sizeof(buf);
				long want = n;
				if (FSRead(ref, &n, buf) != noErr || n != want) { found = -1; break; }
				if (out) { if (FSWrite(out, &n, buf) != noErr) { found = -1; break; } }
				else if (sshd_mac_write_raw(idx, buf, (size_t)n) != 0) { found = -1; break; }
				done += (unsigned long)n;
			}
			if (out)
			{
				FSClose(out);
				if (found < 0) { FSpDelete(&ospec); vt_write(idx, "rget: write failed\r\n"); }
				else printf_s(idx, "%s: %lu bytes\r\n", argv[5], len);
			}
			else if (found < 0) shell_set_status(idx, 1);
		}
	}
	if (!found) printf_s(idx, "rget: no resource '%.4s' %d\r\n", argv[2], want_id);
	DisposePtr(map);
	FSClose(ref);
}

/* ------------------------------------------------------------------ */
/* test bench: peek, poke, poll, sleep, ticks, regs, membuf, pcicfg   */
/* ------------------------------------------------------------------ */

/* Dangerous by nature. Reads are allowed everywhere, also over ssh and
   through the relay; writes over ssh only after "sshd hw on" at the Mac
   and from a private address, never through the relay (sshd_mac.c).
   Every write, every config space access and every read outside RAM
   goes to the run log first, flushed to disk, so the last line before
   a hang shows what was being done. Addresses, values, masks and
   offsets are hex ("0x" optional); counts and times are decimal. */
static int hw_gate_rw(int idx, const char* cmd, int write)
{
	char why[96];
	if (sshd_mac_hw_allowed(idx, write, why, sizeof(why))) return 0;
	printf_s(idx, "%s: %s\r\n", cmd, why);
	return -1;
}

/* writes (poke, membuf, pcicfg write) never go through the relay */
static int hw_gate(int idx, const char* cmd) { return hw_gate_rw(idx, cmd, 1); }
static int hw_gate_read(int idx, const char* cmd) { return hw_gate_rw(idx, cmd, 0); }

/* hex, "0x" optional, at most 8 digits; 0 = ok */
static int parse_hex(const char* s, unsigned long* v)
{
	const char* p;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
	if (!*s || strlen(s) > 8) return -1;
	for (p = s; *p; p++) if (!isxdigit((unsigned char)*p)) return -1;
	*v = strtoul(s, NULL, 16);
	return 0;
}

/* decimal; 0 = ok */
static int parse_dec(const char* s, unsigned long* v)
{
	const char* p;
	if (!*s || strlen(s) > 9) return -1;
	for (p = s; *p; p++) if (!isdigit((unsigned char)*p)) return -1;
	*v = strtoul(s, NULL, 10);
	return 0;
}

static unsigned long ms_now(void)
{
	UnsignedWide us;
	Microseconds(&us);
	return (unsigned long)((((unsigned long long)us.hi << 32) | us.lo) / 1000);
}

/* ---- named registers ("regs gamma.txt") ---- */

#define MAX_REGS 200
struct hwreg
{
	char name[32];
	unsigned long addr;
	signed char le;        /* 1 = little-endian, 0 = big, -1 = not given */
	signed char width;     /* 1, 2, 4 or 0 = not given */
};
static struct hwreg hwregs[MAX_REGS];
static int nhwregs;

static struct hwreg* reg_find(const char* name, int len)
{
	int i, k;
	for (i = 0; i < nhwregs; i++)
	{
		const char* r = hwregs[i].name;
		for (k = 0; k < len && r[k]; k++)
			if (tolower((unsigned char)r[k]) != tolower((unsigned char)name[k])) break;
		if (k == len && !r[k]) return &hwregs[i];
	}
	return NULL;
}

/* "90060C60", "0x90060C60", "GCommandStatus" or "GBase+C60".
   *reg gets the register a name refers to (or NULL). 0 = ok */
static int hw_addr_parse(const char* s, unsigned long* addr, struct hwreg** reg)
{
	const char* plus = strchr(s, '+');
	unsigned long off = 0;
	struct hwreg* r;
	*reg = NULL;
	if (parse_hex(s, addr) == 0) return 0;
	if (plus && parse_hex(plus + 1, &off)) return -1;
	r = reg_find(s, plus ? (int)(plus - s) : (int)strlen(s));
	if (!r) return -1;
	*addr = r->addr + off;
	*reg = r;
	return 0;
}

static int hw_addr(int idx, const char* cmd, const char* s, unsigned long* addr, struct hwreg** reg)
{
	if (hw_addr_parse(s, addr, reg) == 0) return 0;
	printf_s(idx, "%s: bad address '%s' (hex, or a name from 'regs')\r\n", cmd, s);
	return -1;
}

/* ---- options shared by peek, poke, poll, pcicfg ---- */

struct hwopt
{
	int le;          /* -le / -be; -1 = not given */
	int width;       /* -b 1, -h 2, -w (-l) 4; 0 = not given */
	long n;          /* -n count; -1 = not given */
	long t_ms;       /* -t ms; -1 = not given */
	int ne;          /* -ne */
};

/* flags anywhere on the line; the rest goes to pos[]. Returns the
   number of positional arguments, -1 on an unknown flag or too many */
static int hw_opts(int argc, char* argv[], struct hwopt* o, char* pos[], int maxpos)
{
	int i, np = 0;
	o->le = -1; o->width = 0; o->n = -1; o->t_ms = -1; o->ne = 0;
	for (i = 1; i < argc; i++)
	{
		char* a = argv[i];
		if (strcmp(a, "-le") == 0) o->le = 1;
		else if (strcmp(a, "-be") == 0) o->le = 0;
		else if (strcmp(a, "-b") == 0) o->width = 1;
		else if (strcmp(a, "-h") == 0) o->width = 2;
		else if (strcmp(a, "-w") == 0 || strcmp(a, "-l") == 0) o->width = 4;
		else if (strcmp(a, "-ne") == 0) o->ne = 1;
		else if (strcmp(a, "-n") == 0 || strcmp(a, "-t") == 0)
		{
			unsigned long v;
			if (i + 1 >= argc || parse_dec(argv[i + 1], &v)) return -1;
			if (a[1] == 'n') o->n = (long)v; else o->t_ms = (long)v;
			i++;
		}
		else if (a[0] == '-' && a[1]) return -1;
		else if (np < maxpos) pos[np++] = a;
		else return -1;
	}
	return np;
}

/* width and byte order: flags first, then the register's, then 32-bit big-endian */
static void hw_defaults(const struct hwopt* o, const struct hwreg* r, int* width, int* le)
{
	*width = o->width ? o->width : (r && r->width) ? r->width : 4;
	*le = o->le >= 0 ? o->le : (r && r->le >= 0) ? r->le : 0;
	if (*width == 1) *le = 0;
}

static const char* hw_wname(int width, int le)
{
	if (width == 1) return "b";
	if (width == 2) return le ? "h le" : "h";
	return le ? "w le" : "w";
}

/* reads outside RAM go to the run log (I/O space can hang the bus) */
static int hw_outside_ram(unsigned long addr, unsigned long len)
{
	static unsigned long top;
	if (!top)
	{
		long v;
		top = 1;
		if (Gestalt(gestaltPhysicalRAMSize, &v) == noErr && (unsigned long)v > top) top = (unsigned long)v;
		if (Gestalt(gestaltLogicalRAMSize, &v) == noErr && (unsigned long)v > top) top = (unsigned long)v;
	}
	return addr >= top || addr + len > top || addr + len < addr;
}

/* An access exception (bad address, nothing answering on the bus) while
   hw_guard is set skips the faulting load/store and sets hw_fault,
   instead of crashing. The handler is installed only around one access. */
typedef ExceptionHandlerUPP (*install_handler_fn)(ExceptionHandlerUPP);
static install_handler_fn install_handler;
static ExceptionHandlerUPP hw_prev_handler;
static volatile int hw_guard, hw_fault;

static OSStatus hw_exception(ExceptionInformation* ei)
{
	if (hw_guard &&
	    (ei->theKind == kAccessException || ei->theKind == kUnmappedMemoryException ||
	     ei->theKind == kExcludedMemoryException || ei->theKind == kReadOnlyMemoryException ||
	     ei->theKind == kUnresolvablePageFaultException))
	{
		hw_fault = 1;
		ei->machineState->PC.lo += 4;   /* skip the one load or store */
		return noErr;
	}
	return hw_prev_handler ? hw_prev_handler(ei) : -1;
}

static int hw_begin(void)
{
	if (!install_handler) install_handler = (install_handler_fn)lib_symbol("InterfaceLib", "InstallExceptionHandler");
	hw_fault = 0;
	hw_guard = 1;
	if (install_handler) hw_prev_handler = install_handler(hw_exception);
	return install_handler != NULL;
}

static void hw_end(void)
{
	hw_guard = 0;
	if (install_handler) install_handler(hw_prev_handler);
}

/* One access. le uses the byte-reversing loads and stores (lwbrx,
   lhbrx, stwbrx, sthbrx) for little-endian registers. eieio after
   every access keeps I/O in order; sync after a store waits until it
   has left the CPU. 0 = ok, -1 = fault */
static int hw_read(unsigned long addr, int width, int le, unsigned long* v)
{
	unsigned long r = 0;
	hw_begin();
	if (width == 1) r = *(volatile unsigned char*)addr;
	else if (width == 2)
	{
		if (le) __asm__ volatile("lhbrx %0,0,%1" : "=r"(r) : "r"(addr) : "memory");
		else r = *(volatile unsigned short*)addr;
	}
	else
	{
		if (le) __asm__ volatile("lwbrx %0,0,%1" : "=r"(r) : "r"(addr) : "memory");
		else r = *(volatile unsigned long*)addr;
	}
	__asm__ volatile("eieio" ::: "memory");
	hw_end();
	*v = r;
	return hw_fault ? -1 : 0;
}

static int hw_write(unsigned long addr, int width, int le, unsigned long v)
{
	hw_begin();
	if (width == 1) *(volatile unsigned char*)addr = (unsigned char)v;
	else if (width == 2)
	{
		if (le) __asm__ volatile("sthbrx %0,0,%1" : : "r"(v), "r"(addr) : "memory");
		else *(volatile unsigned short*)addr = (unsigned short)v;
	}
	else
	{
		if (le) __asm__ volatile("stwbrx %0,0,%1" : : "r"(v), "r"(addr) : "memory");
		else *(volatile unsigned long*)addr = v;
	}
	__asm__ volatile("eieio" ::: "memory");
	__asm__ volatile("sync" ::: "memory");
	hw_end();
	return hw_fault ? -1 : 0;
}

/* peek [-le|-be] [-b|-h|-w] [-n N] <addr> [N] */
static void cmd_peek(int idx, int argc, char* argv[])
{
	struct hwopt o;
	struct hwreg* r;
	char* pos[2];
	unsigned long addr, count = 1, i;
	int np, width, le, pos_line = 0;
	char line[96];

	np = hw_opts(argc, argv, &o, pos, 2);
	if (np < 1 || o.t_ms >= 0 || o.ne || (np == 2 && parse_dec(pos[1], &count)))
	{
		vt_write(idx, "usage: peek [-le|-be] [-b|-h|-w] [-n count] <hex address|name>\r\n");
		return;
	}
	if (hw_gate_read(idx, "peek")) return;
	if (hw_addr(idx, "peek", pos[0], &addr, &r)) return;
	hw_defaults(&o, r, &width, &le);
	if (o.n >= 0) count = (unsigned long)o.n;
	if (count == 0 || count * width > 4096) { vt_write(idx, "peek: count must be 1..4096 bytes\r\n"); return; }
	if (addr % width) { vt_write(idx, "peek: address not aligned to the width\r\n"); return; }
	if (hw_outside_ram(addr, count * width))
		runlog_line("peek %08lX %s n=%lu%s%s", addr, hw_wname(width, le), count, r ? " " : "", r ? r->name : "");

	for (i = 0; i < count; i++)
	{
		unsigned long v;
		unsigned long a = addr + i * width;
		if (hw_read(a, width, le, &v))
		{
			if (pos_line > 10) { line[pos_line] = 0; vt_write(idx, line); vt_write(idx, "\r\n"); }
			printf_s(idx, "peek: access fault at %08lX\r\n", a);
			return;
		}
		if (count == 1)
		{
			if (r && a == r->addr) printf_s(idx, "%s %08lX: %0*lX\r\n", r->name, a, width * 2, v);
			else printf_s(idx, "%08lX: %0*lX\r\n", a, width * 2, v);
			return;
		}
		if (pos_line == 0) pos_line = snprintf(line, sizeof(line), "%08lX:", a);
		pos_line += snprintf(line + pos_line, sizeof(line) - pos_line, " %0*lX", width * 2, v);
		if ((i + 1) * width % 16 == 0 || i + 1 == count)
		{
			vt_write(idx, line);
			vt_write(idx, "\r\n");
			pos_line = 0;
		}
	}
}

/* poke [-le|-be] [-b|-h|-w] <addr> <hex value> */
static void cmd_poke(int idx, int argc, char* argv[])
{
	struct hwopt o;
	struct hwreg* r;
	char* pos[2];
	unsigned long addr, value;
	int np, width, le;

	np = hw_opts(argc, argv, &o, pos, 2);
	if (np != 2 || o.n >= 0 || o.t_ms >= 0 || o.ne)
	{
		vt_write(idx, "usage: poke [-le|-be] [-b|-h|-w] <hex address|name> <hex value>\r\n");
		return;
	}
	if (hw_gate(idx, "poke")) return;
	if (hw_addr(idx, "poke", pos[0], &addr, &r)) return;
	if (parse_hex(pos[1], &value)) { printf_s(idx, "poke: bad value '%s' (hex)\r\n", pos[1]); return; }
	hw_defaults(&o, r, &width, &le);
	if (addr % width) { vt_write(idx, "poke: address not aligned to the width\r\n"); return; }
	if (width < 4 && value >> (8 * width)) { vt_write(idx, "poke: value too large for the width\r\n"); return; }
	runlog_line("poke %08lX = %0*lX %s%s%s", addr, width * 2, value, hw_wname(width, le), r ? " " : "", r ? r->name : "");
	if (hw_write(addr, width, le, value)) { printf_s(idx, "poke: access fault at %08lX\r\n", addr); return; }
	printf_s(idx, "%08lX <- %0*lX\r\n", addr, width * 2, value);
}

/* ---- poll and sleep: a worker thread, so sshd and the other tabs keep running ---- */

enum { WAIT_SLEEP, WAIT_POLL, WAIT_INPUT };
static struct
{
	int kind;
	unsigned long ms;          /* sleep time or poll timeout */
	unsigned long addr, mask, value;
	int width, le, ne;
} hwwait[MAX_SESSIONS];

static void* hw_wait_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];
	unsigned long t0 = ms_now(), el = 0, v = 0, reads = 0;
	int status, w2;

	for (;;)
	{
		el = ms_now() - t0;
		if (s->thread_command == EXIT || !s->in_use) { status = 130; break; }
		if (hwwait[idx].kind == WAIT_INPUT && !input_running()) { input_finish(); status = 0; break; }
		if (hwwait[idx].kind == WAIT_POLL)
		{
			if (hw_read(hwwait[idx].addr, hwwait[idx].width, hwwait[idx].le, &v)) { status = 1; break; }
			reads++;
			if (((v & hwwait[idx].mask) == hwwait[idx].value) != hwwait[idx].ne) { status = 0; break; }
		}
		if (el >= hwwait[idx].ms)
		{
			if (hwwait[idx].kind == WAIT_INPUT) { input_shutdown(); status = 124; break; }
			status = hwwait[idx].kind == WAIT_POLL ? 124 : 0;
			break;
		}
		YieldToAnyThread();
	}

	w2 = hwwait[idx].width * 2;
	if (hwwait[idx].kind == WAIT_POLL)
	{
		runlog_line("poll %08lX: %s after %lu ms, %lu reads, last %0*lX",
		            hwwait[idx].addr, status == 0 ? "match" : status == 124 ? "timeout" : status == 1 ? "fault" : "stopped",
		            el, reads, w2, v);
		if (s->in_use)
		{
			if (status == 0) printf_s(idx, "%08lX: %0*lX (after %lu ms, %lu reads)\r\n", hwwait[idx].addr, w2, v, el, reads);
			else if (status == 1) printf_s(idx, "poll: access fault at %08lX\r\n", hwwait[idx].addr);
			else printf_s(idx, "poll: %s after %lu ms, %08lX: %0*lX\r\n", status == 124 ? "timeout" : "stopped",
			              el, hwwait[idx].addr, w2, v);
		}
	}
	if (s->in_use) shell_set_status(idx, status);

	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;
	if (s->in_use && s->type == SESSION_LOCAL)
		shell_prompt(idx);
	return 0;
}

static void start_hw_wait(int idx, const char* cmd)
{
	struct session* s = &sessions[idx];
	ThreadID tid = kNoThreadID;
	OSErr e;
	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;
	e = NewThread(kCooperativeThread, hw_wait_thread, (void*)(long)idx, THREAD_STACK_WORKER,
	              kCreateIfNeeded, NULL, &tid);
	if (e != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		printf_s(idx, "%s: cannot start a thread (err=%d)\r\n", cmd, (int)e);
		return;
	}
	s->thread_id = tid;
	s->worker_mode = WORKER_WAIT;
}

/* ---- mouse, click, drag, key, type: synthetic input (input.c) ---- */

/* x y as screen coordinates on the main screen (as in screenshot) */
static int input_xy(int idx, const char* cmd, const char* a, const char* b, short* h, short* v)
{
	char *e1, *e2;
	long x = strtol(a, &e1, 10), y = strtol(b, &e2, 10);
	Rect r = (**GetMainDevice()).gdRect;
	if (*a == 0 || *e1 || *b == 0 || *e2) { printf_s(idx, "%s: '%s %s' is not x y\r\n", cmd, a, b); return -1; }
	if (x < r.left || x >= r.right || y < r.top || y >= r.bottom)
	{
		printf_s(idx, "%s: %ld %ld is outside the screen (%d x %d)\r\n", cmd, x, y,
		         r.right - r.left, r.bottom - r.top);
		return -1;
	}
	*h = (short)x; *v = (short)y;
	return 0;
}

static int input_mods(int idx, const char* cmd, int argc, char* argv[], int from, unsigned short* mods)
{
	int i;
	*mods = 0;
	for (i = from; i < argc; i++)
	{
		unsigned short b = input_mod_bit(argv[i]);
		if (b == 0) { printf_s(idx, "%s: unknown modifier '%s' (cmd, shift, opt, ctrl)\r\n", cmd, argv[i]); return -1; }
		*mods |= b;
	}
	return 0;
}

/* start the script and wait in a worker until it has run */
static void input_go(int idx, const char* cmd, unsigned long timeout_ms)
{
	int r = input_start();
	if (r == -1) { printf_s(idx, "%s: another input script is running\r\n", cmd); shell_set_status(idx, 1); return; }
	if (r == -2) { printf_s(idx, "%s: no Time Manager task\r\n", cmd); shell_set_status(idx, 1); return; }
	hwwait[idx].kind = WAIT_INPUT;
	hwwait[idx].ms = timeout_ms;
	start_hw_wait(idx, cmd);
}

static int input_ready(int idx, const char* cmd)
{
	if (worker_free(idx, cmd)) return -1;
	if (input_running()) { printf_s(idx, "%s: another input script is running\r\n", cmd); shell_set_status(idx, 1); return -1; }
	input_finish();
	input_clear();
	return 0;
}

/* mouse: position and button; mouse x y: move the pointer */
static void cmd_mouse(int idx, int argc, char* argv[])
{
	short h, v;
	int down;
	if (argc == 1)
	{
		input_where(&h, &v, &down);
		printf_s(idx, "%d %d %s\r\n", h, v, down ? "down" : "up");
		return;
	}
	if (argc != 3) { vt_write(idx, "usage: mouse [x y]\r\n"); return; }
	if (input_xy(idx, "mouse", argv[1], argv[2], &h, &v)) { shell_set_status(idx, 1); return; }
	if (input_ready(idx, "mouse")) return;
	input_move(h, v, 50);
	input_go(idx, "mouse", 2000);
}

/* click [-d] x y [cmd|shift|opt|ctrl ...] */
static void cmd_click(int idx, int argc, char* argv[])
{
	short h, v;
	unsigned short mods;
	int a = 1, dbl = 0;
	if (argc > 1 && strcmp(argv[1], "-d") == 0) { dbl = 1; a = 2; }
	if (argc < a + 2) { vt_write(idx, "usage: click [-d] x y [cmd|shift|opt|ctrl ...]\r\n"); return; }
	if (input_xy(idx, "click", argv[a], argv[a + 1], &h, &v)) { shell_set_status(idx, 1); return; }
	if (input_mods(idx, "click", argc, argv, a + 2, &mods)) { shell_set_status(idx, 1); return; }
	if (input_ready(idx, "click")) return;
	input_move(h, v, 50);            /* a few ticks for the cursor task */
	input_button(1, mods, 80);
	input_button(0, mods, dbl ? 80 : 50);
	if (dbl)
	{
		input_button(1, mods, 80);
		input_button(0, mods, 50);
	}
	input_go(idx, "click", 5000);
}

/* drag x1 y1 x2 y2 [-h ms] [mods]: press at the first point, move in steps,
   wait (default 150 ms, at most 5 s), release at the second */
static void cmd_drag(int idx, int argc, char* argv[])
{
	short h1, v1, h2, v2;
	unsigned short mods;
	int i, n, dx, dy, a = 5;
	long hold = 150;
	if (argc < 5) { vt_write(idx, "usage: drag x1 y1 x2 y2 [-h ms] [cmd|shift|opt|ctrl ...]\r\n"); return; }
	if (input_xy(idx, "drag", argv[1], argv[2], &h1, &v1)) { shell_set_status(idx, 1); return; }
	if (input_xy(idx, "drag", argv[3], argv[4], &h2, &v2)) { shell_set_status(idx, 1); return; }
	if (argc > 6 && strcmp(argv[5], "-h") == 0)
	{
		hold = atol(argv[6]);
		if (hold < 20 || hold > 5000) { vt_write(idx, "drag: -h is 20..5000 ms\r\n"); shell_set_status(idx, 1); return; }
		a = 7;
	}
	if (input_mods(idx, "drag", argc, argv, a, &mods)) { shell_set_status(idx, 1); return; }
	if (input_ready(idx, "drag")) return;
	dx = h2 - h1; dy = v2 - v1;
	n = (abs(dx) > abs(dy) ? abs(dx) : abs(dy)) / 8;
	if (n < 4) n = 4;
	if (n > 60) n = 60;
	input_move(h1, v1, 50);
	input_button(1, mods, 150);
	for (i = 1; i <= n; i++)
		input_move((short)(h1 + (long)dx * i / n), (short)(v1 + (long)dy * i / n), 20);
	input_move(h2, v2, (short)hold); /* let menus and controls see the last spot */
	input_button(0, mods, 50);
	input_go(idx, "drag", 10000);
}

/* key -t <text>: the words joined by spaces, one keyDown each */
static void cmd_typetext(int idx, int argc, char* argv[])
{
	unsigned char vk;
	unsigned short mods;
	int i, n = 0;
	const char* p;
	if (argc < 3) { vt_write(idx, "usage: key -t <text>\r\n"); return; }
	for (i = 2; i < argc; i++) n += (int)strlen(argv[i]) + 1;
	if (n > 500) { vt_write(idx, "key: at most 500 characters at a time\r\n"); shell_set_status(idx, 1); return; }
	if (input_ready(idx, "key")) return;
	for (i = 2; i < argc; i++)
	{
		if (i > 2) input_key(' ', 0x31, 0, 30);
		for (p = argv[i]; *p; p++)
		{
			input_char_key((unsigned char)*p, &vk, &mods);
			input_key((unsigned char)*p, vk, mods, 30);
		}
	}
	input_go(idx, "key", 30000);
}

/* key <name> ...: return, tab, esc, up, cmd-q, cmd-shift-s, a ... */
static void cmd_key(int idx, int argc, char* argv[])
{
	unsigned char ch, vk;
	unsigned short mods;
	int i;
	if (argc > 1 && strcmp(argv[1], "-t") == 0) { cmd_typetext(idx, argc, argv); return; }
	if (argc < 2) { vt_write(idx, "usage: key <key> ... | key -t <text>  (return enter tab space esc delete fwddel left right up down home end pgup pgdn, a letter; prefixes cmd- shift- opt- ctrl-)\r\n"); return; }
	for (i = 1; i < argc; i++)
		if (input_parse_key(argv[i], &ch, &vk, &mods)) { printf_s(idx, "key: unknown key '%s'\r\n", argv[i]); shell_set_status(idx, 1); return; }
	if (input_ready(idx, "key")) return;
	for (i = 1; i < argc; i++)
	{
		input_parse_key(argv[i], &ch, &vk, &mods);
		input_key(ch, vk, mods, 60);
	}
	input_go(idx, "key", 10000);
}


/* poll [-le|-be] [-b|-h|-w] [-t ms] [-ne] <addr> <mask> <value>
   reads until (read & mask) == value (-ne: != value) or the time is up.
   Status 0 = condition met, 124 = timeout, 1 = access fault, 130 = Ctrl-C */
static void cmd_poll(int idx, int argc, char* argv[])
{
	struct hwopt o;
	struct hwreg* r;
	char* pos[3];
	unsigned long addr, mask, value;
	int np, width, le;

	np = hw_opts(argc, argv, &o, pos, 3);
	if (np != 3 || o.n >= 0)
	{
		vt_write(idx, "usage: poll [-le|-be] [-b|-h|-w] [-t ms] [-ne] <hex address|name> <hex mask> <hex value>\r\n");
		return;
	}
	if (hw_gate_read(idx, "poll")) return;
	if (hw_addr(idx, "poll", pos[0], &addr, &r)) return;
	if (parse_hex(pos[1], &mask) || parse_hex(pos[2], &value)) { vt_write(idx, "poll: mask and value are hex\r\n"); return; }
	hw_defaults(&o, r, &width, &le);
	if (addr % width) { vt_write(idx, "poll: address not aligned to the width\r\n"); return; }
	if (worker_free(idx, "poll")) return;
	hwwait[idx].kind = WAIT_POLL;
	hwwait[idx].ms = o.t_ms >= 0 ? (unsigned long)o.t_ms : 1000;
	hwwait[idx].addr = addr;
	hwwait[idx].mask = mask;
	hwwait[idx].value = value;
	hwwait[idx].width = width;
	hwwait[idx].le = le;
	hwwait[idx].ne = o.ne;
	runlog_line("poll %08lX %s until (v & %lX) %s %lX, timeout %lu ms%s%s", addr, hw_wname(width, le), mask,
	            o.ne ? "!=" : "==", value, hwwait[idx].ms, r ? " " : "", r ? r->name : "");
	start_hw_wait(idx, "poll");
}

/* sleep <n>: seconds (decimals allowed: 0.25); "500ms" or "2s" with a unit */
static void cmd_sleep(int idx, int argc, char** argv)
{
	char* end;
	double v;
	unsigned long ms;
	if (argc != 2) { vt_write(idx, "usage: sleep <seconds> | sleep <n>ms\r\n"); return; }
	v = strtod(argv[1], &end);
	if (end == argv[1] || v < 0 || v > 86400000.0) { vt_write(idx, "usage: sleep <seconds> | sleep <n>ms\r\n"); return; }
	if (strcmp(end, "ms") == 0) ms = (unsigned long)v;
	else if (*end == 0 || strcmp(end, "s") == 0) ms = (unsigned long)(v * 1000.0 + 0.5);
	else { vt_write(idx, "usage: sleep <seconds> | sleep <n>ms\r\n"); return; }
	if (ms == 0) return;
	if (worker_free(idx, "sleep")) return;
	hwwait[idx].kind = WAIT_SLEEP;
	hwwait[idx].ms = ms;
	start_hw_wait(idx, "sleep");
}

/* ticks: TickCount (60 per second since boot) and uptime */
static void cmd_ticks(int idx, int argc, char* argv[])
{
	unsigned long t = TickCount(), s = t / 60;
	(void)argc; (void)argv;
	printf_s(idx, "ticks %lu  up %lu:%02lu:%02lu.%02lu  ms %lu\r\n", t,
	         s / 3600, (s / 60) % 60, s % 60, (t % 60) * 100 / 60, ms_now());
}

/* ---- text files for regs and src ---- */

/* the data fork as a NUL-terminated block (DisposePtr it); NULL on error */
static Ptr read_text_file(int idx, const char* cmd, const char* path, long max, long* len)
{
	FSSpec spec;
	short ref;
	long eof = 0, n;
	Ptr p;
	if (resolve_path_alias(idx, path, &spec) != noErr) { printf_s(idx, "%s: %s: file not found\r\n", cmd, path); return NULL; }
	if (FSpOpenDF(&spec, fsRdPerm, &ref) != noErr) { printf_s(idx, "%s: %s: cannot open\r\n", cmd, path); return NULL; }
	GetEOF(ref, &eof);
	if (eof > max) { FSClose(ref); printf_s(idx, "%s: %s: larger than %ld bytes\r\n", cmd, path, max); return NULL; }
	p = NewPtr(eof + 1);
	if (!p) { FSClose(ref); printf_s(idx, "%s: out of memory\r\n", cmd); return NULL; }
	n = eof;
	if (n > 0 && FSRead(ref, &n, p) != noErr) n = 0;
	FSClose(ref);
	p[n] = 0;
	*len = n;
	return p;
}

/* regs                list the named registers
   regs [-a] <file>    load from a file (-a adds to the list)
   regs -c             clear
   File lines: <name> <hex address | name+hexoffset> [le|be] [b|h|w]  (# comments) */
static void cmd_regs(int idx, int argc, char* argv[])
{
	int i, add = 0, lineno = 0, errors = 0, loaded = 0;
	const char* path;
	Ptr text;
	long len;
	char* p;

	if (argc == 1)
	{
		if (!nhwregs) vt_write(idx, "no registers ('regs <file>' loads them)\r\n");
		for (i = 0; i < nhwregs; i++)
			printf_s(idx, "%-24s %08lX%s%s\r\n", hwregs[i].name, hwregs[i].addr,
			         hwregs[i].le == 1 ? " le" : hwregs[i].le == 0 ? " be" : "",
			         hwregs[i].width == 1 ? " b" : hwregs[i].width == 2 ? " h" : hwregs[i].width == 4 ? " w" : "");
		return;
	}
	if (argc == 2 && strcmp(argv[1], "-c") == 0) { nhwregs = 0; vt_write(idx, "registers cleared\r\n"); return; }
	if (argc == 3 && strcmp(argv[1], "-a") == 0) add = 1;
	else if (argc != 2 || argv[1][0] == '-') { vt_write(idx, "usage: regs [-a] <file> | regs -c | regs\r\n"); return; }
	path = argv[argc - 1];

	text = read_text_file(idx, "regs", path, 32768, &len);
	if (!text) return;
	if (!add) nhwregs = 0;

	for (p = text; *p; )
	{
		char* tok[5];
		int nt = 0;
		char* eol = p;
		while (*eol && *eol != '\r' && *eol != '\n') eol++;
		if (*eol) *eol++ = 0;
		lineno++;
		{
			char* c = strchr(p, '#');
			if (c) *c = 0;
		}
		while (nt < 5)
		{
			while (*p == ' ' || *p == '\t') p++;
			if (!*p) break;
			tok[nt++] = p;
			while (*p && *p != ' ' && *p != '\t') p++;
			if (*p) *p++ = 0;
		}
		p = eol;
		if (nt == 0) continue;
		{
			unsigned long addr = 0;
			struct hwreg* base = NULL;
			struct hwreg* r;
			int k, le = -1, width = 0, bad = 0;
			if (nt < 2 || strlen(tok[0]) >= sizeof(hwregs[0].name) || hw_addr_parse(tok[1], &addr, &base)) bad = 1;
			for (k = 0; k < (int)strlen(tok[0]) && !bad; k++)
				if (!isalnum((unsigned char)tok[0][k]) && tok[0][k] != '_' && tok[0][k] != '.') bad = 1;
			if (!bad && isxdigit((unsigned char)tok[0][0]) && parse_hex(tok[0], &addr) == 0) bad = 1;  /* a name that looks like a number */
			for (k = 2; k < nt && !bad; k++)
			{
				if (strcmp(tok[k], "le") == 0) le = 1;
				else if (strcmp(tok[k], "be") == 0) le = 0;
				else if (strcmp(tok[k], "b") == 0 || strcmp(tok[k], "8") == 0) width = 1;
				else if (strcmp(tok[k], "h") == 0 || strcmp(tok[k], "16") == 0) width = 2;
				else if (strcmp(tok[k], "w") == 0 || strcmp(tok[k], "32") == 0) width = 4;
				else bad = 1;
			}
			if (bad) { printf_s(idx, "regs: %s line %d: expected '<name> <hex address> [le|be] [b|h|w]'\r\n", path, lineno); errors++; continue; }
			if (base && le < 0) le = base->le;
			r = reg_find(tok[0], (int)strlen(tok[0]));
			if (!r)
			{
				if (nhwregs >= MAX_REGS) { printf_s(idx, "regs: more than %d registers\r\n", MAX_REGS); errors++; break; }
				r = &hwregs[nhwregs++];
				copy_cstr_trunc(r->name, sizeof(r->name), tok[0]);
			}
			r->addr = addr;
			r->le = (signed char)le;
			r->width = (signed char)width;
			loaded++;
		}
	}
	DisposePtr(text);
	printf_s(idx, "%d registers from %s (%d in all)\r\n", loaded, path, nhwregs);
	if (errors) shell_set_status(idx, 1);
}

/* ---- membuf: locked, physically contiguous buffers for DMA ---- */

#define MAX_MEMBUF 8
static struct
{
	char name[16];
	Handle h;            /* temporary memory, or ... */
	Ptr p;               /* ... the application heap */
	unsigned long log, phys, size;
} membufs[MAX_MEMBUF];

static int membuf_find(const char* name)
{
	int i;
	for (i = 0; i < MAX_MEMBUF; i++)
		if ((membufs[i].h || membufs[i].p) && strcmp(membufs[i].name, name) == 0) return i;
	return -1;
}

static void membuf_release(int i)
{
	UnlockMemory((void*)membufs[i].log, membufs[i].size);
	if (membufs[i].h) DisposeHandle(membufs[i].h);
	if (membufs[i].p) DisposePtr(membufs[i].p);
	membufs[i].h = NULL;
	membufs[i].p = NULL;
}

/* at quit: a device must not keep writing into freed memory, so the
   test should stop DMA first; the memory goes back to the system here */
void shell_hw_shutdown(void)
{
	int i;
	input_shutdown();
	for (i = 0; i < MAX_MEMBUF; i++)
		if (membufs[i].h || membufs[i].p)
		{
			runlog_line("membuf %s freed at quit (phys %08lX)", membufs[i].name, membufs[i].phys);
			membuf_release(i);
		}
}

/* "$membuf.<name>.phys", ".log", ".size" (name alone = .log) */
static int membuf_var(const char* var, char* out, int max)
{
	char name[16];
	const char* dot;
	int i, n;
	if (strncmp(var, "membuf.", 7) != 0) return -1;
	var += 7;
	dot = strchr(var, '.');
	n = dot ? (int)(dot - var) : (int)strlen(var);
	if (n <= 0 || n >= (int)sizeof(name)) return -1;
	memcpy(name, var, n);
	name[n] = 0;
	i = membuf_find(name);
	if (i < 0) return -1;
	if (!dot || strcmp(dot, ".log") == 0) snprintf(out, max, "%08lX", membufs[i].log);
	else if (strcmp(dot, ".phys") == 0) snprintf(out, max, "%08lX", membufs[i].phys);
	else if (strcmp(dot, ".size") == 0) snprintf(out, max, "%08lX", membufs[i].size);
	else return -1;
	return 0;
}

/* size: decimal, with k or M, or 0x hex */
static int parse_size(const char* s, unsigned long* v)
{
	char* end;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return parse_hex(s, v);
	if (!isdigit((unsigned char)*s)) return -1;
	*v = strtoul(s, &end, 10);
	if (*end == 'k' || *end == 'K') { *v *= 1024; end++; }
	else if (*end == 'M' || *end == 'm') { *v *= 1024 * 1024; end++; }
	return *end ? -1 : 0;
}

static void membuf_print(int idx, int i)
{
	printf_s(idx, "%-8s %8lu bytes  logical %08lX  physical %08lX  (%s)\r\n", membufs[i].name, membufs[i].size,
	         membufs[i].log, membufs[i].phys, membufs[i].h ? "temp memory" : "app heap");
}

/* membuf alloc [-n name] <size>
   membuf info | free <name> | fill <name> <hex offset> [-le] <hex word> ... */
static void cmd_membuf(int idx, int argc, char* argv[])
{
	const char* sub = argc > 1 ? argv[1] : "";
	int i;

	if (strcmp(sub, "info") == 0 || argc == 1)
	{
		int any = 0;
		for (i = 0; i < MAX_MEMBUF; i++)
			if (membufs[i].h || membufs[i].p) { membuf_print(idx, i); any = 1; }
		if (!any) vt_write(idx, "no buffers ('membuf alloc <size>')\r\n");
		return;
	}
	if (hw_gate(idx, "membuf")) return;

	if (strcmp(sub, "alloc") == 0)
	{
		char name[16];
		unsigned long size, base;
		const char* size_arg;
		Handle h = NULL;
		Ptr p = NULL;
		OSErr e;
		LogicalToPhysicalTable tbl;
		unsigned long nphys = 8;

		if (argc == 5 && strcmp(argv[2], "-n") == 0 && strlen(argv[3]) >= sizeof(name))
		{
			vt_write(idx, "membuf: name too long (15 characters)\r\n");
			return;
		}
		if (argc == 5 && strcmp(argv[2], "-n") == 0) { copy_cstr_trunc(name, sizeof(name), argv[3]); size_arg = argv[4]; }
		else if (argc == 3) { name[0] = 0; size_arg = argv[2]; }
		else { vt_write(idx, "usage: membuf alloc [-n name] <size>   (64k, 1M, 4096 or 0x1000)\r\n"); return; }
		if (parse_size(size_arg, &size) || size == 0 || size > 16UL * 1024 * 1024)
		{
			vt_write(idx, "membuf: size must be 1 byte .. 16M\r\n");
			return;
		}
		for (i = 0; i < MAX_MEMBUF && (membufs[i].h || membufs[i].p); i++) ;
		if (i == MAX_MEMBUF) { printf_s(idx, "membuf: at most %d buffers\r\n", MAX_MEMBUF); return; }
		if (!name[0]) snprintf(name, sizeof(name), "buf%d", i);
		{
			const char* c;
			for (c = name; *c; c++)
				if (!isalnum((unsigned char)*c) && *c != '_') { vt_write(idx, "membuf: name may only have letters, digits and _\r\n"); return; }
		}
		if (membuf_find(name) >= 0) { printf_s(idx, "membuf: '%s' already exists\r\n", name); return; }

		/* temporary memory first (outside the 2 MB partition), else the heap;
		   4 KB extra so the buffer can start on a page boundary */
		h = TempNewHandle((Size)(size + 4096), &e);
		if (h) { HLock(h); base = (unsigned long)*h; }
		else
		{
			p = NewPtr((Size)(size + 4096));
			if (!p) { printf_s(idx, "membuf: out of memory for %lu bytes\r\n", size); return; }
			base = (unsigned long)p;
		}
		membufs[i].h = h;
		membufs[i].p = p;
		membufs[i].size = size;
		membufs[i].log = (base + 4095) & ~4095UL;
		copy_cstr_trunc(membufs[i].name, sizeof(membufs[i].name), name);
		memset((void*)membufs[i].log, 0, size);

		e = LockMemoryContiguous((void*)membufs[i].log, size);
		if (e != noErr)
		{
			if (h) DisposeHandle(h);
			if (p) DisposePtr(p);
			membufs[i].h = NULL;
			membufs[i].p = NULL;
			printf_s(idx, "membuf: cannot lock %lu bytes physically contiguous (error %d)\r\n", size, (int)e);
			return;
		}
		memset(&tbl, 0, sizeof(tbl));
		tbl.logical.address = (void*)membufs[i].log;
		tbl.logical.count = size;
		e = GetPhysical(&tbl, &nphys);
		if (e != noErr || nphys != 1 || tbl.physical[0].count < size)
		{
			printf_s(idx, "membuf: GetPhysical failed (error %d, %lu ranges)\r\n", (int)e, nphys);
			membuf_release(i);
			return;
		}
		membufs[i].phys = (unsigned long)tbl.physical[0].address;
		runlog_line("membuf alloc %s: %lu bytes, logical %08lX, physical %08lX", name, size, membufs[i].log, membufs[i].phys);
		membuf_print(idx, i);
		return;
	}

	if (strcmp(sub, "free") == 0 && argc == 3)
	{
		i = membuf_find(argv[2]);
		if (i < 0) { printf_s(idx, "membuf: no buffer '%s'\r\n", argv[2]); return; }
		runlog_line("membuf free %s (phys %08lX)", membufs[i].name, membufs[i].phys);
		membuf_release(i);
		printf_s(idx, "freed %s\r\n", argv[2]);
		return;
	}

	if (strcmp(sub, "fill") == 0 && argc >= 5)
	{
		unsigned long off, w, n = 0;
		int a, le = 0;
		i = membuf_find(argv[2]);
		if (i < 0) { printf_s(idx, "membuf: no buffer '%s'\r\n", argv[2]); return; }
		if (parse_hex(argv[3], &off) || off % 4) { vt_write(idx, "membuf: offset must be hex and a multiple of 4\r\n"); return; }
		for (a = 4; a < argc; a++)
		{
			if (strcmp(argv[a], "-le") == 0) { le = 1; continue; }
			if (parse_hex(argv[a], &w)) { printf_s(idx, "membuf: bad word '%s' (hex)\r\n", argv[a]); return; }
			n++;
		}
		if (n == 0 || off + n * 4 > membufs[i].size) { vt_write(idx, "membuf: no words, or past the end of the buffer\r\n"); return; }
		runlog_line("membuf fill %s +%lX: %lu words%s", membufs[i].name, off, n, le ? " le" : "");
		for (a = 4; a < argc; a++)
		{
			if (strcmp(argv[a], "-le") == 0) continue;
			parse_hex(argv[a], &w);
			hw_write(membufs[i].log + off, 4, le, w);
			off += 4;
		}
		printf_s(idx, "%lu words written to %s\r\n", n, membufs[i].name);
		return;
	}

	vt_write(idx, "usage: membuf alloc [-n name] <size> | info | free <name>\r\n"
	              "       membuf fill <name> <hex offset> [-le] <hex word> ...\r\n"
	              "       $membuf.<name>.phys / .log / .size in any command\r\n");
	shell_set_status(idx, 2);
}

/* ---- pcicfg: PCI configuration space through the Name Registry and
   Expansion Bus Manager, both looked up at run time (no PCI on NuBus) ---- */

typedef OSStatus (*reg_iter_create_fn)(RegEntryIter*);
typedef OSStatus (*reg_iter_fn)(RegEntryIter*, RegEntryIterationOp, RegEntryID*, Boolean*);
typedef OSStatus (*reg_iter_dispose_fn)(RegEntryIter*);
typedef OSStatus (*reg_prop_get_fn)(const RegEntryID*, const RegPropertyName*, void*, RegPropertyValueSize*);
typedef OSStatus (*reg_prop_size_fn)(const RegEntryID*, const RegPropertyName*, RegPropertyValueSize*);
typedef OSStatus (*reg_id_dispose_fn)(RegEntryID*);
typedef OSStatus (*cfg_read_fn)(RegEntryIDPtr, LogicalAddress, void*);
typedef OSStatus (*cfg_write_fn)(RegEntryIDPtr, LogicalAddress, unsigned long);

static struct
{
	int loaded;
	reg_iter_create_fn iter_create;
	reg_iter_fn iter;
	reg_iter_dispose_fn iter_dispose;
	reg_prop_get_fn prop_get;
	reg_prop_size_fn prop_size;
	reg_id_dispose_fn id_dispose;
	cfg_read_fn read[3];     /* byte, word, long */
	cfg_write_fn write[3];
} pci;

static int pci_load(int idx)
{
	if (!pci.loaded)
	{
		pci.iter_create = (reg_iter_create_fn)lib_symbol("NameRegistryLib", "RegistryEntryIterateCreate");
		pci.iter = (reg_iter_fn)lib_symbol("NameRegistryLib", "RegistryEntryIterate");
		pci.iter_dispose = (reg_iter_dispose_fn)lib_symbol("NameRegistryLib", "RegistryEntryIterateDispose");
		pci.prop_get = (reg_prop_get_fn)lib_symbol("NameRegistryLib", "RegistryPropertyGet");
		pci.prop_size = (reg_prop_size_fn)lib_symbol("NameRegistryLib", "RegistryPropertyGetSize");
		pci.id_dispose = (reg_id_dispose_fn)lib_symbol("NameRegistryLib", "RegistryEntryIDDispose");
		pci.read[0] = (cfg_read_fn)lib_symbol("PCILib", "ExpMgrConfigReadByte");
		pci.read[1] = (cfg_read_fn)lib_symbol("PCILib", "ExpMgrConfigReadWord");
		pci.read[2] = (cfg_read_fn)lib_symbol("PCILib", "ExpMgrConfigReadLong");
		pci.write[0] = (cfg_write_fn)lib_symbol("PCILib", "ExpMgrConfigWriteByte");
		pci.write[1] = (cfg_write_fn)lib_symbol("PCILib", "ExpMgrConfigWriteWord");
		pci.write[2] = (cfg_write_fn)lib_symbol("PCILib", "ExpMgrConfigWriteLong");
		pci.loaded = 1;
	}
	if (!pci.iter_create || !pci.iter || !pci.iter_dispose || !pci.prop_get || !pci.prop_size || !pci.id_dispose ||
	    !pci.read[0] || !pci.read[1] || !pci.read[2] || !pci.write[0] || !pci.write[1] || !pci.write[2])
	{
		vt_write(idx, "pcicfg: no PCI support here (NameRegistryLib/PCILib missing)\r\n");
		return -1;
	}
	return 0;
}

static unsigned long be32(const unsigned char* b)
{
	return ((unsigned long)b[0] << 24) | ((unsigned long)b[1] << 16) | ((unsigned long)b[2] << 8) | b[3];
}

static unsigned long prop_u32(const RegEntryID* e, const char* name, int* ok)
{
	unsigned char b[4];
	RegPropertyValueSize n = 4;
	*ok = pci.prop_get(e, (const RegPropertyName*)name, b, &n) == noErr && n == 4;
	return *ok ? be32(b) : 0;
}

/* a PCI device node in the Name Registry (only properties are read) */
struct pcidev
{
	RegEntryID e;
	int n;                     /* 1-based number in the list */
	unsigned long vendor, device, cls;
	int bus, dev, fn;          /* -1 if no "reg" property */
	int has_aa;                /* has "assigned-addresses" */
	char name[48];
};

/* next node with vendor-id and device-id; 1 = got one (caller disposes d->e) */
static int pci_next(RegEntryIter* it, struct pcidev* d)
{
	Boolean done = false;
	/* the first call descends from the root; later calls must continue the
	   walk (kRegIterDescendants every time would only dive down the first
	   branch and never reach the PCI nodes) */
	RegEntryIterationOp rel = d->n == 0 ? kRegIterDescendants : kRegIterContinue;
	while (pci.iter(it, rel, &d->e, &done) == noErr && !done)
	{
		int ok_v, ok_d, ok_c;
		rel = kRegIterContinue;
		unsigned char rb[64];
		RegPropertyValueSize rn = sizeof(rb), sz = 0, len = sizeof(d->name) - 1;
		d->vendor = prop_u32(&d->e, "vendor-id", &ok_v);
		d->device = prop_u32(&d->e, "device-id", &ok_d);
		if (!ok_v || !ok_d) { pci.id_dispose(&d->e); continue; }
		d->cls = prop_u32(&d->e, "class-code", &ok_c);
		if (!ok_c) d->cls = 0;
		/* "reg": 5 words per range; phys.hi of the first = bus/device/function */
		d->bus = d->dev = d->fn = -1;
		if (pci.prop_get(&d->e, (const RegPropertyName*)"reg", rb, &rn) == noErr && rn >= 4)
		{
			unsigned long hi = be32(rb);
			d->bus = (int)((hi >> 16) & 0xFF);
			d->dev = (int)((hi >> 11) & 0x1F);
			d->fn = (int)((hi >> 8) & 7);
		}
		d->has_aa = pci.prop_size(&d->e, (const RegPropertyName*)"assigned-addresses", &sz) == noErr && sz >= 20;
		if (pci.prop_get(&d->e, (const RegPropertyName*)"name", d->name, &len) != noErr) len = 0;
		d->name[len] = 0;
		d->n++;
		return 1;
	}
	return 0;
}

static void pci_label(const struct pcidev* d, char* out, int max)
{
	if (d->bus >= 0) snprintf(out, max, "%02X:%02X.%X %04lX:%04lX", d->bus, d->dev, d->fn, d->vendor & 0xFFFF, d->device & 0xFFFF);
	else snprintf(out, max, "??:??.? %04lX:%04lX", d->vendor & 0xFFFF, d->device & 0xFFFF);
}

static void pci_print(int idx, const struct pcidev* d)
{
	char label[40];
	pci_label(d, label, sizeof(label));
	printf_s(idx, "%2d  %s  class %06lX  %-14s%s\r\n", d->n, label, d->cls & 0xFFFFFF, d->name,
	         d->has_aa ? "" : "  (no assigned-addresses: skipped)");
}

/* the address ranges: assigned-addresses (PCI side) and AAPL,address (CPU side) */
static void pci_print_ranges(int idx, const struct pcidev* d)
{
	unsigned char aa[16 * 20], al[16 * 4];
	RegPropertyValueSize naa = sizeof(aa), nal = sizeof(al);
	int i, count;
	static const char* space[4] = { "cfg", "io", "mem32", "mem64" };
	if (pci.prop_get(&d->e, (const RegPropertyName*)"assigned-addresses", aa, &naa) != noErr) naa = 0;
	if (pci.prop_get(&d->e, (const RegPropertyName*)"AAPL,address", al, &nal) != noErr) nal = 0;
	count = (int)(naa / 20);
	for (i = 0; i < count; i++)
	{
		unsigned long hi = be32(aa + i * 20), lo = be32(aa + i * 20 + 8), size = be32(aa + i * 20 + 16);
		if ((int)(nal / 4) > i)
			printf_s(idx, "      BAR %02lX %-5s%s pci %08lX size %08lX  cpu %08lX\r\n", hi & 0xFF, space[(hi >> 24) & 3],
			         (hi & 0x40000000UL) ? " pf" : "   ", lo, size, be32(al + i * 4));
		else
			printf_s(idx, "      BAR %02lX %-5s%s pci %08lX size %08lX\r\n", hi & 0xFF, space[(hi >> 24) & 3],
			         (hi & 0x40000000UL) ? " pf" : "   ", lo, size);
	}
	if (count == 0) vt_write(idx, "      (no address ranges)\r\n");
}

/* <n>, <vendor:device> (the first match) or <bus:dev.fn>; 0 = found in *d */
static int pci_open(int idx, const char* spec, struct pcidev* d)
{
	RegEntryIter it;
	unsigned long a = 0, b = 0, c = 0, num = 0;
	int kind;
	const char* colon = strchr(spec, ':');
	const char* dot = colon ? strchr(colon, '.') : NULL;
	char tmp[16];

	if (parse_dec(spec, &num) == 0) kind = 0;
	else if (colon && strlen(spec) < sizeof(tmp))
	{
		strcpy(tmp, spec);
		tmp[colon - spec] = 0;
		if (dot) tmp[dot - spec] = 0;
		if (parse_hex(tmp, &a) || parse_hex(tmp + (colon - spec) + 1, &b) || (dot && parse_hex(tmp + (dot - spec) + 1, &c)))
			kind = -1;
		else kind = dot ? 2 : 1;
	}
	else kind = -1;
	if (kind < 0) { printf_s(idx, "pcicfg: bad device '%s' (number, vendor:device or bus:dev.fn)\r\n", spec); return -1; }

	d->n = 0;
	if (pci.iter_create(&it) != noErr) { vt_write(idx, "pcicfg: cannot read the Name Registry\r\n"); return -1; }
	while (pci_next(&it, d))
	{
		int hit = kind == 0 ? (unsigned long)d->n == num
		        : kind == 1 ? (d->vendor & 0xFFFF) == a && (d->device & 0xFFFF) == b
		        : d->bus == (int)a && d->dev == (int)b && d->fn == (int)c;
		if (hit)
		{
			pci.iter_dispose(&it);
			if (!d->has_aa)
			{
				printf_s(idx, "pcicfg: device %d (%s) has no assigned-addresses; skipped "
				              "(reading such nodes has hung the machine)\r\n", d->n, d->name);
				pci.id_dispose(&d->e);
				return -1;
			}
			return 0;
		}
		pci.id_dispose(&d->e);
	}
	pci.iter_dispose(&it);
	printf_s(idx, "pcicfg: no device %s ('pcicfg' lists them)\r\n", spec);
	return -1;
}

/* pcicfg [list]                                  devices
   pcicfg find <vendor:device>                    devices with their address ranges
   pcicfg info <dev>                              one device with its address ranges
   pcicfg read [-b|-h|-w] [-n N] <dev> <offset>   config space
   pcicfg write [-b|-h|-w] <dev> <offset> <value>
   pcicfg dump <dev>                              all 256 bytes
   <dev> = number from the list, vendor:device or bus:dev.fn; numbers are hex */
static void cmd_pcicfg(int idx, int argc, char* argv[])
{
	const char* sub = argc > 1 ? argv[1] : "list";
	struct pcidev d;
	RegEntryIter it;
	char label[40];

	if (hw_gate_rw(idx, "pcicfg", strcmp(sub, "write") == 0)) return;
	if (pci_load(idx)) return;

	if (strcmp(sub, "list") == 0 || strcmp(sub, "find") == 0)
	{
		unsigned long v = 0, dv = 0;
		int found = 0, find = sub[0] == 'f';
		if (find)
		{
			const char* colon = argc == 3 ? strchr(argv[2], ':') : NULL;
			char tmp[16];
			if (!colon || strlen(argv[2]) >= sizeof(tmp)) { vt_write(idx, "usage: pcicfg find <vendor:device>   (hex, e.g. 3d3d:0008)\r\n"); return; }
			strcpy(tmp, argv[2]);
			tmp[colon - argv[2]] = 0;
			if (parse_hex(tmp, &v) || parse_hex(colon + 1, &dv)) { vt_write(idx, "pcicfg: vendor and device are hex\r\n"); return; }
		}
		else vt_write(idx, " #  bus:dv.f vend:dev   class         name\r\n");
		d.n = 0;
		if (pci.iter_create(&it) != noErr) { vt_write(idx, "pcicfg: cannot read the Name Registry\r\n"); return; }
		while (pci_next(&it, &d))
		{
			if (!find || ((d.vendor & 0xFFFF) == v && (d.device & 0xFFFF) == dv))
			{
				pci_print(idx, &d);
				if (find && d.has_aa) pci_print_ranges(idx, &d);
				found++;
			}
			pci.id_dispose(&d.e);
		}
		pci.iter_dispose(&it);
		if (!found) printf_s(idx, "pcicfg: no %s\r\n", find ? "such device" : "PCI devices found");
		return;
	}

	if (strcmp(sub, "info") == 0 && argc == 3)
	{
		if (pci_open(idx, argv[2], &d)) return;
		pci_print(idx, &d);
		pci_print_ranges(idx, &d);
		pci.id_dispose(&d.e);
		return;
	}

	if (strcmp(sub, "dump") == 0 && argc == 3)
	{
		unsigned long off;
		if (pci_open(idx, argv[2], &d)) return;
		pci_label(&d, label, sizeof(label));
		runlog_line("pcicfg dump %s %s", label, d.name);
		for (off = 0; off < 256; off += 4)
		{
			UInt32 v = 0;
			OSStatus e = pci.read[2](&d.e, (LogicalAddress)off, &v);
			if (off % 16 == 0) printf_s(idx, "%02lX:", off);
			if (e != noErr) printf_s(idx, " (err %ld)", (long)e);
			else printf_s(idx, " %08lX", (unsigned long)v);
			if (off % 16 == 12) vt_write(idx, "\r\n");
		}
		pci.id_dispose(&d.e);
		return;
	}

	if ((strcmp(sub, "read") == 0 || strcmp(sub, "write") == 0) && argc >= 4)
	{
		struct hwopt o;
		char* pos[3];
		unsigned long off, value = 0, count, i;
		int write = sub[0] == 'w', np, width, k;
		/* skip the subcommand: hw_opts starts at argv[1] */
		np = hw_opts(argc - 1, argv + 1, &o, pos, 3);
		if (np != (write ? 3 : 2) || o.le >= 0 || o.t_ms >= 0 || o.ne || (write && o.n >= 0) ||
		    parse_hex(pos[1], &off) || (write && parse_hex(pos[2], &value)))
		{
			vt_write(idx, write ? "usage: pcicfg write [-b|-h|-w] <dev> <hex offset> <hex value>\r\n"
			                    : "usage: pcicfg read [-b|-h|-w] [-n count] <dev> <hex offset>\r\n");
			return;
		}
		width = o.width ? o.width : 4;
		k = width == 1 ? 0 : width == 2 ? 1 : 2;
		count = o.n > 0 ? (unsigned long)o.n : 1;
		if (off % width || off + count * width > 256 || (width < 4 && value >> (8 * width)))
		{
			vt_write(idx, "pcicfg: offset must be aligned and below 0x100, value must fit the width\r\n");
			return;
		}
		if (pci_open(idx, pos[0], &d)) return;
		pci_label(&d, label, sizeof(label));
		if (write)
		{
			OSStatus e;
			runlog_line("pcicfg write %s %02lX = %0*lX w%d", label, off, width * 2, value, width * 8);
			e = pci.write[k](&d.e, (LogicalAddress)off, value);
			if (e != noErr) printf_s(idx, "pcicfg: write failed (%ld)\r\n", (long)e);
			else printf_s(idx, "%s  %02lX <- %0*lX\r\n", label, off, width * 2, value);
		}
		else
		{
			runlog_line("pcicfg read %s %02lX w%d n=%lu", label, off, width * 8, count);
			for (i = 0; i < count; i++)
			{
				unsigned long o2 = off + i * width;
				OSStatus e;
				if (width == 1) { UInt8 v = 0; e = pci.read[0](&d.e, (LogicalAddress)o2, &v); value = v; }
				else if (width == 2) { UInt16 v = 0; e = pci.read[1](&d.e, (LogicalAddress)o2, &v); value = v; }
				else { UInt32 v = 0; e = pci.read[2](&d.e, (LogicalAddress)o2, &v); value = v; }
				if (e != noErr) { printf_s(idx, "pcicfg: read at %02lX failed (%ld)\r\n", o2, (long)e); break; }
				printf_s(idx, "%02lX: %0*lX\r\n", o2, width * 2, value);
			}
		}
		pci.id_dispose(&d.e);
		return;
	}

	vt_write(idx, "usage: pcicfg [list] | find <vendor:device> | info <dev> | dump <dev>\r\n"
	              "       pcicfg read [-b|-h|-w] [-n count] <dev> <hex offset>\r\n"
	              "       pcicfg write [-b|-h|-w] <dev> <hex offset> <hex value>\r\n"
	              "       <dev> = number from the list, vendor:device or bus:dev.fn\r\n");
	shell_set_status(idx, 2);
}

/* vramdump [-b BASE] -o OFFSET -n LENGTH -: raw bytes of a graphics card's
   frame buffer to stdout over ssh, also outside the visible screen (back
   buffers, textures). Only reads. BASE must be the pixel memory of a
   screen device (screeninfo; default the main screen), and the range must
   lie inside the PCI memory range that holds it (assigned-addresses +
   AAPL,address), so registers such as the Gamma bridge are never touched.
   At most 16 MB per call. A read, so allowed over ssh like peek. */
#define VRAMDUMP_MAX (16UL * 1024 * 1024)
static void cmd_vramdump(int idx, int argc, char* argv[])
{
	unsigned long base = 0, off = 0, len = 0, lo = 0, hi = 0, done;
	int have_b = 0, have_o = 0, have_n = 0, stdout_ok = 0, i, found = 0;
	GDHandle gd;
	struct pcidev d;
	RegEntryIter it;

	for (i = 1; i < argc; i++)
	{
		if (strcmp(argv[i], "-") == 0 && i == argc - 1) stdout_ok = 1;
		else if (i + 1 < argc && strcmp(argv[i], "-b") == 0) { if (parse_hex(argv[++i], &base)) break; have_b = 1; }
		else if (i + 1 < argc && strcmp(argv[i], "-o") == 0) { if (parse_hex(argv[++i], &off)) break; have_o = 1; }
		else if (i + 1 < argc && strcmp(argv[i], "-n") == 0) { if (parse_hex(argv[++i], &len)) break; have_n = 1; }
		else break;
	}
	if (i < argc || !stdout_ok || !have_o || !have_n || len == 0)
	{
		vt_write(idx, "usage: vramdump [-b base] -o offset -n length -   (hex; over ssh; see screeninfo)\r\n");
		return;
	}
	if (len > VRAMDUMP_MAX) { vt_write(idx, "vramdump: at most 0x1000000 bytes (16 MB) per call\r\n"); shell_set_status(idx, 1); return; }
	if (hw_gate_read(idx, "vramdump")) return;

	/* the base must be where a screen device's pixels start */
	if (!have_b)
	{
		gd = GetMainDevice();
		if (!gd || !(**gd).gdPMap) { vt_write(idx, "vramdump: no main screen\r\n"); shell_set_status(idx, 1); return; }
		base = (unsigned long)(**(**gd).gdPMap).baseAddr;
	}
	for (gd = GetDeviceList(); gd; gd = GetNextDevice(gd))
		if ((**gd).gdPMap && (unsigned long)(**(**gd).gdPMap).baseAddr == base) break;
	if (!gd) { printf_s(idx, "vramdump: 0x%08lX is not the pixel base of a screen (see screeninfo)\r\n", base); shell_set_status(idx, 1); return; }

	/* the PCI memory range (CPU side) that holds the base */
	if (pci_load(idx)) return;
	d.n = 0;
	if (pci.iter_create(&it) != noErr) { vt_write(idx, "vramdump: cannot read the Name Registry\r\n"); shell_set_status(idx, 1); return; }
	while (!found && pci_next(&it, &d))
	{
		unsigned char aa[16 * 20], al[16 * 4];
		RegPropertyValueSize naa = sizeof(aa), nal = sizeof(al);
		int k;
		if (pci.prop_get(&d.e, (const RegPropertyName*)"assigned-addresses", aa, &naa) != noErr) naa = 0;
		if (pci.prop_get(&d.e, (const RegPropertyName*)"AAPL,address", al, &nal) != noErr) nal = 0;
		for (k = 0; k < (int)(naa / 20) && k < (int)(nal / 4); k++)
		{
			unsigned long sp = (be32(aa + k * 20) >> 24) & 3, size = be32(aa + k * 20 + 16), cpu = be32(al + k * 4);
			if (sp == 2 && size && base >= cpu && base - cpu < size) { lo = cpu; hi = cpu + (size - 1); found = 1; break; }
		}
		pci.id_dispose(&d.e);
	}
	pci.iter_dispose(&it);
	if (!found) { printf_s(idx, "vramdump: no PCI memory range holds 0x%08lX; refused\r\n", base); shell_set_status(idx, 1); return; }
	if (off > hi - base || len - 1 > hi - base - off)
	{
		printf_s(idx, "vramdump: 0x%08lX+0x%lX+0x%lX goes past the range 0x%08lX-0x%08lX; refused\r\n", base, off, len, lo, hi);
		shell_set_status(idx, 1);
		return;
	}
	if (sshd_mac_write_raw(idx, (const void*)base, 0) == -2) { vt_write(idx, "vramdump: writes to stdout, only over ssh\r\n"); return; }
	for (done = 0; done < len; )
	{
		unsigned long n = len - done > 0x10000UL ? 0x10000UL : len - done;
		if (sshd_mac_write_raw(idx, (const void*)(base + off + done), (size_t)n) != 0) { shell_set_status(idx, 1); return; }
		done += n;
	}
}

/* ---- lastrun: how the previous run of SevenTTY ended ---- */

/* lastrun [-n lines] */
static void cmd_lastrun(int idx, int argc, char* argv[])
{
	unsigned long want = 20;
	const char* tail = runlog_prev_tail();
	const char* p;
	unsigned long lines = 0;
	int state = runlog_prev_state();

	if (argc == 3 && strcmp(argv[1], "-n") == 0 && parse_dec(argv[2], &want) == 0) ;
	else if (argc != 1) { vt_write(idx, "usage: lastrun [-n lines]\r\n"); return; }

	vt_write(idx, runlog_prev_summary());
	vt_write(idx, "\r\n");
	/* the last `want` lines of the previous run: count, then skip the rest */
	for (p = tail; *p; p++)
		if ((p == tail || p[-1] == '\r' || p[-1] == '\n') && *p != '\r' && *p != '\n') lines++;
	p = tail;
	while (lines > want && *p)
	{
		while (*p && *p != '\r' && *p != '\n') p++;
		while (*p == '\r' || *p == '\n') p++;
		lines--;
	}
	while (*p == '\r' || *p == '\n') p++;
	if (want > 0 && *p) vt_write(idx, "--- end of the previous run's log:\r\n");
	while (*p && want > 0)
	{
		const char* e = p;
		char line[330];
		int n;
		while (*e && *e != '\r' && *e != '\n') e++;
		n = (int)(e - p) < (int)sizeof(line) - 1 ? (int)(e - p) : (int)sizeof(line) - 1;
		memcpy(line, p, n);
		line[n] = 0;
		if (n) { vt_write(idx, line); vt_write(idx, "\r\n"); }
		p = e;
		while (*p == '\r' || *p == '\n') p++;
	}
	/* 1 when the previous run crashed, for scripts ("lastrun || ...") */
	shell_set_status(idx, state == 1 || state == 2);
}

/* ------------------------------------------------------------------ */
/* scp - SSH file copy (download and upload)                          */
/* ------------------------------------------------------------------ */

/* parse user@host:/path or user@host:port:/path into components.
   returns 1 if arg matches remote format, 0 otherwise. */
static int parse_scp_spec(const char* arg,
                           char* user, int user_max,
                           char* host, int host_max,
                           char* port, int port_max,
                           char* remote_path, int path_max)
{
	const char* at;
	const char* colon;
	const char* second_colon;
	int ulen, hlen;

	at = strchr(arg, '@');
	if (at == NULL) return 0;

	colon = strchr(at + 1, ':');
	if (colon == NULL) return 0;

	/* user */
	ulen = at - arg;
	if (ulen <= 0 || ulen >= user_max) return 0;
	memcpy(user, arg, ulen);
	user[ulen] = '\0';

	/* host */
	hlen = colon - (at + 1);
	if (hlen <= 0 || hlen >= host_max) return 0;
	memcpy(host, at + 1, hlen);
	host[hlen] = '\0';

	/* check for port: user@host:port:/path */
	second_colon = strchr(colon + 1, ':');
	if (second_colon != NULL && second_colon > colon + 1)
	{
		/* chars between first colon and second colon should be digits */
		const char* p;
		int all_digits = 1;
		int plen;

		for (p = colon + 1; p < second_colon; p++)
		{
			if (*p < '0' || *p > '9') { all_digits = 0; break; }
		}

		if (all_digits)
		{
			plen = second_colon - (colon + 1);
			if (plen >= port_max) return 0;
			memcpy(port, colon + 1, plen);
			port[plen] = '\0';
			colon = second_colon; /* advance past port */
		}
		else
		{
			strncpy(port, "22", port_max - 1);
			port[port_max - 1] = '\0';
		}
	}
	else
	{
		strncpy(port, "22", port_max - 1);
		port[port_max - 1] = '\0';
	}

	/* remote path: everything after the (final) colon */
	if (colon[1] == '\0') return 0; /* empty path */
	strncpy(remote_path, colon + 1, path_max - 1);
	remote_path[path_max - 1] = '\0';

	return 1;
}

/* extract basename from a remote path, truncate to 31 chars for HFS */
static void scp_basename(const char* remote_path, char* out, int out_max)
{
	const char* slash;
	int len;

	slash = strrchr(remote_path, '/');
	if (slash != NULL && slash[1] != '\0')
		slash++;
	else if (slash == NULL)
		slash = remote_path;
	else
		slash = remote_path; /* trailing slash — use whole thing */

	len = strlen(slash);
	if (len > 31) len = 31; /* HFS limit */
	if (len >= out_max) len = out_max - 1;
	memcpy(out, slash, len);
	out[len] = '\0';
}

/* Normalize remote path so ~ expansion isn't needed by the remote shell.
   SCP sink (scp -t) runs in the user's home, so ~ = "." and ~/foo = "foo".
   This lets us keep QUOTE_PATHS enabled for proper space/metachar escaping. */
static void scp_normalize_remote(char* path)
{
	if (path[0] == '~' && path[1] == '/')
		memmove(path, path + 2, strlen(path + 2) + 1);
	else if (path[0] == '~' && path[1] == '\0')
	{
		path[0] = '.';
	}
}

/* status of a transfer that stopped before its end: 130 after Ctrl-C,
   1 otherwise (the error line need not start with "scp: ") */
static void scp_fail_status(int idx)
{
	shell_set_status(idx, sessions[idx].thread_command == EXIT ? 130 : 1);
}

static void scp_download(int idx)
{
	struct session* s = &sessions[idx];
	struct ssh_auth_params auth;
	char hostname_buf[280]; /* "host:port" */
	libssh2_struct_stat sb;
	long io_buf_size = 32768L; /* larger SCP I/O chunks for better throughput */
	long total_read = 0;
	long next_progress_bytes = 0;
	long bytes_since_yield = 0;
	const long yield_step = 524288L; /* 512KB */
	int progress_live = 0;
	short out_ref = 0;
	int file_open = 0;
	unsigned char first_bytes[128];
	int first_bytes_len = 0;

	/* build auth params from session's snapshotted fields */
	snprintf(hostname_buf, sizeof(hostname_buf), "%s:%s", s->scp_host, s->scp_port);
	auth.hostname = hostname_buf;
	auth.host_only = s->scp_host;
	auth.port = atoi(s->scp_port);
	auth.username = s->scp_user;
	auth.password = s->scp_password;
	auth.pubkey_path = s->scp_pubkey_path;
	auth.privkey_path = s->scp_privkey_path;
	auth.use_key = s->scp_use_key;

	/* initialize Open Transport (idempotent, required before any OT calls) */
	if (InitOpenTransport() != noErr)
	{
		printf_s(idx, "scp: failed to initialize Open Transport\r\n");
		scp_fail_status(idx);
		return;
	}

	/* allocate OT buffers for SSH transport */
	s->recv_buffer = OTAllocMem(io_buf_size);
	s->send_buffer = OTAllocMem(io_buf_size);
	if (s->recv_buffer == NULL || s->send_buffer == NULL)
	{
		if (s->recv_buffer) { OTFreeMem(s->recv_buffer); s->recv_buffer = NULL; }
		if (s->send_buffer) { OTFreeMem(s->send_buffer); s->send_buffer = NULL; }
		printf_s(idx, "scp: failed to allocate buffers\r\n");
		scp_fail_status(idx);
		return;
	}

	/* connect + authenticate */
	if (!ssh_connect_and_auth(idx, &auth))
	{
		/* ssh_connect_and_auth cleaned up on failure */
		OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
		OTFreeMem(s->send_buffer); s->send_buffer = NULL;
		scp_fail_status(idx);
		return;
	}

	/* non-blocking mode: we handle EAGAIN retries ourselves */
	libssh2_session_set_blocking(s->ssh_session, 0);

	/* normalize ~ in remote path (SCP sink runs in home dir) so we can
	   keep QUOTE_PATHS enabled for proper space/metachar escaping */
	scp_normalize_remote(s->scp_remote_path);

	/* open SCP receive channel */
	memset(&sb, 0, sizeof(sb));
	while (1)
	{
		s->channel = libssh2_scp_recv2(s->ssh_session, s->scp_remote_path, &sb);
		if (s->channel != NULL) break;
		if (libssh2_session_last_errno(s->ssh_session) == LIBSSH2_ERROR_EAGAIN)
		{
			YieldToAnyThread();
			if (s->thread_command == EXIT) break;
			continue;
		}
		printf_s(idx, "scp: failed to open remote file: %s\r\n",
		         libssh2_error_string(libssh2_session_last_errno(s->ssh_session)));
		break;
	}

	if (s->channel == NULL)
	{
		end_connection(idx);
		OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
		OTFreeMem(s->send_buffer); s->send_buffer = NULL;
		scp_fail_status(idx);
		return;
	}

	/* create local file */
	{
		Str255 pname;
		int nlen = strlen(s->scp_local_path);
		OSErr ferr;

		if (nlen > 31) nlen = 31;
		pname[0] = nlen;
		memcpy(pname + 1, s->scp_local_path, nlen);

		ferr = HCreate(s->shell_vRefNum, s->shell_dirID, pname, 'SeT7', 'TEXT');
		if (ferr == dupFNErr)
		{
			/* file exists — overwrite */
			ferr = noErr;
		}
		if (ferr != noErr && ferr != dupFNErr)
		{
			printf_s(idx, "scp: failed to create file (err=%d)\r\n", (int)ferr);
			end_connection(idx);
			OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
			OTFreeMem(s->send_buffer); s->send_buffer = NULL;
			scp_fail_status(idx);
			return;
		}

		ferr = HOpenDF(s->shell_vRefNum, s->shell_dirID, pname, fsWrPerm, &out_ref);
		if (ferr != noErr)
		{
			printf_s(idx, "scp: failed to open file for writing (err=%d)\r\n", (int)ferr);
			end_connection(idx);
			OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
			OTFreeMem(s->send_buffer); s->send_buffer = NULL;
			scp_fail_status(idx);
			return;
		}
		file_open = 1;
	}

	/* read loop */
	{
		long file_size = (long)sb.st_size;
		long remaining = file_size;

		while (remaining > 0 && s->thread_command != EXIT)
		{
			long to_read = io_buf_size;
			ssize_t rc;
			long wcount;

			if (to_read > remaining) to_read = remaining;

			rc = libssh2_channel_read(s->channel, s->recv_buffer, to_read);
			if (rc == LIBSSH2_ERROR_EAGAIN)
			{
				YieldToAnyThread();
				continue;
			}
			if (rc < 0)
			{
				printf_s(idx, "\r\nscp: read error: %s\r\n", libssh2_error_string(rc));
				break;
			}
			if (rc == 0) break;

			/* capture first 128 bytes for type detection */
			if (first_bytes_len < 128)
			{
				int grab = 128 - first_bytes_len;
				if (grab > rc) grab = rc;
				memcpy(first_bytes + first_bytes_len, s->recv_buffer, grab);
				first_bytes_len += grab;
			}

			wcount = rc;
			FSWrite(out_ref, &wcount, s->recv_buffer);
			total_read += rc;
			remaining -= rc;
			bytes_since_yield += rc;

			if (transfer_progress_step(idx, total_read, file_size,
			                           &next_progress_bytes, &progress_live,
			                           !s->scp_no_progress, 0) ||
			    bytes_since_yield >= yield_step)
			{
				YieldToAnyThread();
				bytes_since_yield = 0;
			}
		}
	}

	/* close local file */
	if (file_open)
	{
		SetEOF(out_ref, total_read);
		FSClose(out_ref);
	}

	/* detect file type/creator */
	if (total_read > 0)
	{
		OSType ftype = 'TEXT';
		OSType fcreator = 'SeT7';
		Str255 pname;
		FInfo finfo;
		int nlen = strlen(s->scp_local_path);

		if (nlen > 31) nlen = 31;
		pname[0] = nlen;
		memcpy(pname + 1, s->scp_local_path, nlen);

		{
			long mb_data_len = 0, mb_rsrc_len = 0;
			if (!check_macbinary(first_bytes, first_bytes_len, &ftype, &fcreator,
			                     &mb_data_len, &mb_rsrc_len))
				lookup_ext_type(s->scp_local_path, &ftype, &fcreator);
		}

		if (HGetFInfo(s->shell_vRefNum, s->shell_dirID, pname, &finfo) == noErr)
		{
			finfo.fdType = ftype;
			finfo.fdCreator = fcreator;
			HSetFInfo(s->shell_vRefNum, s->shell_dirID, pname, &finfo);
		}
	}

	if (progress_live)
		vt_write(idx, "\r\n");

	/* status: 130 cancelled (Ctrl-C, as run), 1 incomplete, 0 done */
	if (s->thread_command == EXIT)
	{
		printf_s(idx, "scp: cancelled\r\n");
		shell_set_status(idx, 130);
	}
	else if (total_read < (long)sb.st_size)
	{
		printf_s(idx, "scp: download incomplete (%ld of %ld bytes) -> %s\r\n",
		         total_read, (long)sb.st_size, s->scp_local_path);
		shell_set_status(idx, 1);
	}
	else
	{
		printf_s(idx, "scp: downloaded %ld bytes -> %s\r\n", total_read, s->scp_local_path);
		shell_set_status(idx, 0);
	}

	/* cleanup: caller owns connection after successful auth */
	end_connection(idx);
	OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
	OTFreeMem(s->send_buffer); s->send_buffer = NULL;
}

static int scp_upload(int idx)
{
	struct session* s = &sessions[idx];
	struct ssh_auth_params auth;
	char hostname_buf[280];
	long io_buf_size = 32768L; /* larger SCP I/O chunks for better throughput */
	short in_ref = 0;
	long total_written = 0;
	long remaining = 0;
	long next_progress_bytes = 0;
	long bytes_since_yield = 0;
	const long yield_step = 524288L; /* 512KB */
	int progress_live = 0;
	int upload_ok = 1;

	/* open local file from pre-resolved FSSpec */
	{
		OSErr ferr = FSpOpenDF(&s->scp_local_spec, fsRdPerm, &in_ref);
		if (ferr != noErr)
		{
			printf_s(idx, "scp: failed to open local file (err=%d)\r\n", (int)ferr);
			scp_fail_status(idx);
			return 0;
		}
	}

	/* build auth params */
	snprintf(hostname_buf, sizeof(hostname_buf), "%s:%s", s->scp_host, s->scp_port);
	auth.hostname = hostname_buf;
	auth.host_only = s->scp_host;
	auth.port = atoi(s->scp_port);
	auth.username = s->scp_user;
	auth.password = s->scp_password;
	auth.pubkey_path = s->scp_pubkey_path;
	auth.privkey_path = s->scp_privkey_path;
	auth.use_key = s->scp_use_key;

	/* initialize Open Transport (idempotent, required before any OT calls) */
	if (InitOpenTransport() != noErr)
	{
		FSClose(in_ref);
		printf_s(idx, "scp: failed to initialize Open Transport\r\n");
		scp_fail_status(idx);
		return 0;
	}

	/* allocate OT buffers */
	s->recv_buffer = OTAllocMem(io_buf_size);
	s->send_buffer = OTAllocMem(io_buf_size);
	if (s->recv_buffer == NULL || s->send_buffer == NULL)
	{
		if (s->recv_buffer) { OTFreeMem(s->recv_buffer); s->recv_buffer = NULL; }
		if (s->send_buffer) { OTFreeMem(s->send_buffer); s->send_buffer = NULL; }
		FSClose(in_ref);
		printf_s(idx, "scp: failed to allocate buffers\r\n");
		scp_fail_status(idx);
		return 0;
	}

	/* connect + authenticate */
	if (!ssh_connect_and_auth(idx, &auth))
	{
		OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
		OTFreeMem(s->send_buffer); s->send_buffer = NULL;
		FSClose(in_ref);
		scp_fail_status(idx);
		return 0;
	}

	/* non-blocking mode: we handle EAGAIN retries ourselves */
	libssh2_session_set_blocking(s->ssh_session, 0);

	/* normalize ~ in remote path (SCP sink runs in home dir) so we can
	   keep QUOTE_PATHS enabled for proper space/metachar escaping */
	scp_normalize_remote(s->scp_remote_path);

	/* open SCP send channel */
	while (1)
	{
		s->channel = libssh2_scp_send_ex(s->ssh_session, s->scp_remote_path,
		                                  0644, s->scp_local_file_size, 0, 0);
		if (s->channel != NULL) break;
		if (libssh2_session_last_errno(s->ssh_session) == LIBSSH2_ERROR_EAGAIN)
		{
			YieldToAnyThread();
			if (s->thread_command == EXIT) break;
			continue;
		}
		printf_s(idx, "scp: failed to open remote path: %s\r\n",
		         libssh2_error_string(libssh2_session_last_errno(s->ssh_session)));
		break;
	}

	if (s->channel == NULL)
	{
		end_connection(idx);
		OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
		OTFreeMem(s->send_buffer); s->send_buffer = NULL;
		FSClose(in_ref);
		scp_fail_status(idx);
		return 0;
	}

	/* write loop */
	remaining = s->scp_local_file_size;
	while (remaining > 0 && s->thread_command != EXIT)
	{
		long to_read = io_buf_size;
		long rcount;
		char* ptr;
		long left;
		OSErr ferr;

		if (to_read > remaining) to_read = remaining;
		rcount = to_read;
		ferr = FSRead(in_ref, &rcount, s->send_buffer);
		if (ferr != noErr && ferr != eofErr)
		{
			printf_s(idx, "\r\nscp: local read error (err=%d)\r\n", (int)ferr);
			upload_ok = 0;
			break;
		}
		if (rcount == 0)
		{
			upload_ok = 0;
			break;
		}

		ptr = s->send_buffer;
		left = rcount;
		while (left > 0 && s->thread_command != EXIT)
		{
			ssize_t rc = libssh2_channel_write(s->channel, ptr, left);
			if (rc == LIBSSH2_ERROR_EAGAIN || rc == 0)
			{
				YieldToAnyThread();
				continue;
			}
			if (rc < 0)
			{
				printf_s(idx, "\r\nscp: write error: %s\r\n", libssh2_error_string(rc));
				upload_ok = 0;
				goto upload_done;
			}
			ptr += rc;
			left -= rc;
			total_written += rc;
			remaining -= rc;
			bytes_since_yield += rc;

			if (bytes_since_yield >= yield_step)
			{
				YieldToAnyThread();
				bytes_since_yield = 0;
			}
		}

		if (transfer_progress_step(idx, total_written, s->scp_local_file_size,
		                           &next_progress_bytes, &progress_live,
		                           !s->scp_no_progress, 1))
		{
			YieldToAnyThread();
			bytes_since_yield = 0;
		}
	}

upload_done:
	{
		int eof_rc;
		do {
			eof_rc = libssh2_channel_send_eof(s->channel);
			if (eof_rc == LIBSSH2_ERROR_EAGAIN) YieldToAnyThread();
		} while (eof_rc == LIBSSH2_ERROR_EAGAIN);
	}
	FSClose(in_ref);

	if (progress_live)
		vt_write(idx, "\r\n");

	/* status: 130 cancelled (Ctrl-C, as run), 1 incomplete, 0 done */
	if (s->thread_command == EXIT)
	{
		printf_s(idx, "scp: cancelled\r\n");
		shell_set_status(idx, 130);
	}
	else if (!upload_ok || remaining > 0)
	{
		printf_s(idx, "scp: upload incomplete (%ld bytes sent)\r\n", total_written);
		shell_set_status(idx, 1);
	}
	else
	{
		printf_s(idx, "scp: uploaded %ld bytes -> %s\r\n", total_written, s->scp_remote_path);
		shell_set_status(idx, 0);
	}

	end_connection(idx);
	OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
	OTFreeMem(s->send_buffer); s->send_buffer = NULL;

	return (upload_ok && remaining == 0 && s->thread_command != EXIT);
}

static void scp_upload_glob(int idx)
{
	struct session* s = &sessions[idx];
	CInfoPBRec pb;
	Str255 name;
	short gi;
	int count = 0;
	int fail_count = 0;
	char base_remote[512];

	copy_cstr_trunc(base_remote, sizeof(base_remote), s->scp_remote_path);

	for (gi = 1; s->thread_command != EXIT; gi++)
	{
		char name_c[256];
		int nl;
		FSSpec spec;
		short ref;
		long eof_size;
		OSErr ferr;
		int rlen;

		memset(&pb, 0, sizeof(pb));
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = s->scp_glob_vRefNum;
		pb.hFileInfo.ioDirID = s->scp_glob_dirID;
		pb.hFileInfo.ioFDirIndex = gi;
		if (PBGetCatInfoSync(&pb) != noErr) break;

		/* skip directories */
		if (pb.hFileInfo.ioFlAttrib & ioDirMask) continue;

		nl = name[0];
		if (nl > 255) nl = 255;
		memcpy(name_c, name + 1, nl);
		name_c[nl] = '\0';

		if (!glob_match(s->scp_glob_pattern, name_c)) continue;

		/* resolve file size */
		spec.vRefNum = s->scp_glob_vRefNum;
		spec.parID = s->scp_glob_dirID;
		spec.name[0] = name[0];
		memcpy(spec.name + 1, name + 1, name[0]);

		ferr = FSpOpenDF(&spec, fsRdPerm, &ref);
		if (ferr != noErr)
		{
			printf_s(idx, "scp: cannot open %s (err=%d)\r\n", name_c, (int)ferr);
			fail_count++;
			continue;
		}
		GetEOF(ref, &eof_size);
		FSClose(ref);

		s->scp_local_spec = spec;
		s->scp_local_file_size = eof_size;

		/* construct remote path: base + "/" + filename */
		copy_cstr_trunc(s->scp_remote_path, sizeof(s->scp_remote_path), base_remote);
		rlen = strlen(s->scp_remote_path);
		if (rlen > 0 && rlen < (int)sizeof(s->scp_remote_path) - 2
		    && s->scp_remote_path[rlen - 1] != '/')
		{
			s->scp_remote_path[rlen++] = '/';
			s->scp_remote_path[rlen] = '\0';
		}
		copy_cstr_trunc(s->scp_remote_path + rlen,
		                sizeof(s->scp_remote_path) - rlen, name_c);

		printf_s(idx, "scp: [%d] %s (%ld bytes)\r\n", count + fail_count + 1, name_c, eof_size);
		if (scp_upload(idx))
			count++;
		else
			fail_count++;
	}

	/* the summary line starts with "scp: ", which alone would mean
	   failure: set the status after it */
	if (s->thread_command == EXIT)
	{
		printf_s(idx, "scp: cancelled after %d file(s)\r\n", count);
		shell_set_status(idx, 130);
	}
	else if (count == 0 && fail_count == 0)
	{
		printf_s(idx, "scp: no matching files\r\n");
		shell_set_status(idx, 1);
	}
	else
	{
		printf_s(idx, "scp: %d file(s) uploaded (%d failed)\r\n", count, fail_count);
		shell_set_status(idx, fail_count == 0 ? 0 : 1);
	}
}

static void* scp_worker_thread(void* arg)
{
	int idx = (int)(long)arg;
	struct session* s = &sessions[idx];

	if (s->scp_direction == 0)
		scp_download(idx);
	else if (s->scp_glob_pattern[0] != '\0')
		scp_upload_glob(idx);
	else
		scp_upload(idx);

	/* the password or passphrase is not needed any more */
	memset(s->scp_password, 0, sizeof(s->scp_password));
	s->worker_mode = WORKER_NONE;
	s->thread_state = DONE;
	s->thread_command = WAIT;

	if (s->in_use && s->type == SESSION_LOCAL)
		shell_prompt(idx);

	return 0;
}

/* scp over ssh: ask the client in its terminal, never at the Mac. Key
   login uses the key files of the terminal's preferences (File >
   Connect); prefs is not changed. 1 = ok, 0 = cancelled, -1 = refused
   (message printed) */
static int scp_auth_terminal(int idx)
{
	struct session* s = &sessions[idx];
	char ans[4];
	int have_keys, use_key;

	/* refuse before any prompt: without a pty the answers would come
	   from the command's stdin, and the client would echo a password */
	if (!sshd_mac_has_tty(idx))
	{
		vt_write(idx, "scp: needs a terminal: use ssh -t\r\n");
		return -1;
	}
	have_keys = prefs.pubkey_path != NULL && prefs.pubkey_path[0] != '\0' &&
	            prefs.privkey_path != NULL && prefs.privkey_path[0] != '\0';
	use_key = prefs.auth_type == USE_KEY && have_keys;   /* the default */

	if (!shell_read_line(idx, use_key ? "scp: password or key? [p/K] " :
	                     "scp: password or key? [P/k] ", ans, sizeof(ans), 0,
	                     SRL_WAIT_TICKS))
		return 0;
	if (ans[0] == 'p' || ans[0] == 'P') use_key = 0;
	else if (ans[0] == 'k' || ans[0] == 'K') use_key = 1;
	else if (ans[0] != '\0')
	{
		vt_write(idx, "scp: answer p (password) or k (key)\r\n");
		return -1;
	}

	if (!use_key)
	{
		if (!shell_read_line(idx, "password: ", s->scp_password,
		                     sizeof(s->scp_password), SRL_SECRET, SRL_WAIT_TICKS))
			return 0;
		s->scp_use_key = 0;
		s->scp_pubkey_path[0] = '\0';
		s->scp_privkey_path[0] = '\0';
		return 1;
	}
	if (!have_keys)
	{
		vt_write(idx, "scp: no key files set; choose them once at the Mac "
		              "(File > Connect) or use a password\r\n");
		return -1;
	}
	if (!shell_read_line(idx, "key passphrase (Return for none): ", s->scp_password,
	                     sizeof(s->scp_password), SRL_SECRET, SRL_WAIT_TICKS))
		return 0;
	copy_cstr_trunc(s->scp_pubkey_path, sizeof(s->scp_pubkey_path), prefs.pubkey_path);
	copy_cstr_trunc(s->scp_privkey_path, sizeof(s->scp_privkey_path), prefs.privkey_path);
	s->scp_use_key = 1;
	return 1;
}

/* pick password or key, then read the credentials: in the client's
   terminal for an ssh login, else in dialogs at the Mac.
   populates s->scp_password, scp_pubkey_path, scp_privkey_path, scp_use_key.
   returns 1=ok 0=cancel -1=refused (message printed). */
static int scp_auth_prompt(int idx)
{
	struct session* s = &sessions[idx];
	int use_password;
	Str255 saved_pw;
	int saved_auth;
	char* saved_pubkey;
	char* saved_privkey;
	int ok;
	unsigned int plen;

	if (s->remote) return scp_auth_terminal(idx);

	/* dialog at the Mac (app.c): password or key */
	if (!scp_auth_dialog(&use_password)) return 0; /* cancel */

	/* save prefs state — password_dialog/key_dialog mutate prefs */
	memcpy(saved_pw, prefs.password, sizeof(Str255));
	saved_auth = prefs.auth_type;
	saved_pubkey = prefs.pubkey_path;
	saved_privkey = prefs.privkey_path;

	if (use_password)
	{
		/* clear prefs.password so dialog starts empty */
		prefs.password[0] = 0;
		ok = password_dialog(DLOG_PASSWORD);
		if (ok)
		{
			plen = (unsigned char)prefs.password[0];
			if (plen > sizeof(s->scp_password) - 1)
				plen = sizeof(s->scp_password) - 1;
			memcpy(s->scp_password, prefs.password + 1, plen);
			s->scp_password[plen] = '\0';
		}
		s->scp_use_key = 0;
		s->scp_pubkey_path[0] = '\0';
		s->scp_privkey_path[0] = '\0';
	}
	else
	{
		/* key_dialog: prompts for key files if not in prefs, then passphrase */
		ok = key_dialog();
		if (ok)
		{
			/* snapshot password (key passphrase) */
			plen = (unsigned char)prefs.password[0];
			if (plen > sizeof(s->scp_password) - 1)
				plen = sizeof(s->scp_password) - 1;
			memcpy(s->scp_password, prefs.password + 1, plen);
			s->scp_password[plen] = '\0';
				/* snapshot key paths */
				if (prefs.pubkey_path)
				{
					copy_cstr_trunc(s->scp_pubkey_path, sizeof(s->scp_pubkey_path), prefs.pubkey_path);
				}
				if (prefs.privkey_path)
				{
					copy_cstr_trunc(s->scp_privkey_path, sizeof(s->scp_privkey_path), prefs.privkey_path);
				}
			s->scp_use_key = 1;
		}
	}

	/* restore prefs state, freeing any new allocations from key_dialog */
	memcpy(prefs.password, saved_pw, sizeof(Str255));
	prefs.auth_type = saved_auth;
	if (prefs.pubkey_path != saved_pubkey)
	{
		free(prefs.pubkey_path);
		prefs.pubkey_path = saved_pubkey;
	}
	if (prefs.privkey_path != saved_privkey)
	{
		free(prefs.privkey_path);
		prefs.privkey_path = saved_privkey;
	}

	return ok;
}

static void cmd_scp(int idx, int argc, char** argv)
{
	struct session* s = &sessions[idx];
	ThreadID tid = kNoThreadID;
	OSErr err = noErr;
	int argi = 1;
	int no_progress = 0;
	char user[256], host[256], port[16], remote_path[512];
	int local_arg = -1;  /* which argv[] is the local file/name */

	if (argc < 2)
	{
		vt_write(idx, "usage: scp [-n] user@host:/path [local]\r\n");
		vt_write(idx, "       scp [-n] local user@host:/path\r\n");
		return;
	}

	/* parse -n flag */
	if (strcmp(argv[argi], "-n") == 0 || strcmp(argv[argi], "--no-progress") == 0)
	{
		no_progress = 1;
		argi++;
	}

	if (argi >= argc)
	{
		vt_write(idx, "usage: scp [-n] user@host:/path [local]\r\n");
		return;
	}

	/* guard: no worker already running */
	if (s->worker_mode != WORKER_NONE)
	{
		vt_write(idx, "scp: another worker is already active\r\n");
		return;
	}

	/* reap previous thread if DONE */
	if (s->thread_state == DONE && s->thread_id != kNoThreadID)
	{
		session_reap_thread(idx, 0);
		if (s->thread_id != kNoThreadID)
		{
			vt_write(idx, "scp: previous worker thread could not be reclaimed\r\n");
			return;
		}
	}

	if (local_shell_worker_active(s))
	{
		vt_write(idx, "scp: another local command is already running\r\n");
		return;
	}

	/* detect direction: which arg is the remote spec? */
	if (parse_scp_spec(argv[argi], user, 256, host, 256, port, 16, remote_path, 512))
	{
		/* first non-flag arg is remote -> download */
		s->scp_direction = 0;
		if (argi + 1 < argc)
			local_arg = argi + 1;
	}
	else if (argi + 1 < argc &&
	         parse_scp_spec(argv[argi + 1], user, 256, host, 256, port, 16, remote_path, 512))
	{
		/* second arg is remote -> upload */
		local_arg = argi;
		s->scp_direction = 1;
	}
	else
	{
		vt_write(idx, "scp: no valid user@host:/path argument found\r\n");
		return;
	}

	/* populate session SCP fields */
	copy_cstr_trunc(s->scp_user, sizeof(s->scp_user), user);
	copy_cstr_trunc(s->scp_host, sizeof(s->scp_host), host);
	copy_cstr_trunc(s->scp_port, sizeof(s->scp_port), port);
	copy_cstr_trunc(s->scp_remote_path, sizeof(s->scp_remote_path), remote_path);
	s->scp_no_progress = no_progress ? 1 : 0;

	if (s->scp_direction == 0)
	{
		/* download: set local filename */
		if (local_arg >= 0 &&
		    strcmp(argv[local_arg], ".") != 0 &&
		    strcmp(argv[local_arg], "./") != 0)
		{
			copy_cstr_trunc(s->scp_local_path, sizeof(s->scp_local_path), argv[local_arg]);
			/* truncate to 31 for HFS */
			if (strlen(s->scp_local_path) > 31)
				s->scp_local_path[31] = '\0';
		}
		else
		{
			/* no local name given, or "." — use basename of remote path */
			scp_basename(remote_path, s->scp_local_path, sizeof(s->scp_local_path));
		}
	}
	else if (is_glob(argv[local_arg]))
	{
		/* upload with glob: expand pattern, worker will iterate files */
		short gvRef;
		long gdID;
		const char* gpat;
		CInfoPBRec gpb;
		Str255 gname;
		short gi;
		int match_count = 0;

		if (glob_resolve_dir(idx, argv[local_arg], &gvRef, &gdID, &gpat) != 0)
		{
			printf_s(idx, "scp: invalid path: %s\r\n", argv[local_arg]);
			return;
		}

		/* count matches (files only) */
		for (gi = 1; ; gi++)
		{
			char nc[256];
			int nl;
			memset(&gpb, 0, sizeof(gpb));
			gpb.hFileInfo.ioNamePtr = gname;
			gpb.hFileInfo.ioVRefNum = gvRef;
			gpb.hFileInfo.ioDirID = gdID;
			gpb.hFileInfo.ioFDirIndex = gi;
			if (PBGetCatInfoSync(&gpb) != noErr) break;
			if (gpb.hFileInfo.ioFlAttrib & ioDirMask) continue;
			nl = gname[0];
			if (nl > 255) nl = 255;
			memcpy(nc, gname + 1, nl);
			nc[nl] = '\0';
			if (glob_match(gpat, nc)) match_count++;
		}

		if (match_count == 0)
		{
			printf_s(idx, "scp: no files matching '%s'\r\n", argv[local_arg]);
			return;
		}

		copy_cstr_trunc(s->scp_glob_pattern, sizeof(s->scp_glob_pattern), gpat);
		s->scp_glob_vRefNum = gvRef;
		s->scp_glob_dirID = gdID;

		printf_s(idx, "scp: %d file(s) matching '%s'\r\n", match_count, gpat);
	}
	else
	{
		/* upload: resolve single file */
		FSSpec spec;
		short ref;
		long eof_size;
		OSErr ferr;

		s->scp_glob_pattern[0] = '\0';

		if (resolve_path_alias(idx, argv[local_arg], &spec) != noErr)
		{
			printf_s(idx, "scp: file not found: %s\r\n", argv[local_arg]);
			return;
		}

		ferr = FSpOpenDF(&spec, fsRdPerm, &ref);
		if (ferr != noErr)
		{
			printf_s(idx, "scp: cannot open file (err=%d)\r\n", (int)ferr);
			return;
		}
		GetEOF(ref, &eof_size);
		FSClose(ref);

		s->scp_local_spec = spec;
		s->scp_local_file_size = eof_size;

		/* If remote path looks like a directory, append local filename.
		   libssh2 uses basename(remote_path) for the SCP C header filename,
		   so "~" alone would create a file literally named "~". */
		{
			const char* rp = s->scp_remote_path;
			int rlen = strlen(rp);
			int is_dir = 0;

			if (rlen == 0 || rp[rlen - 1] == '/')
				is_dir = 1;
			else if (strcmp(rp, "~") == 0 || strcmp(rp, ".") == 0 || strcmp(rp, "..") == 0)
				is_dir = 1;
			else if (rp[0] == '~' && rp[1] == '/' && rp[rlen - 1] == '/')
				is_dir = 1;

			if (is_dir)
			{
				const char* base;
				int space = sizeof(s->scp_remote_path) - rlen - 1;
				if (rlen > 0 && space > 0 && rp[rlen - 1] != '/')
				{
					s->scp_remote_path[rlen++] = '/';
					s->scp_remote_path[rlen] = '\0';
					space--;
				}
				/* extract basename from local arg (strip Mac path prefix) */
				base = strrchr(argv[local_arg], ':');
				base = base ? base + 1 : argv[local_arg];
				if (space > 0)
				{
					copy_cstr_trunc(s->scp_remote_path + rlen, space, base);
				}
			}
		}
	}

	/* prompt for auth method + credentials (runs on main thread) */
	{
		int r = scp_auth_prompt(idx);
		if (r < 0) { shell_set_status(idx, 1); return; }
		if (r == 0)
		{
			vt_write(idx, "scp: cancelled\r\n");
			shell_set_status(idx, 130);
			return;
		}
	}

	/* set up thread state */
	s->thread_command = READ;
	s->thread_state = OPEN;
	s->endpoint = kOTInvalidEndpointRef;

	err = NewThread(kCooperativeThread, scp_worker_thread,
	                (void*)(long)idx, THREAD_STACK_WORKER,
	                kCreateIfNeeded, NULL, &tid);
	if (err != noErr)
	{
		s->thread_command = WAIT;
		s->thread_state = DONE;
		s->thread_id = kNoThreadID;
		memset(s->scp_password, 0, sizeof(s->scp_password));
		printf_s(idx, "scp: failed to create worker thread (err=%d)\r\n", (int)err);
		return;
	}

	s->thread_id = tid;
	s->worker_mode = WORKER_SCP;
}

/* ------------------------------------------------------------------ */
/* realpath - resolve to full absolute path                           */
/* ------------------------------------------------------------------ */

/* get full colon path for a file FSSpec */
static void fsspec_to_path(FSSpec* spec, char* out, int maxlen)
{
	char dir_path[512];
	char name[64];
	int nlen;

	get_full_path(spec->vRefNum, spec->parID, dir_path, sizeof(dir_path));

	nlen = spec->name[0];
	if (nlen > 63) nlen = 63;
	memcpy(name, spec->name + 1, nlen);
	name[nlen] = '\0';

	if (strlen(dir_path) + strlen(name) < (size_t)maxlen)
	{
		strcpy(out, dir_path);
		strcat(out, name);
	}
	else
	{
		strncpy(out, "???", maxlen);
	}
}

static void cmd_realpath(int idx, int argc, char** argv)
{
	FSSpec spec;
	OSErr e;
	char path[512];

	if (argc < 2)
	{
		vt_write(idx, "usage: realpath <path>\r\n");
		return;
	}

	e = resolve_path_alias(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "realpath: not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	fsspec_to_path(&spec, path, sizeof(path));
	vt_write(idx, path);
	vt_write(idx, "\r\n");
}

/* ------------------------------------------------------------------ */
/* hostname - show Mac computer name from Sharing Setup               */
/* ------------------------------------------------------------------ */

static void cmd_hostname(int idx, int argc, char** argv)
{
	StringHandle h;

	(void)argc;
	(void)argv;

	h = GetString(-16413);
	if (h && *h && (*h)[0] > 0)
	{
		char name[256];
		int len = (*h)[0];
		memcpy(name, *h + 1, len);
		name[len] = '\0';
		vt_write(idx, name);
		vt_write(idx, "\r\n");
	}
	else
	{
		vt_write(idx, "(no name set)\r\n");
	}
}

/* ------------------------------------------------------------------ */
/* which - find an application by name                                */
/* ------------------------------------------------------------------ */

static void cmd_which(int idx, int argc, char** argv)
{
	FSSpec spec;
	FInfo finfo;
	OSErr e;
	char path[512];

	if (argc < 2)
	{
		vt_write(idx, "usage: which <command>\r\n");
		return;
	}

	/* try to resolve the argument as a path */
	e = resolve_path_alias(idx, argv[1], &spec);
	if (e == noErr && FSpGetFInfo(&spec, &finfo) == noErr && is_app_type(finfo.fdType))
	{
		fsspec_to_path(&spec, path, sizeof(path));
		vt_write(idx, path);
		vt_write(idx, "\r\n");
		return;
	}

	vt_write(idx, argv[1]);
	vt_write(idx, ": not found\r\n");
}

/* ------------------------------------------------------------------ */
/* ln -s / readlink - Mac alias creation and resolution               */
/* ------------------------------------------------------------------ */

#include <Resources.h>

static void cmd_ln(int idx, int argc, char** argv)
{
	int sym = 0;
	const char* target_path = NULL;
	const char* link_path = NULL;
	int argi;
	FSSpec target_spec, link_spec;
	AliasHandle alias;
	OSErr e;
	FInfo finfo;
	short res_ref;

	for (argi = 1; argi < argc; argi++)
	{
		if (strcmp(argv[argi], "-s") == 0)
			sym = 1;
		else if (!target_path)
			target_path = argv[argi];
		else
			link_path = argv[argi];
	}

	if (!target_path || !link_path)
	{
		vt_write(idx, "usage: ln -s <target> <alias>\r\n");
		return;
	}

	if (!sym)
	{
		vt_write(idx, "ln: only symbolic links (aliases) supported, use -s\r\n");
		return;
	}

	/* resolve target */
	e = resolve_path(idx, target_path, &target_spec);
	if (e != noErr)
	{
		vt_write(idx, "ln: target not found: ");
		vt_write(idx, target_path);
		vt_write(idx, "\r\n");
		return;
	}

	/* create alias record */
	e = NewAliasMinimal(&target_spec, &alias);
	if (e != noErr)
	{
		vt_write(idx, "ln: cannot create alias record\r\n");
		return;
	}

	/* create the alias file */
	{
		struct session* s = &sessions[idx];
		Str255 pname;
		int len = strlen(link_path);
		if (len > 31) len = 31;
		pname[0] = len;
		memcpy(pname + 1, link_path, len);

		/* try to resolve link_path; if it doesn't exist, create in cwd */
		e = resolve_path(idx, link_path, &link_spec);
		if (e == noErr)
		{
			/* file already exists */
			DisposeHandle((Handle)alias);
			vt_write(idx, "ln: file exists: ");
			vt_write(idx, link_path);
			vt_write(idx, "\r\n");
			return;
		}

		/* create the file */
		e = HCreate(s->shell_vRefNum, s->shell_dirID, pname, 'adrp', 'MACS');
		if (e != noErr)
		{
			DisposeHandle((Handle)alias);
			vt_write(idx, "ln: cannot create file\r\n");
			return;
		}

		e = FSMakeFSSpec(s->shell_vRefNum, s->shell_dirID, pname, &link_spec);
	}

	/* set kIsAlias flag */
	e = FSpGetFInfo(&link_spec, &finfo);
	if (e == noErr)
	{
		finfo.fdFlags |= kIsAlias;
		FSpSetFInfo(&link_spec, &finfo);
	}

	/* write alias record to resource fork */
	HCreateResFile(link_spec.vRefNum, link_spec.parID, link_spec.name);
	res_ref = FSpOpenResFile(&link_spec, fsRdWrPerm);
	if (res_ref != -1)
	{
		AddResource((Handle)alias, 'alis', 0, "\p");
		WriteResource((Handle)alias);
		CloseResFile(res_ref);
	}
	else
	{
		DisposeHandle((Handle)alias);
		vt_write(idx, "ln: cannot write alias resource\r\n");
	}
}

static void cmd_readlink(int idx, int argc, char** argv)
{
	FSSpec spec;
	OSErr e;
	Boolean isFolder, wasAlias;
	char path[512];

	if (argc < 2)
	{
		vt_write(idx, "usage: readlink <alias>\r\n");
		return;
	}

	e = resolve_path(idx, argv[1], &spec);
	if (e != noErr)
	{
		vt_write(idx, "readlink: not found: ");
		vt_write(idx, argv[1]);
		vt_write(idx, "\r\n");
		return;
	}

	/* check if it's actually an alias */
	{
		FInfo finfo;
		e = FSpGetFInfo(&spec, &finfo);
		if (e != noErr || !(finfo.fdFlags & kIsAlias))
		{
			vt_write(idx, "readlink: not an alias: ");
			vt_write(idx, argv[1]);
			vt_write(idx, "\r\n");
			return;
		}
	}

	e = ResolveAliasFile(&spec, true, &isFolder, &wasAlias);
	if (e != noErr)
	{
		vt_write(idx, "readlink: cannot resolve alias\r\n");
		return;
	}

	fsspec_to_path(&spec, path, sizeof(path));
	vt_write(idx, path);
	vt_write(idx, "\r\n");
}

static void cmd_help(int idx, int argc, char* argv[])
{
	static const char* help_lines[] = {
		"SevenTTY local shell - commands:",
		"",
		"  \033[1mFile operations:\033[0m",
		"    ls [-la] [path]    list directory",
		"    cd [path]          change directory",
		"    pwd                print working directory",
		"    cat <file>         show file contents",
		"    head [-n N] <file> show first N lines",
		"    tail [-n N] <file> show last N lines",
		"    grep [-ivnc] s f   search for string in file",
		"    hexdump <file>     hex + ASCII dump",
		"    strings [-n N] f   printable strings in file",
		"    xxd [-r] <file>    xxd-style dump (-r=reverse)",
		"    nl <file>          cat with line numbers",
		"    cut -d. -f1,3 f    extract delimited fields",
		"    fold [-w N] <file> wrap lines to N columns",
		"    rev <file>         reverse each line",
		"    cmp <f1> <f2>      compare two files",
		"    cp <src> <dst>     copy file (both forks)",
		"    mv <src> <dst>     rename, or move into a folder (same disk)",
		"    trash <path> ...   move files or folders to the Trash",
		"    rm [-i] <file>...  delete files (-i=confirm; rm * needs -f)",
		"    mkdir [-p] <path>  create directory (-p: and missing parents)",
		"    rmdir <dir>        remove empty directory",
		"    touch <file>       create or update timestamp",
		"    ln -s <tgt> <lnk>  create Mac alias",
		"    readlink <alias>   show alias target",
		"    realpath <path>    full absolute path",
		"    which <command>    find application path",
		"    wc [-lwc] <file>   line/word/byte count",
		"    rot13 <file>       ROT13 encode/decode",
		"    wildcards: * and ? match file names (cat *.txt, cp *.c Mapp,",
		"      ls sub/*.h); quote or write \\* to keep them as they are",
		"    dos2unix <file>    CRLF to LF (in-place)",
		"    unix2dos <file>    LF to CRLF (in-place)",
		"    mac2unix <file>    CR to LF (in-place)",
		"    unix2mac <file>    LF to CR (in-place)",
		"",
		"  \033[1mChecksums:\033[0m",
		"    md5sum <file>      MD5 hash",
		"    sha1sum <file>     SHA-1 hash",
		"    sha256sum <file>   SHA-256 hash",
		"    sha512sum <file>   SHA-512 hash",
		"    crc32 <file>       CRC32 checksum",
		"",
		"  \033[1mMac-specific:\033[0m",
		"    getinfo <file>     show full file info",
		"    chown TYPE:CREA f  set type/creator codes",
		"    settype TYPE f     set file type",
		"    setcreator CREA f  set file creator",
		"    chmod +w|-w f      unlock/lock file",
		"    chattr [+-]li f    set lock/invisible",
		"    label <0-7> f      set Finder label color",
		"",
		"  \033[1mSystem:\033[0m",
		"    basename <path>    filename part of path",
		"    dirname <path>     directory part of path",
		"    seq [first] last   print number sequence",
		"    sleep <s> / <n>ms  wait (0.5 = half a second)",
		"    echo [text...]     print text",
		"    clear              clear screen",
		"    df [-m|-h]         show disk usage",
		"    date               show date/time",
		"    uptime             time since boot",
		"    cal                calendar for this month",
		"    uname              show system info",
		"    hostname           computer name",
		"    free [-m|-h]       show memory usage",
		"    ps [-l]            list processes (-l: partition address, size, mode)",
		"    history            command history",
		"    open <path>        launch application",
		"    run [-t s] <app> [doc]  launch, wait until it quits",
		"    open -a <app> <doc> open documents in an application",
		"    quit <app> [-w s]  ask an application to quit",
		"    restart|shutdown   quit SevenTTY, then restart/shut down",
		"    ext [list]         list extensions/control panels",
		"    ext on|off <name>  move to/from the (Disabled) folder",
		"    ssh [user@]h[:p]   open SSH tab",
		"    sshd [start|stop]  SSH server (sshd help)",
		"    unbin <f.bin> [n]  extract MacBinary file",
		"    debinhex <f.hqx> [n] extract BinHex 4.0 file",
		"    rx <file>          save stdin (over ssh) as a file",
		"    tx [-r] <file>     a fork to stdout (over ssh)",
		"    macbin <file>      MacBinary to stdout (over ssh)",
		"    osa <script>|-f f|- run AppleScript",
		"    screenshot <f.bmp>|- main screen as BMP",
		"    screenshot -raw [-n N] -  screen memory as is (over ssh)",
		"    mouse [x y]        show or move the mouse pointer",
		"    click [-d] x y [mods]  click (-d double) with cmd/shift/opt/ctrl",
		"    drag x1 y1 x2 y2 [-h ms] [mods]  press, move, hold, release",
		"    key <k> ...        keys: return, tab, esc, up, cmd-q, a ...",
		"    key -t <text>      type text (ASCII, US layout)",
		"    screeninfo [-d]    screen devices: base, rowBytes, depth (-d: driver mode)",
		"    gestalt [SEL ...]  Gestalt values",
		"    rlist <f> [TYPE]   list resources",
		"    rget <f> TYPE id   resource bytes (stdout or -o file)",
		"  test bench (writes over ssh: 'sshd hw on' at the Mac; numbers are hex):",
		"    peek [-le] [-b|-h|-w] [-n N] <addr|name>   read",
		"    poke [-le] [-b|-h|-w] <addr|name> <value>  write",
		"    poll [-le] [-t ms] [-ne] <addr> <mask> <value>  wait for bits",
		"    membuf alloc [-n name] <size> | info | free | fill",
		"    pcicfg [list] | find v:d | info | read | write | dump",
		"    vramdump [-b B] -o O -n N -  frame buffer bytes (inside the card's PCI range)",
		"    regs [-a] <file>   named registers (peek GCommandStatus)",
		"    src [-e] <file>    run a file of commands, logged per line",
		"    lastrun [-n N]     how the previous run ended (crash?)",
		"    ticks              TickCount, uptime and milliseconds",
		"    tail -f <file>     follow a growing file",
		"    date -s \"Y-M-D h:m\" set the clock (or @unixtime)",
		"    unbin|debinhex -   unpack stdin (over ssh)",
		"    telnet <h> [port]  open telnet tab",
		"    wget [-n] <url>    HTTP/FTP download",
		"    scp [-n] u@h:/p [l]  SCP download",
		"    scp [-n] l u@h:/p    SCP upload",
		"    ftp get u@h:/path    FTP download",
		"    ftp put f u@h:/path  FTP upload",
		"    ftp ls u@h:/path/    FTP directory list",
		"    nc <host> <port>   raw TCP connection",
		"    host <hostname>    DNS lookup",
		"    ping <host> [port] TCP connect test",
		"    ifconfig           show network config",
		"    colors             display color test",
		"    help               this message",
		"    exit               close this tab",
		"",
		"  Paths: use / or : as separator, .. for parent",
		"  Run apps by path: ./SimpleText or /Apps/SimpleText",
		"  Tab completion works for commands and file names.",
		"  Scroll: Shift+PgUp/PgDn (page), Cmd+Up/Down (line)"
	};

	(void)argc;
	(void)argv;
	shell_paged_write(idx, help_lines, sizeof(help_lines) / sizeof(help_lines[0]));
}

/* ------------------------------------------------------------------ */
/* tab completion                                                     */
/* ------------------------------------------------------------------ */

/* unescape "\ " to " " in a path string */
static int path_unescape(const char* src, int src_len, char* dst, int dst_max)
{
	int di = 0;
	int si;
	for (si = 0; si < src_len && di < dst_max - 1; si++)
	{
		if (src[si] == '\\' && si + 1 < src_len && src[si + 1] == ' ')
		{
			dst[di++] = ' ';
			si++; /* skip the space */
		}
		else
		{
			dst[di++] = src[si];
		}
	}
	dst[di] = '\0';
	return di;
}

/* write a string to line buffer, escaping spaces with backslash */
static int escape_and_append(char* line, int pos, int max, const char* src, int src_len)
{
	int i, added = 0;
	for (i = 0; i < src_len && pos + added < max - 1; i++)
	{
		if (src[i] == ' ')
		{
			if (pos + added + 1 >= max - 1) break;
			line[pos + added] = '\\';
			added++;
			line[pos + added] = ' ';
			added++;
		}
		else
		{
			line[pos + added] = src[i];
			added++;
		}
	}
	return added;
}

static const char* shell_commands[] = {
	"basename", "cal", "cat", "cd", "chattr", "chmod", "chown", "clear", "click",
	"cls", "cmp", "colors", "copy", "cp", "crc32", "cut", "date", "debinhex", "del",
	"delete", "df", "dir", "dirname", "dos2unix", "drag", "echo", "exit", "ext", "file",
	"fixtype", "fold", "free", "ftp", "gestalt", "getinfo", "grep", "head", "help", "hexdump",
	"history", "host", "hostname", "ifconfig", "info", "label", "key", "lastrun", "less",
	"ln", "ls", "mac2unix", "macbin", "md", "md5sum", "membuf", "mkdir", "more", "mouse", "mv", "nc",
	"nl", "open", "osa", "pcicfg", "peek", "ping", "poke", "poll", "ps", "pwd", "quit", "rd", "readlink",
	"realpath", "reboot", "regs", "ren", "rename", "restart", "rev", "rget", "rlist", "rm", "rmdir", "rot13", "run", "rx", "scp", "seq",
	"screeninfo", "screenshot", "setcreator", "settype", "sha1sum", "sha256sum", "sha512sum", "shutdown", "sleep",
	"source", "src", "ssh", "sshd", "strings", "tail", "telnet", "ticks", "touch", "trash", "tx", "type", "unbin", "uname",
	"unix2dos", "unix2mac", "uptime", "vramdump", "wc", "wget", "which", "xxd"
};
#define NUM_SHELL_COMMANDS (sizeof(shell_commands) / sizeof(shell_commands[0]))

static void shell_complete(int idx)
{
	struct session* s = &sessions[idx];
	char* line = s->shell_line;
	int cpos = s->shell_cursor_pos; /* complete at cursor, not end of line */
	int len = s->shell_line_len;

	/* find the start of the word being completed, respecting quotes and escapes */
	int word_start = cpos;
	int in_quotes = 0;

	/* scan backwards: if we find an unmatched quote, the word starts after it */
	{
		int qi;
		int quote_pos = -1;
		int qcount = 0;
		for (qi = 0; qi < cpos; qi++)
		{
			if (line[qi] == '"' || line[qi] == '\'')
				qcount++;
		}
		if (qcount % 2 == 1)
		{
			/* odd number of quotes: we're inside a quoted string */
			for (qi = cpos - 1; qi >= 0; qi--)
			{
				if (line[qi] == '"' || line[qi] == '\'')
				{
					quote_pos = qi;
					break;
				}
			}
			if (quote_pos >= 0)
			{
				word_start = quote_pos + 1;
				in_quotes = 1;
			}
		}

		if (!in_quotes)
		{
			/* scan backward, treating "\ " as non-boundary */
			while (word_start > 0)
			{
				char prev = line[word_start - 1];
				if (prev == ' ' || prev == '\t')
				{
					/* check if this space is escaped */
					if (word_start >= 2 && line[word_start - 2] == '\\')
					{
						word_start -= 2; /* skip both \ and space */
						continue;
					}
					break; /* unescaped space: word boundary */
				}
				word_start--;
			}
		}
	}

	/* extract the raw word (may contain backslash-escapes) */
	char word_raw[256];
	int word_raw_len = cpos - word_start;
	if (word_raw_len > 255) return;
	memcpy(word_raw, line + word_start, word_raw_len);
	word_raw[word_raw_len] = '\0';

	/* unescape the word for path resolution */
	char word[256];
	int word_len = path_unescape(word_raw, word_raw_len, word, sizeof(word));

	/* check if we're completing the first word (command name) */
	{
		int is_first_word = 1;
		int fi;
		for (fi = 0; fi < word_start; fi++)
		{
			if (line[fi] != ' ' && line[fi] != '\t')
			{
				is_first_word = 0;
				break;
			}
		}

		if (is_first_word && word_raw_len > 0)
		{
			/* if word looks like a path, fall through to filesystem completion */
			int looks_like_path = (word[0] == '/' || word[0] == '.'
				|| memchr(word, '/', word_len) != NULL);

			if (!looks_like_path)
			{
			char cmd_match[64];
			int cmd_match_count = 0;
			int cmd_match_len = 0;
			int ci;

			for (ci = 0; ci < (int)NUM_SHELL_COMMANDS; ci++)
			{
				const char* cmd = shell_commands[ci];
				int pi;
				int matches = 1;
				for (pi = 0; pi < word_len && cmd[pi]; pi++)
				{
					if (tolower((unsigned char)word[pi]) != tolower((unsigned char)cmd[pi]))
					{
						matches = 0;
						break;
					}
				}
				if (!matches || pi < word_len) continue;

				cmd_match_count++;
				if (cmd_match_count == 1)
				{
					strncpy(cmd_match, cmd, sizeof(cmd_match) - 1);
					cmd_match[sizeof(cmd_match) - 1] = '\0';
					cmd_match_len = strlen(cmd_match);
				}
				else
				{
					/* find common prefix */
					int mi;
					for (mi = 0; mi < cmd_match_len && cmd[mi]; mi++)
					{
						if (tolower((unsigned char)cmd_match[mi]) != tolower((unsigned char)cmd[mi]))
						{
							cmd_match_len = mi;
							cmd_match[mi] = '\0';
							break;
						}
					}
					if (mi < cmd_match_len)
					{
						cmd_match_len = mi;
						cmd_match[mi] = '\0';
					}
				}
			}

			if (cmd_match_count == 0) return;

			/* insert completion suffix */
			if (cmd_match_len > word_len)
			{
				char* suffix = cmd_match + word_len;
				int suf_len = cmd_match_len - word_len;
				int tail_len = len - cpos;

				if (len + suf_len >= (int)sizeof(s->shell_line)) return;

				if (tail_len > 0)
					memmove(line + cpos + suf_len, line + cpos, tail_len);
				memcpy(line + cpos, suffix, suf_len);
				s->shell_line_len += suf_len;
				s->shell_cursor_pos = cpos + suf_len;
				line[s->shell_line_len] = '\0';

				vt_write_n(idx, line + cpos, suf_len + tail_len);
				if (tail_len > 0)
				{
					char esc[16];
					snprintf(esc, sizeof(esc), "\033[%dD", tail_len);
					vt_write(idx, esc);
				}
			}

			/* single match: append a space */
			if (cmd_match_count == 1)
			{
				int cur = s->shell_cursor_pos;
				int tail2 = s->shell_line_len - cur;
				if (s->shell_line_len < (int)sizeof(s->shell_line) - 1)
				{
					if (cur >= 0 && tail2 > 0)
						memmove(line + cur + 1, line + cur, tail2);
					line[cur] = ' ';
					s->shell_line_len++;
					s->shell_cursor_pos++;
					line[s->shell_line_len] = '\0';

					vt_write_n(idx, line + cur, 1 + tail2);
					if (tail2 > 0)
					{
						char esc[16];
						snprintf(esc, sizeof(esc), "\033[%dD", tail2);
						vt_write(idx, esc);
					}
				}
			}

			/* multiple matches, no more common prefix: show all */
			if (cmd_match_count > 1 && cmd_match_len <= word_len)
			{
				vt_write(idx, "\r\n");
				for (ci = 0; ci < (int)NUM_SHELL_COMMANDS; ci++)
				{
					const char* cmd = shell_commands[ci];
					int pi;
					int matches = 1;
					for (pi = 0; pi < word_len && cmd[pi]; pi++)
					{
						if (tolower((unsigned char)word[pi]) != tolower((unsigned char)cmd[pi]))
						{
							matches = 0;
							break;
						}
					}
					if (!matches || pi < word_len) continue;

					vt_write(idx, "  ");
					vt_write(idx, cmd);
					vt_write(idx, "\r\n");
				}

				shell_prompt(idx);
				vt_write(idx, line);
				if (s->shell_cursor_pos < s->shell_line_len)
				{
					char esc[16];
					snprintf(esc, sizeof(esc), "\033[%dD",
						s->shell_line_len - s->shell_cursor_pos);
					vt_write(idx, esc);
				}
			}

			return; /* command completion done, skip filesystem completion */
		} /* end if (!looks_like_path) */
		}
	}

	/* split word into directory part and filename prefix at last : or / */
	short comp_vRef = s->shell_vRefNum;
	long comp_dID = s->shell_dirID;
	char prefix[256];
	int prefix_len;
	int dir_part_len = 0; /* length of dir prefix in UNESCAPED word */

	{
		int last_sep = -1;
		int wi;
		for (wi = 0; wi < word_len; wi++)
		{
			if (word[wi] == ':' || word[wi] == '/')
				last_sep = wi;
		}

		if (last_sep >= 0)
		{
			/* resolve the directory portion */
			char dir_path[256];
			memcpy(dir_path, word, last_sep);
			dir_path[last_sep] = '\0';
			dir_part_len = last_sep + 1;

			FSSpec dir_spec;
			OSErr e = resolve_path_alias(idx, dir_path, &dir_spec);
			if (e != noErr || !is_directory(&dir_spec)) return;
			comp_vRef = dir_spec.vRefNum;
			comp_dID = get_dir_id(&dir_spec);

			prefix_len = word_len - dir_part_len;
			memcpy(prefix, word + dir_part_len, prefix_len);
			prefix[prefix_len] = '\0';
		}
		else
		{
			prefix_len = word_len;
			memcpy(prefix, word, prefix_len);
			prefix[prefix_len] = '\0';
		}
	}

	/* enumerate directory looking for matches */
	CInfoPBRec pb;
	Str255 name;
	short index;
	char match[256];
	int match_count = 0;
	int match_len = 0;

	for (index = 1; ; index++)
	{
		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = comp_vRef;
		pb.hFileInfo.ioDirID = comp_dID;
		pb.hFileInfo.ioFDirIndex = index;

		if (PBGetCatInfoSync(&pb) != noErr) break;

		char name_c[256];
		{
			int nl = name[0];
			if (nl > 255) nl = 255;
			memcpy(name_c, name + 1, nl);
			name_c[nl] = '\0';
		}

		/* case-insensitive prefix match (using unescaped prefix) */
		if (prefix_len > 0)
		{
			int pi;
			int matches = 1;
			for (pi = 0; pi < prefix_len && name_c[pi]; pi++)
			{
				if (tolower((unsigned char)prefix[pi]) != tolower((unsigned char)name_c[pi]))
				{
					matches = 0;
					break;
				}
			}
			/* also reject if name is shorter than prefix */
			if (!matches || pi < prefix_len) continue;
		}

		match_count++;
		if (match_count == 1)
		{
			strcpy(match, name_c);
			match_len = strlen(match);
		}
		else
		{
			/* multiple matches: find common prefix */
			int ci;
			for (ci = 0; ci < match_len && match[ci] && name_c[ci]; ci++)
			{
				if (tolower((unsigned char)match[ci]) != tolower((unsigned char)name_c[ci]))
				{
					match_len = ci;
					match[ci] = '\0';
					break;
				}
			}
			if (ci < match_len)
			{
				match_len = ci;
				match[ci] = '\0';
			}
		}
	}

	if (match_count == 0) return;

	/* complete: insert the suffix (match chars beyond prefix) at cursor */
	if (match_len > prefix_len)
	{
		char* suffix = match + prefix_len;
		int suf_len = match_len - prefix_len;

		/* figure out how many escaped chars we'll insert */
		char esc_buf[256];
		int added = escape_and_append(esc_buf, 0,
			(int)sizeof(esc_buf), suffix, suf_len);

		int tail_len = len - cpos; /* chars after cursor */
		if (len + added >= (int)sizeof(s->shell_line)) return;

		/* shift tail right to make room */
		if (tail_len > 0)
			memmove(line + cpos + added, line + cpos, tail_len);

		/* insert escaped completion */
		memcpy(line + cpos, esc_buf, added);
		s->shell_line_len += added;
		s->shell_cursor_pos = cpos + added;
		line[s->shell_line_len] = '\0';

		/* redraw: echo inserted text + tail, then move cursor back over tail */
		vt_write_n(idx, line + cpos, added + tail_len);
		if (tail_len > 0)
		{
			char esc[16];
			snprintf(esc, sizeof(esc), "\033[%dD", tail_len);
			vt_write(idx, esc);
		}
	}

	/* if single match, check if it's a directory and add : separator */
	if (match_count == 1 && match_len >= prefix_len)
	{
		char full_match[512];
		if (dir_part_len > 0)
		{
			memcpy(full_match, word, dir_part_len);
			strcpy(full_match + dir_part_len, match);
		}
		else
		{
			strcpy(full_match, match);
		}

		FSSpec spec;
		OSErr e = resolve_path_alias(idx, full_match, &spec);
		if (e == noErr && is_directory(&spec))
		{
			int cur = s->shell_cursor_pos;
			int tail2 = s->shell_line_len - cur;
			if (s->shell_line_len < (int)sizeof(s->shell_line) - 1)
			{
				if (cur >= 0 && tail2 > 0)
					memmove(line + cur + 1, line + cur, tail2);
				line[cur] = ':';
				s->shell_line_len++;
				s->shell_cursor_pos++;
				line[s->shell_line_len] = '\0';

				/* redraw : + tail, move cursor back */
				vt_write_n(idx, line + cur, 1 + tail2);
				if (tail2 > 0)
				{
					char esc[16];
					snprintf(esc, sizeof(esc), "\033[%dD", tail2);
					vt_write(idx, esc);
				}
			}
		}
	}

	if (match_count > 1 && match_len <= prefix_len)
	{
		/* show all matches */
		vt_write(idx, "\r\n");

		for (index = 1; ; index++)
		{
			memset(&pb, 0, sizeof(pb));
			name[0] = 0;
			pb.hFileInfo.ioNamePtr = name;
			pb.hFileInfo.ioVRefNum = comp_vRef;
			pb.hFileInfo.ioDirID = comp_dID;
			pb.hFileInfo.ioFDirIndex = index;

			if (PBGetCatInfoSync(&pb) != noErr) break;

			char name_c[256];
			{
				int nl = name[0];
				if (nl > 255) nl = 255;
				memcpy(name_c, name + 1, nl);
				name_c[nl] = '\0';
			}

			if (prefix_len > 0)
			{
				int pi;
				int matches = 1;
				for (pi = 0; pi < prefix_len && name_c[pi]; pi++)
				{
					if (tolower((unsigned char)prefix[pi]) != tolower((unsigned char)name_c[pi]))
					{
						matches = 0;
						break;
					}
				}
				if (!matches || pi < prefix_len) continue;
			}

			vt_write(idx, "  ");
			vt_write(idx, name_c);
			vt_write(idx, "\r\n");
		}

		/* reprint prompt and current line, restore cursor position */
		shell_prompt(idx);
		vt_write(idx, line);
		if (s->shell_cursor_pos < s->shell_line_len)
		{
			char esc[16];
			snprintf(esc, sizeof(esc), "\033[%dD", s->shell_line_len - s->shell_cursor_pos);
			vt_write(idx, esc);
		}
	}
}

/* ------------------------------------------------------------------ */
/* command dispatch                                                   */
/* ------------------------------------------------------------------ */

/* open a file for output redirection.
   mode: 0 = truncate (>), 1 = append (>>).
   returns file refnum or 0 on failure. */
static short redir_open(int idx, const char* path, int append)
{
	struct session* s = &sessions[idx];
	FSSpec spec;
	OSErr e;
	short refnum = 0;

	e = resolve_path(idx, path, &spec);
	if (e == fnfErr)
	{
		/* create it */
		e = FSpCreate(&spec, 'SeT7', 'TEXT', smSystemScript);
		if (e != noErr)
		{
			vt_write(idx, "redirect: cannot create file\r\n");
			return 0;
		}
	}
	else if (e != noErr)
	{
		vt_write(idx, "redirect: bad path\r\n");
		return 0;
	}

	e = FSpOpenDF(&spec, fsRdWrPerm, &refnum);
	if (e != noErr)
	{
		vt_write(idx, "redirect: cannot open file\r\n");
		return 0;
	}

	if (append)
		SetFPos(refnum, fsFromLEOF, 0);
	else
		SetEOF(refnum, 0);

	return refnum;
}

static void redir_close(int idx)
{
	struct session* s = &sessions[idx];
	if (s->redir_refnum != 0)
	{
		FSClose(s->redir_refnum);
		s->redir_refnum = 0;
		s->redir_quiet = 0;
	}
}

/* ------------------------------------------------------------------ */
/* command lists: a ; b, a && b, a || b                               */
/* ------------------------------------------------------------------ */

/* A list runs one command at a time. A command that starts a worker
   (wget, run, rx ...) returns at once; the list then waits, and
   shell_idle() continues it when the worker is done. */
static struct
{
	int active;
	char buf[SHELL_LINE_MAX];
	int pos;
	char op;            /* operator before the next command: ';', '&', '|' */
} chain[MAX_SESSIONS];

int shell_chain_pending(int idx)
{
	return idx >= 0 && idx < MAX_SESSIONS && chain[idx].active;
}

/* next command of the list into out; returns the operator after it
   (';', '&', '|') or 0 at the end. Quotes and \x are kept as they are. */
static char chain_next(int idx, char* out, int max)
{
	char* b = chain[idx].buf;
	int i = chain[idx].pos, o = 0;
	char q = 0, op = 0;
	while (b[i])
	{
		char c = b[i];
		if (q) { if (c == q) q = 0; }
		else if (c == '"' || c == '\'') q = c;
		else if (c == '\\' && b[i + 1]) { if (o < max - 2) { out[o++] = c; out[o++] = b[i + 1]; } i += 2; continue; }
		else if (c == ';') { op = ';'; i++; break; }
		else if ((c == '&' || c == '|') && b[i + 1] == c) { op = c; i += 2; break; }
		if (o < max - 1) out[o++] = c;
		i++;
	}
	out[o] = 0;
	chain[idx].pos = i;
	return op;
}

/* ---- run log: BEGIN/END around every input line (see runlog.h) ---- */

static int rl_open[MAX_SESSIONS];
static unsigned long rl_t0[MAX_SESSIONS];

/* lines with a password are not written to disk */
static const char* rl_text(const char* line)
{
	return strstr(line, "password") ? "(line with 'password', not logged)" : line;
}

static void rl_begin(int idx, const char* line)
{
	rl_open[idx] = 1;
	rl_t0[idx] = TickCount();
	runlog_line("BEGIN #%d %s: %s", idx, sessions[idx].remote ? "ssh" : "local", rl_text(line));
}

static void rl_end(int idx)
{
	if (!rl_open[idx]) return;
	rl_open[idx] = 0;
	runlog_line("END #%d status %d (%lu ms)", idx, shell_get_status(idx), (TickCount() - rl_t0[idx]) * 50 / 3);
}

/* ---- src: run a text file of commands, one line at a time ---- */

/* The script feeds the list machinery: when the current line is done,
   shell_chain_step asks script_next for the next one. What followed
   "src" on its own line ("src a && echo ok") runs after the script. */
static struct
{
	int active;
	Ptr text;
	long len, pos;
	int line_no, last_run, stop_on_error;
	char name[64];
	char rest[512];          /* the rest of the list "src" was in */
	char rest_op;
} script[MAX_SESSIONS];

static void script_free(int idx)
{
	if (script[idx].text) DisposePtr(script[idx].text);
	script[idx].text = NULL;
	script[idx].active = 0;
}

/* the script is done: continue with the rest of the list; 1 = there is more */
static int script_end(int idx)
{
	script_free(idx);
	copy_cstr_trunc(chain[idx].buf, sizeof(chain[idx].buf), script[idx].rest);
	chain[idx].pos = 0;
	chain[idx].op = script[idx].rest_op;
	return chain[idx].buf[0] != 0;
}

/* Ctrl-C or a new input line while a script was running */
static void script_abort(int idx)
{
	runlog_line("src %s: stopped at line %d", script[idx].name, script[idx].last_run);
	script_free(idx);
}

/* load the next line into the list buffer; 1 = there is something to run */
static int script_next(int idx)
{
	char* t = script[idx].text;
	if (script[idx].stop_on_error && script[idx].last_run > 0 && shell_get_status(idx) != 0)
	{
		int st_now = shell_get_status(idx);
		printf_s(idx, "src: %s line %d failed (status %d), stopping\r\n", script[idx].name, script[idx].last_run, st_now);
		runlog_line("src %s: stopped at line %d, status %d", script[idx].name, script[idx].last_run, st_now);
		shell_set_status(idx, st_now);
		return script_end(idx);
	}
	while (script[idx].pos < script[idx].len)
	{
		long a = script[idx].pos, e = a;
		int n;
		while (e < script[idx].len && t[e] != '\r' && t[e] != '\n') e++;
		script[idx].pos = e;
		if (e < script[idx].len && t[e] == '\r') script[idx].pos++;
		if (script[idx].pos < script[idx].len && t[script[idx].pos] == '\n') script[idx].pos++;
		script[idx].line_no++;
		while (a < e && (t[a] == ' ' || t[a] == '\t')) a++;
		while (e > a && (t[e - 1] == ' ' || t[e - 1] == '\t')) e--;
		if (a == e || t[a] == '#') continue;
		n = (int)(e - a);
		if (n >= (int)sizeof(chain[idx].buf))
		{
			printf_s(idx, "src: %s line %d is too long\r\n", script[idx].name, script[idx].line_no);
			return script_end(idx);
		}
		memcpy(chain[idx].buf, t + a, n);
		chain[idx].buf[n] = 0;
		chain[idx].pos = 0;
		chain[idx].op = ';';
		script[idx].last_run = script[idx].line_no;
		runlog_line("src %s:%d> %s", script[idx].name, script[idx].line_no, rl_text(chain[idx].buf));
		return 1;
	}
	runlog_line("src %s: done, status %d", script[idx].name, shell_get_status(idx));
	return script_end(idx);
}

/* src [-e] <file>: -e stops at the first command with a non-zero status */
static void cmd_src(int idx, int argc, char* argv[])
{
	int stop = argc == 3 && strcmp(argv[1], "-e") == 0;
	long len;
	Ptr text;
	if (argc != 2 + stop) { vt_write(idx, "usage: src [-e] <file>\r\n"); return; }
	if (script[idx].active) { vt_write(idx, "src: a script is already running in this tab\r\n"); return; }
	if (!chain[idx].active) { vt_write(idx, "src: only as a shell command\r\n"); return; }
	text = read_text_file(idx, "src", argv[argc - 1], 65536, &len);
	if (!text) return;
	script[idx].active = 1;
	script[idx].text = text;
	script[idx].len = len;
	script[idx].pos = 0;
	script[idx].line_no = 0;
	script[idx].last_run = 0;
	script[idx].stop_on_error = stop;
	copy_cstr_trunc(script[idx].name, sizeof(script[idx].name), argv[argc - 1]);
	/* the rest of the current list waits until the script is done */
	copy_cstr_trunc(script[idx].rest, sizeof(script[idx].rest), chain[idx].buf + chain[idx].pos);
	script[idx].rest_op = chain[idx].op;
	chain[idx].buf[0] = 0;
	chain[idx].pos = 0;
	shell_set_status(idx, 0);
}

static void shell_chain_step(int idx)
{
	struct session* s = &sessions[idx];
	char seg[SHELL_LINE_MAX];   /* as big as chain.buf: a part always fits */
	while (chain[idx].active && s->in_use)
	{
		char before, after;
		int run;
		char* p;

		if (s->worker_mode == WORKER_NC || local_shell_worker_active(s)) return;   /* wait */
		if (s->thread_state == DONE && s->thread_id != kNoThreadID)
		{
			session_reap_thread(idx, 0);
			if (s->thread_id != kNoThreadID) return;
		}

		if (!chain[idx].buf[chain[idx].pos])
		{
			/* one script line per pass of the main loop, so sshd output,
			   other tabs and Ctrl-C get a turn between lines */
			if (script[idx].active && script_next(idx)) { if (script[idx].active) return; continue; }
			chain[idx].active = 0;
			rl_end(idx);
			break;
		}
		before = chain[idx].op;
		after = chain_next(idx, seg, sizeof(seg));
		chain[idx].op = after ? after : ';';

		run = before == ';' || (before == '&' && shell_get_status(idx) == 0) ||
		      (before == '|' && shell_get_status(idx) != 0);
		for (p = seg; *p == ' ' || *p == '\t'; p++) ;
		if (run && *p) shell_execute_one(idx, p);
		/* a skipped command leaves the status as it was */
	}
}

/* a whole input line: a single command or a list */
static void shell_execute(int idx, char* line)
{
	const char* p;
	if (idx < 0 || idx >= MAX_SESSIONS) return;
	if (script[idx].active) script_abort(idx);
	rl_end(idx);
	if (strlen(line) >= sizeof(chain[idx].buf))
	{
		/* never run a cut-off line (a shortened path could name another file) */
		printf_s(idx, "line too long (%d characters, at most %d)\r\n",
		         (int)strlen(line), (int)sizeof(chain[idx].buf) - 1);
		shell_set_status(idx, 2);
		return;
	}
	for (p = line; *p == ' ' || *p == '\t'; p++) ;
	if (*p) rl_begin(idx, line);
	copy_cstr_trunc(chain[idx].buf, sizeof(chain[idx].buf), line);
	chain[idx].pos = 0;
	chain[idx].op = ';';
	chain[idx].active = 1;
	shell_chain_step(idx);
}

/* from the main loop: continue lists whose worker has finished */
static void shell_chain_idle(void)
{
	int i;
	for (i = 0; i < MAX_SESSIONS; i++)
	{
		struct session* s = &sessions[i];
		if (!chain[i].active)
		{
			/* stopped by Ctrl-C or a closed tab */
			if (script[i].active) script_abort(i);
			rl_end(i);
			continue;
		}
		if (!s->in_use) { chain[i].active = 0; continue; }
		shell_chain_step(i);
		/* the list is done: the prompt the worker skipped (local tabs only;
		   an ssh exec tab has no prompt) */
		if (!chain[i].active && s->in_use && s->remote != 2 && s->worker_mode != WORKER_NC)
			shell_prompt(i);
	}
}

/* $membuf.<name>.phys/.log/.size and $? (status of the last command).
   Other $ signs, and anything in single quotes, stay as they are.
   -1 (after a message) for an unknown buffer */
static int expand_vars(int idx, const char* in, char* out, int max)
{
	int o = 0;
	char q = 0;
	while (*in)
	{
		char c = *in;
		if (c == '\'' ) q = !q;
		if (c == '$' && !q && (in[1] == '?' || strncmp(in + 1, "membuf.", 7) == 0))
		{
			char name[48], val[16];
			int n = 0, k;
			in++;
			if (*in == '?') { snprintf(val, sizeof(val), "%d", shell_get_status(idx)); in++; }
			else
			{
				while ((isalnum((unsigned char)*in) || *in == '_' || *in == '.') && n < (int)sizeof(name) - 1) name[n++] = *in++;
				if (n > 0 && name[n - 1] == '.') { n--; in--; }   /* a trailing dot is punctuation */
				name[n] = 0;
				if (membuf_var(name, val, sizeof(val)))
				{
					printf_s(idx, "%s: no such buffer ($%s; 'membuf info' lists them)\r\n", "membuf", name);
					return -1;
				}
			}
			for (k = 0; val[k]; k++)
			{
				if (o >= max - 1) goto too_long;
				out[o++] = val[k];
			}
			continue;
		}
		if (o >= max - 1) goto too_long;
		out[o++] = c;
		in++;
	}
	out[o] = 0;
	return 0;
too_long:
	printf_s(idx, "command too long (at most %d characters)\r\n", max - 1);
	return -1;
}

/* ------------------------------------------------------------------ */
/* wildcards: * and ? in arguments                                     */
/* ------------------------------------------------------------------ */

/* Arguments with * or ? (not quoted, not escaped as \* \?) are matched
   against the names in their folder, as Unix shells do: *.txt,
   sub/ *.c (without the space), HD:Projekt:*.h, ../a?.bin.  Case does not matter,
   invisible files are skipped and so are names starting with "." unless
   the pattern does.  Wildcards work in the last part only.  A pattern
   that matches nothing is passed on unchanged (the command then says
   "not found").  Commands that take one file are run once per match. */

#define GLOB_MAX_NAMES 512
#define GLOB_BUF_SIZE  16384

enum { GLOB_NONE, GLOB_INLINE, GLOB_EACH };

struct glob_job {
	int mode;
	int status;            /* for a refused line */
	char* buf; size_t used;
	char** names; int nnames;
	char** argv; int argc; /* GLOB_INLINE: the whole line; GLOB_EACH: argv[slot] is replaced */
	int slot;
	int header;            /* print "==> name <==" before each file */
};

/* arguments are not file names (addresses, URLs, AppleScript, numbers) */
static const char* const glob_raw_cmds[] = {
	"ftp", "scp", "wget", "ssh", "telnet", "nc", "host", "ping", "osa", "sshd",
	"help", "?", "history", "seq", "peek", "poke", "pcicfg", "poll", "membuf", "vramdump",
	"regs", "gestalt", "date", "cal", "sleep", "ticks", "expr",
	"mouse", "click", "drag", "key", NULL
};
/* take one file: run once per match */
static const char* const glob_each_cmds[] = {
	"cat", "more", "less", "type", "touch", "getinfo", "info", "file", "chown",
	"settype", "setcreator", "chmod", "chattr", "label", "md5sum", "sha1sum",
	"sha256sum", "sha512sum", "crc32", "wc", "head", "hexdump", "strings", "nl",
	"rev", "dos2unix", "unix2dos", "mac2unix", "unix2mac", "fold", "xxd", "cut",
	"grep", "realpath", "macbin", "debinhex", "unbin", "tx", "open", "rmdir",
	"cp", "copy", "mv", "ren", "rename", NULL
};
/* print a header per file when there are several */
static const char* const glob_header_cmds[] = {
	"head", "hexdump", "strings", "nl", "rev", "fold", "xxd", "cut", "grep", NULL
};

static int glob_in(const char* cmd, const char* const* list)
{
	for (; *list; list++) if (strcmp(cmd, *list) == 0) return 1;
	return 0;
}

static int glob_add(struct glob_job* g, const char* a, const char* b)
{
	size_t la = strlen(a), lb = b ? strlen(b) : 0;
	if (g->nnames >= GLOB_MAX_NAMES || g->used + la + lb + 1 > GLOB_BUF_SIZE) return -1;
	g->names[g->nnames++] = g->buf + g->used;
	memcpy(g->buf + g->used, a, la);
	if (lb) memcpy(g->buf + g->used + la, b, lb);
	g->used += la + lb;
	g->buf[g->used++] = '\0';
	return 0;
}

/* the part after the last / or : */
static const char* glob_last_part(const char* arg)
{
	const char* p = arg;
	const char* q;
	for (q = arg; *q; q++) if (*q == '/' || *q == ':') p = q + 1;
	return p;
}

/* add the matches of one pattern; the number added, or -1 when full */
static int glob_expand(int idx, const char* arg, struct glob_job* g)
{
	struct session* s = &sessions[idx];
	const char* pat = glob_last_part(arg);
	char dir[256];
	short vref = s->shell_vRefNum;
	long dirid = s->shell_dirID;
	short index;
	int found = 0;
	size_t dl = (size_t)(pat - arg);

	if (!is_glob(pat) || dl >= sizeof(dir)) return 0;
	memcpy(dir, arg, dl);
	dir[dl] = '\0';
	if (is_glob(dir)) return 0;   /* wildcards in folder names: not supported */
	if (dl > 0)
	{
		char d2[256];
		FSSpec spec;
		strcpy(d2, dir);
		if (d2[dl - 1] == '/') d2[dl - 1] = '\0';   /* "sub/" -> "sub", "/" -> here */
		if (d2[0])
		{
			if (resolve_path_alias(idx, d2, &spec) != noErr || !is_directory(&spec)) return 0;
			vref = spec.vRefNum;
			dirid = get_dir_id(&spec);
		}
	}

	for (index = 1; ; index++)
	{
		CInfoPBRec pb;
		Str255 name;
		char nc[256];
		int invis;

		memset(&pb, 0, sizeof(pb));
		name[0] = 0;
		pb.hFileInfo.ioNamePtr = name;
		pb.hFileInfo.ioVRefNum = vref;
		pb.hFileInfo.ioDirID = dirid;
		pb.hFileInfo.ioFDirIndex = index;
		if (PBGetCatInfoSync(&pb) != noErr) break;
		memcpy(nc, name + 1, name[0]);
		nc[name[0]] = '\0';
		if (pb.hFileInfo.ioFlAttrib & ioDirMask)
			invis = (pb.dirInfo.ioDrUsrWds.frFlags & kIsInvisible) != 0;
		else
			invis = (pb.hFileInfo.ioFlFndrInfo.fdFlags & kIsInvisible) != 0;
		if (invis) continue;
		if (nc[0] == '.' && pat[0] != '.') continue;
		if (!glob_match(pat, nc)) continue;
		if (glob_add(g, dir, nc)) return -1;
		found++;
	}
	return found;
}

static void glob_free(struct glob_job* g)
{
	if (g->buf) free(g->buf);
	if (g->names) free(g->names);
	if (g->argv) free(g->argv);
	g->buf = NULL; g->names = NULL; g->argv = NULL;
}

/* 0: go ahead (g->mode says how), -1: the line was refused (message printed) */
static int glob_prepare(int idx, int argc, char* argv[], const unsigned char lit[], struct glob_job* g)
{
	const char* cmd = argv[0];
	int i, nglob = 0, all_star = 0, force = 0, is_rm;
	int start[MAX_ARGS], count[MAX_ARGS];

	memset(g, 0, sizeof(*g));
	g->status = 1;
	if (glob_in(cmd, glob_raw_cmds)) return 0;
	for (i = 1; i < argc; i++)
		if (!lit[i] && is_glob(argv[i])) nglob++;
	if (nglob == 0) return 0;

	g->buf = (char*)malloc(GLOB_BUF_SIZE);
	g->names = (char**)malloc(GLOB_MAX_NAMES * sizeof(char*));
	g->argv = (char**)malloc((MAX_ARGS + GLOB_MAX_NAMES + 1) * sizeof(char*));
	if (!g->buf || !g->names || !g->argv)
	{
		printf_s(idx, "%s: not enough memory for wildcards\r\n", cmd);
		glob_free(g);
		return -1;
	}

	is_rm = strcmp(cmd, "rm") == 0 || strcmp(cmd, "del") == 0 || strcmp(cmd, "delete") == 0;
	for (i = 1; i < argc; i++)
	{
		count[i] = 0;
		start[i] = g->nnames;
		if (strcmp(argv[i], "-f") == 0) force = 1;
		if (lit[i] || !is_glob(argv[i])) continue;
		{
			const char* lp = glob_last_part(argv[i]);
			int n = glob_expand(idx, argv[i], g);
			if (n < 0)
			{
				printf_s(idx, "%s: too many matches for %s (at most %d)\r\n", cmd, argv[i], GLOB_MAX_NAMES);
				glob_free(g);
				return -1;
			}
			if (n > 0 && lp[0] && strspn(lp, "*") == strlen(lp)) all_star += n;
			if (n == 0 && glob_add(g, argv[i], NULL)) { glob_free(g); return -1; }   /* unchanged */
			count[i] = g->nnames - start[i];
		}
	}

	/* "rm *" empties a folder: only with -f */
	if (is_rm && all_star && !force)
	{
		printf_s(idx, "%s: '*' matches all %d items here; use '%s -f ...' if you mean it\r\n",
		         cmd, all_star, cmd);
		glob_free(g);
		return -1;
	}

	if (glob_in(cmd, glob_each_cmds))
	{
		int n = 0, total = 0;
		g->slot = -1;
		for (i = 0; i < argc; i++)
		{
			if (i > 0 && !lit[i] && is_glob(argv[i]))
			{
				total += count[i];
				if (g->slot < 0) { g->slot = n; g->argv[n++] = NULL; }
				continue;
			}
			g->argv[n++] = argv[i];
		}
		g->argc = n;
		g->argv[n] = NULL;
		/* the matches, in order; keep only those (drop the ranges' gaps) */
		{
			int k = 0, j;
			for (i = 1; i < argc; i++)
				for (j = 0; j < count[i]; j++) g->names[k++] = g->names[start[i] + j];
			g->nnames = k;
		}
		if (total > 1 && (strcmp(cmd, "cp") == 0 || strcmp(cmd, "copy") == 0 || strcmp(cmd, "mv") == 0 ||
		                  strcmp(cmd, "ren") == 0 || strcmp(cmd, "rename") == 0))
		{
			FSSpec dspec;
			const char* last = argv[argc - 1];
			if (g->slot == g->argc - 1 || resolve_path(idx, last, &dspec) != noErr || !is_directory(&dspec))
			{
				printf_s(idx, "%s: %d files: the last argument must be a folder\r\n", cmd, total);
				glob_free(g);
				return -1;
			}
		}
		g->header = total > 1 && glob_in(cmd, glob_header_cmds);
		g->mode = GLOB_EACH;
		return 0;
	}

	{
		int n = 0, j;
		for (i = 0; i < argc; i++)
		{
			if (i > 0 && !lit[i] && is_glob(argv[i]))
			{
				for (j = 0; j < count[i]; j++) g->argv[n++] = g->names[start[i] + j];
				continue;
			}
			g->argv[n++] = argv[i];
		}
		g->argv[n] = NULL;
		g->argc = n;
		g->mode = GLOB_INLINE;
	}
	return 0;
}

/* GLOB_EACH: once per match; the status is the worst one */
static void glob_run_each(int idx, struct glob_job* g)
{
	int k, worst = 0, st_now;
	for (k = 0; k < g->nnames; k++)
	{
		g->argv[g->slot] = g->names[k];
		if (g->header) printf_s(idx, "%s==> %s <==\r\n", k ? "\r\n" : "", g->names[k]);
		shell_dispatch(idx, g->argc, g->argv);
		if (!sessions[idx].in_use) return;   /* "exit" ended the session */
		st_now = shell_get_status(idx);
		if (st_now > worst) worst = st_now;
		if (sessions[idx].worker_mode != WORKER_NONE) break;   /* went async: stop here */
	}
	shell_set_status(idx, worst);
}

/* exit, quit and Ctrl-D: close the tab, or the window when it is the
   last tab. The last window is hidden while sshd runs, so that a local
   exit does not quit the server; Cmd-Q still quits. An ssh login or
   exec ends its own session with end_session(): its tab closes, and a
   window's last tab is replaced by a fresh local tab. */
static void shell_close_tab(int idx)
{
	struct window_context* wc;
	if (sessions[idx].remote)
	{
		sshd_mac_shell_exit(idx);
		end_session(idx);
		return;
	}
	wc = window_for_session(idx);
	if (wc && wc->num_sessions > 1)
		close_session(idx);
	else if (wc && num_windows > 1)
		close_window(wc - windows);
	else if (hide_window_of_session(idx))
		vt_write(idx, "sshd is running: window hidden instead of quitting (Cmd-Q quits)\r\n");
	else
		exit_requested = 1;
}

static void shell_execute_one(int idx, char* line)
{
	char line_copy[SHELL_LINE_MAX];
	char* redir_file = NULL;
	int redir_append = 0;
	int i;

	if (expand_vars(idx, line, line_copy, sizeof(line_copy)))
	{
		shell_set_status(idx, 1);
		return;
	}

	char* argv[MAX_ARGS];
	unsigned char lit[MAX_ARGS];
	int argc = parse_args(line_copy, argv, lit, MAX_ARGS);
	struct glob_job gj;

	if (argc < 0)
	{
		printf_s(idx, "too many arguments (at most %d)\r\n", MAX_ARGS);
		shell_set_status(idx, 2);
		return;
	}
	if (argc == 0) return;
	st_begin(idx, argv[0]);

	/* scan for > or >> redirection */
	for (i = 1; i < argc; i++)
	{
		if (strcmp(argv[i], ">>") == 0 || strcmp(argv[i], ">") == 0)
		{
			redir_append = (argv[i][1] == '>');
			if (i + 1 < argc)
				redir_file = argv[i + 1];
			else
			{
				vt_write(idx, "syntax error: missing filename after redirect\r\n");
				return;
			}
			/* remove > and filename from argv */
			argc = i;
			break;
		}
	}

	/* wildcards are expanded before the redirect creates its file,
	   so "cat *.txt > all.txt" does not read all.txt */
	if (glob_prepare(idx, argc, argv, lit, &gj) < 0)
	{
		shell_set_status(idx, gj.status);
		return;
	}

	if (redir_file != NULL)
	{
		struct session* s = &sessions[idx];
		s->redir_refnum = redir_open(idx, redir_file, redir_append);
		if (s->redir_refnum == 0) return;
		s->redir_quiet = 1;
	}

	if (gj.mode == GLOB_EACH) glob_run_each(idx, &gj);
	else if (gj.mode == GLOB_INLINE) shell_dispatch(idx, gj.argc, gj.argv);
	else shell_dispatch(idx, argc, argv);
	glob_free(&gj);

	/* close redirect unless nc took over (it runs async) */
	if (sessions[idx].worker_mode != WORKER_NC)
		redir_close(idx);
}

/* run one command (argv[0]) with its arguments */
static void shell_dispatch(int idx, int argc, char* argv[])
{
	char* cmd = argv[0];

	if      (strcmp(cmd, "ls") == 0)         cmd_ls(idx, argc, argv);
	else if (strcmp(cmd, "dir") == 0)        cmd_ls(idx, argc, argv);
	else if (strcmp(cmd, "cd") == 0)         cmd_cd(idx, argc, argv);
	else if (strcmp(cmd, "pwd") == 0)        cmd_pwd(idx, argc, argv);
	else if (strcmp(cmd, "cat") == 0)        cmd_cat(idx, argc, argv);
	else if (strcmp(cmd, "more") == 0)       cmd_cat(idx, argc, argv);
	else if (strcmp(cmd, "less") == 0)       cmd_cat(idx, argc, argv);
	else if (strcmp(cmd, "type") == 0)       cmd_cat(idx, argc, argv);
	else if (strcmp(cmd, "cp") == 0)         cmd_cp(idx, argc, argv);
	else if (strcmp(cmd, "copy") == 0)       cmd_cp(idx, argc, argv);
	else if (strcmp(cmd, "mv") == 0)         cmd_mv(idx, argc, argv);
	else if (strcmp(cmd, "ren") == 0)        cmd_mv(idx, argc, argv);
	else if (strcmp(cmd, "rename") == 0)     cmd_mv(idx, argc, argv);
	else if (strcmp(cmd, "rm") == 0)         cmd_rm(idx, argc, argv);
	else if (strcmp(cmd, "trash") == 0)      cmd_trash(idx, argc, argv);
	else if (strcmp(cmd, "del") == 0)        cmd_rm(idx, argc, argv);
	else if (strcmp(cmd, "delete") == 0)     cmd_rm(idx, argc, argv);
	else if (strcmp(cmd, "mkdir") == 0)       cmd_mkdir(idx, argc, argv);
	else if (strcmp(cmd, "md") == 0)         cmd_mkdir(idx, argc, argv);
	else if (strcmp(cmd, "rmdir") == 0)      cmd_rmdir(idx, argc, argv);
	else if (strcmp(cmd, "rd") == 0)         cmd_rmdir(idx, argc, argv);
	else if (strcmp(cmd, "touch") == 0)      cmd_touch(idx, argc, argv);
	else if (strcmp(cmd, "echo") == 0)       cmd_echo(idx, argc, argv);
	else if (strcmp(cmd, "clear") == 0)      cmd_clear(idx, argc, argv);
	else if (strcmp(cmd, "cls") == 0)        cmd_clear(idx, argc, argv);
	else if (strcmp(cmd, "getinfo") == 0)    cmd_getinfo(idx, argc, argv);
	else if (strcmp(cmd, "info") == 0)       cmd_getinfo(idx, argc, argv);
	else if (strcmp(cmd, "file") == 0)       cmd_getinfo(idx, argc, argv);
	else if (strcmp(cmd, "chown") == 0)      cmd_chown(idx, argc, argv);
	else if (strcmp(cmd, "settype") == 0)    cmd_settype(idx, argc, argv);
	else if (strcmp(cmd, "setcreator") == 0) cmd_setcreator(idx, argc, argv);
	else if (strcmp(cmd, "fixtype") == 0)   cmd_fixtype(idx, argc, argv);
	else if (strcmp(cmd, "chmod") == 0)      cmd_chmod(idx, argc, argv);
	else if (strcmp(cmd, "chattr") == 0)     cmd_chattr(idx, argc, argv);
	else if (strcmp(cmd, "label") == 0)      cmd_label(idx, argc, argv);
	else if (strcmp(cmd, "df") == 0)         cmd_df(idx, argc, argv);
	else if (strcmp(cmd, "date") == 0)       cmd_date_maybe_set(idx, argc, argv);
	else if (strcmp(cmd, "uname") == 0)      cmd_uname(idx, argc, argv);
	else if (strcmp(cmd, "free") == 0)       cmd_free(idx, argc, argv);
	else if (strcmp(cmd, "ps") == 0)         cmd_ps(idx, argc, argv);
	else if (strcmp(cmd, "ssh") == 0)        cmd_ssh(idx, argc, argv);
	else if (strcmp(cmd, "telnet") == 0)    cmd_telnet(idx, argc, argv);
	else if (strcmp(cmd, "nc") == 0)        cmd_nc(idx, argc, argv);
	else if (strcmp(cmd, "host") == 0)      cmd_host(idx, argc, argv);
	else if (strcmp(cmd, "ifconfig") == 0)  cmd_ifconfig(idx, argc, argv);
	else if (strcmp(cmd, "ping") == 0)      cmd_ping(idx, argc, argv);
	else if (strcmp(cmd, "colors") == 0)    cmd_colors(idx, argc, argv);
	else if (strcmp(cmd, "open") == 0)      cmd_open(idx, argc, argv);
	else if (strcmp(cmd, "md5sum") == 0)    cmd_md5sum(idx, argc, argv);
	else if (strcmp(cmd, "sha1sum") == 0)   cmd_sha1sum(idx, argc, argv);
	else if (strcmp(cmd, "sha256sum") == 0) cmd_sha256sum(idx, argc, argv);
	else if (strcmp(cmd, "sha512sum") == 0) cmd_sha512sum(idx, argc, argv);
	else if (strcmp(cmd, "crc32") == 0)     cmd_crc32(idx, argc, argv);
	else if (strcmp(cmd, "wc") == 0)        cmd_wc(idx, argc, argv);
	else if (strcmp(cmd, "rot13") == 0)     cmd_rot13(idx, argc, argv);
	else if (strcmp(cmd, "grep") == 0)      cmd_grep(idx, argc, argv);
	else if (strcmp(cmd, "head") == 0)      cmd_head(idx, argc, argv);
	else if (strcmp(cmd, "tail") == 0)      cmd_tail_maybe_follow(idx, argc, argv);
	else if (strcmp(cmd, "hexdump") == 0)   cmd_hexdump(idx, argc, argv);
	else if (strcmp(cmd, "strings") == 0)   cmd_strings(idx, argc, argv);
	else if (strcmp(cmd, "uptime") == 0)    cmd_uptime(idx, argc, argv);
	else if (strcmp(cmd, "cal") == 0)       cmd_cal(idx, argc, argv);
	else if (strcmp(cmd, "history") == 0)   cmd_history(idx, argc, argv);
	else if (strcmp(cmd, "basename") == 0) cmd_basename(idx, argc, argv);
	else if (strcmp(cmd, "dirname") == 0)  cmd_dirname(idx, argc, argv);
	else if (strcmp(cmd, "sleep") == 0)    cmd_sleep(idx, argc, argv);
	else if (strcmp(cmd, "nl") == 0)       cmd_nl(idx, argc, argv);
	else if (strcmp(cmd, "cmp") == 0)      cmd_cmp(idx, argc, argv);
	else if (strcmp(cmd, "seq") == 0)      cmd_seq(idx, argc, argv);
	else if (strcmp(cmd, "rev") == 0)      cmd_rev(idx, argc, argv);
	else if (strcmp(cmd, "dos2unix") == 0) cmd_dos2unix(idx, argc, argv);
	else if (strcmp(cmd, "unix2dos") == 0) cmd_unix2dos(idx, argc, argv);
	else if (strcmp(cmd, "mac2unix") == 0) cmd_mac2unix(idx, argc, argv);
	else if (strcmp(cmd, "unix2mac") == 0) cmd_unix2mac(idx, argc, argv);
	else if (strcmp(cmd, "fold") == 0)     cmd_fold(idx, argc, argv);
	else if (strcmp(cmd, "xxd") == 0)      cmd_xxd(idx, argc, argv);
	else if (strcmp(cmd, "cut") == 0)      cmd_cut(idx, argc, argv);
	else if (strcmp(cmd, "realpath") == 0) cmd_realpath(idx, argc, argv);
	else if (strcmp(cmd, "hostname") == 0) cmd_hostname(idx, argc, argv);
	else if (strcmp(cmd, "which") == 0)    cmd_which(idx, argc, argv);
	else if (strcmp(cmd, "ln") == 0)       cmd_ln(idx, argc, argv);
	else if (strcmp(cmd, "readlink") == 0) cmd_readlink(idx, argc, argv);
	else if (strcmp(cmd, "wget") == 0)     cmd_wget(idx, argc, argv);
	else if (strcmp(cmd, "scp") == 0)      cmd_scp(idx, argc, argv);
	else if (strcmp(cmd, "ftp") == 0)      cmd_ftp(idx, argc, argv);
	else if (strcmp(cmd, "sshd") == 0)     sshd_mac_command(idx, argc, argv);
	else if (strcmp(cmd, "unbin") == 0 && argc > 1 && strcmp(argv[1], "-") == 0) cmd_unbin_stdin(idx, argc, argv);
	else if (strcmp(cmd, "unbin") == 0)    cmd_unbin(idx, argc, argv);
	else if (strcmp(cmd, "debinhex") == 0) cmd_debinhex(idx, argc, argv);
	else if (strcmp(cmd, "rx") == 0)       cmd_rx(idx, argc, argv);
	else if (strcmp(cmd, "tx") == 0)       cmd_tx(idx, argc, argv);
	else if (strcmp(cmd, "osa") == 0)      cmd_osa(idx, argc, argv);
	else if (strcmp(cmd, "screenshot") == 0) cmd_screenshot(idx, argc, argv);
	else if (strcmp(cmd, "screeninfo") == 0) cmd_screeninfo(idx, argc, argv);
	else if (strcmp(cmd, "mouse") == 0)    cmd_mouse(idx, argc, argv);
	else if (strcmp(cmd, "click") == 0)    cmd_click(idx, argc, argv);
	else if (strcmp(cmd, "drag") == 0)     cmd_drag(idx, argc, argv);
	else if (strcmp(cmd, "key") == 0)      cmd_key(idx, argc, argv);
	else if (strcmp(cmd, "gestalt") == 0)  cmd_gestalt(idx, argc, argv);
	else if (strcmp(cmd, "rlist") == 0)    cmd_rlist(idx, argc, argv);
	else if (strcmp(cmd, "rget") == 0)     cmd_rget(idx, argc, argv);
	else if (strcmp(cmd, "peek") == 0)     cmd_peek(idx, argc, argv);
	else if (strcmp(cmd, "poke") == 0)     cmd_poke(idx, argc, argv);
	else if (strcmp(cmd, "pcicfg") == 0)   cmd_pcicfg(idx, argc, argv);
	else if (strcmp(cmd, "vramdump") == 0) cmd_vramdump(idx, argc, argv);
	else if (strcmp(cmd, "poll") == 0)     cmd_poll(idx, argc, argv);
	else if (strcmp(cmd, "membuf") == 0)   cmd_membuf(idx, argc, argv);
	else if (strcmp(cmd, "regs") == 0)     cmd_regs(idx, argc, argv);
	else if (strcmp(cmd, "src") == 0)      cmd_src(idx, argc, argv);
	else if (strcmp(cmd, "source") == 0)   cmd_src(idx, argc, argv);
	else if (strcmp(cmd, "lastrun") == 0)  cmd_lastrun(idx, argc, argv);
	else if (strcmp(cmd, "ticks") == 0)    cmd_ticks(idx, argc, argv);
	else if (strcmp(cmd, "macbin") == 0)   cmd_macbin(idx, argc, argv);
	else if (strcmp(cmd, "run") == 0)      cmd_run(idx, argc, argv);
	else if (strcmp(cmd, "quit") == 0 && argc > 1) cmd_quit_app(idx, argc, argv);
	else if (strcmp(cmd, "restart") == 0)  cmd_power(idx, argc, argv, kAERestart);
	else if (strcmp(cmd, "reboot") == 0)   cmd_power(idx, argc, argv, kAERestart);
	else if (strcmp(cmd, "shutdown") == 0) cmd_power(idx, argc, argv, kAEShutDown);
	else if (strcmp(cmd, "ext") == 0)      cmd_ext(idx, argc, argv);
	else if (strcmp(cmd, "help") == 0)       cmd_help(idx, argc, argv);
	else if (strcmp(cmd, "?") == 0)          cmd_help(idx, argc, argv);
	else if (strcmp(cmd, "exit") == 0 || strcmp(cmd, "quit") == 0)
	{
		/* the status of the command before: "ls nosuch; exit" fails */
		shell_set_status(idx, st[idx].prev);
		shell_close_tab(idx);
		return;
	}
	else
	{
		/* try to resolve as application path */
		FSSpec spec;
		FInfo finfo;
		OSErr e = resolve_path_alias(idx, cmd, &spec);
		if (e == noErr && FSpGetFInfo(&spec, &finfo) == noErr
			&& is_app_type(finfo.fdType))
		{
			char* open_argv[2];
			open_argv[0] = "open";
			open_argv[1] = cmd;
			cmd_open(idx, 2, open_argv);
		}
		else
		{
			vt_write(idx, cmd);
			vt_write(idx, ": command not found (type 'help')\r\n");
			shell_set_status(idx, 127);
		}
	}

}

/* ------------------------------------------------------------------ */
/* prompt                                                             */
/* ------------------------------------------------------------------ */

void shell_prompt(int idx)
{
	struct session* s = &sessions[idx];
	if (idx >= 0 && idx < MAX_SESSIONS && chain[idx].active) return;   /* list still running */
	char dirname[64];
	char esc[20];
	int c = prefs.prompt_color;

	get_dir_name(s->shell_vRefNum, s->shell_dirID, dirname, sizeof(dirname));

	/* color: 0-7 = SGR 30-37, 8-15 = SGR 90-97 */
	if (c >= 8)
		snprintf(esc, sizeof(esc), "\033[1;%dm", 90 + (c - 8));
	else
		snprintf(esc, sizeof(esc), "\033[1;%dm", 30 + c);
	vt_write(idx, esc);
	vt_write(idx, dirname);
	vt_write(idx, "\033[0m \033[1m$\033[0m ");
}

/* ------------------------------------------------------------------ */
/* line editing helpers                                               */
/* ------------------------------------------------------------------ */

/* erase the displayed line text (cursor-position aware) */
static void shell_erase_display(int idx)
{
	struct session* s = &sessions[idx];

	/* move cursor to end of line first */
	if (s->shell_cursor_pos < s->shell_line_len)
	{
		char esc[16];
		snprintf(esc, sizeof(esc), "\033[%dC", s->shell_line_len - s->shell_cursor_pos);
		vt_write(idx, esc);
	}

	/* backspace to erase all chars */
	while (s->shell_line_len > 0)
	{
		vt_write(idx, "\b \b");
		s->shell_line_len--;
	}
	s->shell_cursor_pos = 0;
}

/* redraw from cursor position to end of line, then restore cursor */
static void shell_redraw_from_cursor(int idx)
{
	struct session* s = &sessions[idx];

	/* write remaining chars + space to clear old trailing char */
	vt_write(idx, s->shell_line + s->shell_cursor_pos);
	vt_write(idx, " ");

	/* move cursor back to position */
	{
		int back = s->shell_line_len - s->shell_cursor_pos + 1;
		if (back > 0)
		{
			char esc[16];
			snprintf(esc, sizeof(esc), "\033[%dD", back);
			vt_write(idx, esc);
		}
	}
}

/* ------------------------------------------------------------------ */
/* public interface                                                   */
/* ------------------------------------------------------------------ */

void shell_init(int session_idx)
{
	struct session* s = &sessions[session_idx];
	short vRef;
	long dID;

	/* start in the system disk root, or wherever HGetVol says */
	if (HGetVol(NULL, &vRef, &dID) == noErr)
	{
		s->shell_vRefNum = vRef;
		s->shell_dirID = dID;
	}
	else
	{
		s->shell_vRefNum = 0;
		s->shell_dirID = fsRtDirID;
	}

	s->shell_line[0] = '\0';
	s->shell_line_len = 0;
	s->shell_cursor_pos = 0;
	s->shell_history_count = 0;
	s->shell_history_pos = -1;
	s->shell_saved_line[0] = '\0';
	s->shell_saved_len = 0;

	s->remote = g_next_remote;
	s->log_only = g_next_log;
	chain[session_idx].active = 0;
	st[session_idx].cmd[0] = 0;
	st[session_idx].status = 0;
	if (s->remote == 2 || s->log_only) return;  /* ssh exec / activity tab: no banner, no prompt */

	vt_write(session_idx, "\033[32mS\033[33me\033[31mv\033[35me\033[34mn\033[36mT\033[32mT\033[33mY\033[0m local shell\r\n");
	vt_write(session_idx, "type 'help' for commands\r\n\r\n");

	shell_prompt(session_idx);
}

/* session_teardown(), just before the slot is freed: close what the
   shell holds for it. The exit status (st) stays readable. */
void shell_session_closed(int session_idx)
{
	if (session_idx < 0 || session_idx >= MAX_SESSIONS) return;
	redir_close(session_idx);
	if (script[session_idx].active) script_abort(session_idx);
	chain[session_idx].active = 0;
	rl_end(session_idx);
}

/* nc ended (peer closed, connect failed, or disconnect in progress):
   free it and show the prompt. In ssh exec (remote 2) there is neither
   the "(connection closed)" line nor a prompt, so the output holds only
   the data; a running list prints its prompt when it is done */
static void nc_finish(int idx)
{
	struct session* s = &sessions[idx];
	nc_inline_disconnect(idx);
	if (s->thread_state != UNINITIALIZED ||
		s->recv_buffer != NULL ||
		s->send_buffer != NULL)
		return;
	redir_close(idx);
	nc_done_at[idx] = 0;
	if (s->remote == 2) return;
	if (nc_told[idx])
	{
		/* cancel or Ctrl-C/D already said so and printed the prompt
		   (or a running list prints it when it is done) */
		nc_told[idx] = 0;
		return;
	}
	vt_write(idx, "\r\n(connection closed)\r\n");
	if (!chain[idx].active) shell_prompt(idx);
}

void shell_input(int session_idx, unsigned char c, int modifiers, unsigned char vkeycode)
{
	struct session* s = &sessions[session_idx];

	if (s->log_only) return;   /* the sshd activity tab takes no input */
	if (!s->remote)
	{
		sshd_mac_local_key(session_idx);
		g_last_local_key = TickCount();
	}

	/* nc inline mode: worker_mode is WORKER_NC when nc_inline_connect succeeded */
	if (s->worker_mode == WORKER_NC)
	{
		if (s->thread_state == DONE || s->thread_command == EXIT)
		{
			/* connection finished, failed, or disconnect in progress */
			nc_finish(session_idx);
			return;
		}

		if (s->thread_state == OPEN && s->endpoint != kOTInvalidEndpointRef)
		{
			/* Ctrl+C or Ctrl+D: disconnect
			   right-Ctrl via QEMU sends charcode without controlKey modifier,
			   so also accept bare charcode 3/4 if not numpad Enter or End key */
			if ((c == 3 || c == 4) &&
				((modifiers & controlKey) || (vkeycode != 0x4C && vkeycode != 0x77)))
			{
				nc_inline_disconnect(session_idx);
				redir_close(session_idx);
				nc_told[session_idx] = 1;
				s->shell_line_len = 0;
				s->shell_line[0] = '\0';
				vt_write(session_idx, "\r\n(disconnected)\r\n");
				shell_prompt(session_idx);
				return;
			}
			/* Enter or numpad Enter (vkeycode 0x4C): send buffered line + LF */
			if (c == '\r' || vkeycode == 0x4C)
			{
				int i;
				vt_write(session_idx, "\r\n");
				for (i = 0; i < s->shell_line_len; i++)
					tcp_write_s(session_idx, &s->shell_line[i], 1);
				s->send_buffer[0] = '\n';
				tcp_write_s(session_idx, s->send_buffer, 1);
				s->shell_line_len = 0;
				s->shell_line[0] = '\0';
				return;
			}
			/* Backspace */
			if (c == kBackspaceCharCode)
			{
				if (s->shell_line_len > 0)
				{
					s->shell_line_len--;
					s->shell_line[s->shell_line_len] = '\0';
					vt_write(session_idx, "\b \b");
				}
				return;
			}
			/* buffer printable characters */
			if (s->shell_line_len < (int)sizeof(s->shell_line) - 2 && c >= 32)
			{
				s->shell_line[s->shell_line_len++] = c;
				s->shell_line[s->shell_line_len] = '\0';
				vt_char(session_idx, c);
			}
			return;
		}

		/* still connecting — Ctrl+C, Ctrl+D, or Escape cancels */
		if (c == 3 || c == 4 || c == '\033')
		{
			nc_inline_disconnect(session_idx);
			redir_close(session_idx);
			nc_told[session_idx] = 1;
			vt_write(session_idx, "\r\n(cancelled)\r\n");
			shell_prompt(session_idx);
			return;
		}
		return;
	}

	/* Reap completed local worker threads before handling new key input. */
	if (s->type == SESSION_LOCAL &&
		s->worker_mode != WORKER_NC &&
		s->thread_state == DONE &&
		s->thread_id != kNoThreadID)
	{
		session_reap_thread(session_idx, 0);
	}

	/* While a local worker command is active (e.g. wget), suppress line
	   editing and only allow Ctrl+C to request cancellation. */
	if (local_shell_worker_active(s))
	{
		if ((c == 3 && ((modifiers & controlKey) || vkeycode != 0x4C)) ||
			(modifiers & controlKey && c == 'c'))
		{
			s->thread_command = EXIT;
			if (s->endpoint != kOTInvalidEndpointRef)
				OTCancelSynchronousCalls(s->endpoint, kOTCanceledErr);
			vt_write(session_idx, "^C\r\n");
			chain[session_idx].active = 0;   /* Ctrl-C stops the whole list */
			shell_set_status(session_idx, 130);
		}
		return;
	}

	/* ignore page up/down in local shell (handled by scrollback) */
	if (c == kPageUpCharCode || c == kPageDownCharCode)
		return;

	/* Ctrl+D: close tab if line is empty (End key is also charCode 4 but vkeycode 0x77) */
	if (c == 4 && ((modifiers & controlKey) || vkeycode != 0x77))
	{
		if (s->shell_line_len == 0)
		{
			vt_write(session_idx, "exit\r\n");
			shell_close_tab(session_idx);
		}
		return;
	}

	/* Ctrl+C: cancel line (numpad Enter is also charCode 0x03 but vkeycode 0x4C) */
	if ((c == 3 && ((modifiers & controlKey) || vkeycode != 0x4C)) ||
		(modifiers & controlKey && c == 'c'))
	{
		vt_write(session_idx, "^C\r\n");
		s->shell_line_len = 0;
		s->shell_cursor_pos = 0;
		s->shell_line[0] = '\0';
		if (chain[session_idx].active)
		{
			/* a script between two lines: stop it (shell_chain_idle logs it) */
			chain[session_idx].active = 0;
			shell_set_status(session_idx, 130);
		}
		shell_prompt(session_idx);
		return;
	}

	/* Ctrl+L: clear screen, reprint prompt */
	if (c == 12)
	{
		vt_write(session_idx, "\033[2J\033[H");
		shell_prompt(session_idx);
		vt_write(session_idx, s->shell_line);
		/* move cursor back to position if not at end */
		if (s->shell_cursor_pos < s->shell_line_len)
		{
			char esc[16];
			snprintf(esc, sizeof(esc), "\033[%dD", s->shell_line_len - s->shell_cursor_pos);
			vt_write(session_idx, esc);
		}
		return;
	}

	/* Ctrl+U: clear line */
	if (c == 21)
	{
		shell_erase_display(session_idx);
		s->shell_line[0] = '\0';
		return;
	}

	/* Ctrl+A / Home: beginning of line */
	if (c == kHomeCharCode)
	{
		if (s->shell_cursor_pos > 0)
		{
			char esc[16];
			snprintf(esc, sizeof(esc), "\033[%dD", s->shell_cursor_pos);
			vt_write(session_idx, esc);
			s->shell_cursor_pos = 0;
		}
		return;
	}

	/* Ctrl+E / End: end of line */
	if (c == kEndCharCode)
	{
		if (s->shell_cursor_pos < s->shell_line_len)
		{
			char esc[16];
			snprintf(esc, sizeof(esc), "\033[%dC", s->shell_line_len - s->shell_cursor_pos);
			vt_write(session_idx, esc);
			s->shell_cursor_pos = s->shell_line_len;
		}
		return;
	}

	/* Tab: completion at cursor position */
	if (c == kTabCharCode)
	{
		shell_complete(session_idx);
		return;
	}

	/* Backspace: delete char before cursor */
	if (c == kBackspaceCharCode)
	{
		if (s->shell_cursor_pos > 0)
		{
			memmove(s->shell_line + s->shell_cursor_pos - 1,
					s->shell_line + s->shell_cursor_pos,
					s->shell_line_len - s->shell_cursor_pos);
			s->shell_line_len--;
			s->shell_cursor_pos--;
			s->shell_line[s->shell_line_len] = '\0';

			vt_write(session_idx, "\b");
			shell_redraw_from_cursor(session_idx);
		}
		return;
	}

	/* Forward delete: delete char after cursor */
	if (c == kDeleteCharCode)
	{
		if (s->shell_cursor_pos < s->shell_line_len)
		{
			memmove(s->shell_line + s->shell_cursor_pos,
					s->shell_line + s->shell_cursor_pos + 1,
					s->shell_line_len - s->shell_cursor_pos - 1);
			s->shell_line_len--;
			s->shell_line[s->shell_line_len] = '\0';

			shell_redraw_from_cursor(session_idx);
		}
		return;
	}

	/* Left arrow */
	if (c == kLeftArrowCharCode)
	{
		if (s->shell_cursor_pos > 0)
		{
			s->shell_cursor_pos--;
			vt_write(session_idx, "\033[D");
		}
		return;
	}

	/* Right arrow */
	if (c == kRightArrowCharCode)
	{
		if (s->shell_cursor_pos < s->shell_line_len)
		{
			s->shell_cursor_pos++;
			vt_write(session_idx, "\033[C");
		}
		return;
	}

	/* Up arrow: previous history entry */
	if (c == kUpArrowCharCode)
	{
		if (s->shell_history == NULL || s->shell_history_count == 0) return;

		int next_pos;
		if (s->shell_history_pos < 0)
		{
			/* entering history: save current line */
			memcpy(s->shell_saved_line, s->shell_line, s->shell_line_len + 1);
			s->shell_saved_len = s->shell_line_len;
			next_pos = s->shell_history_count - 1;
		}
		else if (s->shell_history_pos > 0)
		{
			next_pos = s->shell_history_pos - 1;
		}
		else
		{
			return; /* already at oldest */
		}

		shell_erase_display(session_idx);

		{
			int hi = next_pos % SHELL_HISTORY_SIZE;
			strcpy(s->shell_line, s->shell_history[hi]);
			s->shell_line_len = strlen(s->shell_line);
			s->shell_cursor_pos = s->shell_line_len;
			s->shell_history_pos = next_pos;
		}
		vt_write(session_idx, s->shell_line);
		return;
	}

	/* Down arrow: next history entry */
	if (c == kDownArrowCharCode)
	{
		if (s->shell_history_pos < 0) return; /* not browsing */

		shell_erase_display(session_idx);

		if (s->shell_history_pos < s->shell_history_count - 1)
		{
			s->shell_history_pos++;
			{
				int hi = s->shell_history_pos % SHELL_HISTORY_SIZE;
				strcpy(s->shell_line, s->shell_history[hi]);
				s->shell_line_len = strlen(s->shell_line);
				s->shell_cursor_pos = s->shell_line_len;
			}
		}
		else
		{
			/* back to the saved line */
			memcpy(s->shell_line, s->shell_saved_line, s->shell_saved_len + 1);
			s->shell_line_len = s->shell_saved_len;
			s->shell_cursor_pos = s->shell_line_len;
			s->shell_history_pos = -1;
		}

		vt_write(session_idx, s->shell_line);
		return;
	}

	/* Enter / Return / numpad Enter (vkeycode 0x4C) */
	if (c == kReturnCharCode || vkeycode == 0x4C)
	{
		vt_write(session_idx, "\r\n");

		if (s->shell_line_len > 0)
		{
			s->shell_line[s->shell_line_len] = '\0';

			/* add to history */
			if (s->shell_history != NULL)
			{
				int hi = s->shell_history_count % SHELL_HISTORY_SIZE;
				strncpy(s->shell_history[hi], s->shell_line, SHELL_LINE_MAX - 1);
				s->shell_history[hi][SHELL_LINE_MAX - 1] = '\0';
				s->shell_history_count++;
			}

			shell_execute(session_idx, s->shell_line);
		}

		/* reset line buffer (session may have been closed by 'exit') */
		if (sessions[session_idx].in_use)
		{
			s->shell_line_len = 0;
			s->shell_cursor_pos = 0;
			s->shell_line[0] = '\0';
			s->shell_history_pos = -1;
			/* suppress prompt if a local worker thread is active */
			if (s->worker_mode != WORKER_NC &&
				!local_shell_worker_active(s))
				shell_prompt(session_idx);
		}
		return;
	}

	/* printable character */
	if (c >= 32 && c < 127)
	{
		if (s->shell_line_len < (int)sizeof(s->shell_line) - 1)
		{
			if (s->shell_cursor_pos >= 0 && s->shell_cursor_pos < s->shell_line_len)
			{
				/* insert in middle: shift chars right */
				memmove(s->shell_line + s->shell_cursor_pos + 1,
						s->shell_line + s->shell_cursor_pos,
						s->shell_line_len - s->shell_cursor_pos);
			}
			s->shell_line[s->shell_cursor_pos] = c;
			s->shell_line_len++;
			s->shell_line[s->shell_line_len] = '\0';
			s->shell_cursor_pos++;

			if (s->shell_cursor_pos == s->shell_line_len)
			{
				/* at end of line: simple append */
				vt_char(session_idx, c);
			}
			else
			{
				/* in middle: redraw from inserted char onward */
				vt_write(session_idx, s->shell_line + s->shell_cursor_pos - 1);
				/* move cursor back to position */
				{
					int back = s->shell_line_len - s->shell_cursor_pos;
					if (back > 0)
					{
						char esc[16];
						snprintf(esc, sizeof(esc), "\033[%dD", back);
						vt_write(session_idx, esc);
					}
				}
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* ssh server support                                                 */
/* ------------------------------------------------------------------ */

void shell_next_session_remote(int mode) { g_next_remote = mode; }
void shell_next_session_log(int on) { g_next_log = on; }
unsigned long shell_last_local_key(void) { return g_last_local_key; }

void shell_write(int session_idx, const char* str) { vt_write(session_idx, str); }

void shell_run_command(int session_idx, const char* line)
{
	/* the ssh command line (S.exec_cmd, at most 511); shell_execute
	   refuses a longer one instead of cutting it */
	char buf[SHELL_LINE_MAX + 1];
	strncpy(buf, line, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';
	shell_execute(session_idx, buf);
}

unsigned char shell_unicode_to_macroman(unsigned long cp)
{
	int i;
	if (cp < 0x80) return (unsigned char)cp;
	for (i = 0; i < 128; i++)
		if (mac_roman_to_unicode[i] == cp) return (unsigned char)(0x80 + i);
	return '?';
}
