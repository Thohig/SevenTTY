/*
 * Run log: see runlog.h.
 *
 * Each line is appended, the file closed and the volume flushed, so it
 * survives a crash and a forced restart. That costs a few milliseconds
 * per line, which is fine for a test bench.
 */
#include "runlog.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ------------------------------------------------------------------ */
/* parser (also built on the host: tools/test_runlog.c)                */
/* ------------------------------------------------------------------ */

#define RL_TABS 16

/* the text of the line at buf[off] (up to max-1 chars, no line ending) */
static void line_at(const char* buf, long len, long off, char* out, int max)
{
	int o = 0;
	while (off < len && buf[off] != '\r' && buf[off] != '\n' && o < max - 1) out[o++] = buf[off++];
	out[o] = 0;
}

/* the part of a line after "HH:MM:SS t=NNN " */
static const char* after_stamp(const char* line)
{
	const char* p = strstr(line, " t=");
	if (!p) return line;
	p += 3;
	while (*p >= '0' && *p <= '9') p++;
	while (*p == ' ') p++;
	return p;
}

int runlog_analyze(const char* buf, long len, char* summary, int summary_max, long* tail_start)
{
	long open[RL_TABS];
	long off, start = 0, last_line = -1, newest = -1;
	int quit_seen = 0, i;
	char line[200], text[200];

	*tail_start = 0;
	if (len <= 0)
	{
		snprintf(summary, summary_max, "no earlier run log");
		return 3;
	}

	/* the previous run starts at the last "=== launch" line */
	for (off = 0; off < len; )
	{
		long e = off;
		while (e < len && buf[e] != '\r' && buf[e] != '\n') e++;
		line_at(buf, len, off, line, sizeof(line));
		if (strncmp(after_stamp(line), "=== launch", 10) == 0) start = off;
		off = e;
		while (off < len && (buf[off] == '\r' || buf[off] == '\n')) off++;
	}
	*tail_start = start;

	for (i = 0; i < RL_TABS; i++) open[i] = -1;
	for (off = start; off < len; )
	{
		long e = off;
		const char* t;
		while (e < len && buf[e] != '\r' && buf[e] != '\n') e++;
		line_at(buf, len, off, line, sizeof(line));
		t = after_stamp(line);
		if (*t) last_line = off;
		if (strncmp(t, "=== quit", 8) == 0) quit_seen = 1;
		else if (strncmp(t, "BEGIN #", 7) == 0 || strncmp(t, "END #", 5) == 0)
		{
			int begin = t[0] == 'B';
			int tab = atoi(t + (begin ? 7 : 5));
			if (tab >= 0 && tab < RL_TABS) open[tab] = begin ? off : -1;
		}
		off = e;
		while (off < len && (buf[off] == '\r' || buf[off] == '\n')) off++;
	}

	if (quit_seen)
	{
		snprintf(summary, summary_max, "the previous run quit normally");
		return 0;
	}
	for (i = 0; i < RL_TABS; i++)
		if (open[i] > newest) newest = open[i];
	if (last_line >= 0) line_at(buf, len, last_line, text, sizeof(text));
	else text[0] = 0;
	if (newest >= 0)
	{
		const char* t;
		line_at(buf, len, newest, line, sizeof(line));
		t = after_stamp(line);
		t += 7;                            /* "BEGIN #" */
		while (*t >= '0' && *t <= '9') t++;
		while (*t == ' ') t++;
		snprintf(summary, summary_max, "the previous run stopped inside a command, started %.8s: %s", line, t);
		return 2;
	}
	snprintf(summary, summary_max, "the previous run ended without quitting (crash or power loss); last line: %s", text);
	return 1;
}

#ifndef RUNLOG_HOST_TEST

#include <stdarg.h>
#include <Files.h>
#include <Folders.h>
#include <Script.h>
#include <OSUtils.h>
#include <Events.h>
#include <DateTimeUtils.h>
#include <LowMem.h>

#define RUNLOG_FILE  "SevenTTY run log"
#define RUNLOG_OLD   "SevenTTY run log.old"
#define RUNLOG_MAX   (64L * 1024)     /* moved to .old at launch when larger */
#define TAIL_MAX     6144

static int prev_state = 3;
static char prev_summary[256] = "no earlier run log";
static char prev_tail[TAIL_MAX + 1];

static OSErr runlog_spec(const char* name, FSSpec* spec)
{
	short vref; long dir; Str255 pname; OSErr err;
	size_t n = strlen(name);
	err = FindFolder(kOnSystemDisk, kPreferencesFolderType, kCreateFolder, &vref, &dir);
	if (err != noErr) return err;
	pname[0] = (unsigned char)n;
	memcpy(pname + 1, name, n);
	return FSMakeFSSpec(vref, dir, pname, spec);
}

void runlog_line(const char* fmt, ...)
{
	char line[320];
	FSSpec spec; short ref; long n, eof;
	unsigned long secs; DateTimeRec dt;
	va_list ap;
	int len;
	OSErr err;

	GetDateTime(&secs);
	SecondsToDate(secs, &dt);
	len = snprintf(line, sizeof(line), "%02d:%02d:%02d t=%lu ", dt.hour, dt.minute, dt.second,
	               (unsigned long)TickCount());
	va_start(ap, fmt);
	vsnprintf(line + len, sizeof(line) - len - 1, fmt, ap);
	va_end(ap);
	len = strlen(line);
	line[len++] = '\r';

	err = runlog_spec(RUNLOG_FILE, &spec);
	if (err != noErr && err != fnfErr) return;
	if (err == fnfErr) FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript);
	if (FSpOpenDF(&spec, fsRdWrPerm, &ref) != noErr) return;
	if (GetEOF(ref, &eof) == noErr) SetFPos(ref, fsFromStart, eof);
	n = len;
	FSWrite(ref, &n, line);
	FSClose(ref);
	FlushVol(NULL, spec.vRefNum);
}

void runlog_init(void)
{
	static char buf[TAIL_MAX + 1];
	FSSpec spec, old;
	short ref;
	long eof = 0, n = 0, start = 0;

	if (runlog_spec(RUNLOG_FILE, &spec) == noErr && FSpOpenDF(&spec, fsRdPerm, &ref) == noErr)
	{
		GetEOF(ref, &eof);
		n = eof < TAIL_MAX ? eof : TAIL_MAX;
		SetFPos(ref, fsFromStart, eof - n);
		if (FSRead(ref, &n, buf) != noErr && n <= 0) n = 0;
		FSClose(ref);
		/* a cut first line would look like a line of its own: skip it */
		if (eof > n)
		{
			long k = 0;
			while (k < n && buf[k] != '\r' && buf[k] != '\n') k++;
			memmove(buf, buf + k, n - k);
			n -= k;
		}
	}
	buf[n] = 0;
	prev_state = runlog_analyze(buf, n, prev_summary, sizeof(prev_summary), &start);
	memcpy(prev_tail, buf + start, n - start);
	prev_tail[n - start] = 0;

	/* keep one old generation */
	if (eof > RUNLOG_MAX)
	{
		Str255 newname;
		OSErr e = runlog_spec(RUNLOG_OLD, &old);
		if (e == noErr) FSpDelete(&old);
		newname[0] = (unsigned char)strlen(RUNLOG_OLD);
		memcpy(newname + 1, RUNLOG_OLD, newname[0]);
		FSpRename(&spec, newname);
	}

	{
		char app[32];
		StringPtr p = LMGetCurApName();
		int k = p[0] < 31 ? p[0] : 31;
		memcpy(app, p + 1, k);
		app[k] = 0;
		runlog_line("=== launch %s (built %s %s); previous: %s", app, __DATE__, __TIME__,
		            prev_state == 0 ? "quit" : prev_state == 1 ? "CRASHED" : prev_state == 2 ? "CRASHED IN A COMMAND" : "none");
	}
}

void runlog_quit(void) { runlog_line("=== quit"); }

int runlog_prev_state(void) { return prev_state; }
const char* runlog_prev_summary(void) { return prev_summary; }
const char* runlog_prev_tail(void) { return prev_tail; }

#endif
