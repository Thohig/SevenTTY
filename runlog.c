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

/* the app name in "=== launch NAME ..." or "=== quit NAME" (t points at "=== ") */
static void name_after(const char* t, int skip, char* out, int max)
{
	int o = 0;
	/* never past the end: the line may be shorter (no "=== launch" line) */
	while (skip-- > 0 && *t) t++;
	while (*t == ' ') t++;
	while (*t && *t != ' ' && o < max - 1) out[o++] = *t++;
	out[o] = 0;
}

int runlog_analyze(const char* buf, long len, char* summary, int summary_max, long* tail_start)
{
	long open[RL_TABS];
	long off, start = 0, last_line = -1, newest = -1;
	int quit_seen = 0, i;
	char line[200], text[200], app[32], who[32];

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
	/* this run's name, from its launch line.  A long run's launch line is
	   no longer in the part of the log we were given: then the name is
	   not known, and any quit line counts as this run's */
	line_at(buf, len, start, line, sizeof(line));
	if (strncmp(after_stamp(line), "=== launch", 10) == 0)
		name_after(after_stamp(line), 10, app, sizeof(app));
	else app[0] = 0;

	for (i = 0; i < RL_TABS; i++) open[i] = -1;
	for (off = start; off < len; )
	{
		long e = off;
		const char* t;
		while (e < len && buf[e] != '\r' && buf[e] != '\n') e++;
		line_at(buf, len, off, line, sizeof(line));
		t = after_stamp(line);
		if (*t) last_line = off;
		if (strncmp(t, "=== quit", 8) == 0)
		{
			/* an older copy that was still running may quit after this
			   launch: only a quit without a name (older logs) or with
			   this run's name ends this run */
			name_after(t, 8, who, sizeof(who));
			if (!who[0] || !app[0] || strcmp(who, app) == 0) quit_seen = 1;
		}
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

int runlog_quit_seen(const char* buf, long len, const char* name)
{
	long off;
	char line[200], who[32];
	for (off = 0; off < len; )
	{
		long e = off;
		const char* t;
		while (e < len && buf[e] != '\r' && buf[e] != '\n') e++;
		line_at(buf, len, off, line, sizeof(line));
		t = after_stamp(line);
		if (strncmp(t, "=== quit", 8) == 0)
		{
			name_after(t, 8, who, sizeof(who));
			if (who[0] && strcmp(who, name) == 0) return 1;
		}
		off = e;
		while (off < len && (buf[off] == '\r' || buf[off] == '\n')) off++;
	}
	return 0;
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
#include <Processes.h>

/* the name SevenTTYd has always used (SevenTTY's own log was
   "SevenTTY run log") */
#define RUNLOG_FILE  "SevenTTY sshd run log"
#define RUNLOG_OLD   "SevenTTY sshd run log.old"
#define RUNLOG_MAX   (64L * 1024)     /* moved to .old at launch when larger */
#define TAIL_MAX     6144

static int prev_state = 3;
static char prev_summary[256] = "no earlier run log";
static char prev_tail[TAIL_MAX + 1];
static char app_name[32];
static char prev_other[32];   /* state 4: the copy that was still running */
static long launch_end = -1;  /* the log's length after our launch line */
static char rl_buf[TAIL_MAX + 1];

/* another running process with our signature: an older SevenTTYd that
   has not quit yet (an update over ssh starts the new copy first) */
static int other_copy_running(char* name, int max)
{
	ProcessSerialNumber me, psn;
	ProcessInfoRec info;
	OSType mine;
	Str255 pname;
	Boolean same;

	if (MacGetCurrentProcess(&me) != noErr) return 0;
	memset(&info, 0, sizeof(info));
	info.processInfoLength = sizeof(info);
	info.processName = pname;
	if (GetProcessInformation(&me, &info) != noErr) return 0;
	mine = info.processSignature;

	psn.highLongOfPSN = 0;
	psn.lowLongOfPSN = kNoProcess;
	while (GetNextProcess(&psn) == noErr)
	{
		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(info);
		info.processName = pname;
		if (GetProcessInformation(&psn, &info) != noErr) continue;
		if (SameProcess(&psn, &me, &same) == noErr && same) continue;
		if (info.processSignature == mine)
		{
			int k = pname[0] < max - 1 ? pname[0] : max - 1;
			memcpy(name, pname + 1, k);
			name[k] = 0;
			return 1;
		}
	}
	return 0;
}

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
	char* buf = rl_buf;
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
		StringPtr p = LMGetCurApName();
		int k = p[0] < 31 ? p[0] : 31;
		memcpy(app_name, p + 1, k);
		app_name[k] = 0;
	}

	/* the "previous run" is not over yet when its copy is still running */
	if (prev_state == 1 || prev_state == 2)
	{
		char other[32];
		if (other_copy_running(other, sizeof(other)))
		{
			prev_state = 4;
			snprintf(prev_summary, sizeof(prev_summary),
			         "the previous run is still going (%s is running)", other);
			memcpy(prev_other, other, sizeof(prev_other));
		}
	}

	runlog_line("=== launch %s (built %s %s); previous: %s", app_name, __DATE__, __TIME__,
	            prev_state == 0 ? "quit" : prev_state == 1 ? "CRASHED" : prev_state == 2 ? "CRASHED IN A COMMAND" :
	            prev_state == 4 ? "still running" : "none");
	if (runlog_spec(RUNLOG_FILE, &spec) == noErr && FSpOpenDF(&spec, fsRdPerm, &ref) == noErr)
	{
		if (GetEOF(ref, &eof) == noErr) launch_end = eof;
		FSClose(ref);
	}
}

/* State 4: the older copy was still running at launch (an update with
   sshd handover). Its quit line comes after our launch line, so look
   there; until it is found, say whether that copy still runs. */
static void prev_refresh(void)
{
	FSSpec spec;
	short ref;
	long n = 0;
	char other[32];

	if (prev_state != 4 || !prev_other[0] || launch_end < 0) return;
	if (runlog_spec(RUNLOG_FILE, &spec) == noErr && FSpOpenDF(&spec, fsRdPerm, &ref) == noErr)
	{
		n = TAIL_MAX;
		SetFPos(ref, fsFromStart, launch_end);
		if (FSRead(ref, &n, rl_buf) != noErr && n <= 0) n = 0;
		FSClose(ref);
	}
	if (runlog_quit_seen(rl_buf, n, prev_other))
	{
		prev_state = 0;
		snprintf(prev_summary, sizeof(prev_summary),
		         "the previous run quit normally (%s, after this copy took over)", prev_other);
		prev_other[0] = 0;
	}
	else if (!other_copy_running(other, sizeof(other)) || strcmp(other, prev_other) != 0)
		snprintf(prev_summary, sizeof(prev_summary),
		         "the previous run (%s) ended after this copy started; no quit line of it "
		         "follows this launch in the log", prev_other);
}

void runlog_quit(void) { runlog_line("=== quit %s", app_name); }

int runlog_prev_state(void) { prev_refresh(); return prev_state; }
const char* runlog_prev_summary(void) { prev_refresh(); return prev_summary; }
const char* runlog_prev_tail(void) { return prev_tail; }

#endif
