/*
 * act_file - parsing of sshd's activity file. See act_file.h.
 *
 * Moved out of sshd_mac.c (DAEMON.md step 8), so that the terminal can
 * show the background sshd's activity from the file, and so that the
 * summaries are tested on the host (tools/test_act_file.c).
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "act_file.h"

#define LINE_COPY 256   /* a line as parsed; longer ones are cut (never written) */

/* the next line at *pos: copied into line (cut to size - 1 bytes), its
   whole length in *full, *pos moved past its CR.  0 at the end of the
   buffer or at a NUL. */
static int next_line(const char* buf, long len, long* pos, char* line, size_t size, long* full)
{
	long p = *pos, e = p, n;
	if (p >= len || buf[p] == 0) return 0;
	while (e < len && buf[e] != 0 && buf[e] != '\r') e++;
	n = e - p;
	*full = n;
	if ((size_t)n > size - 1) n = (long)size - 1;
	memcpy(line, buf + p, (size_t)n);
	line[n] = 0;
	*pos = e < len && buf[e] == '\r' ? e + 1 : e;
	return 1;
}

void act_join(char* out, size_t outn, const char* part)
{
	if (strlen(out) + strlen(part) + 3 >= outn) return;
	if (out[0]) strcat(out, ", ");
	strcat(out, part);
}

long act_tod(const char* p)
{
	return ((p[0] - '0') * 10 + (p[1] - '0')) * 3600L + ((p[3] - '0') * 10 + (p[4] - '0')) * 60L +
	       (p[6] - '0') * 10 + (p[7] - '0');
}

long act_parse_duration(const char* p)
{
	long a = atol(p), b = 0;
	const char* q = p;
	while (*q && *q != ' ') q++;
	while (*q == ' ') q++;
	if (strncmp(q, "min", 3) == 0) { q += 3; while (*q == ' ') q++; b = atol(q); return a * 60 + b; }
	if (*q == 'h') { q++; while (*q == ' ') q++; b = atol(q); return a * 3600 + b * 60; }
	return a;
}

void act_fmt_minutes(char* out, size_t n, long secs)
{
	if (secs < 60) snprintf(out, n, "%ld s", secs);
	else if (secs < 3600) snprintf(out, n, "%ld min", (secs + 30) / 60);
	else snprintf(out, n, "%ld h %ld min", secs / 3600, (secs % 3600) / 60);
}

void act_summarize(const char* buf, long len, const char* day, long since_tod, int remote_only,
                   char* out, size_t outn)
{
	int installs = 0, inst_fail = 0, tests = 0, test_fail = 0, logins = 0, cmds = 0, outages = 0, notes = 0;
	long login_secs = 0, down_secs = 0, lost_at = -1;
	long pos = 0, full;
	char line[LINE_COPY];
	char part[64];

	out[0] = 0;
	while (next_line(buf, len, &pos, line, sizeof(line), &full))
	{
		const char* t;
		const char* colon;
		int kind, note;
		if (full < ACT_MIN_LINE || strncmp(line, day, 10) != 0 || act_tod(line + 11) < since_tod) continue;
		t = line + 23;
		kind = line[20];
		note = line[21] == '*';
		colon = strstr(t, ": ");
		if (note && strncmp(t, "installed ", 10) == 0) installs++;
		else if (note && strncmp(t, "install of ", 11) == 0) inst_fail++;
		else if (note && strncmp(t, "test round: ", 12) == 0) { tests++; if (kind == K_FAIL) test_fail++; }
		else if (note) notes++;
		else if (strstr(t, ": login, shell")) logins++;
		else if (colon && strncmp(colon, ": logout after ", 15) == 0) login_secs += act_parse_duration(colon + 15);
		else if (colon && strstr(colon, " commands (") && atoi(colon + 2) > 0) cmds += atoi(colon + 2);
		else if (colon && strstr(colon, ", status ")) cmds++;
		else if (strncmp(t, "relay lost", 10) == 0) { outages++; lost_at = act_tod(line + 11); }
		else if (strncmp(t, "relay connected", 15) == 0 && lost_at >= 0)
		{ down_secs += act_tod(line + 11) - lost_at; lost_at = -1; }
	}

	if (installs || inst_fail)
	{
		if (inst_fail) snprintf(part, sizeof(part), "%d install%s (%d failed)", installs + inst_fail,
		                        installs + inst_fail == 1 ? "" : "s", inst_fail);
		else snprintf(part, sizeof(part), "%d install%s", installs, installs == 1 ? "" : "s");
		act_join(out, outn, part);
	}
	if (tests)
	{
		if (test_fail) snprintf(part, sizeof(part), "%d test round%s (%d failed)", tests, tests == 1 ? "" : "s", test_fail);
		else snprintf(part, sizeof(part), "%d test round%s", tests, tests == 1 ? "" : "s");
		act_join(out, outn, part);
	}
	if (logins)
	{
		char d[24];
		act_fmt_minutes(d, sizeof(d), login_secs);
		snprintf(part, sizeof(part), "%d shell login%s (%s)", logins, logins == 1 ? "" : "s", d);
		act_join(out, outn, part);
	}
	if (cmds)
	{
		snprintf(part, sizeof(part), "%d command%s", cmds, cmds == 1 ? "" : "s");
		act_join(out, outn, part);
	}
	if (notes)
	{
		snprintf(part, sizeof(part), "%d note%s", notes, notes == 1 ? "" : "s");
		act_join(out, outn, part);
	}
	if (outages && !remote_only)
	{
		char d[24];
		if (lost_at >= 0) snprintf(part, sizeof(part), "relay down %d time%s, down now", outages, outages == 1 ? "" : "s");
		else
		{
			act_fmt_minutes(d, sizeof(d), down_secs);
			snprintf(part, sizeof(part), "relay down %d time%s (%s)", outages, outages == 1 ? "" : "s", d);
		}
		act_join(out, outn, part);
	}
}

int act_day_lines(const char* buf, long len, const char* day, int max, act_line_fn fn, void* ctx)
{
	long pos = 0, full;
	int total = 0, skip;
	char line[LINE_COPY];
	/* count first, then hand over the last max */
	while (next_line(buf, len, &pos, line, sizeof(line), &full))
		if (full >= ACT_MIN_LINE && strncmp(line, day, 10) == 0) total++;
	skip = total > max ? total - max : 0;
	pos = 0;
	while (next_line(buf, len, &pos, line, sizeof(line), &full))
		if (full >= ACT_MIN_LINE && strncmp(line, day, 10) == 0)
		{
			if (skip > 0) skip--;
			else fn(line, ctx);
		}
	return total;
}
