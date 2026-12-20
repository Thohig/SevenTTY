/*
 * act_file - the activity file of sshd (Preferences:SevenTTY activity):
 * its line format, the day summaries and the day filter. No Toolbox
 * calls: the Mac side reads the file into memory, these functions parse
 * it. Host-tested in tools/test_act_file.c.
 *
 * A line: "2026-12-01 10:12:42 +* text", ended by CR. Column 20 is the
 * kind (' ' info, '+' ok, '~' warning, '!' failure), column 21 a '*'
 * for a note from "sshd note" (shown bold), the text starts at 23.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef ACT_FILE_H
#define ACT_FILE_H

#include <stddef.h>

#define ACT_WIDTH 200      /* one line, with its NUL */
#define ACT_MIN_LINE 23    /* shorter lines are not activity lines */

enum { K_INFO = ' ', K_OK = '+', K_WARN = '~', K_FAIL = '!' };

/* append part to out with ", " between parts; a part that does not fit
   is left out */
void act_join(char* out, size_t outn, const char* part);

/* 1 if day is a date "YYYY-MM-DD" that exists (month 01-12, the day
   within that month, 29 February only in a leap year), else 0 */
int act_day_ok(const char* day);

/* "HH:MM:SS" at p -> seconds of the day */
long act_tod(const char* p);

/* "6.0 s", "4 min 12 s", "1 h 3 min" -> seconds */
long act_parse_duration(const char* p);

/* seconds -> "40 s", "4 min", "1 h 3 min" */
void act_fmt_minutes(char* out, size_t n, long secs);

/* What happened on day ("YYYY-MM-DD") from since_tod (seconds of the
   day) on, in len bytes of the file at buf: installs, test rounds,
   shell logins, commands, notes. out gets "" when there was nothing. Reading
   stops at a NUL. */
void act_summarize(const char* buf, long len, const char* day, long since_tod,
                   char* out, size_t outn);

/* the lines of one day, in order: fn gets each of the last max of them
   (NUL-terminated, without CR). Returns how many lines that day has. */
typedef void (*act_line_fn)(const char* line, void* ctx);
int act_day_lines(const char* buf, long len, const char* day, int max, act_line_fn fn, void* ctx);

#endif
