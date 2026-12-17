/*
 * Run log: System Folder:Preferences:SevenTTY sshd run log
 *
 * Every shell command line (BEGIN/END), every script line and every
 * hardware access is written here, with clock time and TickCount, and
 * flushed to disk before the command runs. After a hard restart the
 * next launch reads the tail and tells whether a command was cut off
 * ("lastrun").
 */
#pragma once

/* at launch: analyse the previous run, rotate a big log, write "=== launch" */
void runlog_init(void);
/* at quit: "=== quit <app>" (a run without it ended in a crash or power loss) */
void runlog_quit(void);
/* one timestamped line, flushed to disk before returning */
void runlog_line(const char* fmt, ...);

/* the previous run: 0 = quit cleanly, 1 = no quit line (crash or power
   loss while idle), 2 = a command was still running, 3 = no earlier log,
   4 = no verdict: the previous copy was still running at launch */
int runlog_prev_state(void);
/* one line describing the previous run (no line ending) */
const char* runlog_prev_summary(void);
/* the end of the previous run's log, lines separated by '\r' */
const char* runlog_prev_tail(void);

/* the parser behind runlog_init, separate so it can be tested on a host.
   buf: the end of the log (lines end in '\r' or '\n').
   Returns the state above; summary gets one line; *tail_start is the
   offset in buf where the previous run starts. */
int runlog_analyze(const char* buf, long len, char* summary, int summary_max, long* tail_start);
