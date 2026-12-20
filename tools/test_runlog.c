/* host test for the run log parser: cc -DRUNLOG_HOST_TEST -o /tmp/test_runlog tools/test_runlog.c runlog.c */
#include "../runlog.h"
#include <stdio.h>
#include <string.h>

static int fails;
static void check(const char* name, const char* log, int want, const char* want_sub)
{
	char summary[256];
	long start;
	int got = runlog_analyze(log, (long)strlen(log), summary, sizeof(summary), &start);
	int ok = got == want && (!want_sub || strstr(summary, want_sub));
	printf("%s %-22s state %d  %s\n", ok ? "ok  " : "FAIL", name, got, summary);
	if (!ok) fails++;
}

int main(void)
{
	check("empty", "", 3, NULL);
	check("clean",
	      "10:00:00 t=1 === launch A\r10:00:01 t=2 BEGIN #0 local: ls\r10:00:01 t=3 END #0 status 0\r10:00:09 t=9 === quit\r",
	      0, "normally");
	check("idle crash",
	      "10:00:00 t=1 === launch A\r10:00:01 t=2 BEGIN #0 local: ls\r10:00:01 t=3 END #0 status 0\r",
	      1, "END #0");
	check("crash in poke",
	      "09:00:00 t=1 === launch A\r09:00:05 t=5 === quit\r"
	      "10:00:00 t=1 === launch B\r10:00:01 t=2 BEGIN #2 ssh: src gamma.txt\r10:00:01 t=3 src gamma.txt:4> poke GCommandStatus 1\r"
	      "10:00:01 t=4 poke 90060C60 = 00000001 w32 le\r",
	      2, "src gamma.txt");
	check("two tabs, one open",
	      "10:00:00 t=1 === launch B\n10:00:01 t=2 BEGIN #1 local: run Diag\n10:00:02 t=3 BEGIN #2 ssh: ls\n10:00:02 t=4 END #2 status 0\n",
	      2, "run Diag");
	check("old quit only counts before launch",
	      "09:00:05 t=5 === quit\r10:00:00 t=1 === launch B\r",
	      1, "launch B");
	check("named quit",
	      "10:00:00 t=1 === launch SevenTTY-007 (built x); previous: quit\r10:00:09 t=9 === quit SevenTTY-007\r",
	      0, "normally");
	check("old copy quits late",
	      "10:00:00 t=1 === launch SevenTTY-008 (built x); previous: still running\r"
	      "10:00:02 t=3 === quit SevenTTY-007\r",
	      1, "quit SevenTTY-007");
	check("new copy quits too",
	      "10:00:00 t=1 === launch SevenTTY-008 (built x)\r10:00:02 t=3 === quit SevenTTY-007\r"
	      "10:05:00 t=9 === quit SevenTTY-008\r",
	      0, "normally");
	/* a long run: the launch line is not in the tail that was read */
	check("no launch line, quit",
	      "10:00:01 t=2 BEGIN #0 ssh: ls\r10:00:01 t=3 END #0 status 0\r10:05:00 t=9 === quit SevenTTYd\r",
	      0, "normally");
	check("no launch line, crash",
	      "10:00:01 t=2 BEGIN #0 ssh: ls\r10:00:01 t=3 END #0 status 0\r10:00:02 t=4 BEGIN #0 ssh: poke\r",
	      2, "poke");
	/* after a handover: the older copy's quit line follows our launch */
	{
		static const char* after =
		    "10:00:02 t=3 BEGIN #0 ssh: sshd status\r10:00:02 t=4 END #0 status 0\r"
		    "10:00:03 t=5 === quit SevenTTYd-setup\r";
		int r1 = runlog_quit_seen(after, (long)strlen(after), "SevenTTYd-setup");
		int r2 = runlog_quit_seen(after, (long)strlen(after), "SevenTTYd");
		int r3 = runlog_quit_seen(after, (long)strlen(after), "SevenTTYd-setup-2");
		int r4 = runlog_quit_seen("10:00:03 t=5 === quit\r", 22, "A");
		int r5 = runlog_quit_seen("", 0, "A");
		int r6 = runlog_quit_seen(after, 40, "SevenTTYd-setup");   /* cut before the line */
		int ok = r1 == 1 && r2 == 0 && r3 == 0 && r4 == 0 && r5 == 0 && r6 == 0;
		printf("%s quit_seen               %d %d %d %d %d %d\n", ok ? "ok  " : "FAIL", r1, r2, r3, r4, r5, r6);
		if (!ok) fails++;
	}
	return fails != 0;
}
