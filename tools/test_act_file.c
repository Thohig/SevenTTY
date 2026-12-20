/*
 * Host test for act_file.c (activity file summaries and day filter).
 * The expected summaries were taken from act_summary() in sshd_mac.c
 * before it moved here, so the move changes no output.
 *
 *   cc -std=c89 -pedantic -D_ISOC99_SOURCE -Wall -Wextra -Werror \
 *       -fsanitize=address,undefined -fno-sanitize-recover=all \
 *       -o test_act_file tools/test_act_file.c act_file.c && ./test_act_file
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../act_file.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static void check_str(int line, const char* got, const char* want)
{
	if (strcmp(got, want) != 0)
	{
		printf("FAIL line %d:\n  got  \"%s\"\n  want \"%s\"\n", line, got, want);
		failures++;
	}
}

/* a sample file: CR line ends, as act_append writes them; two days, a
   line of the day before, short and broken lines, a last line without CR.
   The relay lines are from older versions: summaries count no outages
   now, and a login from "relay" is a login like any other */
static const char* const sample_lines[] = {
	"2026-11-30 23:59:58    192.0.2.7: login, shell",
	"2026-11-30 23:59:59    192.0.2.7: logout after 1 h 3 min",
	"2026-12-01 08:00:00    relay connected",
	"2026-12-01 08:01:02 +* installed SevenTTY-test",
	"2026-12-01 08:02:00 !* install of SevenTTY-x failed",
	"2026-12-01 08:03:00 +* test round: 12 passed",
	"2026-12-01 08:04:00 !* test round: 2 failed",
	"2026-12-01 08:05:00  * a plain note",
	"2026-12-01 09:00:00    192.0.2.7: login, shell",
	"2026-12-01 09:04:12    192.0.2.7: logout after 4 min 12 s",
	"2026-12-01 09:10:00    relay: 7 commands (sshd, ps, cd), all status 0",
	"2026-12-01 09:11:00    192.0.2.7: ls, status 0",
	"2026-12-01 09:12:00    192.0.2.7: 3 commands (cat, rm), 1 with status not 0",
	"2026-12-01 09:20:00 ~  relay lost (no keepalive)",
	"2026-12-01 09:25:30    relay connected",
	"short line",
	"2026-12-01 10:",
	"",
	"2026-12-01 10:00:00    relay: login, shell",
	"2026-12-01 10:00:06    relay: logout after 6.0 s",
	"2026-12-01 11:00:00    192.0.2.8: login, shell",
	"2026-12-01 12:30:00    192.0.2.8: logout after 1 h 30 min",
	"2026-12-01 13:00:00 ~  relay lost",
	"2026-12-01 13:00:01    sshd started",
	"2026-12-02 00:00:01    relay connected",
	"2026-12-02 07:00:00 ~  relay lost",
	"2026-12-02 07:00:40    relay connected",
	"2026-12-02 08:00:00    192.0.2.9: true, status 0",
	"2026-12-02 08:00:05 +* installed SevenTTYd-2",
	"2026-12-02 08:00:06 +* installed SevenTTYd-3",
	"2026-12-02 09:00:00    relay: login, shell",
	"2026-12-02 09:00:30    relay: logout after 30.0 s",
	"2026-12-02 09:01:00    192.0.2.9: login, shell",
	"2026-12-02 09:02:00    192.0.2.9: logout after 1 min 0 s",
	"2026-12-02 10:00:00    partial line without CR",
};

/* the lines with a CR after each, the last one without */
static char sample[2048];

static void make_sample(void)
{
	size_t i, n = sizeof(sample_lines) / sizeof(sample_lines[0]);
	sample[0] = 0;
	for (i = 0; i < n; i++)
	{
		strcat(sample, sample_lines[i]);
		if (i + 1 < n) strcat(sample, "\r");
	}
}

struct scase { const char* day; long since; };
static const struct scase cases[] = {
	{ "2026-12-01", 0 },
	{ "2026-12-01", 9L * 3600 + 10 * 60 },
	{ "2026-12-01", 13L * 3600 },
	{ "2026-12-01", 13L * 3600 + 1 },
	{ "2026-12-02", 0 },
	{ "2026-12-02", 8L * 3600 + 5 },
	{ "2026-11-30", 0 },
	{ "2026-12-03", 0 },
};

static const char* const want[] = {
	"2 installs (1 failed), 2 test rounds (1 failed), 3 shell logins (1 h 34 min), 11 commands, 1 note",
	"2 shell logins (1 h 30 min), 11 commands",
	"",
	"",
	"2 installs, 2 shell logins (2 min), 1 command",
	"2 installs, 2 shell logins (2 min)",
	"1 shell login (1 h 3 min)",
	"",
};

struct collect { int n; char last[ACT_WIDTH]; char first[ACT_WIDTH]; };

static void collect_line(const char* line, void* ctx)
{
	struct collect* c = (struct collect*)ctx;
	if (c->n == 0) strcpy(c->first, line);
	strcpy(c->last, line);
	c->n++;
}

int main(void)
{
	char out[ACT_WIDTH];
	long len;
	size_t i;

	make_sample();
	len = (long)strlen(sample);

	/* summaries, as before the move */
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
	{
		act_summarize(sample, len, cases[i].day, cases[i].since, out, sizeof(out));
		check_str(__LINE__, out, want[i]);
	}
	/* a short out: parts that do not fit are left out, later ones may fit */
	act_summarize(sample, len, "2026-12-01", 0, out, 40);
	check_str(__LINE__, out, "2 installs (1 failed), 11 commands");
	/* len is respected: the buffer is not read past it */
	{
		const char* cut = strstr(sample, "2026-12-02");
		act_summarize(sample, (long)(cut - sample), "2026-12-02", 0, out, sizeof(out));
		check_str(__LINE__, out, "");
		/* a copy without a NUL after it (ASan sees a read past the end) */
		{
			char* copy = malloc((size_t)len);
			memcpy(copy, sample, (size_t)len);
			act_summarize(copy, len, "2026-12-02", 0, out, sizeof(out));
			check_str(__LINE__, out, want[4]);
			free(copy);
		}
	}
	/* reading stops at a NUL, as when the file was read into a string */
	{
		static const char nul[] = "2026-12-01 09:11:00    192.0.2.7: ls, status 0\r"
		                          "\0"
		                          "2026-12-01 09:12:00    192.0.2.7: cat, status 0\r";
		act_summarize(nul, (long)sizeof(nul) - 1, "2026-12-01", 0, out, sizeof(out));
		check_str(__LINE__, out, "1 command");
	}
	/* an empty file, and one of short lines only */
	act_summarize("", 0, "2026-12-01", 0, out, sizeof(out));
	check_str(__LINE__, out, "");
	act_summarize("2026-12-01 09:\r\r\rx", 19, "2026-12-01", 0, out, sizeof(out));
	check_str(__LINE__, out, "");

	/* the day filter: all, the last few, none */
	{
		struct collect c;
		int total;
		memset(&c, 0, sizeof(c));
		total = act_day_lines(sample, len, "2026-12-01", 1000, collect_line, &c);
		CHECK(total == 19);
		CHECK(c.n == 19);
		check_str(__LINE__, c.first, "2026-12-01 08:00:00    relay connected");
		check_str(__LINE__, c.last, "2026-12-01 13:00:01    sshd started");
		memset(&c, 0, sizeof(c));
		total = act_day_lines(sample, len, "2026-12-01", 2, collect_line, &c);
		CHECK(total == 19);
		CHECK(c.n == 2);
		check_str(__LINE__, c.first, "2026-12-01 13:00:00 ~  relay lost");
		memset(&c, 0, sizeof(c));
		/* the last line has no CR: it counts, as before */
		total = act_day_lines(sample, len, "2026-12-02", 1000, collect_line, &c);
		CHECK(total == 11);
		check_str(__LINE__, c.last, "2026-12-02 10:00:00    partial line without CR");
		memset(&c, 0, sizeof(c));
		total = act_day_lines(sample, len, "2026-12-03", 1000, collect_line, &c);
		CHECK(total == 0 && c.n == 0);
		total = act_day_lines(sample, len, "2026-12-01", 0, collect_line, &c);
		CHECK(total == 19 && c.n == 0);
	}

	/* dates for "sshd activity" */
	CHECK(act_day_ok("2026-12-20"));
	CHECK(act_day_ok("2024-02-29"));
	CHECK(act_day_ok("2000-02-29"));
	CHECK(!act_day_ok("1900-02-29"));
	CHECK(!act_day_ok("2026-02-29"));
	CHECK(!act_day_ok("2026-13-45"));
	CHECK(!act_day_ok("2026-00-10"));
	CHECK(!act_day_ok("2026-04-31"));
	CHECK(!act_day_ok("2026-04-00"));
	CHECK(!act_day_ok("2026-1x-05"));
	CHECK(!act_day_ok("2026/12/20"));
	CHECK(!act_day_ok("2026-12-2"));
	CHECK(!act_day_ok("2026-12-200"));
	CHECK(!act_day_ok(""));

	/* the small helpers */
	CHECK(act_tod("00:00:00") == 0);
	CHECK(act_tod("23:59:59") == 86399L);
	CHECK(act_tod("09:04:12") == 9 * 3600L + 4 * 60 + 12);
	CHECK(act_parse_duration("6.0 s") == 6);
	CHECK(act_parse_duration("4 min 12 s") == 252);
	CHECK(act_parse_duration("1 h 3 min") == 3780);
	CHECK(act_parse_duration("") == 0);
	act_fmt_minutes(out, sizeof(out), 40);
	check_str(__LINE__, out, "40 s");
	act_fmt_minutes(out, sizeof(out), 89);
	check_str(__LINE__, out, "1 min");
	act_fmt_minutes(out, sizeof(out), 90);
	check_str(__LINE__, out, "2 min");
	act_fmt_minutes(out, sizeof(out), 3780);
	check_str(__LINE__, out, "1 h 3 min");
	act_fmt_minutes(out, 4, 3780);
	check_str(__LINE__, out, "1 h");
	out[0] = 0;
	act_join(out, 12, "abc");
	act_join(out, 12, "defg");
	act_join(out, 12, "h");
	check_str(__LINE__, out, "abc, defg");

	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("test_act_file: all passed\n");
	return 0;
}
