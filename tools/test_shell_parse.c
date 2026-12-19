/*
 * Host test for shell_parse.c (arguments, lists, variables, wildcards,
 * test-bench numbers).
 *
 *   cc -std=c99 -Wall -Wextra -Werror -o test_shell_parse \
 *       tools/test_shell_parse.c shell_parse.c && ./test_shell_parse
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../shell_parse.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

/* argv of line, joined with '|', and the lit flags as 0/1 */
static int args(const char* line, int max, char* out, size_t outn, char* lits)
{
	char buf[512];
	char* argv[16];
	unsigned char lit[16];
	int argc, i;
	snprintf(buf, sizeof(buf), "%s", line);
	argc = sp_parse_args(buf, argv, lit, max);
	out[0] = 0;
	if (lits) lits[0] = 0;
	for (i = 0; i < argc; i++)
	{
		if (i) strncat(out, "|", outn - strlen(out) - 1);
		strncat(out, argv[i], outn - strlen(out) - 1);
		if (lits) { lits[i] = (char)('0' + lit[i]); lits[i + 1] = 0; }
	}
	return argc;
}

static void test_args(void)
{
	char out[256], lits[20];
	CHECK(args("ls -l  foo", 16, out, sizeof(out), lits) == 3 && strcmp(out, "ls|-l|foo") == 0 && strcmp(lits, "000") == 0);
	CHECK(args("   ", 16, out, sizeof(out), NULL) == 0);
	CHECK(args("", 16, out, sizeof(out), NULL) == 0);
	CHECK(args("cat \"a b\" 'c d'", 16, out, sizeof(out), lits) == 3 && strcmp(out, "cat|a b|c d") == 0 && strcmp(lits, "011") == 0);
	CHECK(args("cat a\\ b", 16, out, sizeof(out), lits) == 2 && strcmp(out, "cat|a b") == 0 && strcmp(lits, "00") == 0);
	CHECK(args("rm a\\*b", 16, out, sizeof(out), lits) == 2 && strcmp(out, "rm|a*b") == 0 && strcmp(lits, "01") == 0);
	CHECK(args("echo \"unclosed", 16, out, sizeof(out), NULL) == 2 && strcmp(out, "echo|unclosed") == 0);
	CHECK(args("echo a\\", 16, out, sizeof(out), NULL) == 2 && strcmp(out, "echo|a\\") == 0);
	CHECK(args("\tx\ty\t", 16, out, sizeof(out), NULL) == 2 && strcmp(out, "x|y") == 0);
	CHECK(args("a b c", 3, out, sizeof(out), NULL) == 3);
	CHECK(args("a b c d", 3, out, sizeof(out), NULL) == -1);
	CHECK(args("a b c   ", 3, out, sizeof(out), NULL) == 3);
	/* lit may be NULL */
	{
		char buf[] = "x \"y\"";
		char* argv[4];
		CHECK(sp_parse_args(buf, argv, NULL, 4) == 2);
	}
}

static void test_glob(void)
{
	CHECK(sp_glob_match("*", ""));
	CHECK(sp_glob_match("*", "abc"));
	CHECK(sp_glob_match("", ""));
	CHECK(!sp_glob_match("", "a"));
	CHECK(sp_glob_match("*.txt", "Read Me.TXT"));
	CHECK(!sp_glob_match("*.txt", "readme.txt.bak"));
	CHECK(sp_glob_match("a?c", "abc"));
	CHECK(!sp_glob_match("a?c", "ac"));
	CHECK(!sp_glob_match("?", ""));
	CHECK(sp_glob_match("a*b*c", "aXXbYYc"));
	CHECK(sp_glob_match("a*b*c", "abc"));
	CHECK(!sp_glob_match("a*b*c", "acb"));
	CHECK(sp_glob_match("*a", "banana"));
	CHECK(sp_glob_match("*ana", "banana"));
	CHECK(!sp_glob_match("*x", "banana"));
	CHECK(sp_glob_match("**a**", "a"));
	CHECK(!sp_glob_match("a*", ""));
	CHECK(sp_glob_match("*?", "a"));
	CHECK(!sp_glob_match("*?", ""));
	CHECK(sp_glob_match("??*", "ab"));
	CHECK(!sp_glob_match("??*", "a"));
	CHECK(sp_glob_match("A*Z", "abcz"));
	/* many stars against a long name that does not match: the old
	   recursive matcher took exponential time here */
	{
		char pat[256], str[256];
		clock_t t0 = clock();
		int i;
		for (i = 0; i < 120; i++) { pat[2 * i] = '*'; pat[2 * i + 1] = 'a'; }
		pat[240] = 'b'; pat[241] = 0;
		memset(str, 'a', 250); str[250] = 0;
		CHECK(!sp_glob_match(pat, str));
		CHECK((double)(clock() - t0) / CLOCKS_PER_SEC < 0.5);
	}
}

/* every command of a list with its operator, as "cmd/op " */
static void chain(const char* line, char* out, size_t outn, int max)
{
	char seg[512];
	int pos = 0;
	char op;
	out[0] = 0;
	do
	{
		char part[600];
		op = sp_chain_next(line, &pos, seg, max);
		snprintf(part, sizeof(part), "[%s]%c", seg, op ? op : '.');
		strncat(out, part, outn - strlen(out) - 1);
	} while (op);
}

static void test_chain(void)
{
	char out[512];
	chain("ls", out, sizeof(out), 512);
	CHECK(strcmp(out, "[ls].") == 0);
	chain("a; b && c || d", out, sizeof(out), 512);
	CHECK(strcmp(out, "[a];[ b ]&[ c ]|[ d]." ) == 0);
	chain("echo 'a;b' \"c&&d\" e\\;f", out, sizeof(out), 512);
	CHECK(strcmp(out, "[echo 'a;b' \"c&&d\" e\\;f].") == 0);
	chain("a & b | c", out, sizeof(out), 512);
	CHECK(strcmp(out, "[a & b | c].") == 0);
	chain("a;", out, sizeof(out), 512);
	CHECK(strcmp(out, "[a];[]." ) == 0);
	chain("", out, sizeof(out), 512);
	CHECK(strcmp(out, "[].") == 0);
	chain("'unclosed; x", out, sizeof(out), 512);
	CHECK(strcmp(out, "['unclosed; x].") == 0);
	chain("abc\\", out, sizeof(out), 512);
	CHECK(strcmp(out, "[abc\\].") == 0);
	/* a part longer than out is cut, and the list still splits */
	chain("abcdefgh;xy", out, sizeof(out), 4);
	CHECK(strcmp(out, "[abc];[xy].") == 0);
	chain("a\\bcdef", out, sizeof(out), 3);
	CHECK(strcmp(out, "[a].") == 0);
}

static int fake_var(const char* name, char* val, int valmax, void* ctx)
{
	(void)ctx;
	if (strcmp(name, "membuf.buf1") == 0 || strcmp(name, "membuf.buf1.log") == 0) { snprintf(val, valmax, "%s", "00ABC000"); return 0; }
	if (strcmp(name, "membuf.buf1.size") == 0) { snprintf(val, valmax, "%s", "4096"); return 0; }
	return -1;
}

static void test_vars(void)
{
	char out[128], bad[48];
	CHECK(sp_expand_vars("echo $?", out, sizeof(out), 3, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "echo 3") == 0);
	/* quotes as sp_parse_args reads them: '...' keeps $?, an apostrophe inside "..." is text */
	CHECK(sp_expand_vars("echo '$?' $?", out, sizeof(out), 3, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "echo '$?' 3") == 0);
	CHECK(sp_expand_vars("echo \"don't\" $?", out, sizeof(out), 3, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "echo \"don't\" 3") == 0);
	CHECK(sp_expand_vars("echo \"$?\" 'a\"b' $?", out, sizeof(out), 3, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "echo \"3\" 'a\"b' 3") == 0);
	CHECK(sp_expand_vars("poke $membuf.buf1.log 1", out, sizeof(out), 0, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "poke 00ABC000 1") == 0);
	CHECK(sp_expand_vars("x $membuf.buf1.", out, sizeof(out), 0, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "x 00ABC000.") == 0);
	CHECK(sp_expand_vars("x $membuf.buf1.size$?", out, sizeof(out), 1, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "x 40961") == 0);
	CHECK(sp_expand_vars("echo '$?' $HOME $", out, sizeof(out), 5, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "echo '$?' $HOME $") == 0);
	CHECK(sp_expand_vars("x $membuf.nope", out, sizeof(out), 0, fake_var, NULL, bad, sizeof(bad)) == SP_VAR_UNKNOWN && strcmp(bad, "membuf.nope") == 0);
	CHECK(sp_expand_vars("x $membuf.a", out, sizeof(out), 0, NULL, NULL, NULL, 0) == SP_VAR_UNKNOWN);
	CHECK(sp_expand_vars("12345678", out, 8, 0, fake_var, NULL, bad, sizeof(bad)) == SP_VAR_TOO_LONG);
	CHECK(sp_expand_vars("1234567", out, 8, 0, fake_var, NULL, bad, sizeof(bad)) == 0 && strcmp(out, "1234567") == 0);
	CHECK(sp_expand_vars("$?", out, 3, -10, fake_var, NULL, bad, sizeof(bad)) == SP_VAR_TOO_LONG);
	/* a very long name is cut, not overflowed */
	{
		char in[200];
		memset(in, 'z', sizeof(in));
		memcpy(in, "$membuf.", 8);
		in[sizeof(in) - 1] = 0;
		CHECK(sp_expand_vars(in, out, sizeof(out), 0, fake_var, NULL, bad, sizeof(bad)) == SP_VAR_UNKNOWN);
	}
}

static void test_numbers(void)
{
	unsigned long v = 7;
	CHECK(sp_parse_hex("90060C60", &v) == 0 && v == 0x90060C60UL);
	CHECK(sp_parse_hex("0xff", &v) == 0 && v == 0xFF);
	CHECK(sp_parse_hex("0XFFFFFFFF", &v) == 0 && v == 0xFFFFFFFFUL);
	v = 7;
	CHECK(sp_parse_hex("123456789", &v) == -1 && v == 7);
	CHECK(sp_parse_hex("0x", &v) == -1);
	CHECK(sp_parse_hex("", &v) == -1);
	CHECK(sp_parse_hex("12g", &v) == -1);
	CHECK(sp_parse_hex("-1", &v) == -1);
	CHECK(sp_parse_hex(" 1", &v) == -1);

	CHECK(sp_parse_dec("0", &v) == 0 && v == 0);
	CHECK(sp_parse_dec("999999999", &v) == 0 && v == 999999999UL);
	CHECK(sp_parse_dec("1000000000", &v) == -1);
	CHECK(sp_parse_dec("", &v) == -1);
	CHECK(sp_parse_dec("1a", &v) == -1);
	CHECK(sp_parse_dec("-1", &v) == -1);

	CHECK(sp_parse_size("4096", &v) == 0 && v == 4096);
	CHECK(sp_parse_size("64k", &v) == 0 && v == 65536);
	CHECK(sp_parse_size("2M", &v) == 0 && v == 2097152UL);
	CHECK(sp_parse_size("0x1000", &v) == 0 && v == 4096);
	CHECK(sp_parse_size("4095M", &v) == 0 && v == 4095UL * 1024 * 1024);
	CHECK(sp_parse_size("4096M", &v) == -1);     /* 4 GB: past 32 bits */
	CHECK(sp_parse_size("5000M", &v) == -1);     /* wrapped to a small size before */
	CHECK(sp_parse_size("4294967295", &v) == 0 && v == 4294967295UL);
	CHECK(sp_parse_size("4294967296", &v) == -1);
	CHECK(sp_parse_size("99999999999999999999", &v) == -1);
	CHECK(sp_parse_size("4194304k", &v) == -1);
	CHECK(sp_parse_size("12x", &v) == -1);
	CHECK(sp_parse_size("1kk", &v) == -1);
	CHECK(sp_parse_size("k", &v) == -1);
	CHECK(sp_parse_size("", &v) == -1);
}

static void test_addr(void)
{
	unsigned long a = 0, off = 9;
	int n = 0;
	CHECK(sp_addr_parse("90060C60", &a, &n, &off) == SP_ADDR_HEX && a == 0x90060C60UL);
	CHECK(sp_addr_parse("0x10", &a, &n, &off) == SP_ADDR_HEX && a == 0x10);
	CHECK(sp_addr_parse("GBase", &a, &n, &off) == SP_ADDR_NAME && n == 5 && off == 0);
	CHECK(sp_addr_parse("GBase+C60", &a, &n, &off) == SP_ADDR_NAME && n == 5 && off == 0xC60);
	CHECK(sp_addr_parse("GBase+0x10", &a, &n, &off) == SP_ADDR_NAME && off == 0x10);
	CHECK(sp_addr_parse("GBase+", &a, &n, &off) == -1);
	CHECK(sp_addr_parse("GBase+zz", &a, &n, &off) == -1);
	CHECK(sp_addr_parse("+10", &a, &n, &off) == -1);
	CHECK(sp_addr_parse("", &a, &n, &off) == -1);
	/* a register name that is also hex reads as the address */
	CHECK(sp_addr_parse("CAFE", &a, &n, &off) == SP_ADDR_HEX && a == 0xCAFE);
}

/* random input: no crash, no overrun (run under sanitizers) */
static void test_random(long rounds, unsigned long x)
{
	static const char alphabet[] = "ab*?;&|'\"\\ $.?Mk0x9+";
	long round;
	for (round = 0; round < rounds; round++)
	{
		char in[40], out[24], bad[8], buf[40];
		char* argv[6];
		unsigned char lit[6];
		unsigned long v, off;
		int i, len, pos = 0, n;
		x = x * 1103515245UL + 12345UL;
		len = (int)((x >> 16) % 39);
		for (i = 0; i < len; i++)
		{
			x = x * 1103515245UL + 12345UL;
			in[i] = alphabet[(x >> 16) % (sizeof(alphabet) - 1)];
		}
		in[len] = 0;
		memcpy(buf, in, len + 1);
		sp_parse_args(buf, argv, lit, 6);
		sp_glob_match(in, "ab?;x");
		sp_glob_match("a*b?*", in);
		while (sp_chain_next(in, &pos, out, (int)sizeof(out)) && pos <= len) ;
		sp_expand_vars(in, out, (int)sizeof(out), 0, fake_var, NULL, bad, (int)sizeof(bad));
		sp_parse_size(in, &v);
		sp_addr_parse(in, &v, &n, &off);
		sp_slash_path(in, out, sizeof(out));
	}
}

static const char* slash(const char* in)
{
	static char out[64];
	if (sp_slash_path(in, out, sizeof(out)) < 0) return "(refused)";
	return out;
}

static void test_slash(void)
{
	char small[6], big[80];
	CHECK(strcmp(slash("a/b"), ":a:b") == 0);
	CHECK(strcmp(slash("a/b/"), ":a:b") == 0);
	CHECK(strcmp(slash("/a"), ":a") == 0);
	CHECK(strcmp(slash("./a/./b"), ":a:b") == 0);
	CHECK(strcmp(slash("a//b"), ":a:b") == 0);
	CHECK(strcmp(slash("../x"), "::x") == 0);
	CHECK(strcmp(slash("../../x"), ":::x") == 0);
	CHECK(strcmp(slash("../"), "::") == 0);
	/* ".." after a name: the name's colon, then one more for the parent */
	CHECK(strcmp(slash("a/../b"), ":a::b") == 0);
	CHECK(strcmp(slash("a/.."), ":a::") == 0);
	CHECK(strcmp(slash("a/b/../../c"), ":a:b:::c") == 0);
	CHECK(strcmp(slash("a/../../b"), ":a:::b") == 0);
	CHECK(strcmp(slash("../a/../b"), "::a::b") == 0);
	/* exactly fitting, and one too long: refused, never cut */
	CHECK(sp_slash_path("ab/c", small, sizeof(small)) == 0 && strcmp(small, ":ab:c") == 0);
	CHECK(sp_slash_path("ab/cd", small, sizeof(small)) == -1);
	CHECK(sp_slash_path("a/../..", small, sizeof(small)) == 0 && strcmp(small, ":a:::") == 0);
	CHECK(sp_slash_path("ab/../..", small, sizeof(small)) == -1);
	memset(big, 'x', sizeof(big) - 1); big[sizeof(big) - 1] = 0; big[3] = '/';
	CHECK(strcmp(slash(big), "(refused)") == 0);
}

/* ./test_shell_parse [random rounds [seed]] */
int main(int argc, char** argv)
{
	long rounds = argc > 1 ? atol(argv[1]) : 200000;
	unsigned long seed = argc > 2 ? strtoul(argv[2], NULL, 10) : 1;
	test_args();
	test_glob();
	test_chain();
	test_vars();
	test_numbers();
	test_addr();
	test_slash();
	test_random(rounds, seed);
	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("shell_parse: all tests passed (%ld random inputs, seed %lu)\n", rounds, seed);
	return 0;
}
