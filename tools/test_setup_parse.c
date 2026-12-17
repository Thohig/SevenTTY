/*
 * Test of setup_parse.c, the setup block reader of SevenTTYd.
 *
 *   cc -std=c99 -o test_setup_parse tools/test_setup_parse.c setup_parse.c \
 *       cfg_file.c sshd-core/pwhash.c sshd-core/monocypher.c
 *   ./test_setup_parse              unit tests
 *   ./test_setup_parse DATAFORK     print the block of a data fork as the
 *                                   Mac reads it (tools/test_setup_block.py
 *                                   compares that with what it wrote)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../setup_parse.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

#define KEY1 "AAAAC3NzaC1lZDI1NTE5AAAAIEVJt/TwoyuLkztmPRn9bsV4rj4CBX46oYIE2boUTxQ3"

static int parse(const char* s, struct setup_block* b)
{
	return sb_parse(s, (long)strlen(s), b);
}

static int unit(void)
{
	struct setup_block b;
	const char* code = "xx\0\0#SevenTTY-setup-1\0\0yy";   /* the string in a build */
	char tail[200];
	long n;

	/* finding */
	CHECK(sb_find(code, 26) == -1);
	n = (long)(memcpy(tail, code, 26), 26);
	memcpy(tail + n, "#SevenTTY-setup-1\rid ab\r#end\r", 29);
	n += 29;
	CHECK(sb_find(tail, n) == 26 + 17);
	CHECK(sb_find("#SevenTTY-setup-1\n", 18) == 17);
	CHECK(sb_find("#SevenTTY-setup-1", 17) == -1);
	CHECK(sb_find("", 0) == -1);
	/* the last block wins */
	CHECK(sb_find("#SevenTTY-setup-1\rid a\r#SevenTTY-setup-1\rid b\r", 46) == 40);

	/* reading */
	CHECK(parse("\rid 0123abcd\rkey ssh-ed25519 " KEY1 " me@x\rautostart 1\rstartitem 1\r"
	            "password -\rseed 00112233445566778899aabbccddeeff\rhello 192.0.2.10 8001\r#end\r", &b));
	CHECK(strcmp(b.id, "0123abcd") == 0 && b.nkeys == 1 && strcmp(b.comment[0], "me@x") == 0);
	CHECK(b.keys[0][0] == 0x45 && b.keys[0][31] == 0x37);
	CHECK(b.autostart && b.startitem && b.password_off && b.bad_lines == 0);
	CHECK(strcmp(b.seed, "00112233445566778899aabbccddeeff") == 0);
	CHECK(b.hello && b.hello_ip == 0xC000020AUL && b.hello_port == 8001);

	/* only what is there; LF lines too */
	CHECK(parse("\nid ff\nseed 12\n#end\n", &b));
	CHECK(!b.autostart && !b.startitem && !b.password_off && !b.hello && b.nkeys == 0 && strcmp(b.seed, "12") == 0);

	/* nothing after #end counts */
	CHECK(parse("\rid 1\r#end\rautostart 1\r", &b) && !b.autostart);
	/* no id: nothing to apply */
	CHECK(!parse("\rautostart 1\r#end\r", &b));
	CHECK(!parse("", &b));
	/* the first id counts */
	CHECK(parse("\rid first\rid second\r", &b) && strcmp(b.id, "first") == 0);
	/* the same key twice once; bad lines are counted */
	CHECK(parse("\rid 1\rkey ssh-ed25519 " KEY1 " a\rkey ssh-ed25519 " KEY1 " b\rkey ssh-rsa x\r"
	            "hello 1.2.3 80\rhello 1.2.3.4 0\rautostart 2\r#end\r", &b));
	CHECK(b.nkeys == 1 && b.bad_lines == 4 && !b.hello && !b.autostart);
	/* a long id and seed are cut, not overflowed */
	{
		char big[2000];
		strcpy(big, "\rid ");
		memset(big + 4, 'a', 100);
		strcpy(big + 104, "\rseed ");
		memset(big + 110, 'b', 300);
		strcpy(big + 410, "\r#end\r");
		CHECK(parse(big, &b) && strlen(b.id) == sizeof(b.id) - 1 && strlen(b.seed) == SB_SEED_MAX);
	}
	/* a block cut by len stops there */
	CHECK(sb_parse("\rid 12\rautostart 1\r", 7, &b) && strcmp(b.id, "12") == 0 && !b.autostart);

	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("setup_parse: all tests passed\n");
	return 0;
}

/* the block of a data fork file, one fact per line */
static int show(const char* path)
{
	static char buf[SB_MAX + 1];
	struct setup_block b;
	FILE* f = fopen(path, "rb");
	long size, n, at;
	int i, k;
	if (!f) { perror(path); return 2; }
	fseek(f, 0, SEEK_END);
	size = ftell(f);
	n = size < SB_MAX ? size : SB_MAX;
	fseek(f, size - n, SEEK_SET);
	n = (long)fread(buf, 1, (size_t)n, f);
	fclose(f);
	at = sb_find(buf, n);
	if (at < 0) { printf("no block\n"); return 1; }
	if (!sb_parse(buf + at, n - at, &b)) { printf("no id\n"); return 1; }
	printf("id %s\n", b.id);
	for (i = 0; i < b.nkeys; i++)
	{
		printf("key ");
		for (k = 0; k < 32; k++) printf("%02x", b.keys[i][k]);
		printf(" %s\n", b.comment[i]);
	}
	if (b.autostart) printf("autostart 1\n");
	if (b.startitem) printf("startitem 1\n");
	if (b.password_off) printf("password -\n");
	if (b.seed[0]) printf("seed %s\n", b.seed);
	if (b.hello) printf("hello %lu.%lu.%lu.%lu %u\n", b.hello_ip >> 24, (b.hello_ip >> 16) & 255,
	                    (b.hello_ip >> 8) & 255, b.hello_ip & 255, (unsigned)b.hello_port);
	printf("bad %d\n", b.bad_lines);
	return 0;
}

int main(int argc, char** argv)
{
	if (argc == 2) return show(argv[1]);
	return unit();
}
