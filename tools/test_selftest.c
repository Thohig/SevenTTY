/*
 * Runs selftest.c, the known-answer tests of "sshd selftest", on a host
 * (CI runs it on big-endian PowerPC too):
 *   cc -std=c99 -o test_selftest tools/test_selftest.c selftest.c relay_proto.c \
 *       cfg_file.c net_parse.c shell_parse.c sshd-core/sha256.c sshd-core/pwhash.c \
 *       sshd-core/monocypher.c sshd-core/monocypher-ed25519.c
 */
#include <stdio.h>
#include <stdlib.h>
#include "../selftest.h"

static void line(void* ctx, const char* text)
{
	(void)ctx;
	puts(text);
}

int main(void)
{
	void* work = malloc(selftest_work_size());
	int fails = selftest_run(line, NULL, work);
	free(work);
	printf(fails ? "selftest: %d FAILED\n" : "selftest: all passed\n", fails);
	return fails != 0;
}
