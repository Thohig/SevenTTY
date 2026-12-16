/* Host tests for pwhash.c: Argon2id hashes and the migration of old
   clear-text "password" lines in the sshd settings file.
 *   cc -g -fsanitize=address,undefined -o /tmp/test_pwhash test_pwhash.c \
 *      pwhash.c monocypher.c && /tmp/test_pwhash
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "pwhash.h"
#include "monocypher.h"

static int fails;
static void check(int ok, const char* what) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) fails++; }

static int yields;
static void count_yield(void) { yields++; }

static const uint8_t salt1[PWHASH_SALT] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static const uint8_t salt2[PWHASH_SALT] = { 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 };

int main(void)
{
	void* work = malloc(PWHASH_MAX_BLOCKS * 1024u);
	pwhash h, h2, p;
	char line[PWHASH_LINE], longpw[100];
	uint8_t ref[PWHASH_LEN];
	clock_t t0;
	double ms;
	int r;

	/* same result as Monocypher's one-call interface */
	yields = 0;
	pwhash_set(&h, "os9", salt1, work, count_yield);
	{
		crypto_argon2_config c;
		crypto_argon2_inputs in;
		c.algorithm = CRYPTO_ARGON2_ID; c.nb_blocks = PWHASH_BLOCKS; c.nb_passes = PWHASH_PASSES; c.nb_lanes = 1;
		in.pass = (const uint8_t*)"os9"; in.pass_size = 3; in.salt = salt1; in.salt_size = PWHASH_SALT;
		crypto_argon2(ref, PWHASH_LEN, work, c, in, crypto_argon2_no_extras);
	}
	check(memcmp(ref, h.hash, PWHASH_LEN) == 0, "segment interface matches crypto_argon2()");
	check(yields == 4 * (int)PWHASH_PASSES, "yields once per segment");
	check(h.blocks == PWHASH_BLOCKS && h.passes == PWHASH_PASSES, "default parameters recorded");

	check(pwhash_check(&h, "os9", work, NULL), "right password matches");
	check(!pwhash_check(&h, "os8", work, NULL), "wrong password does not match");
	check(!pwhash_check(&h, "", work, NULL), "empty password does not match");
	check(!pwhash_check(&h, "os9 ", work, NULL), "trailing space does not match");
	pwhash_set(&h2, "os9", salt2, work, NULL);
	check(memcmp(h.hash, h2.hash, PWHASH_LEN) != 0, "another salt gives another hash");

	/* format and parse */
	pwhash_format(&h, line);
	check(strncmp(line, "pwhash argon2id 256 1 0102030405060708090a0b0c0d0e0f10 ", 55) == 0, "line format");
	check(strlen(line) == 55 + 64, "line length");
	memset(&p, 0, sizeof(p));
	check(pwhash_parse(line, &p) && memcmp(&p, &h, sizeof(h)) == 0, "parse gives back the same hash");
	check(pwhash_check(&p, "os9", work, NULL), "parsed hash still matches");
	p.blocks = 0;
	check(!pwhash_check(&p, "os9", work, NULL), "a hash with impossible parameters never matches");

	{
		static const char* bad[] = {
			"pwhash argon2i 256 1 0102030405060708090a0b0c0d0e0f10 " ,
			"pwhash argon2id 0 1 0102030405060708090a0b0c0d0e0f10 00",
			"pwhash argon2id 7 1 0102030405060708090a0b0c0d0e0f10 00",
			"pwhash argon2id 99999 1 0102030405060708090a0b0c0d0e0f10 00",
			"pwhash argon2id 256 0 0102030405060708090a0b0c0d0e0f10 00",
			"pwhash argon2id 256 1 0102030405060708090a0b0c0d0e0f1 00",
			"pwhash argon2id 256 1 0102030405060708090a0b0c0d0e0fzz 00",
			"pwhash argon2id 256 1",
			"pwhash argon2id 256 1 0102030405060708090a0b0c0d0e0f10",
			"pwhash",
			""
		};
		int i, any = 0;
		for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) any |= pwhash_parse(bad[i], &p);
		check(!any, "malformed lines are refused");
		strcpy(line + strlen(line) - 1, "");
		check(!pwhash_parse(line, &p), "short hash is refused");
		pwhash_format(&h, line);
		strcat(line, "0");
		check(!pwhash_parse(line, &p), "long hash is refused");
		pwhash_format(&h, line);
		strcat(line, " junk");
		check(!pwhash_parse(line, &p), "trailing text is refused");
	}

	/* settings file lines */
	r = pwhash_config_line("port 22", &p, salt1, work, NULL);
	check(r == PWLINE_NONE, "other lines are left alone");
	pwhash_format(&h, line);
	memset(&p, 0, sizeof(p));
	r = pwhash_config_line(line, &p, salt2, work, NULL);
	check(r == PWLINE_HASH && memcmp(&p, &h, sizeof(h)) == 0, "pwhash line is read as is");
	check(pwhash_config_line("pwhash argon2id x", &p, salt1, work, NULL) == PWLINE_BAD, "broken pwhash line is reported");

	r = pwhash_config_line("password os9", &p, salt1, work, NULL);
	check(r == PWLINE_PLAIN, "old clear-text line is converted");
	check(memcmp(&p, &h, sizeof(h)) == 0, "converted hash equals a fresh hash of the same password");
	check(pwhash_check(&p, "os9", work, NULL) && !pwhash_check(&p, "password os9", work, NULL),
	      "converted hash checks the password only");
	pwhash_format(&p, line);
	check(strstr(line, "os9") == NULL, "the new line holds no clear text");
	check(pwhash_config_line("password os9", &p, salt1, NULL, NULL) == PWLINE_BAD, "no work area: not converted");
	check(pwhash_config_line("password ", &p, salt1, work, NULL) == PWLINE_BAD, "empty old password is not converted");

	memset(longpw, 'a', sizeof(longpw));
	strcpy(longpw, "password ");
	memset(longpw + 9, 'x', 80);
	longpw[89] = 0;
	r = pwhash_config_line(longpw, &p, salt1, work, NULL);
	longpw[9 + PWHASH_PLAIN_MAX] = 0;
	check(r == PWLINE_PLAIN && pwhash_check(&p, longpw + 9, work, NULL),
	      "long old password: first 63 characters, as the old loader kept");

	/* larger parameters from the file are honoured */
	h2.blocks = 1024; h2.passes = 3;
	memcpy(h2.salt, salt1, PWHASH_SALT);
	{
		crypto_argon2_config c;
		crypto_argon2_inputs in;
		c.algorithm = CRYPTO_ARGON2_ID; c.nb_blocks = 1024; c.nb_passes = 3; c.nb_lanes = 1;
		in.pass = (const uint8_t*)"os9"; in.pass_size = 3; in.salt = salt1; in.salt_size = PWHASH_SALT;
		crypto_argon2(h2.hash, PWHASH_LEN, work, c, in, crypto_argon2_no_extras);
	}
	pwhash_format(&h2, line);
	check(pwhash_parse(line, &p) && pwhash_work_size(&p) == 1024u * 1024u &&
	      pwhash_check(&p, "os9", work, NULL), "stored parameters are used for the check");

	t0 = clock();
	for (r = 0; r < 20; r++) pwhash_check(&h, "os9", work, NULL);
	ms = (double)(clock() - t0) * 1000.0 / CLOCKS_PER_SEC / 20;
	printf("info one check at the default parameters: %.2f ms on this host\n", ms);

	free(work);
	printf(fails ? "%d check(s) FAILED\n" : "all checks passed\n", fails);
	return fails != 0;
}
