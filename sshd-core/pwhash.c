/* Password hashes for the sshd settings file (see pwhash.h). */
#include <string.h>
#include "pwhash.h"
#include "monocypher.h"

size_t pwhash_work_size(const pwhash* h)
{
	return (size_t)h->blocks * 1024u;
}

static void derive(uint8_t out[PWHASH_LEN], const pwhash* h, const char* pw,
                   void* work, pwhash_yield_fn yield)
{
	crypto_argon2_config config;
	crypto_argon2_inputs inputs;
	crypto_argon2_ctx ctx;
	uint32_t pass, slice;

	config.algorithm = CRYPTO_ARGON2_ID;
	config.nb_blocks = h->blocks;
	config.nb_passes = h->passes;
	config.nb_lanes = 1;
	inputs.pass = (const uint8_t*)pw;
	inputs.pass_size = (uint32_t)strlen(pw);
	inputs.salt = h->salt;
	inputs.salt_size = PWHASH_SALT;

	/* the segment interface gives the same result as crypto_argon2()
	   and lets cooperative threads run between segments */
	crypto_argon2_init(&ctx, PWHASH_LEN, work, config, inputs, crypto_argon2_no_extras);
	for (pass = 0; pass < h->passes; pass++)
		for (slice = 0; slice < 4; slice++)
		{
			crypto_argon2_segment(&ctx, pass, slice, 0);
			if (yield) yield();
		}
	crypto_argon2_final(&ctx, out);
}

void pwhash_set(pwhash* h, const char* pw, const uint8_t salt[PWHASH_SALT],
                void* work, pwhash_yield_fn yield)
{
	h->blocks = PWHASH_BLOCKS;
	h->passes = PWHASH_PASSES;
	memcpy(h->salt, salt, PWHASH_SALT);
	derive(h->hash, h, pw, work, yield);
}

int pwhash_check(const pwhash* h, const char* pw, void* work, pwhash_yield_fn yield)
{
	uint8_t got[PWHASH_LEN];
	int ok;
	/* a hash that pwhash_parse() would refuse never matches */
	if (h->blocks < 8 || h->blocks > PWHASH_MAX_BLOCKS || h->passes < 1 || h->passes > PWHASH_MAX_PASSES)
		return 0;
	derive(got, h, pw, work, yield);
	ok = crypto_verify32(got, h->hash) == 0;
	crypto_wipe(got, sizeof(got));
	return ok;
}

static void hex_out(const uint8_t* in, int n, char* out)
{
	static const char t[] = "0123456789abcdef";
	int i;
	for (i = 0; i < n; i++) { *out++ = t[in[i] >> 4]; *out++ = t[in[i] & 15]; }
	*out = 0;
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* exactly 2n hex digits, then a space or the end; returns the end or NULL */
static const char* hex_in(const char* s, uint8_t* out, int n)
{
	int i;
	for (i = 0; i < n; i++)
	{
		int a = hex_digit(s[2 * i]), b;
		if (a < 0) return NULL;
		b = hex_digit(s[2 * i + 1]);
		if (b < 0) return NULL;
		out[i] = (uint8_t)(a * 16 + b);
	}
	s += 2 * n;
	return (*s == 0 || *s == ' ') ? s : NULL;
}

/* a decimal number from 1 to max, then one space; returns the rest or NULL */
static const char* num_in(const char* s, uint32_t max, uint32_t* out)
{
	uint32_t v = 0;
	if (*s < '0' || *s > '9') return NULL;
	while (*s >= '0' && *s <= '9')
	{
		v = v * 10 + (uint32_t)(*s - '0');
		if (v > max) return NULL;
		s++;
	}
	if (v == 0 || *s != ' ') return NULL;
	*out = v;
	return s + 1;
}

void pwhash_format(const pwhash* h, char out[PWHASH_LINE])
{
	char* p = out;
	unsigned long b = h->blocks, t = h->passes;
	strcpy(p, "pwhash argon2id ");
	p += strlen(p);
	/* no sprintf: keep this file free of stdio */
	{
		char tmp[12]; int n = 0;
		do { tmp[n++] = (char)('0' + b % 10); b /= 10; } while (b);
		while (n) *p++ = tmp[--n];
		*p++ = ' ';
		do { tmp[n++] = (char)('0' + t % 10); t /= 10; } while (t);
		while (n) *p++ = tmp[--n];
		*p++ = ' ';
	}
	hex_out(h->salt, PWHASH_SALT, p);
	p += 2 * PWHASH_SALT;
	*p++ = ' ';
	hex_out(h->hash, PWHASH_LEN, p);
}

int pwhash_parse(const char* line, pwhash* h)
{
	pwhash t;
	const char* p = line;
	if (strncmp(p, "pwhash argon2id ", 16) != 0) return 0;
	p += 16;
	p = num_in(p, PWHASH_MAX_BLOCKS, &t.blocks);
	if (!p || t.blocks < 8) return 0;
	p = num_in(p, PWHASH_MAX_PASSES, &t.passes);
	if (!p) return 0;
	p = hex_in(p, t.salt, PWHASH_SALT);
	if (!p || *p != ' ') return 0;
	p = hex_in(p + 1, t.hash, PWHASH_LEN);
	if (!p) return 0;
	while (*p == ' ') p++;
	if (*p) return 0;
	*h = t;
	return 1;
}

int pwhash_config_line(const char* line, pwhash* h, const uint8_t salt[PWHASH_SALT],
                       void* work, pwhash_yield_fn yield)
{
	if (strncmp(line, "pwhash ", 7) == 0)
		return pwhash_parse(line, h) ? PWLINE_HASH : PWLINE_BAD;
	if (strncmp(line, "password ", 9) == 0)
	{
		char pw[PWHASH_PLAIN_MAX + 1];
		pwhash t;
		if (!work || !line[9]) return PWLINE_BAD;
		/* the old loader kept at most 63 characters; so do we */
		strncpy(pw, line + 9, PWHASH_PLAIN_MAX);
		pw[PWHASH_PLAIN_MAX] = 0;
		pwhash_set(&t, pw, salt, work, yield);
		crypto_wipe(pw, sizeof(pw));
		*h = t;
		return PWLINE_PLAIN;
	}
	return PWLINE_NONE;
}
