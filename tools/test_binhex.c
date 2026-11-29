/* Host test for binhex.c:
     cc -o test_binhex tools/test_binhex.c binhex.c
     ./test_binhex file.hqx out_prefix
   Decodes the file (fed in pieces of varying size, as from the network),
   writes out_prefix.data / out_prefix.rsrc, and checks that corrupted and
   truncated input is rejected. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../binhex.h"

static unsigned char* slurp(const char* path, unsigned long* n)
{
	FILE* f = fopen(path, "rb"); unsigned char* b; long l;
	if (!f) { perror(path); exit(1); }
	fseek(f, 0, SEEK_END); l = ftell(f); fseek(f, 0, SEEK_SET);
	b = malloc(l + 1); if (fread(b, 1, l, f) != (size_t)l) exit(1); fclose(f);
	*n = (unsigned long)l; return b;
}

struct sink { FILE* f[2]; unsigned long got[2]; binhex_info info; int headers; };

static int on_header(void* ctx, const binhex_info* i)
{
	struct sink* s = ctx; s->info = *i; s->headers++; return 0;
}
static int on_fork(void* ctx, int fork, const unsigned char* d, unsigned long n)
{
	struct sink* s = ctx;
	if (s->f[fork]) fwrite(d, 1, n, s->f[fork]);
	s->got[fork] += n;
	return 0;
}

/* decode buf; step 0 = random piece sizes; returns NULL if ok */
static const char* decode(const unsigned char* buf, unsigned long n, unsigned long step,
                          struct sink* s)
{
	binhex_dec d; binhex_callbacks cb; unsigned long i = 0; int r = 0;
	cb.ctx = s; cb.on_header = on_header; cb.on_fork = on_fork;
	bh_init(&d, &cb);
	while (i < n && r == 0)
	{
		unsigned long k = step ? step : 1 + (unsigned long)(rand() % 700);
		if (k > n - i) k = n - i;
		r = bh_feed(&d, buf + i, k);
		i += k;
	}
	if (r == 0) r = bh_finish(&d);
	if (r < 0) return d.err;
	if (s->got[0] != s->info.data_len || s->got[1] != s->info.rsrc_len) return "fork length mismatch";
	return 0;
}

static int expect_fail(const char* what, const unsigned char* buf, unsigned long n)
{
	struct sink s; const char* e;
	memset(&s, 0, sizeof(s));
	e = decode(buf, n, 0, &s);
	printf("  %-30s -> %s\n", what, e ? e : "ACCEPTED (BAD)");
	return e != 0;
}

int main(int argc, char** argv)
{
	unsigned long n, steps[] = { 1, 3, 64, 4096, 0 }; unsigned char* b; unsigned char* c;
	struct sink s; const char* e; char path[512]; int ok = 1, i;
	unsigned long first_colon, data_start;
	if (argc < 3) { fprintf(stderr, "usage: %s file.hqx out_prefix\n", argv[0]); return 2; }
	b = slurp(argv[1], &n);
	srand(1);

	memset(&s, 0, sizeof(s));
	snprintf(path, sizeof(path), "%s.data", argv[2]); s.f[0] = fopen(path, "wb");
	snprintf(path, sizeof(path), "%s.rsrc", argv[2]); s.f[1] = fopen(path, "wb");
	e = decode(b, n, 0, &s);
	fclose(s.f[0]); fclose(s.f[1]);
	if (e) { printf("decode failed: %s\n", e); return 1; }
	printf("name '%s' type %.4s creator %.4s flags %04x data %lu rsrc %lu\n", s.info.name,
	       (char*)&(unsigned char[4]){ s.info.type >> 24, s.info.type >> 16, s.info.type >> 8, s.info.type },
	       (char*)&(unsigned char[4]){ s.info.creator >> 24, s.info.creator >> 16, s.info.creator >> 8, s.info.creator },
	       s.info.finder_flags, s.info.data_len, s.info.rsrc_len);

	/* the same result whatever the piece size */
	for (i = 0; i < 5; i++)
	{
		struct sink t; memset(&t, 0, sizeof(t));
		e = decode(b, n, steps[i], &t);
		if (e || t.got[0] != s.got[0] || t.got[1] != s.got[1]) { printf("  piece size %lu: %s\n", steps[i], e ? e : "differs"); ok = 0; }
	}
	printf("piece sizes 1/3/64/4096/random: %s\n", ok ? "same result" : "FAILED");

	/* find the data: first ':' at a line start */
	for (first_colon = 0; first_colon < n; first_colon++)
		if (b[first_colon] == ':' && (first_colon == 0 || b[first_colon - 1] == '\n' || b[first_colon - 1] == '\r')) break;
	data_start = first_colon + 1;

	printf("rejects:\n");
	c = malloc(n);
	/* change one character in the middle of the data (to another valid one) */
	memcpy(c, b, n);
	{
		unsigned long p = data_start + (n - data_start) / 2;
		while (c[p] == '\r' || c[p] == '\n') p++;
		c[p] = (c[p] == 'A') ? 'B' : 'A';
		ok &= expect_fail("one character changed", c, n);
	}
	/* header byte changed */
	memcpy(c, b, n);
	c[data_start + 3] = (c[data_start + 3] == 'A') ? 'B' : 'A';
	ok &= expect_fail("header changed", c, n);
	/* truncated in the middle, with and without end marker */
	ok &= expect_fail("truncated", b, data_start + (n - data_start) / 2);
	memcpy(c, b, n);
	c[data_start + (n - data_start) / 2] = ':';
	ok &= expect_fail("end marker too early", c, n);
	/* garbage */
	memcpy(c, b, n);
	c[data_start + 10] = '~';
	ok &= expect_fail("invalid character", c, n);
	ok &= expect_fail("no data", (const unsigned char*)"hello\r\nworld\r\n", 14);

	printf("%s\n", ok ? "ALL OK" : "SOME TESTS FAILED");
	return ok ? 0 : 1;
}
