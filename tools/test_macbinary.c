/* Host test for macbinary.c:
     cc -o test_macbinary tools/test_macbinary.c macbinary.c
     ./test_macbinary build-ppc/SevenTTYd.bin out_prefix
   Parses the header, writes out_prefix.data / out_prefix.rsrc, and checks
   that corrupted headers are rejected. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../macbinary.h"

static unsigned char* slurp(const char* path, unsigned long* n)
{
	FILE* f = fopen(path, "rb"); unsigned char* b; long l;
	if (!f) { perror(path); exit(1); }
	fseek(f, 0, SEEK_END); l = ftell(f); fseek(f, 0, SEEK_SET);
	b = malloc(l); if (fread(b, 1, l, f) != (size_t)l) exit(1); fclose(f);
	*n = (unsigned long)l; return b;
}

static void dump(const char* path, const unsigned char* p, unsigned long n)
{
	FILE* f = fopen(path, "wb"); fwrite(p, 1, n, f); fclose(f);
}

static int expect_fail(const char* what, unsigned char* hdr, unsigned long size)
{
	macbin_info mi; const char* e = macbin_parse(hdr, size, &mi);
	printf("  %-28s -> %s\n", what, e ? e : "ACCEPTED (BAD)");
	return e != 0;
}

int main(int argc, char** argv)
{
	unsigned long n; unsigned char* b; macbin_info mi; const char* e;
	unsigned char h[128]; char path[512]; int ok = 1;
	if (argc < 3) { fprintf(stderr, "usage: %s file.bin out_prefix\n", argv[0]); return 2; }
	b = slurp(argv[1], &n);
	e = macbin_parse(b, n, &mi);
	if (e) { printf("parse failed: %s\n", e); return 1; }
	printf("name '%s' v%d type %.4s creator %.4s flags %04x\n", mi.name, mi.version,
	       (char*)b + 65, (char*)b + 69, mi.finder_flags);
	printf("data %lu @%lu, rsrc %lu @%lu, file %lu\n", mi.data_len, mi.data_off, mi.rsrc_len, mi.rsrc_off, n);
	snprintf(path, sizeof path, "%s.data", argv[2]); dump(path, b + mi.data_off, mi.data_len);
	snprintf(path, sizeof path, "%s.rsrc", argv[2]); dump(path, b + mi.rsrc_off, mi.rsrc_len);

	printf("corrupted headers:\n");
	memcpy(h, b, 128); h[30] ^= 1;               ok &= expect_fail("one name byte flipped", h, n);
	memcpy(h, b, 128); h[86] += 1;               ok &= expect_fail("data length +1 (CRC)", h, n);
	memcpy(h, b, 128); h[0] = 1;                 ok &= expect_fail("version byte", h, n);
	memcpy(h, b, 128);                           ok &= expect_fail("file truncated by 1 byte", h, mi.rsrc_off + mi.rsrc_len - 1);
	memset(h, 0, 128);                           ok &= expect_fail("all zero", h, n);
	memcpy(h, "<!DOCTYPE html><html><head>", 27); ok &= expect_fail("html error page", h, n);
	printf(ok ? "ALL OK\n" : "FAILURES\n");
	return ok ? 0 : 1;
}
