/* Host test for macbin_make_header:
     cc -o test_macbin_encode tools/test_macbin_encode.c macbinary.c
     ./test_macbin_encode data_file rsrc_file out.bin
   Writes a MacBinary II file (name "SevenTTY", APPL/SSH7) and parses it
   back with macbin_parse. Check it with: macbinary decode out.bin */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../macbinary.h"

static unsigned char* slurp(const char* path, unsigned long* n)
{
	FILE* f = fopen(path, "rb"); unsigned char* b; long l;
	if (!f) { perror(path); exit(1); }
	fseek(f, 0, SEEK_END); l = ftell(f); fseek(f, 0, SEEK_SET);
	b = malloc(l + 1); if (fread(b, 1, l, f) != (size_t)l) exit(1); fclose(f);
	*n = (unsigned long)l; return b;
}
static void pad(FILE* f, unsigned long n) { while (n % 128) { fputc(0, f); n++; } }

int main(int argc, char** argv)
{
	unsigned long dl, rl, total; unsigned char *d, *r, hdr[128], *all; macbin_info mi, back;
	FILE* f; const char* e;
	if (argc < 4) return 2;
	d = slurp(argv[1], &dl); r = slurp(argv[2], &rl);
	memset(&mi, 0, sizeof(mi));
	strcpy(mi.name, "SevenTTY");
	mi.type = 0x4150504CUL; mi.creator = 0x53534837UL;   /* APPL SSH7 */
	mi.finder_flags = 0x2000; mi.data_len = dl; mi.rsrc_len = rl;
	mi.created = 3000000000UL; mi.modified = 3000000100UL;
	macbin_make_header(&mi, hdr);
	f = fopen(argv[3], "wb");
	fwrite(hdr, 1, 128, f); fwrite(d, 1, dl, f); pad(f, dl); fwrite(r, 1, rl, f); pad(f, rl); fclose(f);
	all = slurp(argv[3], &total);
	e = macbin_parse(all, total, &back);
	if (e) { printf("parse back failed: %s\n", e); return 1; }
	printf("parsed back: '%s' v%d data %lu rsrc %lu flags %04x dates %lu %lu\n", back.name, back.version,
	       back.data_len, back.rsrc_len, back.finder_flags, back.created, back.modified);
	return !(back.version == 2 && back.data_len == dl && back.rsrc_len == rl && back.finder_flags == 0x2000 &&
	         back.type == mi.type && back.creator == mi.creator && back.created == mi.created &&
	         !memcmp(all + back.data_off, d, dl) && !memcmp(all + back.rsrc_off, r, rl));
}
