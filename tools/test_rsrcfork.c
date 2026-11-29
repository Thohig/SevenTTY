/* Host test for rsrcfork.c:
     cc -o test_rsrcfork tools/test_rsrcfork.c rsrcfork.c
     ./test_rsrcfork file/..namedfork/rsrc [TYPE ID out]
   Lists every resource as "TYPE id size name" (compare with DeRez), and
   with TYPE ID out writes that resource's bytes to out. Also checks that
   damaged headers are rejected. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../rsrcfork.h"

static unsigned long be32(const unsigned char* p)
{
	return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | p[3];
}

int main(int argc, char** argv)
{
	FILE* f; long n; unsigned char* b; rsrc_header h; const char* e; int t, i, total = 0;
	unsigned char bad[16];
	if (argc < 2) return 2;
	f = fopen(argv[1], "rb"); if (!f) { perror(argv[1]); return 1; }
	fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
	b = malloc(n); if (fread(b, 1, n, f) != (size_t)n) return 1; fclose(f);

	e = rsrc_parse_header(b, n, &h);
	if (e) { printf("header: %s\n", e); return 1; }
	for (t = 0; t < rsrc_type_count(b + h.map_off, h.map_len); t++)
	{
		unsigned long type; int count;
		rsrc_type_at(b + h.map_off, h.map_len, t, &type, &count);
		for (i = 0; i < count; i++)
		{
			rsrc_entry r;
			if (rsrc_entry_at(b + h.map_off, h.map_len, &h, t, i, &r)) { printf("entry %d/%d broken\n", t, i); return 1; }
			printf("%c%c%c%c %6d %7lu %s\n", (int)(type >> 24), (int)(type >> 16) & 255, (int)(type >> 8) & 255,
			       (int)type & 255, r.id, be32(b + r.data_off), r.name);
			total++;
			if (argc == 5 && !memcmp(argv[2], (char[]){ (char)(type >> 24), (char)(type >> 16), (char)(type >> 8), (char)type }, 4) &&
			    r.id == atoi(argv[3]))
			{
				FILE* o = fopen(argv[4], "wb");
				fwrite(b + r.data_off + 4, 1, be32(b + r.data_off), o);
				fclose(o);
			}
		}
	}
	fprintf(stderr, "%d resources\n", total);

	/* damaged headers */
	memcpy(bad, b, 16); bad[4] = 0x7F;                     /* map beyond the fork */
	if (!rsrc_parse_header(bad, n, &h)) { fprintf(stderr, "accepted bad map offset\n"); return 1; }
	if (!rsrc_parse_header(b, 8, &h)) { fprintf(stderr, "accepted short fork\n"); return 1; }
	if (!rsrc_parse_header(b, 0, &h)) { fprintf(stderr, "accepted empty fork\n"); return 1; }
	fprintf(stderr, "damaged headers rejected\n");
	return 0;
}
