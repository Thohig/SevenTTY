/*
 * Read-only resource fork parser.  See rsrcfork.h.
 *
 * Fork:  header (data offset, map offset, data length, map length),
 *        resource data (each: 4-byte length + bytes), resource map.
 * Map:   16-byte header copy, 4 next-map, 2 file ref, 2 attributes,
 *        2 type list offset, 2 name list offset (both from the map start).
 * Types: 2 bytes count-1, then 8 bytes each: type, count-1, offset of
 *        the reference list (from the type list start).
 * Refs:  12 bytes each: id, name offset (-1 = none, from the name list),
 *        attributes (1 byte), data offset (3 bytes, from the data start),
 *        4 bytes reserved.
 */
#include <string.h>
#include "rsrcfork.h"

static unsigned long be32(const unsigned char* p)
{
	return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
	       ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}
static unsigned int be16(const unsigned char* p) { return ((unsigned int)p[0] << 8) | p[1]; }

const char* rsrc_parse_header(const unsigned char hdr[16], unsigned long fork_len, rsrc_header* out)
{
	out->data_off = be32(hdr);
	out->map_off = be32(hdr + 4);
	out->data_len = be32(hdr + 8);
	out->map_len = be32(hdr + 12);
	if (fork_len == 0) return "no resource fork";
	if (fork_len < 16) return "resource fork too short";
	if (out->map_len < 30 || out->map_off > fork_len || out->map_len > fork_len - out->map_off)
		return "broken resource map";
	if (out->data_off > fork_len || out->data_len > fork_len - out->data_off)
		return "broken resource data";
	return 0;
}

static long type_list(const unsigned char* map, unsigned long map_len)
{
	unsigned long tl = be16(map + 24);
	if (tl + 2 > map_len) return -1;
	return (long)tl;
}

int rsrc_type_count(const unsigned char* map, unsigned long map_len)
{
	long tl = type_list(map, map_len);
	int n;
	if (tl < 0) return -1;
	n = (int)((be16(map + tl) + 1) & 0xFFFF);   /* 0xFFFF + 1 = no types */
	if ((unsigned long)tl + 2 + 8UL * n > map_len) return -1;
	return n;
}

int rsrc_type_at(const unsigned char* map, unsigned long map_len, int i,
                 unsigned long* type, int* count)
{
	long tl = type_list(map, map_len);
	const unsigned char* t;
	if (tl < 0 || i < 0 || i >= rsrc_type_count(map, map_len)) return -1;
	t = map + tl + 2 + 8 * i;
	*type = be32(t);
	*count = (int)be16(t + 4) + 1;
	return 0;
}

int rsrc_entry_at(const unsigned char* map, unsigned long map_len, const rsrc_header* h,
                  int i, int j, rsrc_entry* out)
{
	long tl = type_list(map, map_len);
	unsigned long type, refs, name_off, nl;
	int count;
	const unsigned char* r;
	unsigned int noff;

	if (rsrc_type_at(map, map_len, i, &type, &count) || j < 0 || j >= count) return -1;
	refs = (unsigned long)tl + be16(map + tl + 2 + 8 * i + 6) + 12UL * j;
	if (refs + 12 > map_len) return -1;
	r = map + refs;

	memset(out, 0, sizeof(*out));
	out->type = type;
	out->id = (int)(short)be16(r);
	out->attrs = r[4];
	out->data_off = h->data_off + (((unsigned long)r[5] << 16) | ((unsigned long)r[6] << 8) | r[7]);
	if (out->data_off + 4 > h->data_off + h->data_len) return -1;

	noff = be16(r + 2);
	if (noff != 0xFFFF)
	{
		nl = be16(map + 26);
		name_off = nl + noff;
		if (name_off < map_len)
		{
			unsigned int n = map[name_off];
			if (name_off + 1 + n <= map_len)
			{
				memcpy(out->name, map + name_off + 1, n);
				out->name[n] = 0;
			}
		}
	}
	return 0;
}
