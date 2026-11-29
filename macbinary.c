/*
 * MacBinary I/II/III header parsing.  See macbinary.h.
 */
#include <string.h>
#include "macbinary.h"

#define MB_MAX_FORK 0x01000000UL   /* 16 MB per fork is plenty here */

static unsigned long be32(const unsigned char* p)
{
	return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
	       ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}

/* CRC-16/XMODEM (poly 0x1021, init 0), as used by MacBinary II */
static unsigned int crc16(const unsigned char* p, int n)
{
	unsigned int crc = 0;
	int i, b;
	for (i = 0; i < n; i++)
	{
		crc ^= (unsigned int)p[i] << 8;
		for (b = 0; b < 8; b++)
			crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xFFFF : (crc << 1) & 0xFFFF;
	}
	return crc;
}

static unsigned long pad128(unsigned long n) { return (n + 127UL) & ~127UL; }

const char* macbin_parse(const unsigned char* hdr, unsigned long file_size, macbin_info* out)
{
	unsigned int crc_stored, sec_len;
	int name_len, i, all_zero;

	memset(out, 0, sizeof(*out));
	if (file_size < 128) return "file too short";
	if (hdr[0] != 0 || hdr[74] != 0 || hdr[82] != 0) return "not MacBinary";

	name_len = hdr[1];
	if (name_len < 1 || name_len > 63) return "not MacBinary (bad name length)";

	crc_stored = ((unsigned int)hdr[124] << 8) | hdr[125];
	if (crc16(hdr, 124) == crc_stored)
		out->version = (hdr[102] == 'm' && hdr[103] == 'B' && hdr[104] == 'I' && hdr[105] == 'N') ? 3 : 2;
	else
	{
		/* MacBinary I: no CRC, bytes 99..125 must be zero */
		all_zero = 1;
		for (i = 99; i < 126; i++) if (hdr[i]) all_zero = 0;
		if (!all_zero) return "MacBinary header CRC mismatch";
		out->version = 1;
	}

	memcpy(out->name, hdr + 2, name_len);
	out->name[name_len] = 0;
	for (i = 0; i < name_len; i++)
		if (out->name[i] == ':' || (unsigned char)out->name[i] < 32) out->name[i] = '-';

	out->type = be32(hdr + 65);
	out->creator = be32(hdr + 69);
	out->finder_flags = ((unsigned int)hdr[73] << 8) | (out->version >= 2 ? hdr[101] : 0);
	out->created = be32(hdr + 91);
	out->modified = be32(hdr + 95);
	out->data_len = be32(hdr + 83);
	out->rsrc_len = be32(hdr + 87);
	if (out->data_len > MB_MAX_FORK || out->rsrc_len > MB_MAX_FORK) return "fork too large";

	sec_len = out->version >= 2 ? (((unsigned int)hdr[120] << 8) | hdr[121]) : 0;
	out->data_off = 128 + pad128(sec_len);
	out->rsrc_off = out->data_off + pad128(out->data_len);

	/* the last fork's padding may be missing; the bytes themselves may not */
	if (out->data_off + out->data_len > file_size) return "file truncated (data fork)";
	if (out->rsrc_len > 0 && out->rsrc_off + out->rsrc_len > file_size)
		return "file truncated (resource fork)";
	return 0;
}

static void put32(unsigned char* p, unsigned long v)
{
	p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

void macbin_make_header(const macbin_info* in, unsigned char hdr[128])
{
	int n = (int)strlen(in->name);
	unsigned int crc;
	if (n > 63) n = 63;
	memset(hdr, 0, 128);
	hdr[1] = (unsigned char)n;
	memcpy(hdr + 2, in->name, n);
	put32(hdr + 65, in->type);
	put32(hdr + 69, in->creator);
	hdr[73] = (unsigned char)(in->finder_flags >> 8);
	put32(hdr + 83, in->data_len);
	put32(hdr + 87, in->rsrc_len);
	put32(hdr + 91, in->created);
	put32(hdr + 95, in->modified);
	hdr[101] = (unsigned char)in->finder_flags;
	hdr[122] = 129;   /* MacBinary II */
	hdr[123] = 129;
	crc = crc16(hdr, 124);
	hdr[124] = (unsigned char)(crc >> 8);
	hdr[125] = (unsigned char)crc;
}
