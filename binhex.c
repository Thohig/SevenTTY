/*
 * BinHex 4.0 streaming decoder.  See binhex.h.
 *
 * Layers, outermost first:
 *   text     data starts at a ':' at the start of a line and ends at
 *            the next ':'; whitespace is ignored
 *   6-bit    64-character alphabet, 4 characters -> 3 bytes
 *   RLE      0x90 n: n == 0 is a literal 0x90, else the previous byte
 *            repeated n times in all
 *   file     header (name, type, creator, flags, fork lengths, CRC),
 *            data fork + CRC, resource fork + CRC; CRC-16/XMODEM
 *            (plain, without the two trailing zero bytes of some
 *            descriptions; this matches Apple's and Python's encoders)
 */
#include <string.h>
#include "binhex.h"

#define BH_MAX_FORK 0x01000000UL   /* 16 MB per fork, as for MacBinary */

enum { ST_SEARCH, ST_HDR, ST_DATA, ST_DCRC, ST_RSRC, ST_RCRC, ST_DONE, ST_ERROR };

static const char alphabet[] =
	"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";

static int char_value(unsigned char c)
{
	const char* p;
	if (c == 0) return -1;
	p = strchr(alphabet, c);
	return p ? (int)(p - alphabet) : -1;
}

static unsigned int crc_byte(unsigned int crc, unsigned char b)
{
	int i;
	crc ^= (unsigned int)b << 8;
	for (i = 0; i < 8; i++)
		crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xFFFF : (crc << 1) & 0xFFFF;
	return crc;
}

static unsigned long be32(const unsigned char* p)
{
	return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
	       ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}

static int fail(binhex_dec* d, const char* msg)
{
	d->err = msg;
	d->stage = ST_ERROR;
	return -1;
}

static int flush_out(binhex_dec* d, int fork)
{
	if (d->out_len > 0)
	{
		int n = d->out_len;
		d->out_len = 0;
		if (d->cb.on_fork && d->cb.on_fork(d->cb.ctx, fork, d->out, (unsigned long)n))
			return fail(d, "write failed");
	}
	return 0;
}

static void begin_fork(binhex_dec* d, int stage, unsigned long len)
{
	d->stage = stage;
	d->left = len;
	d->crc = 0;
}

static void begin_crc(binhex_dec* d, int stage)
{
	d->stage = stage;
	d->crc_in = 0;
	d->crc_bytes = 0;
}

/* one decoded (post-RLE) byte */
static int put_byte(binhex_dec* d, unsigned char b)
{
	switch (d->stage)
	{
	case ST_HDR:
		d->hdr[d->hdr_len++] = b;
		if (d->hdr_len == 1 && (b < 1 || b > 63)) return fail(d, "bad header (name length)");
		if (d->hdr_len >= 1 && d->hdr_len == d->hdr[0] + 22)
		{
			int n = d->hdr[0], i;
			const unsigned char* p = d->hdr + 1 + n + 1;   /* skip name and version byte */
			unsigned int crc = 0, stored;
			for (i = 0; i < n + 20; i++) crc = crc_byte(crc, d->hdr[i]);
			stored = ((unsigned int)d->hdr[n + 20] << 8) | d->hdr[n + 21];
			if (crc != stored) return fail(d, "header CRC mismatch");

			memcpy(d->info.name, d->hdr + 1, n);
			d->info.name[n] = 0;
			for (i = 0; i < n; i++)
				if (d->info.name[i] == ':' || (unsigned char)d->info.name[i] < 32) d->info.name[i] = '-';
			d->info.type = be32(p);
			d->info.creator = be32(p + 4);
			d->info.finder_flags = ((unsigned int)p[8] << 8) | p[9];
			d->info.data_len = be32(p + 10);
			d->info.rsrc_len = be32(p + 14);
			if (d->info.data_len > BH_MAX_FORK || d->info.rsrc_len > BH_MAX_FORK)
				return fail(d, "fork too large");
			if (d->cb.on_header && d->cb.on_header(d->cb.ctx, &d->info))
				return fail(d, "stopped");
			begin_fork(d, ST_DATA, d->info.data_len);
			if (d->left == 0) begin_crc(d, ST_DCRC);
		}
		return 0;

	case ST_DATA:
	case ST_RSRC:
		d->crc = crc_byte(d->crc, b);
		d->out[d->out_len++] = b;
		if (d->out_len == (int)sizeof(d->out) && flush_out(d, d->stage == ST_RSRC)) return -1;
		if (--d->left == 0)
		{
			if (flush_out(d, d->stage == ST_RSRC)) return -1;
			begin_crc(d, d->stage == ST_DATA ? ST_DCRC : ST_RCRC);
		}
		return 0;

	case ST_DCRC:
	case ST_RCRC:
		d->crc_in = (d->crc_in << 8) | b;
		if (++d->crc_bytes < 2) return 0;
		if (d->crc != d->crc_in)
			return fail(d, d->stage == ST_DCRC ? "data fork CRC mismatch" : "resource fork CRC mismatch");
		if (d->stage == ST_DCRC)
		{
			begin_fork(d, ST_RSRC, d->info.rsrc_len);
			if (d->left == 0) begin_crc(d, ST_RCRC);
		}
		else d->stage = ST_DONE;
		return 0;

	default:
		return 0;   /* ST_DONE: trailing bytes are ignored */
	}
}

/* one byte from the 6-bit layer: undo the run-length encoding */
static int put_rle(binhex_dec* d, unsigned char b)
{
	if (d->rle_mark)
	{
		d->rle_mark = 0;
		if (b == 0)
		{
			d->rle_last = 0x90;
			return put_byte(d, 0x90);
		}
		/* the previous byte was already written once */
		while (--b > 0 && d->stage < ST_DONE)
			if (put_byte(d, d->rle_last)) return -1;
		return 0;
	}
	if (b == 0x90) { d->rle_mark = 1; return 0; }
	d->rle_last = b;
	return put_byte(d, b);
}

void bh_init(binhex_dec* d, const binhex_callbacks* cb)
{
	memset(d, 0, sizeof(*d));
	if (cb) d->cb = *cb;
	d->stage = ST_SEARCH;
	d->line_start = 1;
}

int bh_feed(binhex_dec* d, const unsigned char* in, unsigned long n)
{
	unsigned long i;
	for (i = 0; i < n; i++)
	{
		unsigned char c = in[i];
		int v;

		if (d->stage == ST_ERROR) return -1;
		if (d->stage == ST_DONE) return 1;

		if (d->stage == ST_SEARCH)
		{
			if (c == ':' && d->line_start) { d->stage = ST_HDR; continue; }
			d->line_start = (c == '\r' || c == '\n');
			continue;
		}

		if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
		if (c == ':')
		{
			/* end marker before the file was complete */
			return fail(d, "truncated (end marker too early)");
		}
		v = char_value(c);
		if (v < 0) return fail(d, "invalid character in BinHex data");

		d->bits = (d->bits << 6) | (unsigned long)v;
		d->nbits += 6;
		if (d->nbits >= 8)
		{
			d->nbits -= 8;
			if (put_rle(d, (unsigned char)((d->bits >> d->nbits) & 0xFF))) return -1;
			d->bits &= (1UL << d->nbits) - 1;
		}
	}
	if (d->stage == ST_ERROR) return -1;
	return d->stage == ST_DONE ? 1 : 0;
}

int bh_finish(binhex_dec* d)
{
	if (d->stage == ST_DONE) return 1;
	if (d->stage == ST_ERROR) return -1;
	if (d->stage == ST_SEARCH) return fail(d, "no BinHex data found");
	return fail(d, "truncated");
}
