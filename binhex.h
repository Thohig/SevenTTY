/*
 * BinHex 4.0 (.hqx) streaming decoder (portable: no Mac OS calls, so it is
 * unit-tested on the build host with tools/test_binhex.c).
 * Used by the shell's "debinhex" command.
 *
 * Feed the encoded text in pieces of any size. The decoder calls
 * on_header once (after the header CRC checks out), then on_fork for
 * the fork bytes, data fork (fork 0) first, then resource fork (fork 1).
 * Each fork's CRC is checked when the fork ends.
 */
#ifndef BINHEX_H
#define BINHEX_H

typedef struct
{
	char          name[64];      /* C string, 1..63 chars, ':' replaced */
	unsigned long type, creator;
	unsigned int  finder_flags;
	unsigned long data_len, rsrc_len;
} binhex_info;

typedef struct
{
	void* ctx;
	/* return 0 to continue, nonzero to stop (bh_feed then returns -1) */
	int (*on_header)(void* ctx, const binhex_info* info);
	int (*on_fork)(void* ctx, int fork, const unsigned char* data, unsigned long len);
} binhex_callbacks;

typedef struct
{
	binhex_callbacks cb;
	binhex_info      info;
	int              stage;      /* internal */
	int              line_start; /* looking for ':' at the start of a line */
	unsigned long    bits;       /* 6-bit decoder */
	int              nbits;
	int              rle_mark;   /* RLE: saw 0x90 */
	unsigned char    rle_last;
	unsigned char    hdr[96];    /* header bytes incl. CRC */
	int              hdr_len;
	unsigned long    left;       /* bytes left in the current fork */
	unsigned int     crc;
	unsigned int     crc_in;     /* stored CRC being read */
	int              crc_bytes;
	unsigned char    out[256];   /* fork bytes waiting for on_fork */
	int              out_len;
	const char*      err;
} binhex_dec;

void bh_init(binhex_dec* d, const binhex_callbacks* cb);

/* Returns 0: need more input, 1: file complete (rest of input ignored),
   -1: error (message in d->err). */
int  bh_feed(binhex_dec* d, const unsigned char* in, unsigned long n);

/* Call at end of input: returns 1 if the file was complete, else -1
   with d->err set ("no BinHex data found", "truncated" ...). */
int  bh_finish(binhex_dec* d);

#endif
