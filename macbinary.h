/*
 * MacBinary I/II/III header parsing (portable: no Mac OS calls, so it is
 * unit-tested on the build host with tools/test_macbinary.c).
 * Used by the shell's "unbin" command.
 */
#ifndef MACBINARY_H
#define MACBINARY_H

typedef struct
{
	char          name[64];      /* C string, 1..63 chars */
	unsigned long type, creator;
	unsigned int  finder_flags;  /* hi byte from offset 73, lo byte from 101 */
	unsigned long data_off, data_len;
	unsigned long rsrc_off, rsrc_len;
	int           version;       /* 1, 2 or 3 */
	unsigned long created, modified;   /* Mac seconds since 1904 */
} macbin_info;

/* hdr: first 128 bytes of the file; file_size: total bytes.
   Returns NULL on success, otherwise a short error message. */
const char* macbin_parse(const unsigned char* hdr, unsigned long file_size, macbin_info* out);

/* Builds a MacBinary II header (with CRC) from name, type, creator,
   finder_flags, data_len, rsrc_len, created and modified. After it come
   the data fork and the resource fork, each padded to 128 bytes. */
void macbin_make_header(const macbin_info* in, unsigned char hdr[128]);

#endif
