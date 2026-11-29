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
} macbin_info;

/* hdr: first 128 bytes of the file; file_size: total bytes.
   Returns NULL on success, otherwise a short error message. */
const char* macbin_parse(const unsigned char* hdr, unsigned long file_size, macbin_info* out);

#endif
