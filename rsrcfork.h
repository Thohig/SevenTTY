/*
 * Read-only resource fork parser (portable: no Mac OS calls, so it is
 * unit-tested on the build host with tools/test_rsrcfork.c).
 * Used by the shell's rlist and rget, which read the fork bytes with the
 * File Manager and never open it with the Resource Manager (closing a
 * resource file that the system or an application has open would be
 * fatal).
 */
#ifndef RSRCFORK_H
#define RSRCFORK_H

typedef struct
{
	unsigned long data_off, map_off, data_len, map_len;
} rsrc_header;

typedef struct
{
	unsigned long type;
	int           id;              /* signed 16 bit */
	unsigned int  attrs;
	unsigned long data_off;        /* of the 4-byte length, from the fork start */
	char          name[256];       /* "" when the resource has no name */
} rsrc_entry;

/* hdr: the first 16 bytes of the fork; fork_len: its size.
   NULL = ok, else an error message. */
const char* rsrc_parse_header(const unsigned char hdr[16], unsigned long fork_len, rsrc_header* out);

/* map: the map_len bytes at map_off. Number of types, or -1 if broken. */
int rsrc_type_count(const unsigned char* map, unsigned long map_len);

/* type i (0-based): its code and number of resources; 0 = ok */
int rsrc_type_at(const unsigned char* map, unsigned long map_len, int i,
                 unsigned long* type, int* count);

/* resource j of type i; 0 = ok */
int rsrc_entry_at(const unsigned char* map, unsigned long map_len, const rsrc_header* h,
                  int i, int j, rsrc_entry* out);

#endif
