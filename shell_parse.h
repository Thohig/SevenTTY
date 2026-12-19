/*
 * shell_parse - the parsing parts of the shell: arguments, lists,
 * variables, wildcards and the numbers of the test-bench commands. No
 * Toolbox calls; host-tested in tools/test_shell_parse.c.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef SHELL_PARSE_H
#define SHELL_PARSE_H

/* Split line in place into argv (at most max_args). "..." and '...'
   quote, "\ " is a space, "\*" and "\?" a literal * or ?. lit[i] (may
   be NULL) is 1 for an argument that was quoted or escaped, so no
   wildcards apply. Returns argc, -1 if there are more than max_args. */
int sp_parse_args(char* line, char* argv[], unsigned char lit[], int max_args);

/* * and ? against str, case-insensitive (ASCII); 1 = match. Linear in
   the lengths: no backtracking on many stars. */
int sp_glob_match(const char* pattern, const char* str);

/* The next command of a list in buf from *pos into out (max bytes,
   always terminated; a longer command is cut). Returns the operator
   after it: ';', '&' (for &&), '|' (for ||), or 0 at the end. Quotes
   and \x are kept as they are, and protect ; && || inside them. */
char sp_chain_next(const char* buf, int* pos, char* out, int max);

/* $? and $membuf.<name>[.phys|.log|.size] in in -> out. Other $ signs
   and anything in single quotes stay as they are. lookup gets the
   variable name without "$" and writes its value; it returns 0, or -1
   for an unknown one. Returns 0; SP_VAR_UNKNOWN (bad gets the name);
   SP_VAR_TOO_LONG if out (max bytes) is too small. */
#define SP_VAR_UNKNOWN  (-1)
#define SP_VAR_TOO_LONG (-2)
typedef int (*sp_var_fn)(const char* name, char* val, int valmax, void* ctx);
int sp_expand_vars(const char* in, char* out, int max, int status,
                   sp_var_fn lookup, void* ctx, char* bad, int badmax);

/* numbers of the test bench; 0 = ok, -1 = not a valid number */
int sp_parse_hex(const char* s, unsigned long* v);   /* "0x" optional, 1-8 digits */
int sp_parse_dec(const char* s, unsigned long* v);   /* 1-9 digits */
int sp_parse_size(const char* s, unsigned long* v);  /* decimal with k or M, or 0x hex; no overflow */

/* An address: "90060C60", "0x90060C60", "GBase" or "GBase+C60".
   SP_ADDR_HEX: *addr is the address. SP_ADDR_NAME: a register name of
   *namelen characters at s, plus *off. -1: neither. */
#define SP_ADDR_HEX  0
#define SP_ADDR_NAME 1
int sp_addr_parse(const char* s, unsigned long* addr, int* namelen, unsigned long* off);

/* A path typed with / as an HFS partial path (":a:b", "::x") in out;
   -1 if it does not fit in max bytes (never cut). */
int sp_slash_path(const char* path, char* out, size_t max);

#endif
