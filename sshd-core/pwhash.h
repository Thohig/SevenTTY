/* Password hashes for the sshd settings file: Argon2id (Monocypher).
   Portable, no OS calls: the caller supplies salt, work area and an
   optional yield function, called between Argon2 segments. */
#ifndef PWHASH_H
#define PWHASH_H
#include <stdint.h>
#include <stddef.h>

/* Argon2id with 256 KiB and one pass.  These are low on purpose: the
   hash runs on a 200-400 MHz G3/G4 with 32-bit integer units (Argon2
   is 64-bit arithmetic) inside a 2-3 MB application partition, while
   the whole Mac waits on cooperative threads.  At these settings one
   check should stay well under a second there (the yields keep the
   Mac responsive in between).  They still make each guess at a stolen
   settings file cost 256 KiB of memory traffic instead of one SHA, and
   the salt rules out precomputed tables.  The settings file records the
   parameters, so they can be raised later without breaking old files. */
#define PWHASH_BLOCKS 256u      /* KiB of memory */
#define PWHASH_PASSES 1u
#define PWHASH_SALT   16
#define PWHASH_LEN    32
#define PWHASH_MAX_BLOCKS 4096u /* refuse larger values from the file */
#define PWHASH_MAX_PASSES 16u
#define PWHASH_PLAIN_MAX  63    /* old "password" lines kept 63 chars */
#define PWHASH_LINE   128       /* room for pwhash_format() */

typedef struct
{
	uint32_t blocks, passes;
	uint8_t salt[PWHASH_SALT];
	uint8_t hash[PWHASH_LEN];
} pwhash;

typedef void (*pwhash_yield_fn)(void);

/* bytes of work area for h (8-byte aligned memory is required) */
size_t pwhash_work_size(const pwhash* h);

/* new hash of pw with the default parameters */
void pwhash_set(pwhash* h, const char* pw, const uint8_t salt[PWHASH_SALT],
                void* work, pwhash_yield_fn yield);

/* 1 if pw matches; the comparison runs in constant time */
int pwhash_check(const pwhash* h, const char* pw, void* work, pwhash_yield_fn yield);

/* "pwhash argon2id <blocks> <passes> <salt hex> <hash hex>" */
void pwhash_format(const pwhash* h, char out[PWHASH_LINE]);
int pwhash_parse(const char* line, pwhash* h);   /* 1 = ok */

/* One line of the settings file:
   PWLINE_NONE   not a password line
   PWLINE_HASH   a "pwhash" line, parsed into h
   PWLINE_PLAIN  an old "password <pw>" line: h is now a hash of it made
                 with salt and work; the caller saves the file again
   PWLINE_BAD    a password line that could not be used (or work is NULL) */
#define PWLINE_NONE  0
#define PWLINE_HASH  1
#define PWLINE_PLAIN 2
#define PWLINE_BAD   (-1)
int pwhash_config_line(const char* line, pwhash* h, const uint8_t salt[PWHASH_SALT],
                       void* work, pwhash_yield_fn yield);

#endif
