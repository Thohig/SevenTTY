/*
 * cfg_file - the sshd settings file (Preferences:SevenTTY sshd): its
 * lines, the ed25519 public key lines and IPv4 addresses. No Toolbox
 * calls: sshd_mac.c reads and writes the file and hashes an old
 * clear-text password line. Host-tested in tools/test_cfg_file.c.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef CFG_FILE_H
#define CFG_FILE_H

#include <stddef.h>
#include <stdint.h>
#include "sshd-core/pwhash.h"

#define CFG_MAX_KEYS 8
#define CFG_TEXT_MAX 4096        /* the whole file */

struct sshd_cfg
{
	unsigned short port;
	char user[32];
	int have_pw;             /* password login: Argon2id hash, never the password */
	pwhash pw;
	int autostart;
	int hw;                 /* peek/poke/pcicfg allowed over ssh (LAN only) */
	int log;                /* the sshd log is written */
	int nkeys;
	uint8_t keys[CFG_MAX_KEYS][32];
	char key_comment[CFG_MAX_KEYS][48];
	uint8_t hostkey[32];    /* not in this file; sshd_mac.c reads it */
	int have_hostkey;
	int seeded;             /* "sshd seed" has run: a host key may be made */
	char setupid[24];       /* first-install block already applied */
	unsigned long relay_ip; /* sshd relay: 0 = none saved */
	unsigned short relay_port;
	char relay_secret[72];
	int relay_on;           /* "sshd relay off" keeps address and secret */
};

/* port 22, user "mac", log on, everything else off */
void cfg_defaults(struct sshd_cfg* c);

/* One line of the file, without its line end:
   CFGL_OK        applied (or a line this version ignores)
   CFGL_PASSWORD  a "pwhash" or old "password" line: the caller passes
                  it to pwhash_config_line(), which needs memory and salt
   CFGL_BAD       a known line with a bad value; the old value stays */
#define CFGL_OK        0
#define CFGL_PASSWORD  1
#define CFGL_BAD     (-1)
int cfg_parse_line(struct sshd_cfg* c, const char* line);

/* the file's text, lines ended by CR; the password line comes from
   pwhash_format() when have_pw is set. Returns its length, -1 if it
   does not fit in n bytes (with the NUL). */
long cfg_format(const struct sshd_cfg* c, char* out, size_t n);

/* a user name: 1 to 31 letters, digits, '.', '_' or '-' */
int cfg_user_ok(const char* u);

/* "ssh-ed25519 AAAAC3Nza... comment" -> raw 32-byte key, comment (may
   be NULL) cut to clen-1 characters; 1 = ok */
int cfg_parse_pubkey(const char* line, uint8_t key[32], char* comment, size_t clen);

/* "a.b.c.d" -> host-order address; 1 = ok */
int cfg_parse_ipv4(const char* s, unsigned long* ip);

#endif
