/*
 * relay_proto - the Mac's side of the relay protocol of tools/relay.py,
 * byte by byte, and HMAC-SHA256. No Toolbox or Open Transport calls:
 * sshd_mac.c (relay_poll) moves the bytes. Tested against relay.py in
 * tools/test_relay.sh.
 *
 *   relay -> Mac   "SEVENTTY-RELAY1 <32 hex nonce>\n"
 *   Mac -> relay   hex(HMAC-SHA256(secret, that line without \n)) "\n"
 *   relay -> Mac   "OK\n" (or closes)
 *   relay -> Mac   "." now and then, answered with "."
 *   relay -> Mac   "G" when a client connected, answered with "g";
 *                  after that the link is a plain ssh connection.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef RELAY_PROTO_H
#define RELAY_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define RP_LINE_MAX  96
#define RP_REPLY_MAX 66
#define RP_MAGIC     "SEVENTTY-RELAY1 "

/* states */
enum { RP_CHALLENGE, RP_WAIT_OK, RP_WAITING, RP_GO };

/* what rp_byte() asks the caller to do */
enum
{
	RP_NONE,           /* nothing (part of a line) */
	RP_SEND,           /* send reply (*reply_len bytes) */
	RP_UP,             /* the relay took the secret: waiting for clients */
	RP_GOT_GO,         /* a client is there: send "g", then serve ssh */
	RP_ERR_NOT_RELAY,  /* the first line is not a relay's challenge */
	RP_ERR_PROTO,      /* a byte the protocol does not allow */
	RP_ERR_REFUSED     /* the relay did not answer OK */
};

struct relay_proto
{
	int state;
	char line[RP_LINE_MAX];
	int line_len;
};

void rp_start(struct relay_proto* rp);

/* one byte from the relay; secret is the shared secret as text */
int rp_byte(struct relay_proto* rp, int c, const char* secret,
            char reply[RP_REPLY_MAX], int* reply_len);

void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]);

#endif
