/*
 * relay_proto - the Mac's side of the relay protocol. See relay_proto.h.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <string.h>
#include "relay_proto.h"
#include "sshd-core/sha256.h"

void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32])
{
	uint8_t k[64], pad[64], inner[32];
	sha256_ctx c;
	int i;
	memset(k, 0, sizeof(k));
	if (klen > 64) sha256(key, klen, k); else memcpy(k, key, klen);
	for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
	sha256_init(&c); sha256_update(&c, pad, 64); sha256_update(&c, msg, mlen); sha256_final(&c, inner);
	for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
	sha256_init(&c); sha256_update(&c, pad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
}

void rp_start(struct relay_proto* rp)
{
	rp->state = RP_CHALLENGE;
	rp->line_len = 0;
	rp->line[0] = 0;
}

static int answer(struct relay_proto* rp, const char* secret, char* reply, int* reply_len)
{
	static const char hx[] = "0123456789abcdef";
	uint8_t mac[32];
	int i;
	if (rp->line_len < (int)sizeof(RP_MAGIC) - 1 + 4 || strncmp(rp->line, RP_MAGIC, sizeof(RP_MAGIC) - 1) != 0)
		return RP_ERR_NOT_RELAY;
	hmac_sha256((const uint8_t*)secret, strlen(secret), (const uint8_t*)rp->line, (size_t)rp->line_len, mac);
	for (i = 0; i < 32; i++) { reply[2 * i] = hx[mac[i] >> 4]; reply[2 * i + 1] = hx[mac[i] & 15]; }
	reply[64] = '\n';
	*reply_len = 65;
	rp->state = RP_WAIT_OK;
	rp->line_len = 0;
	return RP_SEND;
}

int rp_byte(struct relay_proto* rp, int c, const char* secret,
            char reply[RP_REPLY_MAX], int* reply_len)
{
	*reply_len = 0;
	switch (rp->state)
	{
	case RP_WAITING:
		if (c == '.') { reply[0] = '.'; *reply_len = 1; return RP_SEND; }
		if (c == 'G') { rp->state = RP_GO; return RP_GOT_GO; }
		return RP_ERR_PROTO;
	case RP_GO:
		return RP_ERR_PROTO;   /* the caller serves ssh from here on */
	}
	/* RP_CHALLENGE, RP_WAIT_OK: lines */
	if (c == '\r') return RP_NONE;
	if (c != '\n')
	{
		if (rp->line_len >= RP_LINE_MAX - 1) return RP_ERR_PROTO;
		rp->line[rp->line_len++] = (char)c;
		return RP_NONE;
	}
	rp->line[rp->line_len] = 0;
	if (rp->state == RP_CHALLENGE) return answer(rp, secret, reply, reply_len);
	if (strcmp(rp->line, "OK") != 0) return RP_ERR_REFUSED;
	rp->state = RP_WAITING;
	rp->line_len = 0;
	return RP_UP;
}
