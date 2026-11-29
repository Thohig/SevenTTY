/*
 * Mutation fuzzer for the sshd engine (host only, no libFuzzer needed).
 *
 *   cc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all \
 *      -o /tmp/fuzz_sshd fuzz_sshd.c sshd.c sha256.c monocypher.c monocypher-ed25519.c
 *   /tmp/fuzz_sshd [iterations] [seed]
 *
 * Each iteration plays a client against a fresh sshd_conn.  Some iterations
 * feed garbage before the key exchange; most complete a real
 * curve25519/chacha20-poly1305 key exchange and then send a sequence of
 * mutated, correctly encrypted packets, so the parsers behind the MAC
 * (userauth, channels, rekey) are reached.  Optionally authenticates first
 * (password or ed25519 key) to reach the channel code.  Any memory error or
 * undefined behaviour aborts with a sanitizer report; the seed is printed
 * so the case can be replayed.
 */
#include "sshd.h"
#include "sha256.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- rng ---------------- */
static unsigned long long rs;
static unsigned long long rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static unsigned rn(unsigned n) { return n ? (unsigned)(rnd() % n) : 0; }

/* ---------------- server side ---------------- */
static unsigned char srv_out[1 << 20]; static size_t srv_len;
static int cb_send(void *ctx, const uint8_t *b, size_t n)
{
	if (srv_len + n > sizeof(srv_out)) srv_len = 0;     /* we only parse the start */
	memcpy(srv_out + srv_len, b, n); srv_len += n; return 0;
}
static void cb_random(void *ctx, uint8_t *o, size_t n) { while (n--) *o++ = (uint8_t)rnd(); }
static int cb_pw(void *ctx, const char *u, const char *p) { return strcmp(u, "mac") == 0 && strcmp(p, "os9") == 0; }
static uint8_t cli_sk[64], cli_pk[32];
static int cb_pk(void *ctx, const char *u, const uint8_t k[32]) { return strcmp(u, "mac") == 0 && memcmp(k, cli_pk, 32) == 0; }
static int cb_pty(void *c, const char *t, uint32_t a, uint32_t b) { return rn(4) != 0; }
static int cb_shell(void *c) { return rn(4) != 0; }
static int cb_exec(void *c, const char *cmd) { (void)strlen(cmd); return rn(4) != 0; }
static void cb_resize(void *c, uint32_t a, uint32_t b) {}
static void cb_data(void *c, const uint8_t *d, size_t n) { volatile uint8_t x = 0; size_t i; for (i = 0; i < n; i++) x ^= d[i]; }
static void cb_eof(void *c) {}

/* ---------------- client helpers ---------------- */
typedef struct { uint8_t b[70000]; size_t n; } buf;
static void b_raw(buf *w, const void *d, size_t n) { if (w->n + n <= sizeof(w->b)) { memcpy(w->b + w->n, d, n); w->n += n; } }
static void b_u8(buf *w, uint8_t v) { b_raw(w, &v, 1); }
static void b_u32(buf *w, uint32_t v) { uint8_t t[4] = { v >> 24, v >> 16, v >> 8, v }; b_raw(w, t, 4); }
static void b_str(buf *w, const void *d, size_t n) { b_u32(w, (uint32_t)n); b_raw(w, d, n); }
static void b_cstr(buf *w, const char *s) { b_str(w, s, strlen(s)); }
static uint32_t be32(const uint8_t *b) { return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3]; }

static int enc;           /* client -> server encryption on */
static unsigned long n_kex, n_auth;
static uint8_t ckey[64];  /* client -> server key */
static uint32_t cseq;

/* wrap a payload into a packet (encrypted once enc is set) */
static void packet(buf *out, const uint8_t *pay, size_t plen, int corrupt)
{
	uint8_t b[70100]; size_t pad, tot; uint8_t nonce[8] = { 0 }, pk[32];
	pad = 8 - ((plen + 1 + (enc ? 0 : 4)) % 8); if (pad < 4) pad += 8;
	if (corrupt == 1) pad = rn(256);                    /* bad padding byte */
	tot = 1 + plen + (corrupt == 1 ? 4 : pad);
	if (4 + tot + 16 > sizeof(b)) return;
	b[0] = tot >> 24; b[1] = tot >> 16; b[2] = tot >> 8; b[3] = tot;
	if (corrupt == 2) { uint32_t l = (uint32_t)rnd(); b[0] = l >> 24; b[1] = l >> 16; b[2] = l >> 8; b[3] = l; }
	b[4] = (uint8_t)pad;
	memcpy(b + 5, pay, plen);
	memset(b + 5 + plen, 0, tot - 1 - plen);
	if (enc) {
		nonce[4] = cseq >> 24; nonce[5] = cseq >> 16; nonce[6] = cseq >> 8; nonce[7] = cseq;
		crypto_chacha20_djb(b, b, 4, ckey + 32, nonce, 0);
		crypto_chacha20_djb(pk, NULL, 32, ckey, nonce, 0);
		crypto_chacha20_djb(b + 4, b + 4, tot, ckey, nonce, 1);
		crypto_poly1305(b + 4 + tot, b, 4 + tot, pk);
		if (corrupt == 3) b[4 + tot + rn(16)] ^= 1;    /* bad MAC */
		tot += 16;
	}
	cseq++;
	b_raw(out, b, 4 + tot);
}

/* mutate a payload in place: flips, truncation, random length fields, junk */
static void mutate(buf *p)
{
	int k, m = 1 + rn(4);
	for (k = 0; k < m && p->n > 0; k++) {
		switch (rn(7)) {
		case 0: p->b[rn(p->n)] ^= (uint8_t)(1 << rn(8)); break;
		case 1: p->b[rn(p->n)] = (uint8_t)rnd(); break;
		case 2: p->n = rn(p->n + 1); break;
		case 3: if (p->n >= 5) { size_t o = 1 + rn(p->n - 4); uint32_t v = rn(2) ? (uint32_t)rnd() : 0xffffffffu - rn(8);
		          p->b[o] = v >> 24; p->b[o+1] = v >> 16; p->b[o+2] = v >> 8; p->b[o+3] = v; } break;
		case 4: { size_t n = rn(300); while (n--) b_u8(p, (uint8_t)rnd()); } break;
		case 5: if (p->n > 1) { size_t o = 1 + rn(p->n - 1); p->n = o; b_u32(p, 0x7fffffffu); } break;
		case 6: p->b[0] = (uint8_t)rn(256); break;
		}
	}
}

static const uint8_t *sid_ptr; static uint8_t sid[32];

static void msg_template(buf *p, int authed)
{
	int t = rn(authed ? 18 : 10);
	p->n = 0;
	switch (t) {
	case 0: b_u8(p, 5); b_cstr(p, "ssh-userauth"); break;
	case 1: b_u8(p, 50); b_cstr(p, "mac"); b_cstr(p, "ssh-connection"); b_cstr(p, "password"); b_u8(p, 0); b_cstr(p, rn(2) ? "os9" : "nope"); break;
	case 2: b_u8(p, 50); b_cstr(p, "mac"); b_cstr(p, "ssh-connection"); b_cstr(p, "none"); break;
	case 3: case 4: {   /* publickey, with or without signature */
		buf blob = { .n = 0 }, sig = { .n = 0 }, signed_ = { .n = 0 }; uint8_t s[64];
		b_cstr(&blob, "ssh-ed25519"); b_str(&blob, cli_pk, 32);
		b_u8(p, 50); b_cstr(p, "mac"); b_cstr(p, "ssh-connection"); b_cstr(p, "publickey");
		b_u8(p, t == 4); b_cstr(p, "ssh-ed25519"); b_str(p, blob.b, blob.n);
		if (t == 4) {
			b_str(&signed_, sid, 32); b_raw(&signed_, p->b, p->n);
			crypto_ed25519_sign(s, cli_sk, signed_.b, signed_.n);
			b_cstr(&sig, "ssh-ed25519"); b_str(&sig, s, 64); b_str(p, sig.b, sig.n);
		}
		break; }
	case 5: b_u8(p, 2); b_cstr(p, "ignore"); break;
	case 6: b_u8(p, 4); b_u8(p, 0); b_cstr(p, "dbg"); b_cstr(p, ""); break;
	case 7: { int i; b_u8(p, 20); for (i = 0; i < 16; i++) b_u8(p, (uint8_t)rnd());   /* rekey */
		b_cstr(p, "curve25519-sha256"); b_cstr(p, "ssh-ed25519");
		b_cstr(p, "chacha20-poly1305@openssh.com"); b_cstr(p, "chacha20-poly1305@openssh.com");
		b_cstr(p, "hmac-sha2-256"); b_cstr(p, "hmac-sha2-256"); b_cstr(p, "none"); b_cstr(p, "none");
		b_cstr(p, ""); b_cstr(p, ""); b_u8(p, (uint8_t)rn(2)); b_u32(p, 0); break; }
	case 8: { uint8_t k[32]; int i; for (i = 0; i < 32; i++) k[i] = (uint8_t)rnd(); b_u8(p, 30); b_str(p, k, 32); break; }
	case 9: b_u8(p, 21); break;
	case 10: b_u8(p, 90); b_cstr(p, "session"); b_u32(p, 7); b_u32(p, (uint32_t)rnd()); b_u32(p, rn(3) ? 32768 : (uint32_t)rnd()); break;
	case 11: b_u8(p, 98); b_u32(p, 0); b_cstr(p, "pty-req"); b_u8(p, 1); b_cstr(p, "xterm"); b_u32(p, 80); b_u32(p, 24); b_u32(p, 0); b_u32(p, 0); b_cstr(p, ""); break;
	case 12: b_u8(p, 98); b_u32(p, 0); b_cstr(p, rn(2) ? "shell" : "exec"); b_u8(p, 1); b_cstr(p, "ls -l"); break;
	case 13: { size_t n = rn(40000); b_u8(p, 94); b_u32(p, 0); b_u32(p, (uint32_t)n); while (n-- && p->n < 35000) b_u8(p, (uint8_t)rnd()); break; }
	case 14: b_u8(p, 93); b_u32(p, 0); b_u32(p, (uint32_t)rnd()); break;
	case 15: b_u8(p, (uint8_t)(96 + rn(2))); b_u32(p, 0); break;
	case 16: b_u8(p, 98); b_u32(p, 0); b_cstr(p, "window-change"); b_u8(p, 0); b_u32(p, 100); b_u32(p, 40); b_u32(p, 0); b_u32(p, 0); break;
	case 17: b_u8(p, 80); b_cstr(p, "keepalive@openssh.com"); b_u8(p, 1); break;
	}
}

/* find the n-th unencrypted packet payload in the server output after the version line */
static const uint8_t *srv_packet(int want_type, size_t *plen)
{
	size_t i = 0;
	while (i < srv_len && srv_out[i] != '\n') i++;
	i++;
	while (i + 5 <= srv_len) {
		uint32_t l = be32(srv_out + i); uint8_t pad;
		if (l < 5 || i + 4 + l > srv_len) return NULL;
		pad = srv_out[i + 4];
		if (srv_out[i + 5] == want_type) { *plen = l - 1 - pad; return srv_out + i + 5; }
		i += 4 + l;
	}
	return NULL;
}

static void hstr(sha256_ctx *h, const void *d, size_t n) { uint8_t l[4] = { n >> 24, n >> 16, n >> 8, n }; sha256_update(h, l, 4); sha256_update(h, d, n); }

static int feed(sshd_conn *c, const buf *in)
{
	size_t o = 0;
	while (o < in->n) {
		size_t n = 1 + rn(rn(4) ? 4096 : 40);
		if (n > in->n - o) n = in->n - o;
		if (sshd_feed(c, in->b + o, n) < 0) return -1;
		o += n;
	}
	return 0;
}

static void one(unsigned long long seed)
{
	static const sshd_callbacks cbs = { NULL, cb_send, cb_random, cb_pw, cb_pk, cb_pty, cb_shell,
	                                    cb_exec, cb_resize, cb_data, cb_eof, NULL };
	sshd_callbacks cb = cbs;
	uint8_t hk[32]; int i; sshd_conn *c; static buf in, p, ic;
	const char *vc = "SSH-2.0-fuzz";

	rs = seed * 2654435761ull + 1;
	for (i = 0; i < 32; i++) hk[i] = (uint8_t)rnd();
	if (rn(5) == 0) cb.auth_password = NULL;
	c = sshd_new(&cb, hk);
	if (!c) abort();
	if (rn(2)) sshd_set_receive_window(c, 1 + rn(65536));
	srv_len = 0; enc = 0; cseq = 0;
	sshd_start(c);

	in.n = 0;
	if (rn(8) == 0) {                       /* garbage before / instead of the kex */
		if (rn(2)) { b_raw(&in, vc, strlen(vc)); b_raw(&in, "\r\n", 2); }
		{ size_t n = rn(3000); while (n--) b_u8(&in, (uint8_t)rnd()); }
		feed(c, &in); sshd_free(c); return;
	}
	b_raw(&in, vc, strlen(vc)); b_raw(&in, "\r\n", 2);
	/* client KEXINIT (always strict here; mutated sometimes) */
	ic.n = 0; b_u8(&ic, 20); for (i = 0; i < 16; i++) b_u8(&ic, (uint8_t)rnd());
	b_cstr(&ic, rn(4) ? "curve25519-sha256,kex-strict-c-v00@openssh.com" : "curve25519-sha256");
	b_cstr(&ic, "ssh-ed25519");
	b_cstr(&ic, "chacha20-poly1305@openssh.com"); b_cstr(&ic, "chacha20-poly1305@openssh.com");
	b_cstr(&ic, "hmac-sha2-256"); b_cstr(&ic, "hmac-sha2-256"); b_cstr(&ic, "none"); b_cstr(&ic, "none");
	b_cstr(&ic, ""); b_cstr(&ic, ""); b_u8(&ic, 0); b_u32(&ic, 0);
	if (rn(10) == 0) { mutate(&ic); packet(&in, ic.b, ic.n, 0); feed(c, &in); sshd_free(c); return; }
	packet(&in, ic.b, ic.n, 0);
	{
		uint8_t esk[32], epk[32], q[32], K[32], kmp[37], H[32], ks[64]; size_t kmpl, isl, rl, ksl, ql, ii;
		const uint8_t *is, *rep; sha256_ctx h; buf e = { .n = 0 };
		for (ii = 0; ii < 32; ii++) esk[ii] = (uint8_t)rnd();
		crypto_x25519_public_key(epk, esk);
		b_u8(&e, 30); b_str(&e, epk, 32);
		packet(&in, e.b, e.n, 0);
		if (feed(c, &in) < 0) { sshd_free(c); return; }
		in.n = 0;
		is = srv_packet(20, &isl); rep = srv_packet(31, &rl);
		if (!is || !rep) { sshd_free(c); return; }
		ksl = be32(rep + 1); memcpy(ks, rep + 5, ksl);
		ql = be32(rep + 5 + ksl); memcpy(q, rep + 9 + ksl, 32);
		crypto_x25519(K, esk, q);
		{ size_t z = 0, nn; while (z < 32 && K[z] == 0) z++; nn = 32 - z;
		  if (nn && (K[z] & 0x80)) { kmp[0] = 0; kmp[1] = 0; kmp[2] = 0; kmp[3] = (uint8_t)(nn + 1); kmp[4] = 0; memcpy(kmp + 5, K + z, nn); kmpl = nn + 5; }
		  else { kmp[0] = 0; kmp[1] = 0; kmp[2] = 0; kmp[3] = (uint8_t)nn; memcpy(kmp + 4, K + z, nn); kmpl = nn + 4; } }
		sha256_init(&h);
		hstr(&h, vc, strlen(vc)); hstr(&h, "SSH-2.0-SevenTTYd_0.1", 21);
		hstr(&h, ic.b, ic.n); hstr(&h, is, isl); hstr(&h, ks, ksl); hstr(&h, epk, 32); hstr(&h, q, 32);
		sha256_update(&h, kmp, kmpl); sha256_final(&h, H);
		memcpy(sid, H, 32); sid_ptr = sid;
		sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, "C", 1); sha256_update(&h, sid, 32); sha256_final(&h, ckey);
		sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, ckey, 32); sha256_final(&h, ckey + 32);
		(void)ql;
	}
	{ uint8_t nk = 21; packet(&in, &nk, 1, 0); }
	enc = 1; cseq = 0;   /* strict: reset after NEWKEYS (non-strict: MAC errors, fine) */
	if (rn(2)) {          /* authenticate first to reach the channel code */
		p.n = 0; b_u8(&p, 5); b_cstr(&p, "ssh-userauth"); packet(&in, p.b, p.n, 0);
		p.n = 0; b_u8(&p, 50); b_cstr(&p, "mac"); b_cstr(&p, "ssh-connection"); b_cstr(&p, "password"); b_u8(&p, 0); b_cstr(&p, "os9");
		packet(&in, p.b, p.n, 0);
		if (rn(2)) { p.n = 0; b_u8(&p, 90); b_cstr(&p, "session"); b_u32(&p, 0); b_u32(&p, 1 << 20); b_u32(&p, 32768); packet(&in, p.b, p.n, 0); }
	}
	if (feed(c, &in) < 0) { sshd_free(c); return; }
	n_kex++; if (sshd_is_authenticated(c)) n_auth++;

	{
		int msgs = 1 + rn(40), authed = sshd_is_authenticated(c);
		for (i = 0; i < msgs && !sshd_is_closed(c); i++) {
			int corrupt = rn(20) == 0 ? 1 + rn(3) : 0;
			in.n = 0;
			if (rn(6) == 0) { size_t n = rn(500); p.n = 0; while (n--) b_u8(&p, (uint8_t)rnd()); }
			else { msg_template(&p, authed); if (rn(3) == 0) mutate(&p); }
			packet(&in, p.b, p.n, corrupt);
			if (feed(c, &in) < 0) break;
			authed = sshd_is_authenticated(c);
			switch (rn(6)) {    /* drive the output side too */
			case 0: { uint8_t d[3000]; size_t n = rn(sizeof(d)); memset(d, 'x', n); sshd_write(c, d, n); break; }
			case 1: sshd_consumed(c, rn(70000)); break;
			case 2: if (rn(4) == 0) sshd_exit(c, (uint32_t)rnd()); break;
			case 3: sshd_keepalive(c); break;
			default: break;
			}
			(void)sshd_write_space(c); (void)sshd_username(c);
		}
	}
	sshd_free(c);
}

int main(int argc, char **argv)
{
	unsigned long long n = argc > 1 ? strtoull(argv[1], 0, 10) : 20000, s0 = argc > 2 ? strtoull(argv[2], 0, 10) : 1, i;
	uint8_t seed[32];
	memset(seed, 7, 32);
	crypto_ed25519_key_pair(cli_sk, cli_pk, seed);
	for (i = 0; i < n; i++) {
		if (i % 5000 == 0) { fprintf(stderr, "iteration %llu (seed %llu)\n", i, s0 + i); }
		one(s0 + i);
	}
	fprintf(stderr, "done: %llu iterations, no sanitizer errors (%lu past kex, %lu authenticated)\n", n, n_kex, n_auth);
	return 0;
}
