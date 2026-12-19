/*
 * sshd core - tiny portable SSH-2 server engine.  See sshd.h.
 *
 * Written for SevenTTY (classic Mac OS).  All multi-byte values are packed
 * byte by byte, so it is endian-independent (big-endian PowerPC is fine).
 */
#include "sshd.h"
#include "sha256.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define SSHD_VERSION   "SSH-2.0-SevenTTYd_0.1"
#define MAX_PKT        35000u      /* max packet_length we accept */
#define LOCAL_WINDOW   65536u      /* bytes the client may send before adjust */
#define LOCAL_MAXPKT   16384u
#define OUTQ_SIZE      16384u
#define MAX_AUTH_TRIES 6

enum {
	MSG_DISCONNECT = 1, MSG_IGNORE = 2, MSG_UNIMPLEMENTED = 3, MSG_DEBUG = 4,
	MSG_SERVICE_REQUEST = 5, MSG_SERVICE_ACCEPT = 6,
	MSG_KEXINIT = 20, MSG_NEWKEYS = 21,
	MSG_KEX_ECDH_INIT = 30, MSG_KEX_ECDH_REPLY = 31,
	MSG_USERAUTH_REQUEST = 50, MSG_USERAUTH_FAILURE = 51, MSG_USERAUTH_SUCCESS = 52,
	MSG_USERAUTH_PK_OK = 60,
	MSG_GLOBAL_REQUEST = 80, MSG_REQUEST_SUCCESS = 81, MSG_REQUEST_FAILURE = 82,
	MSG_CHANNEL_OPEN = 90, MSG_CHANNEL_OPEN_CONFIRMATION = 91, MSG_CHANNEL_OPEN_FAILURE = 92,
	MSG_CHANNEL_WINDOW_ADJUST = 93, MSG_CHANNEL_DATA = 94, MSG_CHANNEL_EXTENDED_DATA = 95,
	MSG_CHANNEL_EOF = 96, MSG_CHANNEL_CLOSE = 97, MSG_CHANNEL_REQUEST = 98,
	MSG_CHANNEL_SUCCESS = 99, MSG_CHANNEL_FAILURE = 100
};

enum { ST_VERSION, ST_PACKETS, ST_CLOSED };

struct sshd_conn {
	sshd_callbacks cb;
	int state;

	uint8_t hk_seed[32], hk_sk[64], hk_pk[32];

	char    v_c[256];
	uint8_t i_c[4096]; size_t i_c_len;
	uint8_t i_s[512];  size_t i_s_len;

	uint8_t session_id[32]; int have_sid;
	int     in_kex;           /* between KEXINIT and NEWKEYS */
	int     first_kex_done;   /* first NEWKEYS received */
	int     strict;
	int     ignore_next;      /* wrong first_kex_packet_follows guess */
	int     kex_replied;      /* ECDH_INIT answered in this kex */

	int     enc_in, enc_out;
	uint8_t key_in[64], key_out[64];
	uint8_t next_in[64], next_out[64];
	uint32_t seq_in, seq_out;

	uint8_t inbuf[MAX_PKT + 64]; size_t inlen;
	uint8_t pkt[MAX_PKT + 64];      /* outgoing packet scratch */
	uint8_t pay[LOCAL_MAXPKT + 512]; /* outgoing payload scratch */

	int  authed; int auth_tries; int auth_reqs;
	char user[64];

	int      chan_open, chan_started, chan_eof_sent, chan_close_sent;
	uint32_t chan_remote, remote_window, remote_maxpkt, local_consumed;
	uint32_t app_window;      /* 0 = auto window; else platform acks via sshd_consumed() */
	uint8_t  outq[OUTQ_SIZE]; size_t outq_len;
	int      exit_pending; uint32_t exit_status;
};

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

typedef struct { uint8_t *p; size_t len, cap; int err; } wbuf;
typedef struct { const uint8_t *p; size_t len, pos; int err; } rbuf;

static void w_init(wbuf *w, uint8_t *p, size_t cap) { w->p = p; w->len = 0; w->cap = cap; w->err = 0; }
static void w_raw(wbuf *w, const void *d, size_t n)
{
	if (w->err || w->len + n > w->cap) { w->err = 1; return; }
	memcpy(w->p + w->len, d, n); w->len += n;
}
static void w_u8(wbuf *w, uint8_t v) { w_raw(w, &v, 1); }
static void w_u32(wbuf *w, uint32_t v)
{
	uint8_t b[4]; b[0] = v >> 24; b[1] = v >> 16; b[2] = v >> 8; b[3] = v;
	w_raw(w, b, 4);
}
static void w_str(wbuf *w, const void *d, size_t n) { w_u32(w, (uint32_t)n); w_raw(w, d, n); }
static void w_cstr(wbuf *w, const char *s) { w_str(w, s, strlen(s)); }

static uint32_t be32(const uint8_t *b)
{
	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}
static void put_be32(uint8_t *b, uint32_t v) { b[0] = v >> 24; b[1] = v >> 16; b[2] = v >> 8; b[3] = v; }

static void r_init(rbuf *r, const uint8_t *p, size_t len) { r->p = p; r->len = len; r->pos = 0; r->err = 0; }
static uint8_t r_u8(rbuf *r)
{
	if (r->err || r->pos + 1 > r->len) { r->err = 1; return 0; }
	return r->p[r->pos++];
}
static uint32_t r_u32(rbuf *r)
{
	uint32_t v;
	if (r->err || r->pos + 4 > r->len) { r->err = 1; return 0; }
	v = be32(r->p + r->pos); r->pos += 4; return v;
}
static const uint8_t *r_str(rbuf *r, size_t *n)
{
	uint32_t l = r_u32(r);
	const uint8_t *s;
	if (r->err || l > r->len - r->pos) { r->err = 1; *n = 0; return (const uint8_t *)""; }
	s = r->p + r->pos; r->pos += l; *n = l; return s;
}
static int str_eq(const uint8_t *s, size_t n, const char *lit)
{
	size_t l = strlen(lit);
	return n == l && memcmp(s, lit, l) == 0;
}
/* copy SSH string into C buffer, NUL terminated, truncated */
static void str_copy(char *dst, size_t cap, const uint8_t *s, size_t n)
{
	if (n >= cap) n = cap - 1;
	memcpy(dst, s, n); dst[n] = 0;
}
static int namelist_has(const uint8_t *list, size_t len, const char *name)
{
	size_t nl = strlen(name), i = 0;
	while (i <= len) {
		size_t j = i;
		while (j < len && list[j] != ',') j++;
		if (j - i == nl && memcmp(list + i, name, nl) == 0) return 1;
		i = j + 1;
	}
	return 0;
}
/* is `name` the first entry of the list? */
static int namelist_first(const uint8_t *list, size_t len, const char *name)
{
	size_t nl = strlen(name);
	return len >= nl && memcmp(list, name, nl) == 0 && (len == nl || list[nl] == ',');
}

static void logf_(sshd_conn *c, const char *fmt, const char *arg)
{
	char buf[200];
	char *q;
	if (!c->cb.log) return;
	snprintf(buf, sizeof(buf), fmt, arg ? arg : "");
	/* no control characters from the peer in the log (fake log lines) */
	for (q = buf; *q; q++) if ((unsigned char)*q < 0x20 || *q == 0x7f) *q = '?';
	c->cb.log(c->cb.ctx, buf);
}

static void hash_str(sha256_ctx *h, const void *d, size_t n)
{
	uint8_t l[4]; put_be32(l, (uint32_t)n);
	sha256_update(h, l, 4); sha256_update(h, d, n);
}
/* encode 32-byte big-endian number as SSH mpint into out; returns length */
static size_t mpint32(uint8_t out[37], const uint8_t k[32])
{
	size_t i = 0, n;
	while (i < 32 && k[i] == 0) i++;
	n = 32 - i;
	if (n > 0 && (k[i] & 0x80)) {
		put_be32(out, (uint32_t)(n + 1)); out[4] = 0; memcpy(out + 5, k + i, n); return n + 5;
	}
	put_be32(out, (uint32_t)n); memcpy(out + 4, k + i, n); return n + 4;
}

static void b64(const uint8_t *in, size_t n, char *out, int pad)
{
	static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t i; char *o = out;
	for (i = 0; i + 2 < n; i += 3) {
		*o++ = t[in[i] >> 2]; *o++ = t[((in[i] & 3) << 4) | (in[i+1] >> 4)];
		*o++ = t[((in[i+1] & 15) << 2) | (in[i+2] >> 6)]; *o++ = t[in[i+2] & 63];
	}
	if (i < n) {
		*o++ = t[in[i] >> 2];
		if (i + 1 < n) {
			*o++ = t[((in[i] & 3) << 4) | (in[i+1] >> 4)]; *o++ = t[(in[i+1] & 15) << 2];
		} else {
			*o++ = t[(in[i] & 3) << 4]; if (pad) *o++ = '=';
		}
		if (pad) *o++ = '=';
	}
	*o = 0;
}

static size_t hostkey_blob(const uint8_t pk[32], uint8_t out[51])
{
	wbuf w; w_init(&w, out, 51);
	w_cstr(&w, "ssh-ed25519"); w_str(&w, pk, 32);
	return w.len;
}

/* ------------------------------------------------------------------ */
/* packet layer                                                        */
/* ------------------------------------------------------------------ */

static void make_nonce(uint8_t n[8], uint32_t seq)
{
	n[0] = n[1] = n[2] = n[3] = 0; put_be32(n + 4, seq);
}

static int send_packet(sshd_conn *c, const uint8_t *payload, size_t plen)
{
	size_t pad, plen_total;
	uint8_t *b = c->pkt;
	if (c->state == ST_CLOSED) return -1;
	/* chacha20-poly1305: the length field is excluded from block alignment */
	pad = 8 - ((plen + 1 + (c->enc_out ? 0 : 4)) % 8);
	if (pad < 4) pad += 8;
	plen_total = 1 + plen + pad;
	if (4 + plen_total + 16 > sizeof(c->pkt)) return -1;
	put_be32(b, (uint32_t)plen_total);
	b[4] = (uint8_t)pad;
	memcpy(b + 5, payload, plen);
	c->cb.random(c->cb.ctx, b + 5 + plen, pad);

	if (c->enc_out) {
		uint8_t nonce[8], polykey[32];
		make_nonce(nonce, c->seq_out);
		crypto_chacha20_djb(b, b, 4, c->key_out + 32, nonce, 0);
		crypto_chacha20_djb(polykey, NULL, 32, c->key_out, nonce, 0);
		crypto_chacha20_djb(b + 4, b + 4, plen_total, c->key_out, nonce, 1);
		crypto_poly1305(b + 4 + plen_total, b, 4 + plen_total, polykey);
		crypto_wipe(polykey, 32);
		plen_total += 16;
	}
	c->seq_out++;
	if (c->cb.send(c->cb.ctx, b, 4 + plen_total) != 0) { c->state = ST_CLOSED; return -1; }
	return 0;
}

/* RFC 4253 7.1: between our KEXINIT and our NEWKEYS only kex messages may
   be sent.  Output the platform produces meanwhile (channel data, window
   adjust, exit, keepalive) waits and goes out in kex_resume(). */
static int kex_hold(const sshd_conn *c) { return c->in_kex && !c->kex_replied; }

static int send_simple(sshd_conn *c, uint8_t type)
{
	return send_packet(c, &type, 1);
}

int sshd_disconnect(sshd_conn *c, const char *reason)
{
	wbuf w;
	if (c->state == ST_CLOSED) return 0;
	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_DISCONNECT); w_u32(&w, 11 /* by application */);
	w_cstr(&w, reason); w_cstr(&w, "");
	if (c->state == ST_PACKETS) send_packet(c, c->pay, w.len);
	logf_(c, "disconnect: %s", reason);
	c->state = ST_CLOSED;
	return 0;
}

static int protocol_error(sshd_conn *c, const char *why)
{
	sshd_disconnect(c, why);
	return -1;
}

/* ------------------------------------------------------------------ */
/* key exchange                                                        */
/* ------------------------------------------------------------------ */

static int send_kexinit(sshd_conn *c)
{
	wbuf w;
	uint8_t cookie[16];
	w_init(&w, c->i_s, sizeof(c->i_s));
	w_u8(&w, MSG_KEXINIT);
	c->cb.random(c->cb.ctx, cookie, 16);
	w_raw(&w, cookie, 16);
	w_cstr(&w, "curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com");
	w_cstr(&w, "ssh-ed25519");
	w_cstr(&w, "chacha20-poly1305@openssh.com");
	w_cstr(&w, "chacha20-poly1305@openssh.com");
	w_cstr(&w, "hmac-sha2-256");
	w_cstr(&w, "hmac-sha2-256");
	w_cstr(&w, "none");
	w_cstr(&w, "none");
	w_cstr(&w, "");
	w_cstr(&w, "");
	w_u8(&w, 0);
	w_u32(&w, 0);
	c->i_s_len = w.len;
	c->in_kex = 1;
	c->kex_replied = 0;
	return send_packet(c, c->i_s, c->i_s_len);
}

static int handle_kexinit(sshd_conn *c, const uint8_t *p, size_t n)
{
	rbuf r; size_t l[10]; const uint8_t *s[10]; int i; uint8_t follows;
	if (n > sizeof(c->i_c)) return protocol_error(c, "KEXINIT too large");
	memcpy(c->i_c, p, n); c->i_c_len = n;
	r_init(&r, p, n);
	r_u8(&r);
	r.pos += 16; if (r.pos > n) r.err = 1;
	for (i = 0; i < 10; i++) s[i] = r_str(&r, &l[i]);
	follows = r_u8(&r);
	if (r.err) return protocol_error(c, "bad KEXINIT");

	if (!namelist_has(s[0], l[0], "curve25519-sha256") &&
	    !namelist_has(s[0], l[0], "curve25519-sha256@libssh.org"))
		return protocol_error(c, "no common kex (need curve25519-sha256)");
	if (!namelist_has(s[1], l[1], "ssh-ed25519"))
		return protocol_error(c, "no common host key type (need ssh-ed25519)");
	if (!namelist_has(s[2], l[2], "chacha20-poly1305@openssh.com") ||
	    !namelist_has(s[3], l[3], "chacha20-poly1305@openssh.com"))
		return protocol_error(c, "no common cipher (need chacha20-poly1305@openssh.com)");
	if (!namelist_has(s[6], l[6], "none") || !namelist_has(s[7], l[7], "none"))
		return protocol_error(c, "no common compression");

	/* strict kex is required (Terrapin, CVE-2023-48795); OpenSSH >= 9.6 has it */
	if (!c->first_kex_done) {
		if (!namelist_has(s[0], l[0], "kex-strict-c-v00@openssh.com"))
			return protocol_error(c, "client lacks strict kex (Terrapin protection); update ssh");
		c->strict = 1;
	}
	if (follows) {
		int kex_ok = namelist_first(s[0], l[0], "curve25519-sha256") ||
		             namelist_first(s[0], l[0], "curve25519-sha256@libssh.org");
		if (!kex_ok || !namelist_first(s[1], l[1], "ssh-ed25519")) c->ignore_next = 1;
	}
	if (!c->in_kex) return send_kexinit(c);   /* client-initiated rekey */
	return 0;
}

static void derive(sshd_conn *c, const uint8_t *kmp, size_t kmp_len, const uint8_t H[32],
                   char letter, uint8_t out[64])
{
	sha256_ctx h;
	sha256_init(&h);
	sha256_update(&h, kmp, kmp_len); sha256_update(&h, H, 32);
	sha256_update(&h, &letter, 1); sha256_update(&h, c->session_id, 32);
	sha256_final(&h, out);
	sha256_init(&h);
	sha256_update(&h, kmp, kmp_len); sha256_update(&h, H, 32); sha256_update(&h, out, 32);
	sha256_final(&h, out + 32);
}

static int flush_outq(sshd_conn *c);

/* send what kex_hold() kept back: a due WINDOW_ADJUST, queued data, a pending exit */
static int kex_resume(sshd_conn *c)
{
	if (c->app_window && c->local_consumed >= c->app_window / 2 && sshd_consumed(c, 0) < 0) return -1;
	return flush_outq(c);
}

static int handle_ecdh_init(sshd_conn *c, const uint8_t *p, size_t n)
{
	rbuf r; size_t qc_len; const uint8_t *qc;
	uint8_t eph_sk[32], eph_pk[32], K[32], kmp[37], H[32], sig[64], ks[51];
	size_t kmp_len, ks_len; sha256_ctx h; wbuf w; int i, nz = 0;

	if (!c->in_kex) return protocol_error(c, "ECDH_INIT outside kex");
	/* one x25519 + ed25519 signature per key exchange, not one per packet */
	if (c->kex_replied) return protocol_error(c, "second ECDH_INIT in one kex");
	c->kex_replied = 1;
	r_init(&r, p, n); r_u8(&r);
	qc = r_str(&r, &qc_len);
	if (r.err || qc_len != 32) return protocol_error(c, "bad ECDH_INIT");

	c->cb.random(c->cb.ctx, eph_sk, 32);
	crypto_x25519_public_key(eph_pk, eph_sk);
	crypto_x25519(K, eph_sk, qc);
	crypto_wipe(eph_sk, 32);
	for (i = 0; i < 32; i++) nz |= K[i];
	if (!nz) return protocol_error(c, "bad client key");
	kmp_len = mpint32(kmp, K);
	crypto_wipe(K, 32);

	ks_len = hostkey_blob(c->hk_pk, ks);
	sha256_init(&h);
	hash_str(&h, c->v_c, strlen(c->v_c));
	hash_str(&h, SSHD_VERSION, strlen(SSHD_VERSION));
	hash_str(&h, c->i_c, c->i_c_len);
	hash_str(&h, c->i_s, c->i_s_len);
	hash_str(&h, ks, ks_len);
	hash_str(&h, qc, 32);
	hash_str(&h, eph_pk, 32);
	sha256_update(&h, kmp, kmp_len);
	sha256_final(&h, H);

	if (!c->have_sid) { memcpy(c->session_id, H, 32); c->have_sid = 1; }
	crypto_ed25519_sign(sig, c->hk_sk, H, 32);

	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_KEX_ECDH_REPLY);
	w_str(&w, ks, ks_len);
	w_str(&w, eph_pk, 32);
	w_u32(&w, 4 + 11 + 4 + 64);
	w_cstr(&w, "ssh-ed25519"); w_str(&w, sig, 64);
	if (send_packet(c, c->pay, w.len)) return -1;

	derive(c, kmp, kmp_len, H, 'C', c->next_in);
	derive(c, kmp, kmp_len, H, 'D', c->next_out);
	crypto_wipe(kmp, sizeof(kmp));

	if (send_simple(c, MSG_NEWKEYS)) return -1;
	memcpy(c->key_out, c->next_out, 64); crypto_wipe(c->next_out, 64);
	c->enc_out = 1;
	if (c->strict) c->seq_out = 0;
	logf_(c, "key exchange done%s", c->strict ? " (strict)" : "");
	return kex_resume(c);
}

/* ------------------------------------------------------------------ */
/* user authentication                                                 */
/* ------------------------------------------------------------------ */

static int send_auth_failure(sshd_conn *c)
{
	wbuf w; char methods[32] = "";
	if (c->cb.auth_pubkey) strcat(methods, "publickey");
	if (c->cb.auth_password) { if (methods[0]) strcat(methods, ","); strcat(methods, "password"); }
	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_USERAUTH_FAILURE); w_cstr(&w, methods); w_u8(&w, 0);
	return send_packet(c, c->pay, w.len);
}

static int handle_userauth(sshd_conn *c, const uint8_t *p, size_t n)
{
	rbuf r; size_t ul, sl, ml; const uint8_t *u, *svc, *m;
	int ok = 0;
	if (c->authed) return 0; /* RFC: ignore further requests */
	r_init(&r, p, n); r_u8(&r);
	u = r_str(&r, &ul); svc = r_str(&r, &sl); m = r_str(&r, &ml);
	if (r.err) return protocol_error(c, "bad USERAUTH_REQUEST");
	c->auth_reqs++;
	str_copy(c->user, sizeof(c->user), u, ul);
	{ char *q; for (q = c->user; *q; q++) if ((unsigned char)*q < 0x20 || *q == 0x7f) *q = '?'; }
	if (!str_eq(svc, sl, "ssh-connection")) { c->auth_tries++; goto fail; }

	if (str_eq(m, ml, "password") && c->cb.auth_password) {
		size_t pl; const uint8_t *pw; char pass[128];
		r_u8(&r); pw = r_str(&r, &pl);
		if (r.err) return protocol_error(c, "bad password request");
		str_copy(pass, sizeof(pass), pw, pl);
		ok = c->cb.auth_password(c->cb.ctx, c->user, pass);
		crypto_wipe(pass, sizeof(pass));
		c->auth_tries++;
	} else if (str_eq(m, ml, "publickey") && c->cb.auth_pubkey) {
		uint8_t has_sig; size_t al, bl, kl, tl; const uint8_t *alg, *blob, *k, *kt;
		rbuf br;
		has_sig = r_u8(&r);
		alg = r_str(&r, &al); blob = r_str(&r, &bl);
		if (r.err) return protocol_error(c, "bad publickey request");
		if (!str_eq(alg, al, "ssh-ed25519")) return send_auth_failure(c);
		r_init(&br, blob, bl);
		kt = r_str(&br, &tl); k = r_str(&br, &kl);
		if (br.err || !str_eq(kt, tl, "ssh-ed25519") || kl != 32) return send_auth_failure(c);
		if (!c->cb.auth_pubkey(c->cb.ctx, c->user, k)) { c->auth_tries++; return send_auth_failure(c); }
		if (!has_sig) {
			wbuf w; w_init(&w, c->pay, sizeof(c->pay));
			w_u8(&w, MSG_USERAUTH_PK_OK); w_str(&w, alg, al); w_str(&w, blob, bl);
			return send_packet(c, c->pay, w.len);
		} else {
			size_t sbl, stl, sgl; const uint8_t *sb, *st, *sg; rbuf sr; wbuf w;
			sb = r_str(&r, &sbl);
			if (r.err) return protocol_error(c, "bad signature");
			r_init(&sr, sb, sbl); st = r_str(&sr, &stl); sg = r_str(&sr, &sgl);
			if (sr.err || !str_eq(st, stl, "ssh-ed25519") || sgl != 64) return send_auth_failure(c);
			/* signed data: string session_id + request up to (excluding) the signature */
			w_init(&w, c->pkt, sizeof(c->pkt));
			w_str(&w, c->session_id, 32);
			w_raw(&w, p, (size_t)(sb - p) - 4);
			ok = !w.err && crypto_ed25519_check(sg, k, c->pkt, w.len) == 0;
			c->auth_tries++;
		}
	} else if (!str_eq(m, ml, "none") || c->auth_reqs > 1) {
		/* unknown or disabled methods count; only a first "none"
		   (how clients ask for the method list) is free, as in OpenSSH */
		c->auth_tries++;
	}

	if (ok) {
		c->authed = 1;
		logf_(c, "user '%s' authenticated", c->user);
		return send_simple(c, MSG_USERAUTH_SUCCESS);
	}
fail:
	if (c->auth_tries >= MAX_AUTH_TRIES) return protocol_error(c, "too many authentication failures");
	return send_auth_failure(c);
}

/* ------------------------------------------------------------------ */
/* connection protocol (one session channel)                           */
/* ------------------------------------------------------------------ */

static int flush_outq(sshd_conn *c)
{
	if (kex_hold(c)) return 0;
	while (c->chan_open && !c->chan_close_sent && c->outq_len > 0 && c->remote_window > 0) {
		wbuf w; size_t n = c->outq_len;
		if (n > c->remote_window) n = c->remote_window;
		if (n > c->remote_maxpkt) n = c->remote_maxpkt;
		if (n > LOCAL_MAXPKT) n = LOCAL_MAXPKT;
		w_init(&w, c->pay, sizeof(c->pay));
		w_u8(&w, MSG_CHANNEL_DATA); w_u32(&w, c->chan_remote); w_str(&w, c->outq, n);
		if (send_packet(c, c->pay, w.len)) return -1;
		memmove(c->outq, c->outq + n, c->outq_len - n);
		c->outq_len -= n;
		c->remote_window -= (uint32_t)n;
	}
	if (c->exit_pending && c->outq_len == 0) {
		c->exit_pending = 0;
		return sshd_exit(c, c->exit_status);
	}
	return 0;
}

static int channel_reply(sshd_conn *c, int ok)
{
	wbuf w; w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, ok ? MSG_CHANNEL_SUCCESS : MSG_CHANNEL_FAILURE); w_u32(&w, c->chan_remote);
	return send_packet(c, c->pay, w.len);
}

static int handle_channel_open(sshd_conn *c, const uint8_t *p, size_t n)
{
	rbuf r; size_t tl; const uint8_t *t; uint32_t sender, win, maxp; wbuf w;
	r_init(&r, p, n); r_u8(&r);
	t = r_str(&r, &tl); sender = r_u32(&r); win = r_u32(&r); maxp = r_u32(&r);
	if (r.err) return protocol_error(c, "bad CHANNEL_OPEN");
	w_init(&w, c->pay, sizeof(c->pay));
	if (!str_eq(t, tl, "session") || c->chan_open) {
		w_u8(&w, MSG_CHANNEL_OPEN_FAILURE); w_u32(&w, sender);
		w_u32(&w, c->chan_open ? 4 /* resource shortage */ : 3 /* unknown type */);
		w_cstr(&w, c->chan_open ? "only one session supported" : "only session channels supported");
		w_cstr(&w, "");
		return send_packet(c, c->pay, w.len);
	}
	c->chan_open = 1; c->chan_started = 0; c->chan_eof_sent = 0; c->chan_close_sent = 0;
	c->chan_remote = sender; c->remote_window = win; c->remote_maxpkt = maxp ? maxp : 1;
	c->local_consumed = 0; c->outq_len = 0;
	w_u8(&w, MSG_CHANNEL_OPEN_CONFIRMATION);
	w_u32(&w, sender); w_u32(&w, 0);
	w_u32(&w, c->app_window ? c->app_window : LOCAL_WINDOW); w_u32(&w, LOCAL_MAXPKT);
	return send_packet(c, c->pay, w.len);
}

static int handle_channel_request(sshd_conn *c, const uint8_t *p, size_t n)
{
	rbuf r; size_t tl; const uint8_t *t; uint8_t want; int ok = 0;
	r_init(&r, p, n); r_u8(&r);
	r_u32(&r); t = r_str(&r, &tl); want = r_u8(&r);
	if (r.err || !c->chan_open) return protocol_error(c, "bad CHANNEL_REQUEST");

	if (str_eq(t, tl, "pty-req")) {
		size_t terml; const uint8_t *term; uint32_t cols, rows; char tb[64];
		term = r_str(&r, &terml); cols = r_u32(&r); rows = r_u32(&r);
		str_copy(tb, sizeof(tb), term, terml);
		ok = !r.err && c->cb.on_pty && c->cb.on_pty(c->cb.ctx, tb, cols, rows);
	} else if (str_eq(t, tl, "shell")) {
		ok = !c->chan_started && c->cb.on_shell && c->cb.on_shell(c->cb.ctx);
		if (ok) c->chan_started = 1;
	} else if (str_eq(t, tl, "exec")) {
		size_t cl; const uint8_t *cmd; char cb[512];
		cmd = r_str(&r, &cl);
		if (cl >= sizeof(cb)) {   /* never run a cut-off command */
			logf_(c, "exec command too long (at most 511 bytes)", NULL);
			cl = 0; r.err = 1;
		}
		str_copy(cb, sizeof(cb), cmd, cl);
		ok = !r.err && !c->chan_started && c->cb.on_exec && c->cb.on_exec(c->cb.ctx, cb);
		if (ok) c->chan_started = 1;
	} else if (str_eq(t, tl, "window-change")) {
		uint32_t cols = r_u32(&r), rows = r_u32(&r);
		if (!r.err && c->cb.on_resize) c->cb.on_resize(c->cb.ctx, cols, rows);
		ok = 1;
	}
	if (want) return channel_reply(c, ok);
	return 0;
}

int sshd_consumed(sshd_conn *c, size_t n);

static int handle_channel_data(sshd_conn *c, const uint8_t *p, size_t n)
{
	rbuf r; size_t dl; const uint8_t *d;
	r_init(&r, p, n); r_u8(&r);
	r_u32(&r); d = r_str(&r, &dl);
	if (r.err || !c->chan_open) return protocol_error(c, "bad CHANNEL_DATA");
	if (c->app_window) {      /* window reopens only as the platform consumes */
		if (!dl) return 0;
		if (c->chan_started && c->cb.on_data) { c->cb.on_data(c->cb.ctx, d, dl); return 0; }
		return sshd_consumed(c, dl);   /* nobody will consume it: ack now */
	}
	c->local_consumed += (uint32_t)dl;
	if (c->local_consumed >= LOCAL_WINDOW / 2) {
		wbuf w; w_init(&w, c->pay, sizeof(c->pay));
		w_u8(&w, MSG_CHANNEL_WINDOW_ADJUST); w_u32(&w, c->chan_remote); w_u32(&w, c->local_consumed);
		c->local_consumed = 0;
		if (send_packet(c, c->pay, w.len)) return -1;
	}
	if (c->chan_started && c->cb.on_data && dl) c->cb.on_data(c->cb.ctx, d, dl);
	return 0;
}

static int handle_packet(sshd_conn *c, const uint8_t *p, size_t n, uint32_t seq)
{
	uint8_t type;
	if (n < 1) return protocol_error(c, "empty packet");
	type = p[0];

	if (c->ignore_next) {
		c->ignore_next = 0;
		if (type == MSG_KEX_ECDH_INIT) return 0;
	}
	/* strict kex: during the first key exchange only kex messages are allowed */
	if (c->strict && !c->first_kex_done &&
	    type != MSG_KEXINIT && type != MSG_KEX_ECDH_INIT && type != MSG_NEWKEYS && type != MSG_DISCONNECT)
		return protocol_error(c, "unexpected message during strict kex");
	/* nothing but kex/transport messages before the first NEWKEYS */
	if (!c->first_kex_done && type > MSG_KEX_ECDH_REPLY)
		return protocol_error(c, "message before key exchange");

	switch (type) {
	case MSG_DISCONNECT:
		logf_(c, "client disconnected", NULL);
		c->state = ST_CLOSED;
		return 0;
	case MSG_IGNORE: case MSG_DEBUG: case MSG_UNIMPLEMENTED:
		return 0;
	case MSG_KEXINIT:
		return handle_kexinit(c, p, n);
	case MSG_KEX_ECDH_INIT:
		return handle_ecdh_init(c, p, n);
	case MSG_NEWKEYS:
		/* only after our ECDH_REPLY in the kex now running, also on rekeys */
		if (!c->in_kex || !c->kex_replied) return protocol_error(c, "NEWKEYS before kex reply");
		memcpy(c->key_in, c->next_in, 64); crypto_wipe(c->next_in, 64);
		c->enc_in = 1; c->in_kex = 0; c->first_kex_done = 1;
		/* strict kex: reset after every NEWKEYS, for the whole connection.
		   seq_in was already counted up for this packet. */
		if (c->strict) c->seq_in = 0;
		return 0;
	case MSG_SERVICE_REQUEST: {
		rbuf r; size_t l; const uint8_t *s; wbuf w;
		r_init(&r, p, n); r_u8(&r); s = r_str(&r, &l);
		if (r.err || !str_eq(s, l, "ssh-userauth")) return protocol_error(c, "unsupported service");
		w_init(&w, c->pay, sizeof(c->pay));
		w_u8(&w, MSG_SERVICE_ACCEPT); w_cstr(&w, "ssh-userauth");
		return send_packet(c, c->pay, w.len);
	}
	case MSG_USERAUTH_REQUEST:
		return handle_userauth(c, p, n);
	}

	if (!c->authed) return protocol_error(c, "not authenticated");

	switch (type) {
	case MSG_GLOBAL_REQUEST: {
		rbuf r; size_t l; uint8_t want;
		r_init(&r, p, n); r_u8(&r); r_str(&r, &l); want = r_u8(&r);
		if (!r.err && want) return send_simple(c, MSG_REQUEST_FAILURE);
		return 0;
	}
	case MSG_CHANNEL_OPEN:          return handle_channel_open(c, p, n);
	case MSG_CHANNEL_REQUEST:       return handle_channel_request(c, p, n);
	case MSG_CHANNEL_DATA:          return handle_channel_data(c, p, n);
	case MSG_CHANNEL_EXTENDED_DATA: return 0;
	case MSG_CHANNEL_WINDOW_ADJUST: {
		rbuf r; uint32_t add;
		r_init(&r, p, n); r_u8(&r); r_u32(&r); add = r_u32(&r);
		if (r.err) return protocol_error(c, "bad WINDOW_ADJUST");
		if ((uint32_t)(c->remote_window + add) < c->remote_window) c->remote_window = 0xffffffffu;
		else c->remote_window += add;
		return flush_outq(c);
	}
	case MSG_CHANNEL_EOF:
		if (c->cb.on_eof) c->cb.on_eof(c->cb.ctx);
		return 0;
	case MSG_CHANNEL_CLOSE:
		if (c->chan_open && !c->chan_close_sent) {
			wbuf w; w_init(&w, c->pay, sizeof(c->pay));
			w_u8(&w, MSG_CHANNEL_CLOSE); w_u32(&w, c->chan_remote);
			c->chan_close_sent = 1;
			send_packet(c, c->pay, w.len);
		}
		c->chan_open = 0;
		/* One session per connection: when the client closes its channel
		   the connection ends here, as it does when the TCP link drops.
		   The platform has no other sign that the session is over, and a
		   later channel on the same connection (ssh ControlMaster) would
		   be joined to the old session and its pty, stdin EOF and exit
		   state.  Our CLOSE above is still sent. */
		logf_(c, "client closed the channel", NULL);
		c->state = ST_CLOSED;
		return 0;
	case MSG_CHANNEL_SUCCESS: case MSG_CHANNEL_FAILURE:
	case MSG_REQUEST_SUCCESS: case MSG_REQUEST_FAILURE:   /* answers to sshd_keepalive() */
		return 0;
	default: {
		wbuf w; w_init(&w, c->pay, sizeof(c->pay));
		w_u8(&w, MSG_UNIMPLEMENTED); w_u32(&w, seq);
		return send_packet(c, c->pay, w.len);
	}
	}
}

/* ------------------------------------------------------------------ */
/* input                                                               */
/* ------------------------------------------------------------------ */

static int process_input(sshd_conn *c)
{
	for (;;) {
		if (c->state == ST_CLOSED) return -1;

		if (c->state == ST_VERSION) {
			size_t i;
			for (i = 0; i < c->inlen && c->inbuf[i] != '\n'; i++) ;
			if (i == c->inlen) {
				if (c->inlen > 255) return protocol_error(c, "version line too long");
				return 0;
			}
			if (i >= 4 && memcmp(c->inbuf, "SSH-", 4) == 0) {
				size_t l = i;
				if (l > 0 && c->inbuf[l - 1] == '\r') l--;
				if (l >= sizeof(c->v_c)) l = sizeof(c->v_c) - 1;
				if (l < 8 || memcmp(c->inbuf, "SSH-2.0-", 8) != 0) {
					c->state = ST_CLOSED; return -1;
				}
				memcpy(c->v_c, c->inbuf, l); c->v_c[l] = 0;
				c->state = ST_PACKETS;
				logf_(c, "client: %.150s", c->v_c);   /* the log line holds 199 */
			}
			memmove(c->inbuf, c->inbuf + i + 1, c->inlen - i - 1);
			c->inlen -= i + 1;
			continue;
		}

		/* binary packets */
		{
			uint32_t len, seq = c->seq_in;
			size_t need, padlen;
			uint8_t lenb[4];
			if (c->inlen < 4) return 0;
			if (c->enc_in) {
				uint8_t nonce[8];
				make_nonce(nonce, seq);
				crypto_chacha20_djb(lenb, c->inbuf, 4, c->key_in + 32, nonce, 0);
			} else memcpy(lenb, c->inbuf, 4);
			len = be32(lenb);
			if (len < 5 || len > MAX_PKT) return protocol_error(c, "bad packet length");
			need = 4 + (size_t)len + (c->enc_in ? 16 : 0);
			if (c->inlen < need) return 0;
			if (c->enc_in) {
				uint8_t nonce[8], polykey[32], tag[16];
				make_nonce(nonce, seq);
				crypto_chacha20_djb(polykey, NULL, 32, c->key_in, nonce, 0);
				crypto_poly1305(tag, c->inbuf, 4 + len, polykey);
				crypto_wipe(polykey, 32);
				if (crypto_verify16(tag, c->inbuf + 4 + len) != 0)
					return protocol_error(c, "MAC error");
				crypto_chacha20_djb(c->inbuf + 4, c->inbuf + 4, len, c->key_in, nonce, 1);
			}
			padlen = c->inbuf[4];
			if (padlen + 1 > len) return protocol_error(c, "bad padding");
			c->seq_in++;
			{
				int rc = handle_packet(c, c->inbuf + 5, len - 1 - padlen, seq);
				memmove(c->inbuf, c->inbuf + need, c->inlen - need);
				c->inlen -= need;
				if (rc < 0) return rc;
			}
		}
	}
}

int sshd_feed(sshd_conn *c, const uint8_t *data, size_t len)
{
	while (len > 0) {
		size_t room = sizeof(c->inbuf) - c->inlen, n = len < room ? len : room;
		if (c->state == ST_CLOSED) return -1;
		if (n == 0) return protocol_error(c, "input overflow");
		memcpy(c->inbuf + c->inlen, data, n);
		c->inlen += n; data += n; len -= n;
		if (process_input(c) < 0) return -1;
	}
	return c->state == ST_CLOSED ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* public API                                                          */
/* ------------------------------------------------------------------ */

sshd_conn *sshd_new(const sshd_callbacks *cb, const uint8_t hostkey_seed[32])
{
	sshd_conn *c = (sshd_conn *)calloc(1, sizeof(sshd_conn));
	uint8_t seed[32];
	if (!c) return NULL;
	c->cb = *cb;
	memcpy(c->hk_seed, hostkey_seed, 32);
	memcpy(seed, hostkey_seed, 32);
	crypto_ed25519_key_pair(c->hk_sk, c->hk_pk, seed); /* wipes seed */
	c->state = ST_VERSION;
	return c;
}

void sshd_free(sshd_conn *c)
{
	if (!c) return;
	crypto_wipe(c, sizeof(*c));
	free(c);
}

int sshd_start(sshd_conn *c)
{
	static const char banner[] = SSHD_VERSION "\r\n";
	if (c->cb.send(c->cb.ctx, (const uint8_t *)banner, sizeof(banner) - 1)) return -1;
	return send_kexinit(c);
}

void sshd_set_receive_window(sshd_conn *c, uint32_t window)
{
	c->app_window = window;
}

int sshd_consumed(sshd_conn *c, size_t n)
{
	wbuf w;
	if (!c->app_window || !c->chan_open || c->chan_close_sent || c->state == ST_CLOSED) return 0;
	c->local_consumed += (uint32_t)n;
	if (c->local_consumed < c->app_window / 2 || kex_hold(c)) return 0;
	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_CHANNEL_WINDOW_ADJUST); w_u32(&w, c->chan_remote); w_u32(&w, c->local_consumed);
	c->local_consumed = 0;
	return send_packet(c, c->pay, w.len);
}

size_t sshd_write_space(sshd_conn *c)
{
	if (!c->chan_open || c->chan_close_sent || c->exit_pending) return 0;
	return OUTQ_SIZE - c->outq_len;
}

size_t sshd_write(sshd_conn *c, const uint8_t *data, size_t len)
{
	size_t n = sshd_write_space(c);
	if (n > len) n = len;
	if (n == 0) return 0;
	memcpy(c->outq + c->outq_len, data, n);
	c->outq_len += n;
	if (flush_outq(c) < 0) return 0;
	return n;
}

int sshd_exit(sshd_conn *c, uint32_t status)
{
	wbuf w;
	if (!c->chan_open || c->chan_close_sent) return 0;
	if (c->outq_len > 0 || kex_hold(c)) {   /* finish output / kex first */
		c->exit_pending = 1; c->exit_status = status;
		return flush_outq(c);
	}
	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_CHANNEL_REQUEST); w_u32(&w, c->chan_remote);
	w_cstr(&w, "exit-status"); w_u8(&w, 0); w_u32(&w, status);
	if (send_packet(c, c->pay, w.len)) return -1;
	if (!c->chan_eof_sent) {
		w_init(&w, c->pay, sizeof(c->pay));
		w_u8(&w, MSG_CHANNEL_EOF); w_u32(&w, c->chan_remote);
		if (send_packet(c, c->pay, w.len)) return -1;
		c->chan_eof_sent = 1;
	}
	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_CHANNEL_CLOSE); w_u32(&w, c->chan_remote);
	c->chan_close_sent = 1;
	return send_packet(c, c->pay, w.len);
}

int sshd_keepalive(sshd_conn *c)
{
	wbuf w;
	if (c->state != ST_PACKETS || !c->authed || kex_hold(c)) return 0;
	w_init(&w, c->pay, sizeof(c->pay));
	w_u8(&w, MSG_GLOBAL_REQUEST); w_cstr(&w, "keepalive@openssh.com"); w_u8(&w, 1);
	return send_packet(c, c->pay, w.len);
}

int sshd_is_closed(const sshd_conn *c) { return c->state == ST_CLOSED; }
int sshd_is_authenticated(const sshd_conn *c) { return c->authed; }
const char *sshd_username(const sshd_conn *c) { return c->user; }

void sshd_fingerprint(const uint8_t hostkey_seed[32], char out[64])
{
	uint8_t sk[64], pk[32], seed[32], blob[51], h[32];
	size_t bl;
	memcpy(seed, hostkey_seed, 32);
	crypto_ed25519_key_pair(sk, pk, seed);
	crypto_wipe(sk, 64);
	bl = hostkey_blob(pk, blob);
	sha256(blob, bl, h);
	memcpy(out, "SHA256:", 7);
	b64(h, 32, out + 7, 0);
}

void sshd_public_key_line(const uint8_t hostkey_seed[32], char out[128])
{
	uint8_t sk[64], pk[32], seed[32], blob[51];
	size_t bl;
	memcpy(seed, hostkey_seed, 32);
	crypto_ed25519_key_pair(sk, pk, seed);
	crypto_wipe(sk, 64);
	bl = hostkey_blob(pk, blob);
	memcpy(out, "ssh-ed25519 ", 12);
	b64(blob, bl, out + 12, 1);
}
