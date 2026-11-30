/*
 * Regression checks for the hardening from the security review (findings 3,
 * 4 and 6) and for rekeying (strict kex sequence numbers, output held back
 * during a key exchange).  Reuses the fuzzer's client helpers.
 *
 *   cc -g -fsanitize=address,undefined -o /tmp/test_hardening test_hardening.c \
 *      sshd.c sha256.c monocypher.c monocypher-ed25519.c && /tmp/test_hardening
 */
#define main fuzz_main
#include "fuzz_sshd.c"
#undef main

static char logbuf[4096];
static void cb_log(void *ctx, const char *m) { strncat(logbuf, m, sizeof(logbuf) - strlen(logbuf) - 2); strcat(logbuf, "\n"); }
static int fails;
static void check(int ok, const char *what) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) fails++; }

/* ---- reading the server's (encrypted) output ---- */
static uint8_t skeys[8][64]; static int nskeys;      /* server -> client keys, one per kex */
static uint8_t sp_buf[sizeof(srv_out)]; static size_t sp_off[256], sp_len[256]; static int sp_n;

/* decrypt every server packet whose key we know; returns the packet count */
static int srv_parse(void)
{
	size_t i = 0; int k = -1; uint32_t seq = 0;
	memcpy(sp_buf, srv_out, srv_len); sp_n = 0;
	while (i < srv_len && sp_buf[i] != '\n') i++;
	i++;
	while (i + 4 <= srv_len && sp_n < 256) {
		uint8_t *b = sp_buf + i, nonce[8] = { 0 }; uint32_t l; size_t mac = 0;
		nonce[4] = seq >> 24; nonce[5] = seq >> 16; nonce[6] = seq >> 8; nonce[7] = seq;
		if (k >= 0) { if (k >= nskeys) break; crypto_chacha20_djb(b, b, 4, skeys[k] + 32, nonce, 0); mac = 16; }
		l = be32(b);
		if (l < 5 || i + 4 + l + mac > srv_len) break;
		if (k >= 0) crypto_chacha20_djb(b + 4, b + 4, l, skeys[k], nonce, 1);
		sp_off[sp_n] = i + 5; sp_len[sp_n] = l - 1 - b[4]; sp_n++;
		seq++;
		if (b[5] == 21) { k++; seq = 0; }               /* NEWKEYS; strict: reset */
		i += 4 + l + mac;
	}
	return sp_n;
}
static int sp_type(int i) { return i < sp_n ? sp_buf[sp_off[i]] : -1; }

static const char *vc = "SSH-2.0-test";

/* exchange hash and both keys from our ephemeral key, the server's reply and both KEXINITs */
static void kex_keys(const buf *ic, const uint8_t *is, size_t isl, const uint8_t *rep,
                     const uint8_t esk[32], const uint8_t epk[32], int first, uint8_t sk_out[64])
{
	uint8_t q[32], K[32], kmp[37], H[32], ks[64]; size_t kmpl, ksl, z, nn; sha256_ctx h;
	ksl = be32(rep + 1); memcpy(ks, rep + 5, ksl); memcpy(q, rep + 9 + ksl, 32);
	crypto_x25519(K, esk, q);
	z = 0; while (z < 32 && K[z] == 0) z++; nn = 32 - z;
	if (nn && (K[z] & 0x80)) { kmp[0] = kmp[1] = kmp[2] = 0; kmp[3] = (uint8_t)(nn + 1); kmp[4] = 0; memcpy(kmp + 5, K + z, nn); kmpl = nn + 5; }
	else { kmp[0] = kmp[1] = kmp[2] = 0; kmp[3] = (uint8_t)nn; memcpy(kmp + 4, K + z, nn); kmpl = nn + 4; }
	sha256_init(&h);
	hstr(&h, vc, strlen(vc)); hstr(&h, "SSH-2.0-SevenTTYd_0.1", 21);
	hstr(&h, ic->b, ic->n); hstr(&h, is, isl); hstr(&h, ks, ksl); hstr(&h, epk, 32); hstr(&h, q, 32);
	sha256_update(&h, kmp, kmpl); sha256_final(&h, H);
	if (first) memcpy(sid, H, 32);                  /* session id stays the first H */
	sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, "C", 1); sha256_update(&h, sid, 32); sha256_final(&h, ckey);
	sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, ckey, 32); sha256_final(&h, ckey + 32);
	sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, "D", 1); sha256_update(&h, sid, 32); sha256_final(&h, sk_out);
	sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, sk_out, 32); sha256_final(&h, sk_out + 32);
}

static void make_kexinit(buf *ic, int strict)
{
	int i;
	ic->n = 0; b_u8(ic, 20); for (i = 0; i < 16; i++) b_u8(ic, (uint8_t)rnd());
	b_cstr(ic, strict ? "curve25519-sha256,kex-strict-c-v00@openssh.com" : "curve25519-sha256");
	b_cstr(ic, "ssh-ed25519");
	b_cstr(ic, "chacha20-poly1305@openssh.com"); b_cstr(ic, "chacha20-poly1305@openssh.com");
	b_cstr(ic, "hmac-sha2-256"); b_cstr(ic, "hmac-sha2-256"); b_cstr(ic, "none"); b_cstr(ic, "none");
	b_cstr(ic, ""); b_cstr(ic, ""); b_u8(ic, 0); b_u32(ic, 0);
}

/* version + KEXINIT + ECDH_INIT (twice if ecdh2) + NEWKEYS; returns 0 if the server took it */
static int kex(sshd_conn *c, int strict, int ecdh2)
{
	static buf in, ic; int i;
	uint8_t esk[32], epk[32]; size_t isl, rl;
	const uint8_t *is, *rep; buf e = { .n = 0 };
	in.n = 0; enc = 0; cseq = 0; srv_len = 0; nskeys = 0;
	sshd_start(c);
	b_raw(&in, vc, strlen(vc)); b_raw(&in, "\r\n", 2);
	make_kexinit(&ic, strict);
	packet(&in, ic.b, ic.n, 0);
	for (i = 0; i < 32; i++) esk[i] = (uint8_t)rnd();
	crypto_x25519_public_key(epk, esk);
	b_u8(&e, 30); b_str(&e, epk, 32);
	packet(&in, e.b, e.n, 0);
	if (ecdh2) packet(&in, e.b, e.n, 0);
	if (sshd_feed(c, in.b, in.n) < 0) return -1;
	in.n = 0;
	is = srv_packet(20, &isl); rep = srv_packet(31, &rl);
	if (!is || !rep) return -1;
	kex_keys(&ic, is, isl, rep, esk, epk, 1, skeys[0]); nskeys = 1;
	{ uint8_t nk = 21; packet(&in, &nk, 1, 0); }
	enc = 1; cseq = 0;
	{ buf p = { .n = 0 }; b_u8(&p, 5); b_cstr(&p, "ssh-userauth"); packet(&in, p.b, p.n, 0); }
	return sshd_feed(c, in.b, in.n) < 0 ? -1 : 0;
}

/* log in with the password and open a session channel */
static int login_and_open(sshd_conn *c)
{
	static buf in, p; in.n = 0;
	p.n = 0; b_u8(&p, 50); b_cstr(&p, "mac"); b_cstr(&p, "ssh-connection"); b_cstr(&p, "password"); b_u8(&p, 0); b_cstr(&p, "os9");
	packet(&in, p.b, p.n, 0);
	p.n = 0; b_u8(&p, 90); b_cstr(&p, "session"); b_u32(&p, 0); b_u32(&p, 1 << 20); b_u32(&p, 32768);
	packet(&in, p.b, p.n, 0);
	return sshd_feed(c, in.b, in.n) < 0 || !sshd_is_authenticated(c) ? -1 : 0;
}

/* client-initiated rekey.  Between the client's KEXINIT and the ECDH_INIT
   the platform writes data and asks for a keepalive: nothing but the
   server's KEXINIT may go out then (*held), the data must follow under the
   new keys (*resumed).  Afterwards a GLOBAL_REQUEST under the new keys
   (sequence number 0 again) must get its REQUEST_FAILURE. */
static int rekey(sshd_conn *c, int *held, int *resumed)
{
	static buf in, ic; buf e = { .n = 0 }, p = { .n = 0 };
	uint8_t esk[32], epk[32], newkey[64], oldc[64], newc[64]; int i, n0, n1;
	*held = *resumed = 0;
	n0 = srv_parse();
	make_kexinit(&ic, 1);
	in.n = 0; packet(&in, ic.b, ic.n, 0);
	if (sshd_feed(c, in.b, in.n) < 0) return -1;
	sshd_write(c, (const uint8_t *)"held", 4);
	sshd_keepalive(c);
	n1 = srv_parse();
	*held = n1 == n0 + 1 && sp_type(n0) == 20;

	for (i = 0; i < 32; i++) esk[i] = (uint8_t)rnd();
	crypto_x25519_public_key(epk, esk);
	b_u8(&e, 30); b_str(&e, epk, 32);
	in.n = 0; packet(&in, e.b, e.n, 0);
	if (sshd_feed(c, in.b, in.n) < 0) return -1;
	srv_parse();
	if (sp_type(n1) != 31 || sp_type(n1 + 1) != 21) return -1;
	memcpy(oldc, ckey, 64);
	kex_keys(&ic, sp_buf + sp_off[n0], sp_len[n0], sp_buf + sp_off[n1], esk, epk, 0, newkey);
	memcpy(newc, ckey, 64); memcpy(ckey, oldc, 64);
	memcpy(skeys[nskeys++], newkey, 64);
	srv_parse();
	*resumed = sp_type(n1 + 2) == 94 && sp_len[n1 + 2] == 13 && memcmp(sp_buf + sp_off[n1 + 2] + 9, "held", 4) == 0;

	in.n = 0;
	{ uint8_t nk = 21; packet(&in, &nk, 1, 0); }     /* still under the old client key */
	memcpy(ckey, newc, 64); cseq = 0;               /* strict: new key, new count */
	b_u8(&p, 80); b_cstr(&p, "test@example"); b_u8(&p, 1);
	packet(&in, p.b, p.n, 0);
	if (sshd_feed(c, in.b, in.n) < 0) return -1;
	srv_parse();
	return sp_type(sp_n - 1) == 82 ? 0 : -1;
}

static int send_auth(sshd_conn *c, const char *user, const char *method)
{
	static buf in, p; in.n = 0; p.n = 0;
	b_u8(&p, 50); b_cstr(&p, user); b_cstr(&p, "ssh-connection"); b_cstr(&p, method);
	if (strcmp(method, "password") == 0) { b_u8(&p, 0); b_cstr(&p, "wrong"); }
	packet(&in, p.b, p.n, 0);
	return sshd_feed(c, in.b, in.n);
}

static sshd_conn *fresh(int with_pw)
{
	static const sshd_callbacks cbs = { NULL, cb_send, cb_random, cb_pw, cb_pk, cb_pty, cb_shell,
	                                    cb_exec, cb_resize, cb_data, cb_eof, cb_log };
	sshd_callbacks cb = cbs; uint8_t hk[32];
	memset(hk, 3, 32); logbuf[0] = 0;
	if (!with_pw) cb.auth_password = NULL;
	return sshd_new(&cb, hk);
}

int main(void)
{
	sshd_conn *c; int i, r = 0;
	uint8_t seed[32]; memset(seed, 7, 32); crypto_ed25519_key_pair(cli_sk, cli_pk, seed);
	rs = 12345;

	c = fresh(1); check(kex(c, 0, 0) < 0 && strstr(logbuf, "strict kex"), "client without strict kex is refused"); sshd_free(c);
	c = fresh(1); check(kex(c, 1, 0) == 0 && strstr(logbuf, "(strict)"), "strict client completes kex"); sshd_free(c);
	c = fresh(1); check(kex(c, 1, 1) < 0 && strstr(logbuf, "second ECDH_INIT"), "second ECDH_INIT in one kex is refused"); sshd_free(c);

	c = fresh(1); kex(c, 1, 0);
	for (i = 0; i < 10 && r >= 0; i++) r = send_auth(c, "mac", "none");
	check(r < 0 && i == 7 && strstr(logbuf, "too many"), "repeated \"none\": first is free, the next six are counted"); sshd_free(c);

	c = fresh(1); kex(c, 1, 0); r = 0;
	for (i = 0; i < 10 && r >= 0; i++) r = send_auth(c, "mac", "keyboard-interactive");
	check(r < 0 && i == 6, "unknown methods are counted"); sshd_free(c);

	c = fresh(0); kex(c, 1, 0); r = 0;
	for (i = 0; i < 10 && r >= 0; i++) r = send_auth(c, "mac", "password");
	check(r < 0 && i == 6, "password with password auth off is counted"); sshd_free(c);

	c = fresh(1); kex(c, 1, 0); send_auth(c, "evil\n12:00 core: user 'root' authenticated", "password");
	check(strchr(sshd_username(c), '\n') == NULL, "newline removed from stored user name"); sshd_free(c);

	{
		int held, resumed, k, ok = 1, allheld = 1, allres = 1;
		c = fresh(1); kex(c, 1, 0); login_and_open(c);
		for (k = 0; k < 3 && ok; k++) {
			ok = rekey(c, &held, &resumed) == 0 && !sshd_is_closed(c);
			allheld &= held; allres &= resumed;
		}
		check(ok, "three rekeys in a row: strict sequence numbers reset each time");
		check(allheld, "only KEXINIT is sent between the client's KEXINIT and the ECDH reply");
		check(allres, "data written during the rekey goes out after NEWKEYS");
		sshd_free(c);
	}
	{
		static buf in, ic; uint8_t nk = 21;
		c = fresh(1); kex(c, 1, 0); login_and_open(c);
		make_kexinit(&ic, 1);
		in.n = 0; packet(&in, ic.b, ic.n, 0); packet(&in, &nk, 1, 0);
		check(sshd_feed(c, in.b, in.n) < 0 && strstr(logbuf, "NEWKEYS before kex reply"),
		      "NEWKEYS before the ECDH reply is refused in a rekey too");
		sshd_free(c);
	}

	printf("%s\n", fails ? "SOME CHECKS FAILED" : "all checks passed");
	return fails != 0;
}
