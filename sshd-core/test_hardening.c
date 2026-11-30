/*
 * Regression checks for the hardening from the security review (findings 3,
 * 4 and 6).  Reuses the fuzzer's client helpers.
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

/* version + KEXINIT + ECDH_INIT (twice if ecdh2) + NEWKEYS; returns 0 if the server took it */
static int kex(sshd_conn *c, int strict, int ecdh2)
{
	static buf in, ic; const char *vc = "SSH-2.0-test"; int i;
	uint8_t esk[32], epk[32], q[32], K[32], kmp[37], H[32], ks[64]; size_t kmpl, isl, rl, ksl, z, nn;
	const uint8_t *is, *rep; sha256_ctx h; buf e = { .n = 0 };
	in.n = 0; enc = 0; cseq = 0; srv_len = 0;
	sshd_start(c);
	b_raw(&in, vc, strlen(vc)); b_raw(&in, "\r\n", 2);
	ic.n = 0; b_u8(&ic, 20); for (i = 0; i < 16; i++) b_u8(&ic, (uint8_t)rnd());
	b_cstr(&ic, strict ? "curve25519-sha256,kex-strict-c-v00@openssh.com" : "curve25519-sha256");
	b_cstr(&ic, "ssh-ed25519");
	b_cstr(&ic, "chacha20-poly1305@openssh.com"); b_cstr(&ic, "chacha20-poly1305@openssh.com");
	b_cstr(&ic, "hmac-sha2-256"); b_cstr(&ic, "hmac-sha2-256"); b_cstr(&ic, "none"); b_cstr(&ic, "none");
	b_cstr(&ic, ""); b_cstr(&ic, ""); b_u8(&ic, 0); b_u32(&ic, 0);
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
	ksl = be32(rep + 1); memcpy(ks, rep + 5, ksl); memcpy(q, rep + 9 + ksl, 32);
	crypto_x25519(K, esk, q);
	z = 0; while (z < 32 && K[z] == 0) z++; nn = 32 - z;
	if (nn && (K[z] & 0x80)) { kmp[0] = kmp[1] = kmp[2] = 0; kmp[3] = (uint8_t)(nn + 1); kmp[4] = 0; memcpy(kmp + 5, K + z, nn); kmpl = nn + 5; }
	else { kmp[0] = kmp[1] = kmp[2] = 0; kmp[3] = (uint8_t)nn; memcpy(kmp + 4, K + z, nn); kmpl = nn + 4; }
	sha256_init(&h);
	hstr(&h, vc, strlen(vc)); hstr(&h, "SSH-2.0-SevenTTYd_0.1", 21);
	hstr(&h, ic.b, ic.n); hstr(&h, is, isl); hstr(&h, ks, ksl); hstr(&h, epk, 32); hstr(&h, q, 32);
	sha256_update(&h, kmp, kmpl); sha256_final(&h, H);
	memcpy(sid, H, 32);
	sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, "C", 1); sha256_update(&h, sid, 32); sha256_final(&h, ckey);
	sha256_init(&h); sha256_update(&h, kmp, kmpl); sha256_update(&h, H, 32); sha256_update(&h, ckey, 32); sha256_final(&h, ckey + 32);
	{ uint8_t nk = 21; packet(&in, &nk, 1, 0); }
	enc = 1; cseq = 0;
	{ buf p = { .n = 0 }; b_u8(&p, 5); b_cstr(&p, "ssh-userauth"); packet(&in, p.b, p.n, 0); }
	return sshd_feed(c, in.b, in.n) < 0 ? -1 : 0;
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

	printf("%s\n", fails ? "SOME CHECKS FAILED" : "all checks passed");
	return fails != 0;
}
