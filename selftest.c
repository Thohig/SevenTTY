/*
 * selftest - known-answer tests. See selftest.h.
 *
 * The vectors come from the standards (FIPS 180-2, RFC 4231, 7748,
 * 8032, 8439, 9106), so a compiler or byte-order fault on the Mac shows
 * as a FAIL rather than as a login that never works. The pwhash vector
 * is this program's own (Argon2id as the settings file uses it); the
 * host and big-endian CI runs check it too.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <stdio.h>
#include <string.h>
#include "selftest.h"
#include "sshd-core/sha256.h"
#include "sshd-core/monocypher.h"
#include "sshd-core/monocypher-ed25519.h"
#include "sshd-core/pwhash.h"
#include "relay_proto.h"
#include "cfg_file.h"
#include "net_parse.h"
#include "shell_parse.h"

#define RFC9106_BLOCKS 32u
/* Argon2id of "os9", salt 01..10, PWHASH_BLOCKS KiB, PWHASH_PASSES */
#define PWHASH_SELFTEST_HASH "395928b1692cc2153bb2ef6d9ff6ce7ff1e601e406798928a63cb9387c8893f1"

size_t selftest_work_size(void)
{
	/* PWHASH_BLOCKS KiB: more than RFC 9106's 32 KiB and the settings
	   test's two texts and two settings */
	return PWHASH_BLOCKS * 1024u;
}

static int hexval(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return -1;
}

/* the bytes equal the hex string */
static int same(const unsigned char* b, const char* hex)
{
	size_t i, n = strlen(hex) / 2;
	for (i = 0; i < n; i++)
		if (b[i] != (unsigned char)(hexval(hex[2 * i]) * 16 + hexval(hex[2 * i + 1]))) return 0;
	return 1;
}

static void unhex(const char* hex, unsigned char* out)
{
	size_t i, n = strlen(hex) / 2;
	for (i = 0; i < n; i++) out[i] = (unsigned char)(hexval(hex[2 * i]) * 16 + hexval(hex[2 * i + 1]));
}

struct st
{
	selftest_line_fn line;
	void* ctx;
	int fails;
};

static void report(struct st* s, int ok, const char* name)
{
	char buf[80];
	strcpy(buf, ok ? "ok   " : "FAIL ");
	strncat(buf, name, sizeof(buf) - strlen(buf) - 1);
	s->line(s->ctx, buf);
	if (!ok) s->fails++;
}

static void t_byte_order(struct st* s)
{
	unsigned long x = 1;
	uint32_t w = 0x01020304UL;
	unsigned char b[4];
	memcpy(b, &w, 4);
	report(s, sizeof(uint32_t) == 4 && sizeof(uint64_t) == 8 && (b[0] == 1 || b[0] == 4) && x == 1,
	       b[0] == 1 ? "types (big-endian)" : "types (little-endian)");
}

static void t_sha256(struct st* s)
{
	sha256_ctx c;
	uint8_t h[32];
	int ok;
	sha256_init(&c);
	sha256_update(&c, "abc", 3);
	sha256_final(&c, h);
	ok = same(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	sha256_init(&c);
	sha256_update(&c, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
	sha256_final(&c, h);
	ok = ok && same(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
	report(s, ok, "SHA-256 (FIPS 180-2)");
}

static void t_hmac(struct st* s)
{
	uint8_t mac[32];
	hmac_sha256((const uint8_t*)"Jefe", 4, (const uint8_t*)"what do ya want for nothing?", 28, mac);
	report(s, same(mac, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
	       "HMAC-SHA-256, relay (RFC 4231)");
}

static void t_x25519(struct st* s)
{
	uint8_t k[32], u[32], out[32];
	unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k);
	unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u);
	crypto_x25519(out, k, u);
	report(s, same(out, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
	       "X25519, key exchange (RFC 7748)");
}

static void t_ed25519(struct st* s)
{
	uint8_t seed[32], sk[64], pk[32], sig[64];
	int ok;
	unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed);
	crypto_ed25519_key_pair(sk, pk, seed);
	ok = same(pk, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
	crypto_ed25519_sign(sig, sk, (const uint8_t*)"", 0);
	ok = ok && same(sig, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
	                     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
	ok = ok && crypto_ed25519_check(sig, pk, (const uint8_t*)"", 0) == 0;
	sig[10] ^= 1;
	ok = ok && crypto_ed25519_check(sig, pk, (const uint8_t*)"", 0) != 0;
	crypto_wipe(sk, sizeof(sk));
	report(s, ok, "Ed25519 host key and keys (RFC 8032)");
}

static void t_chacha_poly(struct st* s)
{
	static const char text[] = "Ladies and Gentlemen of the class of '99: If I could offer you "
	                           "only one tip for the future, sunscreen would be it.";
	uint8_t key[32], nonce[12], out[114], mac[16];
	int i, ok;
	for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
	memset(nonce, 0, sizeof(nonce));
	nonce[7] = 0x4a;
	crypto_chacha20_ietf(out, (const uint8_t*)text, 114, key, nonce, 1);
	ok = same(out, "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
	               "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8");
	ok = ok && same(out + 96, "5af90bbf74a35be6b40b8eedf2785e42874d");
	unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
	crypto_poly1305(mac, (const uint8_t*)"Cryptographic Forum Research Group", 34, key);
	ok = ok && same(mac, "a8061dc1305136c6c22b8baf0c0127a9");
	report(s, ok, "ChaCha20 and Poly1305 (RFC 8439)");
}

static void t_argon2(struct st* s, void* work)
{
	uint8_t pw[32], salt[16], key[8], ad[12], tag[32];
	crypto_argon2_config c;
	crypto_argon2_inputs in;
	crypto_argon2_extras ex;
	memset(pw, 1, sizeof(pw));
	memset(salt, 2, sizeof(salt));
	memset(key, 3, sizeof(key));
	memset(ad, 4, sizeof(ad));
	c.algorithm = CRYPTO_ARGON2_ID;
	c.nb_blocks = RFC9106_BLOCKS;
	c.nb_passes = 3;
	c.nb_lanes = 4;
	in.pass = pw; in.pass_size = sizeof(pw);
	in.salt = salt; in.salt_size = sizeof(salt);
	ex.key = key; ex.key_size = sizeof(key);
	ex.ad = ad; ex.ad_size = sizeof(ad);
	crypto_argon2(tag, sizeof(tag), work, c, in, ex);
	report(s, same(tag, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
	       "Argon2id (RFC 9106)");
}

static void t_pwhash(struct st* s, void* work)
{
	static const uint8_t salt[PWHASH_SALT] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	pwhash h;
	char line[PWHASH_LINE];
	int ok;
	pwhash_set(&h, "os9", salt, work, NULL);
	ok = same(h.hash, PWHASH_SELFTEST_HASH);
	pwhash_format(&h, line);
	ok = ok && pwhash_parse(line, &h) && pwhash_check(&h, "os9", work, NULL) && !pwhash_check(&h, "os8", work, NULL);
	report(s, ok, "password hash, settings line");
}

/* work: room for two texts and two settings (no static buffers: the
   program's data stays small) */
static void t_cfg(struct st* s, void* work)
{
	struct sshd_cfg* c = (struct sshd_cfg*)work;
	struct sshd_cfg* d = c + 1;
	char* a = (char*)(d + 1);
	char* b = a + CFG_TEXT_MAX;
	char* line;
	int ok = 1;
	cfg_defaults(c);
	c->port = 2022;
	strcpy(c->user, "classic");
	c->autostart = 1;
	c->nkeys = 1;
	memset(c->keys[0], 0xA5, 32);
	strcpy(c->key_comment[0], "me@host");
	c->relay_ip = 0xC0000201UL;
	c->relay_port = 2300;
	strcpy(c->relay_secret, "0123456789abcdef0123456789abcdef");
	c->relay_on = 1;
	if (cfg_format(c, a, CFG_TEXT_MAX) < 0) ok = 0;
	memcpy(b, a, CFG_TEXT_MAX);
	cfg_defaults(d);
	for (line = strtok(b, "\r"); line; line = strtok(NULL, "\r"))
		if (cfg_parse_line(d, line) == CFGL_BAD) ok = 0;
	ok = ok && cfg_format(d, b, CFG_TEXT_MAX) >= 0 && strcmp(a, b) == 0;
	ok = ok && d->port == 2022 && d->nkeys == 1 && d->keys[0][31] == 0xA5 && d->relay_ip == 0xC0000201UL;
	report(s, ok, "settings file round trip");
}

static void t_parsers(struct st* s)
{
	char name[64], ip[16];
	unsigned short port = 0;
	unsigned long v = 0;
	int ok;
	strcpy(name, ".Sony:x\001");
	np_hfs_name(name);
	ok = strcmp(name, "_Sony-x-") == 0;
	ok = ok && np_ftp_pasv("227 Entering Passive Mode (192,0,2,7,4,1)", ip, &port) && strcmp(ip, "192.0.2.7") == 0 && port == 1025;
	ok = ok && np_http_content_length("HTTP/1.0 200 OK\r\nContent-Length: 4096\r\n\r\n") == 4096;
	ok = ok && sp_glob_match("*.t?t", "Read Me.txt") && !sp_glob_match("*.t?t", "Read Me.text");
	ok = ok && sp_parse_size("64k", &v) == 0 && v == 65536UL && sp_parse_size("9999999999", &v) != 0;
	report(s, ok, "shell, wget and ftp parsers");
}

int selftest_run(selftest_line_fn line, void* ctx, void* work)
{
	struct st s;
	s.line = line;
	s.ctx = ctx;
	s.fails = 0;
	t_byte_order(&s);
	t_sha256(&s);
	t_hmac(&s);
	t_x25519(&s);
	t_ed25519(&s);
	t_chacha_poly(&s);
	if (work)
	{
		t_argon2(&s, work);
		t_pwhash(&s, work);
		t_cfg(&s, work);
	}
	else report(&s, 0, "no memory for the work area");
	t_parsers(&s);
	return s.fails;
}
