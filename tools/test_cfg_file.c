/*
 * Host test for cfg_file.c (the sshd settings file).
 *
 *   cc -std=c99 -Wall -Wextra -Werror -o test_cfg_file tools/test_cfg_file.c \
 *       cfg_file.c sshd-core/pwhash.c sshd-core/monocypher.c && ./test_cfg_file
 */
#include <stdio.h>
#include <string.h>
#include "../cfg_file.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

/* a throwaway key made with ssh-keygen for this test */
#define KEY_B64 "AAAAC3NzaC1lZDI1NTE5AAAAIEVJt/TwoyuLkztmPRn9bsV4rj4CBX46oYIE2boUTxQ3"
static const uint8_t KEY_RAW[32] = {
	0x45,0x49,0xb7,0xf4,0xf0,0xa3,0x2b,0x8b,0x93,0x3b,0x66,0x3d,0x19,0xfd,0x6e,0xc5,
	0x78,0xae,0x3e,0x02,0x05,0x7e,0x3a,0xa1,0x82,0x04,0xd9,0xba,0x14,0x4f,0x14,0x37 };

/* parse a whole text the way load_config() does (CR or LF lines) */
static void parse_text(struct sshd_cfg* c, const char* text, int* bad, int* pw)
{
	char buf[CFG_TEXT_MAX], *line = buf;
	strncpy(buf, text, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = 0;
	*bad = *pw = 0;
	while (line && *line)
	{
		char* next = line;
		int r;
		while (*next && *next != '\r' && *next != '\n') next++;
		if (*next) *next++ = 0; else next = NULL;
		r = cfg_parse_line(c, line);
		if (r == CFGL_BAD) (*bad)++;
		if (r == CFGL_PASSWORD) { (*pw)++; if (pwhash_parse(line, &c->pw)) c->have_pw = 1; }
		line = next;
	}
}

static void test_ipv4(void)
{
	unsigned long ip = 99;
	CHECK(cfg_parse_ipv4("192.168.1.20", &ip) && ip == 0xC0A80114UL);
	CHECK(cfg_parse_ipv4("0.0.0.0", &ip) && ip == 0);
	CHECK(cfg_parse_ipv4("255.255.255.255", &ip) && ip == 0xFFFFFFFFUL);
	ip = 7;
	CHECK(!cfg_parse_ipv4("256.1.1.1", &ip) && ip == 7);
	CHECK(!cfg_parse_ipv4("1.2.3", &ip));
	CHECK(!cfg_parse_ipv4("1.2.3.4.5", &ip));
	CHECK(!cfg_parse_ipv4("1.2.3.4 ", &ip));
	CHECK(!cfg_parse_ipv4(" 1.2.3.4", &ip));
	CHECK(!cfg_parse_ipv4("-1.2.3.4", &ip));
	CHECK(!cfg_parse_ipv4("1..3.4", &ip));
	CHECK(!cfg_parse_ipv4("0001.2.3.4", &ip));
	CHECK(!cfg_parse_ipv4("mac.local", &ip));
	CHECK(!cfg_parse_ipv4("", &ip));
}

static void test_pubkey(void)
{
	uint8_t k[32];
	char comment[48];
	CHECK(cfg_parse_pubkey("ssh-ed25519 " KEY_B64 " test key", k, comment, sizeof(comment)));
	CHECK(memcmp(k, KEY_RAW, 32) == 0 && strcmp(comment, "test key") == 0);
	CHECK(cfg_parse_pubkey("ssh-ed25519 " KEY_B64, k, comment, sizeof(comment)) && comment[0] == 0);
	CHECK(cfg_parse_pubkey("ssh-ed25519 " KEY_B64 " x", k, NULL, 0));
	/* a long comment is cut */
	CHECK(cfg_parse_pubkey("ssh-ed25519 " KEY_B64 " 0123456789012345678901234567890123456789012345678901234567", k, comment, sizeof(comment)));
	CHECK(strlen(comment) == 47);
	CHECK(!cfg_parse_pubkey("ssh-rsa " KEY_B64, k, comment, sizeof(comment)));
	CHECK(!cfg_parse_pubkey("ssh-ed25519 " KEY_B64 "AAAA", k, comment, sizeof(comment)));
	CHECK(!cfg_parse_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEVJ", k, comment, sizeof(comment)));
	CHECK(!cfg_parse_pubkey("ssh-ed25519 AAAA*3NzaC1lZDI1NTE5AAAAIEVJt/TwoyuLkztmPRn9bsV4rj4CBX46oYIE2boUTxQ3", k, comment, sizeof(comment)));
	/* the blob says ssh-ed25519 with a wrong length field (byte 18) */
	CHECK(!cfg_parse_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUVJt/TwoyuLkztmPRn9bsV4rj4CBX46oYIE2boUTxQ3", k, comment, sizeof(comment)));
	/* a very long base64 run stays in bounds */
	{
		char line[600];
		strcpy(line, "ssh-ed25519 ");
		memset(line + 12, 'A', 500);
		line[512] = 0;
		CHECK(!cfg_parse_pubkey(line, k, comment, sizeof(comment)));
	}
}

static void test_user(void)
{
	CHECK(cfg_user_ok("mac"));
	CHECK(cfg_user_ok("a.b_c-9"));
	CHECK(cfg_user_ok("1234567890123456789012345678901"));
	CHECK(!cfg_user_ok("12345678901234567890123456789012"));
	CHECK(!cfg_user_ok(""));
	CHECK(!cfg_user_ok("a b"));
	CHECK(!cfg_user_ok("a@b"));
}

static void test_lines(void)
{
	struct sshd_cfg c;
	int bad, pw;

	cfg_defaults(&c);
	CHECK(c.port == 22 && strcmp(c.user, "mac") == 0 && c.log == 1 && !c.have_pw && !c.nkeys);

	parse_text(&c, "port 2222\rport x\rport 0\rport 65536\rport 22x\r", &bad, &pw);
	CHECK(c.port == 2222 && bad == 4);
	parse_text(&c, "port 65535\n", &bad, &pw);
	CHECK(c.port == 65535 && bad == 0);

	cfg_defaults(&c);
	parse_text(&c, "user \ruser odd name\r", &bad, &pw);
	CHECK(bad == 1 && strcmp(c.user, "odd name") == 0);
	parse_text(&c, "user 0123456789012345678901234567890123456789\r", &bad, &pw);
	CHECK(strlen(c.user) == 31);

	cfg_defaults(&c);
	parse_text(&c, "autostart 1\rhw 1\rlog 0\rseeded 1\rsetup abc123\r", &bad, &pw);
	CHECK(c.autostart == 1 && c.hw == 1 && c.log == 0 && c.seeded == 1 && strcmp(c.setupid, "abc123") == 0);
	parse_text(&c, "autostart 0\rhw 0\rlog 7\rseeded 0\r", &bad, &pw);
	CHECK(c.autostart == 0 && c.hw == 0 && c.log == 1 && c.seeded == 1);

	/* lines this version does not know, such as exec-headless, are ignored */
	cfg_defaults(&c);
	parse_text(&c, "exec-headless 1\rfuture thing\r\r", &bad, &pw);
	CHECK(bad == 0 && c.port == 22);

	/* relay */
	cfg_defaults(&c);
	parse_text(&c, "relay 10.0.0.5 8001 s3cret\r", &bad, &pw);
	CHECK(bad == 0 && c.relay_on && c.relay_ip == 0x0A000005UL && c.relay_port == 8001 && strcmp(c.relay_secret, "s3cret") == 0);
	parse_text(&c, "relay-off 10.0.0.6 8002 other\r", &bad, &pw);
	CHECK(!c.relay_on && c.relay_ip == 0x0A000006UL && c.relay_port == 8002 && strcmp(c.relay_secret, "other") == 0);
	parse_text(&c, "relay 10.0.0.300 8001 s\r", &bad, &pw);
	CHECK(bad == 1 && c.relay_ip == 0);
	parse_text(&c, "relay 10.0.0.5 0 s\rrelay 10.0.0.5 70000 s\rrelay 10.0.0.5 80\rrelay 0.0.0.0 80 s\r", &bad, &pw);
	CHECK(bad == 4 && c.relay_ip == 0);

	/* keys: at most CFG_MAX_KEYS, bad ones skipped */
	cfg_defaults(&c);
	parse_text(&c, "key ssh-ed25519 " KEY_B64 " one\rkey ssh-rsa xyz\rkey ssh-ed25519 " KEY_B64 " two\r", &bad, &pw);
	CHECK(c.nkeys == 2 && bad == 1 && strcmp(c.key_comment[1], "two") == 0 && memcmp(c.keys[0], KEY_RAW, 32) == 0);
	{
		int i;
		for (i = 0; i < 10; i++) parse_text(&c, "key ssh-ed25519 " KEY_B64 " more\r", &bad, &pw);
		CHECK(c.nkeys == CFG_MAX_KEYS);
	}

	/* password lines go to the caller */
	cfg_defaults(&c);
	CHECK(cfg_parse_line(&c, "password hunter2") == CFGL_PASSWORD);
	CHECK(cfg_parse_line(&c, "pwhash argon2id 256 1 00 00") == CFGL_PASSWORD);
	CHECK(!c.have_pw);
}

static void test_round_trip(void)
{
	struct sshd_cfg a, b;
	char text[CFG_TEXT_MAX];
	long n;
	int bad, pw, i;

	cfg_defaults(&a);
	a.port = 2022;
	strcpy(a.user, "admin");
	a.have_pw = 1;
	a.pw.blocks = 256; a.pw.passes = 1;
	for (i = 0; i < PWHASH_SALT; i++) a.pw.salt[i] = (uint8_t)i;
	for (i = 0; i < PWHASH_LEN; i++) a.pw.hash[i] = (uint8_t)(0xA0 + i);
	a.autostart = 1; a.hw = 0; a.log = 0; a.seeded = 1;
	strcpy(a.setupid, "id42");
	a.relay_ip = 0xC0A80001UL; a.relay_port = 8001; strcpy(a.relay_secret, "abc"); a.relay_on = 0;
	a.nkeys = 2;
	memcpy(a.keys[0], KEY_RAW, 32); strcpy(a.key_comment[0], "test key");
	for (i = 0; i < 32; i++) a.keys[1][i] = (uint8_t)(i * 7);
	strcpy(a.key_comment[1], "");

	n = cfg_format(&a, text, sizeof(text));
	CHECK(n > 0 && (size_t)n == strlen(text));
	CHECK(strstr(text, "key ssh-ed25519 " KEY_B64 " test key\r") != NULL);
	CHECK(strstr(text, "relay-off 192.168.0.1 8001 abc\r") != NULL);
	CHECK(strstr(text, "\n") == NULL);

	cfg_defaults(&b);
	parse_text(&b, text, &bad, &pw);
	CHECK(bad == 0 && pw == 1);
	CHECK(b.port == a.port && strcmp(b.user, a.user) == 0 && b.have_pw);
	CHECK(b.pw.blocks == a.pw.blocks && b.pw.passes == a.pw.passes);
	CHECK(memcmp(b.pw.salt, a.pw.salt, PWHASH_SALT) == 0 && memcmp(b.pw.hash, a.pw.hash, PWHASH_LEN) == 0);
	CHECK(b.autostart == 1 && b.hw == 0 && b.log == 0 && b.seeded == 1 && strcmp(b.setupid, "id42") == 0);
	CHECK(b.relay_ip == a.relay_ip && b.relay_port == 8001 && !b.relay_on && strcmp(b.relay_secret, "abc") == 0);
	CHECK(b.nkeys == 2 && memcmp(b.keys[0], a.keys[0], 32) == 0 && memcmp(b.keys[1], a.keys[1], 32) == 0);
	CHECK(strcmp(b.key_comment[0], "test key") == 0 && b.key_comment[1][0] == 0);

	/* too small a buffer: -1, never past its end */
	{
		char small[64];
		memset(small, 'Z', sizeof(small));
		CHECK(cfg_format(&a, small, 40) == -1);
		CHECK(small[40] == 'Z');
		CHECK(cfg_format(&a, small, 0) == -1);
	}

	/* the fullest file fits */
	for (i = 0; i < CFG_MAX_KEYS; i++) { memset(a.key_comment[i], 'c', 47); a.key_comment[i][47] = 0; }
	a.nkeys = CFG_MAX_KEYS;
	memset(a.user, 'u', 31); a.user[31] = 0;
	memset(a.setupid, 's', 23); a.setupid[23] = 0;
	memset(a.relay_secret, 'r', 71); a.relay_secret[71] = 0;
	a.relay_ip = 0xFFFFFFFFUL; a.relay_port = 65535;
	CHECK(cfg_format(&a, text, sizeof(text)) > 0);
}

int main(void)
{
	test_ipv4();
	test_pubkey();
	test_user();
	test_lines();
	test_round_trip();
	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("cfg_file: all tests passed\n");
	return 0;
}
