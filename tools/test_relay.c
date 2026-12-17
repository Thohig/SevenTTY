/*
 * Test of relay_proto.c: unit tests, and an agent (the Mac's side) for
 * a real tools/relay.py, which tools/test_relay.sh runs.
 *
 *   cc -std=c99 -o test_relay tools/test_relay.c relay_proto.c sshd-core/sha256.c
 *   ./test_relay unit
 *   ./test_relay agent <port> <secret file> ok|bad
 *       ok:  handshake, then on "G" answer "g", read "hello\n", write
 *            "world\n"; prints "UP" once the relay took the secret
 *       bad: the relay must close the link instead of saying OK
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../relay_proto.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static void hex(const uint8_t* b, int n, char* out)
{
	int i;
	for (i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

/* feed a string; returns the last event */
static int feed(struct relay_proto* rp, const char* s, const char* secret, char* reply, int* rl)
{
	int ev = RP_NONE;
	while (*s) ev = rp_byte(rp, (unsigned char)*s++, secret, reply, rl);
	return ev;
}

static int unit(void)
{
	uint8_t mac[32];
	char h[65], reply[RP_REPLY_MAX];
	int rl;
	struct relay_proto rp;

	/* RFC 4231, test cases 2 and 6 (a key longer than a block) */
	hmac_sha256((const uint8_t*)"Jefe", 4, (const uint8_t*)"what do ya want for nothing?", 28, mac);
	hex(mac, 32, h);
	CHECK(strcmp(h, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);
	{
		uint8_t key[131];
		const char* msg = "Test Using Larger Than Block-Size Key - Hash Key First";
		memset(key, 0xaa, sizeof(key));
		hmac_sha256(key, sizeof(key), (const uint8_t*)msg, strlen(msg), mac);
		hex(mac, 32, h);
		CHECK(strcmp(h, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54") == 0);
	}

	/* the whole handshake */
	rp_start(&rp);
	CHECK(feed(&rp, "SEVENTTY-RELAY1 0123456789abcdef0123456789abcdef", "s", reply, &rl) == RP_NONE);
	CHECK(rp_byte(&rp, '\n', "s", reply, &rl) == RP_SEND && rl == 65 && reply[64] == '\n');
	hmac_sha256((const uint8_t*)"s", 1, (const uint8_t*)"SEVENTTY-RELAY1 0123456789abcdef0123456789abcdef", 48, mac);
	hex(mac, 32, h);
	CHECK(memcmp(reply, h, 64) == 0);
	CHECK(rp.state == RP_WAIT_OK);
	CHECK(feed(&rp, "OK\r\n", "s", reply, &rl) == RP_UP && rp.state == RP_WAITING);
	CHECK(rp_byte(&rp, '.', "s", reply, &rl) == RP_SEND && rl == 1 && reply[0] == '.');
	CHECK(rp_byte(&rp, 'G', "s", reply, &rl) == RP_GOT_GO && rp.state == RP_GO);
	CHECK(rp_byte(&rp, '.', "s", reply, &rl) == RP_ERR_PROTO);

	/* errors */
	rp_start(&rp);
	CHECK(feed(&rp, "SSH-2.0-OpenSSH\n", "s", reply, &rl) == RP_ERR_NOT_RELAY);
	rp_start(&rp);
	CHECK(feed(&rp, "SEVENTTY-RELAY1 \n", "s", reply, &rl) == RP_ERR_NOT_RELAY);
	rp_start(&rp);
	feed(&rp, "SEVENTTY-RELAY1 abcd\n", "s", reply, &rl);
	CHECK(feed(&rp, "NO\n", "s", reply, &rl) == RP_ERR_REFUSED);
	rp_start(&rp);
	feed(&rp, "SEVENTTY-RELAY1 abcd\nOK\n", "s", reply, &rl);
	CHECK(rp_byte(&rp, 'x', "s", reply, &rl) == RP_ERR_PROTO);
	/* an endless line is refused, not overflowed */
	{
		int i, ev = RP_NONE;
		rp_start(&rp);
		for (i = 0; i < 1000 && ev == RP_NONE; i++) ev = rp_byte(&rp, 'a', "s", reply, &rl);
		CHECK(ev == RP_ERR_PROTO && i == RP_LINE_MAX);
	}
	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("relay_proto: all tests passed\n");
	return 0;
}

static int agent(int port, const char* secret_file, int expect_ok)
{
	char secret[128], reply[RP_REPLY_MAX];
	struct relay_proto rp;
	struct sockaddr_in a;
	FILE* f = fopen(secret_file, "r");
	int fd, rl, up = 0;
	unsigned char c;

	if (!f || !fgets(secret, sizeof(secret), f)) { perror(secret_file); return 2; }
	fclose(f);
	secret[strcspn(secret, "\r\n")] = 0;
	alarm(60);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons((unsigned short)port);
	a.sin_addr.s_addr = inet_addr("127.0.0.1");
	if (connect(fd, (struct sockaddr*)&a, sizeof(a)) != 0) { perror("connect"); return 2; }

	rp_start(&rp);
	for (;;)
	{
		ssize_t n = read(fd, &c, 1);
		int ev;
		if (n <= 0)
		{
			if (!expect_ok && !up) { printf("refused\n"); return 0; }
			printf("relay closed the link\n");
			return 1;
		}
		ev = rp_byte(&rp, c, secret, reply, &rl);
		switch (ev)
		{
		case RP_NONE: break;
		case RP_SEND:
			if (write(fd, reply, (size_t)rl) != rl) { perror("write"); return 1; }
			break;
		case RP_UP:
			up = 1;
			printf("UP\n");
			fflush(stdout);
			if (!expect_ok) return 1;
			break;
		case RP_GOT_GO:
		{
			char got[16];
			size_t k = 0;
			if (write(fd, "g", 1) != 1) return 1;
			while (k < 6 && read(fd, got + k, 1) == 1) k++;
			if (k != 6 || memcmp(got, "hello\n", 6) != 0) { printf("no hello from the client\n"); return 1; }
			if (write(fd, "world\n", 6) != 6) return 1;
			close(fd);
			printf("served\n");
			return 0;
		}
		default:
			printf("protocol event %d\n", ev);
			return 1;
		}
	}
}

int main(int argc, char** argv)
{
	if (argc == 2 && strcmp(argv[1], "unit") == 0) return unit();
	if (argc == 5 && strcmp(argv[1], "agent") == 0)
		return agent(atoi(argv[2]), argv[3], strcmp(argv[4], "ok") == 0);
	fprintf(stderr, "usage: %s unit | agent <port> <secret file> ok|bad\n", argv[0]);
	return 2;
}
