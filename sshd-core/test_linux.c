/* Linux test harness for the sshd core: listens on 127.0.0.1:2222
   ($SSHD_TEST_PORT).
   Mock shell: echoes lines, "exec" prints the command back.            */
#include "sshd.h"
#include "sha256.h"
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int fd = -1;
static sshd_conn *conn;
static char line[256]; static int line_len;
static size_t big_left, big_pos; static uint8_t trusted_pk[32]; static int have_trusted;

/* receive ring like sshd_mac.c: the engine must never overflow it */
#define RING 32768
static uint8_t ring[RING]; static size_t ring_head, ring_len;
static int sink_mode, got_eof; static size_t sink_count; static sha256_ctx sink_h;
static void shell_bytes(const uint8_t *d, size_t n);

static int io_send(void *ctx, const uint8_t *b, size_t n)
{
	(void)ctx;
	while (n) { ssize_t w = write(fd, b, n); if (w <= 0) return -1; b += w; n -= w; }
	return 0;
}
static void io_random(void *ctx, uint8_t *o, size_t n)
{
	FILE *f = fopen("/dev/urandom", "rb");
	(void)ctx;
	/* no randomness: stop rather than make keys from zeros */
	if (!f || fread(o, 1, n, f) != n) { perror("/dev/urandom"); abort(); }
	fclose(f);
}
static int auth_pw(void *ctx, const char *u, const char *p)
{ (void)ctx; return strcmp(u, "mac") == 0 && strcmp(p, "os9") == 0; }
static int auth_pk(void *ctx, const char *u, const uint8_t pk[32])
{ (void)ctx; (void)u; return have_trusted && memcmp(pk, trusted_pk, 32) == 0; }
static void out(const char *s) { sshd_write(conn, (const uint8_t *)s, strlen(s)); }
static int on_pty(void *ctx, const char *t, uint32_t c, uint32_t r)
{ (void)ctx; fprintf(stderr, "[pty %s %ux%u]\n", t, c, r); return 1; }
static int on_shell(void *ctx)
{ (void)ctx; out("Welcome to the test shell\r\nG4$ "); return 1; }
static int on_exec(void *ctx, const char *cmd)
{
	char b[600]; (void)ctx;
	if (!strncmp(cmd, "big", 3)) { big_left = 300000; big_pos = 0; return 1; }
	if (!strcmp(cmd, "sink")) { sink_mode = 1; sink_count = 0; sha256_init(&sink_h); return 1; }
	snprintf(b, sizeof b, "you ran: %s\n", cmd); out(b);
	sshd_exit(conn, 0); return 1;
}
static void on_data(void *ctx, const uint8_t *d, size_t n)
{
	(void)ctx;
	if (ring_len + n > RING) { fprintf(stderr, "RING OVERFLOW (%zu + %zu)\n", ring_len, n); abort(); }
	for (size_t i = 0; i < n; i++) ring[(ring_head + ring_len + i) % RING] = d[i];
	ring_len += n;
}
/* the "shell" takes at most 700 bytes per loop turn, like a slow Mac */
static void consume(void)
{
	uint8_t b[700]; size_t n = ring_len < sizeof b ? ring_len : sizeof b;
	for (size_t i = 0; i < n; i++) b[i] = ring[(ring_head + i) % RING];
	ring_head = (ring_head + n) % RING; ring_len -= n;
	if (n) { shell_bytes(b, n); sshd_consumed(conn, n); }
	if (sink_mode && got_eof && ring_len == 0) {
		uint8_t h[32]; char o[120]; int k = 0;
		sha256_final(&sink_h, h);
		k = snprintf(o, sizeof o, "sink %zu ", sink_count);
		for (int i = 0; i < 32; i++) k += snprintf(o + k, sizeof o - k, "%02x", h[i]);
		snprintf(o + k, sizeof o - k, "\n"); out(o);
		sink_mode = 0; sshd_exit(conn, 0);
	}
}
static void shell_bytes(const uint8_t *d, size_t n)
{
	if (sink_mode) { sha256_update(&sink_h, d, n); sink_count += n; return; }
	for (size_t i = 0; i < n; i++) {
		char ch = d[i];
		if (ch == '\r') {
			line[line_len] = 0; out("\r\n");
			if (!strcmp(line, "exit")) { out("bye\r\n"); sshd_exit(conn, 0); return; }
			if (line_len) { out("echo: "); out(line); out("\r\n"); }
			line_len = 0; out("G4$ ");
		} else if (ch == 127 || ch == 8) {
			if (line_len) { line_len--; out("\b \b"); }
		} else if (line_len < 255 && ch >= 32) {
			line[line_len++] = ch; char e[2] = {ch, 0}; out(e);
		}
	}
}
static void on_eof(void *ctx) { (void)ctx; got_eof = 1; }
static void lg(void *ctx, const char *m) { (void)ctx; fprintf(stderr, "[sshd] %s\n", m); }

int main(int argc, char **argv)
{
	uint8_t seed[32]; char fp[64], line_pk[128];
	FILE *f;
	signal(SIGPIPE, SIG_IGN);   /* a client that hangs up must not end the server */
	f = fopen("hostkey.seed", "rb");
	if (!f || fread(seed, 1, 32, f) != 32) {
		if (f) fclose(f);
		io_random(0, seed, 32);
		f = fopen("hostkey.seed", "wb");
		if (!f || fwrite(seed, 1, 32, f) != 32) { perror("hostkey.seed"); return 1; }
	}
	fclose(f);
	if (argc > 1) { /* hex of trusted ed25519 public key */
		for (int i = 0; i < 32; i++) sscanf(argv[1] + 2*i, "%2hhx", &trusted_pk[i]);
		have_trusted = 1;
	}
	sshd_fingerprint(seed, fp); sshd_public_key_line(seed, line_pk);
	fprintf(stderr, "host key %s\n%s\n", fp, line_pk);

	int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	/* SSHD_TEST_PORT: another port (tools/test_openssh.sh picks a free one) */
	const char *port_env = getenv("SSHD_TEST_PORT");
	struct sockaddr_in a = {0}; a.sin_family = AF_INET;
	a.sin_port = htons(port_env ? (unsigned short)atoi(port_env) : 2222);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(ls, (void *)&a, sizeof a) || listen(ls, 1)) { perror("bind"); return 1; }
	for (;;) {
		fd = accept(ls, 0, 0);
		sshd_callbacks cb = { 0, io_send, io_random, auth_pw, auth_pk, on_pty, on_shell,
		                      on_exec, 0, on_data, on_eof, lg };
		conn = sshd_new(&cb, seed); line_len = 0;
		ring_head = ring_len = 0; sink_mode = got_eof = 0;
		if (!getenv("SSHD_AUTO_WINDOW")) sshd_set_receive_window(conn, RING);  /* env: old behaviour, to prove the test catches overflow */
		sshd_start(conn);
		uint8_t buf[4096]; ssize_t n;
		for (;;)
		{
			struct pollfd pf = { fd, POLLIN, 0 };
			consume();
			if (sshd_is_closed(conn)) break;
			if (poll(&pf, 1, ring_len ? 0 : 50) <= 0) continue;
			if ((n = read(fd, buf, sizeof buf)) <= 0) break;
			if (sshd_feed(conn, buf, n) < 0) break;
			while (big_left) {
				char chunk[1024]; size_t k = big_left < sizeof chunk ? big_left : sizeof chunk, w;
				for (size_t i = 0; i < k; i++) chunk[i] = 'a' + (big_pos + i) % 26;
				w = sshd_write(conn, (uint8_t *)chunk, k);
				big_pos += w; big_left -= w;
				if (!big_left) sshd_exit(conn, 7);
				if (w < k) break;
			}
		}
		fprintf(stderr, "[connection closed]\n");
		sshd_free(conn); close(fd);
	}
}
