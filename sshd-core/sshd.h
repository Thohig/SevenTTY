/*
 * sshd core - a tiny, portable SSH-2 server protocol engine.
 *
 * Push-style and non-blocking: the platform feeds received TCP bytes into
 * sshd_feed(), and the engine emits bytes through cb->send().  No sockets,
 * threads or OS calls inside, so it runs on Linux for testing and on
 * classic Mac OS (Open Transport) unchanged.
 *
 * Algorithms (one of each, all accepted by modern OpenSSH):
 *   kex      curve25519-sha256 (+ kex-strict-s-v00@openssh.com)
 *   hostkey  ssh-ed25519
 *   cipher   chacha20-poly1305@openssh.com
 *   auth     password, publickey (ssh-ed25519)
 */
#ifndef SSHD_H
#define SSHD_H
#include <stdint.h>
#include <stddef.h>

typedef struct sshd_conn sshd_conn;

typedef struct {
	void *ctx;
	/* must accept all bytes (buffer internally if needed); 0 = ok, -1 = error */
	int  (*send)(void *ctx, const uint8_t *buf, size_t len);
	/* fill out with cryptographically random bytes */
	void (*random)(void *ctx, uint8_t *out, size_t len);
	/* authentication: return 1 to accept. Either may be NULL (= method disabled). */
	int  (*auth_password)(void *ctx, const char *user, const char *pass);
	int  (*auth_pubkey)(void *ctx, const char *user, const uint8_t ed25519_pk[32]);
	/* session: return 1 to accept a request */
	int  (*on_pty)(void *ctx, const char *term, uint32_t cols, uint32_t rows);
	int  (*on_shell)(void *ctx);
	int  (*on_exec)(void *ctx, const char *cmd);
	void (*on_resize)(void *ctx, uint32_t cols, uint32_t rows);
	void (*on_data)(void *ctx, const uint8_t *data, size_t len);
	void (*on_eof)(void *ctx);
	/* optional diagnostics */
	void (*log)(void *ctx, const char *msg);
} sshd_callbacks;

/* hostkey_seed: 32 random bytes, persisted by the platform (it IS the host key) */
sshd_conn *sshd_new(const sshd_callbacks *cb, const uint8_t hostkey_seed[32]);
void       sshd_free(sshd_conn *c);

int    sshd_start(sshd_conn *c);                          /* send banner + KEXINIT */
int    sshd_feed(sshd_conn *c, const uint8_t *data, size_t len); /* <0: drop connection */

/* channel output (stdout of the shell). Returns bytes accepted (may be < len
   when the outgoing buffer is full; retry after more input is fed). */
size_t sshd_write(sshd_conn *c, const uint8_t *data, size_t len);
size_t sshd_write_space(sshd_conn *c);
/* receive flow control: call right after sshd_new().  The client may then
   have at most `window` unconsumed bytes in flight; report each byte the
   shell has taken with sshd_consumed() (it sends WINDOW_ADJUST at half).
   Without this call the engine re-opens the window as soon as data arrives. */
void   sshd_set_receive_window(sshd_conn *c, uint32_t window);
int    sshd_consumed(sshd_conn *c, size_t n);

int    sshd_exit(sshd_conn *c, uint32_t status);          /* exit-status, EOF, CLOSE */
int    sshd_disconnect(sshd_conn *c, const char *reason);

/* ask the client for a reply ("keepalive@openssh.com", as OpenSSH's
   ClientAliveInterval does); any answer arrives as normal input, so the
   platform can tell a quiet user from a peer that is gone.  Only after
   authentication. */
int    sshd_keepalive(sshd_conn *c);

int    sshd_is_closed(const sshd_conn *c);
int    sshd_is_authenticated(const sshd_conn *c);
const char *sshd_username(const sshd_conn *c);

/* "SHA256:base64..." fingerprint of the host key, as ssh prints it */
void   sshd_fingerprint(const uint8_t hostkey_seed[32], char out[64]);
/* "ssh-ed25519 AAAA..." public key line (for known_hosts) */
void   sshd_public_key_line(const uint8_t hostkey_seed[32], char out[128]);

#endif
