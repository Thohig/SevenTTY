/*
 * Host test and fuzzer for net_parse.c (what wget and ftp read from
 * servers and URLs).
 *
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined \
 *       -o test_net_parse tools/test_net_parse.c net_parse.c
 *   ./test_net_parse            the tests and 20000 random inputs
 *   ./test_net_parse N [seed]   the tests and N random inputs
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net_parse.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static void test_http(void)
{
	const char* h = "HTTP/1.1 302 Found\r\nLocation: /next\r\ncontent-length:  1234 \r\nX: y\r\n\r\nbody";
	char out[128];

	CHECK(np_http_header_end(h, (int)strlen(h)) == (int)(strstr(h, "body") - h));
	CHECK(np_http_header_end("HTTP/1.0 200 OK\n\nx", 18) == 17);
	CHECK(np_http_header_end("HTTP/1.0 200 OK\r\nA: b\r\n", 24) == -1);
	CHECK(np_http_header_end("\r\n\r", 3) == -1);
	CHECK(np_http_header_end("", 0) == -1);

	CHECK(np_http_status(h) == 302);
	CHECK(np_http_status("HTTP/1.0 200 OK") == 200);
	CHECK(np_http_status("HTTP/1.1 404") == 404);
	CHECK(np_http_status("HTTP/1.1 2000 x") == -1);
	CHECK(np_http_status("HTTP/1.1 20 x") == -1);
	CHECK(np_http_status("ICY 200 OK") == -1);
	CHECK(np_http_status("HTTP/1.1") == -1);
	CHECK(np_http_status("") == -1);

	CHECK(np_http_header(h, "location") != NULL && strncmp(np_http_header(h, "location"), "/next\r", 6) == 0);
	CHECK(np_http_header(h, "LOCATION") != NULL);
	CHECK(np_http_header(h, "x") != NULL && np_http_header(h, "x")[0] == 'y');
	CHECK(np_http_header(h, "loc") == NULL);
	CHECK(np_http_header(h, "missing") == NULL);
	CHECK(np_http_header("", "x") == NULL);
	/* a name inside another header's value is not a header */
	CHECK(np_http_header("HTTP/1.1 200\r\nA: location: no\r\n\r\n", "location") == NULL);

	CHECK(np_http_content_length(h) == 1234);
	CHECK(np_http_content_length("HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n") == 0);
	CHECK(np_http_content_length("HTTP/1.1 200\r\nContent-Length: -5\r\n\r\n") == -1);
	CHECK(np_http_content_length("HTTP/1.1 200\r\nContent-Length: 12abc\r\n\r\n") == -1);
	CHECK(np_http_content_length("HTTP/1.1 200\r\nContent-Length: 2147483647\r\n\r\n") == 2147483647L);
	CHECK(np_http_content_length("HTTP/1.1 200\r\nContent-Length: 2147483648\r\n\r\n") == -1);
	CHECK(np_http_content_length("HTTP/1.1 200\r\nContent-Length: 99999999999999999999\r\n\r\n") == -1);
	CHECK(np_http_content_length("HTTP/1.1 200\r\n\r\n") == -1);

	CHECK(np_http_redirect("/next\r\nX", "example.org", 80, "/a/b.html", out, sizeof(out)) == 0 && strcmp(out, "http://example.org:80/next") == 0);
	CHECK(np_http_redirect("c.html", "h", 8080, "/a/b.html", out, sizeof(out)) == 0 && strcmp(out, "http://h:8080/a/c.html") == 0);
	CHECK(np_http_redirect("c.html", "h", 80, "", out, sizeof(out)) == 0 && strcmp(out, "http://h:80/c.html") == 0);
	/* the query of the current path is no folder */
	CHECK(np_http_redirect("other.bin", "h", 80, "/dir/get?file=a/b", out, sizeof(out)) == 0 && strcmp(out, "http://h:80/dir/other.bin") == 0);
	/* another scheme is refused, not taken as a relative path */
	CHECK(np_http_redirect("ftp://x/y", "h", 80, "/dir/a", out, sizeof(out)) == -1);
	CHECK(np_http_redirect("mailto:a@b", "h", 80, "/dir/a", out, sizeof(out)) == -1);
	CHECK(np_http_redirect("a/b:c", "h", 80, "/dir/a", out, sizeof(out)) == 0 && strcmp(out, "http://h:80/dir/a/b:c") == 0);
	CHECK(np_http_redirect("//other/x ", "h", 80, "/", out, sizeof(out)) == 0 && strcmp(out, "http://other/x") == 0);
	CHECK(np_http_redirect("http://z/y", "h", 80, "/", out, sizeof(out)) == 0 && strcmp(out, "http://z/y") == 0);
	CHECK(np_http_redirect("https://z/y", "h", 80, "/", out, sizeof(out)) == 0 && strcmp(out, "https://z/y") == 0);
	CHECK(np_http_redirect("\r\n", "h", 80, "/", out, sizeof(out)) == -1);
	CHECK(np_http_redirect("   ", "h", 80, "/", out, sizeof(out)) == -1);
	/* too long: refused, never cut */
	{
		char loc[600];
		memset(loc, 'a', sizeof(loc) - 1);
		loc[0] = '/';
		loc[sizeof(loc) - 1] = 0;
		CHECK(np_http_redirect(loc, "h", 80, "/", out, sizeof(out)) == -1);
		CHECK(np_http_redirect("http://exactly", "h", 80, "/", out, 15) == 0);
		CHECK(np_http_redirect("http://exactly", "h", 80, "/", out, 14) == -1);
	}
}

static void test_names(void)
{
	char n[NP_HFS_NAME + 1];
	np_download_name("/files/report.pdf", NULL, n);
	CHECK(strcmp(n, "report.pdf") == 0);
	np_download_name("/files/report.pdf?x=1#top", "HTTP/1.1 200\r\n\r\n", n);
	CHECK(strcmp(n, "report.pdf") == 0);
	np_download_name("/", NULL, n);
	CHECK(strcmp(n, "download") == 0);
	np_download_name("", NULL, n);
	CHECK(strcmp(n, "download") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=\"Read Me.txt\"\r\n\r\n", n);
	CHECK(strcmp(n, "Read Me.txt") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=a.sit; size=3\r\n\r\n", n);
	CHECK(strcmp(n, "a.sit") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename*=UTF-8''b.hqx\r\n\r\n", n);
	CHECK(strcmp(n, "b.hqx") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=\"a\"; filename*=UTF-8''b\r\n\r\n", n);
	CHECK(strcmp(n, "b") == 0);
	np_download_name("/x.bin", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=\"\"\r\n\r\n", n);
	CHECK(strcmp(n, "x.bin") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; myfilename=\"no\"\r\n\r\n", n);
	CHECK(strcmp(n, "x") == 0);

	/* names from the server must not reach another folder */
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=\"::System Folder:Finder\"\r\n\r\n", n);
	CHECK(strchr(n, ':') == NULL);
	CHECK(strcmp(n, "--System Folder-Finder") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=\"../../etc/x\"\r\n\r\n", n);
	CHECK(strcmp(n, "x") == 0);
	np_download_name("/x", "HTTP/1.1 200\r\nContent-Disposition: attachment; filename=\"a\\\\b\"\r\n\r\n", n);
	CHECK(strcmp(n, "b") == 0);
	np_download_name("/dir/evil:name", NULL, n);
	CHECK(strcmp(n, "evil-name") == 0);
	np_download_name("/.Sony", NULL, n);
	CHECK(strcmp(n, "_Sony") == 0);
	np_download_name("/a\x01" "b\x7f", NULL, n);
	CHECK(strcmp(n, "a-b-") == 0);
	np_download_name("/0123456789012345678901234567890123456789", NULL, n);
	CHECK(strlen(n) == NP_HFS_NAME);

	strcpy(n, ":");
	np_hfs_name(n);
	CHECK(strcmp(n, "-") == 0);
	strcpy(n, "");
	np_hfs_name(n);
	CHECK(strcmp(n, "download") == 0);
	strcpy(n, "..");
	np_hfs_name(n);
	CHECK(strcmp(n, "_.") == 0);
}

static void test_ftp(void)
{
	char ip[16], user[32], pass[32], host[64], path[64];
	unsigned short port = 0;

	CHECK(np_ftp_pasv("227 Entering Passive Mode (192,168,1,2,19,137).", ip, &port) && strcmp(ip, "192.168.1.2") == 0 && port == 19 * 256 + 137);
	CHECK(np_ftp_pasv("227 Entering Passive Mode ( 10, 0, 0, 1, 0, 21 )", ip, &port) && port == 21);
	CHECK(!np_ftp_pasv("227 Entering Passive Mode (256,0,0,1,0,21)", ip, &port));
	CHECK(!np_ftp_pasv("227 Entering Passive Mode (1,0,0,1,0,0)", ip, &port));
	CHECK(!np_ftp_pasv("227 Entering Passive Mode (1,0,0,1,0)", ip, &port));
	CHECK(!np_ftp_pasv("227 Entering Passive Mode (1,0,0,1,0,21", ip, &port));
	CHECK(!np_ftp_pasv("227 Entering Passive Mode (1,0,0,1,-1,21)", ip, &port));
	CHECK(!np_ftp_pasv("227 Entering Passive Mode (0001,0,0,1,0,21)", ip, &port));
	CHECK(!np_ftp_pasv("227 Entering Passive Mode", ip, &port));

	CHECK(np_ftp_url("ftp://host/pub/a.txt", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(strcmp(user, "anonymous") == 0 && pass[0] == 0 && strcmp(host, "host") == 0 && port == 21 && strcmp(path, "/pub/a.txt") == 0);
	CHECK(np_ftp_url("ftp://u:p@h:2121/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(strcmp(user, "u") == 0 && strcmp(pass, "p") == 0 && strcmp(host, "h") == 0 && port == 2121 && strcmp(path, "/x") == 0);
	CHECK(np_ftp_url("ftp://anonymous:me@example.org@h/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(strcmp(pass, "me@example.org") == 0 && strcmp(host, "h") == 0);
	CHECK(np_ftp_url("ftp://h", user, 32, pass, 32, host, 64, &port, path, 64) && strcmp(path, "/") == 0);
	CHECK(np_ftp_url("ftp://h:21:/x", user, 32, pass, 32, host, 64, &port, path, 64) && port == 21 && strcmp(path, "/x") == 0);
	CHECK(np_ftp_url("ftp://h:/x", user, 32, pass, 32, host, 64, &port, path, 64) && strcmp(path, "/x") == 0);
	CHECK(!np_ftp_url("ftp://h:0/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_url("ftp://h:65536/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_url("ftp://h:4294967317/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_url("ftp:///x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_url("ftp://@h/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_url("ftp://:p@h/x", user, 32, pass, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_url("http://h/x", user, 32, pass, 32, host, 64, &port, path, 64));
	/* parts that do not fit are refused, never cut (a cut host is another host) */
	CHECK(!np_ftp_url("ftp://averyveryverylonghostname.example.org/x", user, 32, pass, 32, host, 16, &port, path, 64));
	CHECK(!np_ftp_url("ftp://h/0123456789", user, 32, pass, 32, host, 64, &port, path, 8));
	CHECK(!np_ftp_url("ftp://0123456789012345678901234567890123456789@h/x", user, 32, pass, 32, host, 64, &port, path, 64));

	port = 99;
	CHECK(np_ftp_spec("bob@host:/pub/x", user, 32, host, 64, &port, path, 64));
	CHECK(strcmp(user, "bob") == 0 && strcmp(host, "host") == 0 && port == 99 && strcmp(path, "/pub/x") == 0);
	CHECK(np_ftp_spec("bob@host:2121:/x", user, 32, host, 64, &port, path, 64) && port == 2121 && strcmp(path, "/x") == 0);
	CHECK(np_ftp_spec("bob@host:file", user, 32, host, 64, &port, path, 64) && strcmp(path, "file") == 0);
	CHECK(np_ftp_spec("bob@host:", user, 32, host, 64, &port, path, 64) && path[0] == 0);
	CHECK(np_ftp_spec("bob@host:12", user, 32, host, 64, &port, path, 64) && strcmp(path, "12") == 0);
	CHECK(!np_ftp_spec("bob@host:70000:/x", user, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_spec("bob@host:0:/x", user, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_spec("host:/x", user, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_spec("@host:/x", user, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_spec("bob@:/x", user, 32, host, 64, &port, path, 64));
	CHECK(!np_ftp_spec("bob@host", user, 32, host, 64, &port, path, 64));
	CHECK(np_ftp_spec("ftp://u:p@h:21/x", user, 32, host, 64, &port, path, 64) && strcmp(user, "u") == 0 && port == 21);

	{
		int first = -1;
		CHECK(np_ftp_reply("220 ready\r\n", 11, &first) == 220);
		first = -1;
		CHECK(np_ftp_reply("230-Welcome\r\n", 13, &first) == 0);
		CHECK(np_ftp_reply(" text\r\n", 7, &first) == 0);
		CHECK(np_ftp_reply("230-more\r\n", 10, &first) == 0);
		CHECK(np_ftp_reply("231 other code\r\n", 16, &first) == 0);
		CHECK(np_ftp_reply("230 done\r\n", 10, &first) == 230);
		first = -1;
		CHECK(np_ftp_reply("hello\r\n", 7, &first) == -1);
		first = -1;
		CHECK(np_ftp_reply("600 x\r\n", 7, &first) == -1);
		first = -1;
		CHECK(np_ftp_reply("200", 3, &first) == -1);
	}
}

/* random and mutated input against every function (run under
   sanitizers): nothing may read or write out of bounds */
static const char* seeds[] = {
	"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 12\r\n\r\n",
	"HTTP/1.0 200 OK\r\nContent-Disposition: attachment; filename*=UTF-8''a; filename=\"b\"\r\n\r\n",
	"227 Entering Passive Mode (192,168,1,2,19,137)",
	"ftp://u:p@h:2121:/x",
	"bob@host:2121:/x",
	"230-a\r\n230 b\r\n",
	"//h/x",
};

/* 64-bit state: unsigned long is 32 bits on PowerPC */
static unsigned long long rnd_state = 1;
static unsigned long rnd(void)
{
	rnd_state = rnd_state * 6364136223846793005ULL + 1442695040888963407ULL;
	return (unsigned long)(rnd_state >> 33);
}

static void fuzz_one(const char* in, int len)
{
	char* buf = malloc((size_t)len + 1);
	char out[64], a[NP_HFS_NAME + 1], b[16], c[24], d[24];
	unsigned short port;
	int first = -1;
	memcpy(buf, in, (size_t)len);
	buf[len] = 0;
	np_http_header_end(buf, len);
	np_http_status(buf);
	np_http_header(buf, "location");
	np_http_content_length(buf);
	np_http_redirect(buf, "host", 80, buf, out, (int)sizeof(out));
	np_http_redirect(buf, "host", 80, "/a/b", out, 1 + (int)(rnd() % sizeof(out)));
	np_download_name(buf, buf, a);
	np_ftp_pasv(buf, a, &port);
	np_ftp_url(buf, a, sizeof(a), b, sizeof(b), c, sizeof(c), &port, d, sizeof(d));
	np_ftp_spec(buf, a, sizeof(a), c, sizeof(c), &port, d, sizeof(d));
	np_ftp_reply(buf, len, &first);
	{
		char name[NP_HFS_NAME + 1];
		strncpy(name, buf, NP_HFS_NAME);
		name[NP_HFS_NAME] = 0;
		np_hfs_name(name);
		if (strchr(name, ':') || name[0] == '.' || !name[0]) { printf("FAIL unsafe name\n"); failures++; }
	}
	free(buf);
}

static void fuzz(long n)
{
	static const char alphabet[] = "HTTP/1.0 2:\r\n()@,;\"'*=f/l.ename0123456789";
	long i;
	for (i = 0; i < n; i++)
	{
		char in[256];
		int len, k;
		if (rnd() % 2)
		{
			/* a seed with a few bytes changed, cut or doubled */
			const char* s = seeds[rnd() % (sizeof(seeds) / sizeof(seeds[0]))];
			len = (int)strlen(s);
			memcpy(in, s, (size_t)len);
			for (k = (int)(rnd() % 4); k >= 0; k--)
			{
				int at = len ? (int)(rnd() % (unsigned long)len) : 0;
				switch (rnd() % 3)
				{
				case 0: if (len) in[at] = (char)(rnd() & 0xFF); break;
				case 1: len = at; break;
				case 2: if (len < 200) { memmove(in + at + 1, in + at, (size_t)(len - at)); in[at] = alphabet[rnd() % (sizeof(alphabet) - 1)]; len++; } break;
				}
			}
		}
		else
		{
			len = (int)(rnd() % 200);
			for (k = 0; k < len; k++)
				in[k] = (char)(rnd() % 8 ? alphabet[rnd() % (sizeof(alphabet) - 1)] : (char)(rnd() & 0xFF));
		}
		/* the parsers work on C strings: cut at the first NUL */
		for (k = 0; k < len; k++) if (!in[k]) { len = k; break; }
		fuzz_one(in, len);
	}
}

int main(int argc, char** argv)
{
	long n = argc > 1 ? atol(argv[1]) : 20000;
	if (argc > 2) rnd_state = strtoull(argv[2], NULL, 10);
	test_http();
	test_names();
	test_ftp();
	fuzz(n);
	if (failures) { printf("%d failure(s)\n", failures); return 1; }
	printf("net_parse: all tests passed (%ld random inputs)\n", n);
	return 0;
}
