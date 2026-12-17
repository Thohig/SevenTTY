/*
 * net_parse - what wget and ftp read from servers and URLs: HTTP
 * status, headers and redirects, ftp URLs, user@host:/path specs, PASV
 * and reply lines, and the local file name of a download. No Toolbox
 * calls; host-tested and fuzzed in tools/test_net_parse.c.
 *
 * Everything here may come from a server we do not trust.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef NET_PARSE_H
#define NET_PARSE_H

#define NP_HFS_NAME 31   /* longest file name on HFS */

/* length of the header block at buf (with its blank line: CR LF CR LF,
   or LF LF from sloppy servers), -1 if it is not complete in len bytes */
int np_http_header_end(const char* buf, int len);

/* the status code of "HTTP/x.y NNN ...", -1 if there is none */
int np_http_status(const char* headers);

/* the value of header name (case-insensitive) in a header block, after
   spaces and tabs; it ends at CR or LF. NULL if it is not there. */
const char* np_http_header(const char* headers, const char* name);

/* Content-Length: -1 if it is missing or not a number below 2 GB */
long np_http_content_length(const char* headers);

/* The Location of a redirect, as an absolute http:// URL in out: from
   //host/path, /path, a path relative to path, or a full URL (https://
   is kept, for the caller to refuse). 0 = ok, -1 if it is empty or
   does not fit in max bytes (never cut: a cut URL names another file). */
int np_http_redirect(const char* location, const char* host, unsigned port,
                     const char* path, char* out, int max);

/* A safe HFS file name (out: NP_HFS_NAME + 1 bytes) for a download: the
   filename of Content-Disposition (headers may be NULL), else the last
   part of url_path, else "download". ':' (the path separator) and
   control characters become '-', a leading '.' (driver names) '_'. */
void np_download_name(const char* url_path, const char* headers, char* out);

/* the same for a name from anywhere, in place (name: NP_HFS_NAME + 1) */
void np_hfs_name(char* name);

/* "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)": ip_out (16 bytes)
   gets "h1.h2.h3.h4". 1 = ok, 0 = not a PASV reply, or port 0 */
int np_ftp_pasv(const char* resp, char* ip_out, unsigned short* port_out);

/* ftp://[user[:pass]@]host[:port][:]/path. user defaults to
   "anonymous", port to 21, path to "/". 1 = ok, 0 = not such a URL,
   or a part that does not fit */
int np_ftp_url(const char* url, char* user, int user_max, char* pass, int pass_max,
               char* host, int host_max, unsigned short* port, char* path, int path_max);

/* user@host[:port]:/path, or an ftp:// URL (its password is dropped);
   *port is set only when the spec has one. 1 = ok, 0 = not a spec */
int np_ftp_spec(const char* arg, char* user, int user_max, char* host, int host_max,
                unsigned short* port, char* path, int path_max);

/* One line of an ftp reply (len bytes, with or without CR LF). *first
   is -1 before the first line. Returns the reply code when the reply is
   complete, 0 when more lines follow, -1 if the first line has no code. */
int np_ftp_reply(const char* line, int len, int* first);

#endif
