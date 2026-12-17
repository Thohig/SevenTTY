/*
 * SevenTTY sshd - SSH server for classic Mac OS 7.6.1 - 9.2.2
 *
 * Runs the portable sshd core (sshd-core/) on top of Open Transport, in a
 * cooperative Thread Manager thread.  An accepted login opens a new local
 * shell tab in SevenTTY; everything written to that tab is mirrored to the
 * SSH client and the client's keystrokes are fed into the shell.
 *
 * Threading rule: sshd_* engine calls never yield, so the main thread and
 * the server thread can't interleave inside the engine.  The server thread
 * only moves bytes (OT <-> engine) and queues requests; all shell work
 * happens on the main thread in sshd_mac_idle().
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#include <OpenTransport.h>
#include <OpenTptInternet.h>
#include <Threads.h>
#include <Timer.h>
#include <Folders.h>
#include <Files.h>
#include <Events.h>
#include <Memory.h>
#include <Processes.h>
#include <AppleEvents.h>
#include <Notification.h>
#include <DateTimeUtils.h>
#include <Aliases.h>
#include <Resources.h>
#include <Script.h>
#include <LowMem.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

#include "app.h"
#include "shell.h"
#include "sshd_mac.h"
#include "console.h"
#include "runlog.h"
#include "sshd-core/sshd.h"
#include "sshd-core/sha256.h"
#include "sshd-core/pwhash.h"
#include "act_file.h"
#ifdef SSHD_DAEMON
#include "daemon.h"
#endif

#define TX_SIZE      65536u   /* encrypted bytes waiting for OTSnd */
#define TX_RESERVE   24576u   /* free tx space required before sshd_write */
#define RX_SIZE      32768u   /* client keystrokes or stdin waiting for the shell */
#define TOUT_SIZE    8192u    /* shell output waiting for the channel */
#define THREAD_STACK (96 * 1024)

/* ------------------------------------------------------------------ */
/* entropy pool                                                        */
/* ------------------------------------------------------------------ */

/* Classic Mac OS has no RNG.  We hash together every timing source we
   can find (Microseconds at each event and network packet, TickCount,
   event records, disk state) plus a seed file that is rewritten every
   time, so entropy accumulates across launches. */

static uint8_t pool_key[32];
static uint32_t pool_ctr;
static long pool_samples;

void sshd_mac_entropy(const void* data, size_t len)
{
	sha256_ctx h;
	UnsignedWide us;
	Microseconds(&us);
	sha256_init(&h);
	sha256_update(&h, pool_key, 32);
	sha256_update(&h, &us, sizeof(us));
	if (data && len) sha256_update(&h, data, len);
	sha256_final(&h, pool_key);
	pool_samples++;
}

static void pool_random(uint8_t* out, size_t len)
{
	while (len > 0)
	{
		sha256_ctx h;
		uint8_t block[32];
		size_t n = len < 32 ? len : 32;
		UnsignedWide us;
		Microseconds(&us);
		sha256_init(&h);
		sha256_update(&h, pool_key, 32);
		sha256_update(&h, &pool_ctr, sizeof(pool_ctr));
		sha256_update(&h, &us, sizeof(us));
		sha256_final(&h, block);
		pool_ctr++;
		memcpy(out, block, n);
		out += n; len -= n;
	}
	/* forward secrecy: rekey after every request */
	{
		sha256_ctx h;
		sha256_init(&h);
		sha256_update(&h, pool_key, 32);
		sha256_update(&h, "rekey", 5);
		sha256_update(&h, &pool_ctr, sizeof(pool_ctr));
		sha256_final(&h, pool_key);
	}
}

/* ------------------------------------------------------------------ */
/* preference files (in System Folder:Preferences)                     */
/* ------------------------------------------------------------------ */

#define MAX_KEYS 8

static struct
{
	unsigned short port;
	char user[32];
	int have_pw;             /* password login: Argon2id hash, never the password */
	pwhash pw;
	int autostart;
	int hw;                 /* peek/poke/pcicfg allowed over ssh (LAN only) */
	int nkeys;
	uint8_t keys[MAX_KEYS][32];
	char key_comment[MAX_KEYS][48];
	uint8_t hostkey[32];
	int have_hostkey;
	int seeded;             /* "sshd seed" has run: a host key may be made */
	char setupid[24];       /* first-install block already applied */
	unsigned long relay_ip; /* sshd relay: 0 = none saved */
	unsigned short relay_port;
	char relay_secret[72];
	int relay_on;           /* "sshd relay off" keeps address and secret */
	int exec_headless;      /* "sshd exec headless on": exec without a tab */
} cfg;

#define RELAY_ACTIVE (cfg.relay_ip && cfg.relay_on)

/* Argon2 work area (pwhash.h): taken from the heap for one hash and
   given back at once, so it costs no memory between logins.  Monocypher
   needs it 8-byte aligned. */
static void pw_yield(void) { YieldToAnyThread(); }

static Ptr pw_work_new(size_t size, void** work)
{
	Ptr p = NewPtr((Size)size + 8);
	*work = p ? (void*)(((unsigned long)p + 7) & ~7UL) : NULL;
	return p;
}

/* milliseconds since t0 (Microseconds); right for spans under 71 minutes.
   A password check is timed with its yields: the wait the client sees. */
static unsigned long ms_since(const UnsignedWide* t0)
{
	UnsignedWide t1;
	Microseconds(&t1);
	return (t1.lo - t0->lo) / 1000UL;
}

/* hash pw into cfg; 0 if there is no memory for it */
static int pw_set(const char* pw)
{
	uint8_t salt[PWHASH_SALT];
	pwhash h;
	void* work;
	Ptr mem;
	h.blocks = PWHASH_BLOCKS;
	mem = pw_work_new(pwhash_work_size(&h), &work);
	if (!mem) return 0;
	pool_random(salt, sizeof(salt));
	pwhash_set(&cfg.pw, pw, salt, work, pw_yield);
	DisposePtr(mem);
	cfg.have_pw = 1;
	return 1;
}

static int parse_ipv4(const char* s, unsigned long* ip);

static void c2pstr_n(Str255 out, const char* s)
{
	size_t n = strlen(s);
	if (n > 255) n = 255;
	out[0] = (unsigned char)n;
	memcpy(out + 1, s, n);
}

static OSErr pref_spec(const char* name, FSSpec* spec)
{
	short vref; long dir; Str255 pname; OSErr err;
	err = FindFolder(kOnSystemDisk, kPreferencesFolderType, kCreateFolder, &vref, &dir);
	if (err != noErr) return err;
	c2pstr_n(pname, name);
	return FSMakeFSSpec(vref, dir, pname, spec);
}

static long read_file(const char* name, void* buf, long max)
{
	FSSpec spec; short ref; long n = max;
	if (pref_spec(name, &spec) != noErr) return -1;
	if (FSpOpenDF(&spec, fsRdPerm, &ref) != noErr) return -1;
	if (FSRead(ref, &n, buf) != noErr && n <= 0) n = -1;
	FSClose(ref);
	return n;
}

static int write_file(const char* name, const void* buf, long len, OSType type)
{
	FSSpec spec; short ref; long n = len; OSErr err;
	err = pref_spec(name, &spec);
	if (err != noErr && err != fnfErr) return -1;
	/* creator 'SSH7' in the daemon too: until the terminal gives up its
	   server (DAEMON.md step 8) both use one set of files */
	if (err == fnfErr) FSpCreate(&spec, 'SSH7', type, smSystemScript);
	if (FSpOpenDF(&spec, fsRdWrPerm, &ref) != noErr) return -1;
	SetEOF(ref, 0);
	err = FSWrite(ref, &n, buf);
	FSClose(ref);
	return err == noErr ? 0 : -1;
}

#ifndef SSHD_DAEMON
/* length and modification date (seconds) of a file in Preferences,
   without opening it; 0 if it is not there (the terminal's look at the
   background sshd's files) */
static int pref_info(const char* name, long* len, unsigned long* mdat)
{
	FSSpec spec;
	CInfoPBRec pb;
	if (pref_spec(name, &spec) != noErr) return 0;
	memset(&pb, 0, sizeof(pb));
	pb.hFileInfo.ioNamePtr = spec.name;
	pb.hFileInfo.ioVRefNum = spec.vRefNum;
	pb.hFileInfo.ioDirID = spec.parID;
	pb.hFileInfo.ioFDirIndex = 0;
	if (PBGetCatInfoSync(&pb) != noErr) return 0;
	*len = pb.hFileInfo.ioFlLgLen;
	*mdat = pb.hFileInfo.ioFlMdDat;
	return 1;
}
#endif

/* ------------------------------------------------------------------ */
/* the background sshd (SevenTTYd, DAEMON.md step 4)                   */
/* ------------------------------------------------------------------ */

/* The daemon writes this file at every launch.  It marks an installed
   daemon: older versions never touch it (a line in the settings file
   would be dropped by their save_config).  While it exists, or while a
   daemon runs, the terminal leaves the shared sshd files alone (see
   files_owned).  "sshd daemon forget" deletes it. */
#define DAEMON_MARK_FILE "SevenTTY sshd daemon"

/* the terminal's creator: the files the sshd code creates carry it, and
   an old SevenTTY with its own server runs with it */
#define TERMINAL_CREATOR 'SSH7'

int sshd_daemon_present(void)
{
	ProcessSerialNumber psn;
	ProcessInfoRec info;
	FSSpec spec;

	psn.highLongOfPSN = 0;
	psn.lowLongOfPSN = kNoProcess;
	while (GetNextProcess(&psn) == noErr)
	{
		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(info);
		if (GetProcessInformation(&psn, &info) != noErr) continue;
		if (info.processSignature == DAEMON_CREATOR &&
		    (info.processMode & modeOnlyBackground) != 0)
			return 2;
	}
	return pref_spec(DAEMON_MARK_FILE, &spec) == noErr ? 1 : 0;
}

/* 1 = this program is the background sshd */
static int daemon_self(void)
{
#ifdef SSHD_DAEMON
	return 1;
#else
	return 0;
#endif
}

/* 1 = this program may write the shared sshd files (settings, host key,
   seed, log and activity trims, startup item).  The daemon always may;
   the terminal only while no daemon is installed or running.  Asked
   afresh each time: a daemon can be launched or quit meanwhile. */
static int files_owned(void)
{
	return daemon_self() || sshd_daemon_present() == 0;
}

/* ------------------------------------------------------------------ */
/* debug log (System Folder:Preferences:SevenTTY sshd log)             */
/* ------------------------------------------------------------------ */

/* Each line is appended, the file closed and the volume flushed, so the
   log survives a crash + forced restart up to the last line written.
   Only events are logged (never key data, passwords or exec arguments). */

#define LOG_FILE  "SevenTTY sshd log"
#define LOG_MAX   (64L * 1024)   /* truncated at launch when larger */

static int log_enabled = 1;

static void sshd_log(const char* fmt, ...)
{
	char line[256];
	FSSpec spec; short ref; long n, eof;
	unsigned long secs; DateTimeRec dt;
	va_list ap;
	int len;
	OSErr err;

	if (!log_enabled) return;
	GetDateTime(&secs);
	SecondsToDate(secs, &dt);
	len = snprintf(line, sizeof(line), "%02d:%02d:%02d ", dt.hour, dt.minute, dt.second);
	va_start(ap, fmt);
	vsnprintf(line + len, sizeof(line) - len - 1, fmt, ap);
	va_end(ap);
	len = strlen(line);
	line[len++] = '\r';

	err = pref_spec(LOG_FILE, &spec);
	if (err != noErr && err != fnfErr) return;
	if (err == fnfErr) FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript);
	if (FSpOpenDF(&spec, fsRdWrPerm, &ref) != noErr) return;
	if (GetEOF(ref, &eof) == noErr) SetFPos(ref, fsFromStart, eof);
	n = len;
	FSWrite(ref, &n, line);
	FSClose(ref);
	FlushVol(NULL, spec.vRefNum);
}

/* at launch: start over when the log has grown too big */
static void log_trim(void)
{
	FSSpec spec; short ref; long eof;
	if (pref_spec(LOG_FILE, &spec) != noErr) return;
	if (FSpOpenDF(&spec, fsRdWrPerm, &ref) != noErr) return;
	if (GetEOF(ref, &eof) == noErr && eof > LOG_MAX) SetEOF(ref, 0);
	FSClose(ref);
}

/* "sshd log": print the last part of the log */
static void log_show(int idx)
{
	static char buf[2049];
	FSSpec spec; short ref; long eof, n = 2048, i;
	char* p;
	if (pref_spec(LOG_FILE, &spec) != noErr || FSpOpenDF(&spec, fsRdPerm, &ref) != noErr)
	{
		shell_write(idx, "sshd: no log yet\r\n");
		return;
	}
	GetEOF(ref, &eof);
	if (eof > n) SetFPos(ref, fsFromStart, eof - n);
	if (FSRead(ref, &n, buf) != noErr && n <= 0) n = 0;
	FSClose(ref);
	buf[n] = 0;
	p = buf;
	if (eof > 2048) { while (*p && *p != '\r') p++; if (*p) p++; }  /* skip partial line */
	/* print line by line with CR LF */
	while (*p)
	{
		char* e = p;
		while (*e && *e != '\r') e++;
		i = *e; *e = 0;
		shell_write(idx, p);
		shell_write(idx, "\r\n");
		if (!i) break;
		p = e + 1;
	}
}

static int b64val(int c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

/* "ssh-ed25519 AAAAC3Nza... comment" -> raw 32-byte key */
static int parse_pubkey(const char* line, uint8_t key[32], char* comment, size_t clen)
{
	uint8_t blob[64]; int bl = 0, acc = 0, bits = 0;
	const char* p = line;
	if (strncmp(p, "ssh-ed25519 ", 12) != 0) return 0;
	p += 12;
	while (*p && *p != ' ' && *p != '=' && bl < (int)sizeof(blob))
	{
		int v = b64val((unsigned char)*p++);
		if (v < 0) return 0;
		acc = (acc << 6) | v; bits += 6;
		if (bits >= 8) { bits -= 8; blob[bl++] = (uint8_t)(acc >> bits); }
	}
	/* blob = string "ssh-ed25519" (4+11) + string key (4+32) = 51 bytes */
	if (bl != 51 || blob[3] != 11 || memcmp(blob + 4, "ssh-ed25519", 11) != 0 || blob[18] != 32)
		return 0;
	memcpy(key, blob + 19, 32);
	while (*p == '=') p++;
	while (*p == ' ') p++;
	if (comment) { strncpy(comment, p, clen - 1); comment[clen - 1] = 0; }
	return 1;
}

#define CFG_FILE   "SevenTTY sshd"
#define HKEY_FILE  "SevenTTY sshd host key"
#define SEED_FILE  "SevenTTY random seed"

static int save_config(void);

static void load_config(void)
{
	static char text[4096];
	long n;
	char* line;
	int migrated = 0;
	unsigned long migrate_ms = 0;

	memset(&cfg, 0, sizeof(cfg));
	cfg.port = 22;
	log_enabled = 1;
	strcpy(cfg.user, "mac");

	n = read_file(CFG_FILE, text, sizeof(text) - 1);
	if (n > 0)
	{
		text[n] = 0;
		line = text;
		while (line && *line)
		{
			char* next = line;
			while (*next && *next != '\r' && *next != '\n') next++;
			if (*next) *next++ = 0; else next = NULL;

			if (strncmp(line, "port ", 5) == 0) cfg.port = (unsigned short)atoi(line + 5);
			else if (strncmp(line, "user ", 5) == 0) { strncpy(cfg.user, line + 5, sizeof(cfg.user) - 1); }
			else if (strncmp(line, "pwhash ", 7) == 0 || strncmp(line, "password ", 9) == 0)
			{
				/* "password <pw>" is the clear-text line of older
				   versions: hash it and write the file again */
				uint8_t salt[PWHASH_SALT];
				void* work = NULL;
				Ptr mem = NULL;
				int r;
				UnsignedWide t0;
				Microseconds(&t0);
				if (line[1] == 'a')
				{
					pwhash d;
					d.blocks = PWHASH_BLOCKS;
					pool_random(salt, sizeof(salt));
					mem = pw_work_new(pwhash_work_size(&d), &work);
				}
				r = pwhash_config_line(line, &cfg.pw, salt, work, pw_yield);
				if (mem) DisposePtr(mem);
				if (r == PWLINE_HASH) cfg.have_pw = 1;
				else if (r == PWLINE_PLAIN) { cfg.have_pw = 1; migrated = 1; migrate_ms = ms_since(&t0); }
				else if (line[1] == 'a' && !mem)
					sshd_log("could not convert the old password (out of memory, largest block %ld): "
					         "password login is off", (long)MaxBlock());
				else sshd_log("unreadable password line in the settings: password login is off");
			}
			else if (strncmp(line, "autostart ", 10) == 0) cfg.autostart = atoi(line + 10);
			else if (strncmp(line, "hw ", 3) == 0) cfg.hw = atoi(line + 3);
			else if (strncmp(line, "log ", 4) == 0) log_enabled = atoi(line + 4);
			else if (strcmp(line, "seeded 1") == 0) cfg.seeded = 1;
			else if (strcmp(line, "exec-headless 1") == 0) cfg.exec_headless = 1;
			else if (strncmp(line, "setup ", 6) == 0) { strncpy(cfg.setupid, line + 6, sizeof(cfg.setupid) - 1); }
			else if (strncmp(line, "relay ", 6) == 0 || strncmp(line, "relay-off ", 10) == 0)
			{
				/* "relay-off" keeps a relay that is turned off; older
				   versions ignore that line, so they do not dial it */
				char ipbuf[24], sec[72];
				unsigned port;
				int on = line[5] == ' ';
				cfg.relay_on = on;
				if (sscanf(line + (on ? 6 : 10), "%23s %u %71s", ipbuf, &port, sec) == 3 &&
				    parse_ipv4(ipbuf, &cfg.relay_ip) && port > 0 && port < 65536)
				{
					cfg.relay_port = (unsigned short)port;
					strcpy(cfg.relay_secret, sec);
				}
				else cfg.relay_ip = 0;
			}
			else if (strncmp(line, "key ", 4) == 0 && cfg.nkeys < MAX_KEYS)
			{
				if (parse_pubkey(line + 4, cfg.keys[cfg.nkeys], cfg.key_comment[cfg.nkeys],
				                 sizeof(cfg.key_comment[0])))
					cfg.nkeys++;
			}
			line = next;
		}
		/* no copy of an old clear-text password stays in memory */
		memset(text, 0, sizeof(text));
	}

	cfg.have_hostkey = read_file(HKEY_FILE, cfg.hostkey, 32) == 32;
	if (migrated && !files_owned())
		sshd_log("password: old clear-text setting left as it is (the background sshd owns the settings)");
	else if (migrated)
	{
		if (save_config() == 0)
			sshd_log("password: old clear-text setting replaced by a hash (%lu ms, %lu KiB, %lu pass%s)",
			         migrate_ms, (unsigned long)cfg.pw.blocks, (unsigned long)cfg.pw.passes,
			         cfg.pw.passes == 1 ? "" : "es");
		else sshd_log("password: could not write the hashed setting");
	}
}

static void b64enc(const uint8_t* in, int n, char* out)
{
	static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	int i;
	for (i = 0; i + 2 < n; i += 3)
	{
		*out++ = t[in[i] >> 2]; *out++ = t[((in[i] & 3) << 4) | (in[i+1] >> 4)];
		*out++ = t[((in[i+1] & 15) << 2) | (in[i+2] >> 6)]; *out++ = t[in[i+2] & 63];
	}
	if (i < n)
	{
		*out++ = t[in[i] >> 2];
		if (i + 1 < n) { *out++ = t[((in[i] & 3) << 4) | (in[i+1] >> 4)]; *out++ = t[(in[i+1] & 15) << 2]; }
		else { *out++ = t[(in[i] & 3) << 4]; *out++ = '='; }
		*out++ = '=';
	}
	*out = 0;
}

static int save_config(void)
{
	static char text[4096];
	int i;
	char* p = text;
	p += sprintf(p, "port %u\r", (unsigned)cfg.port);
	p += sprintf(p, "user %s\r", cfg.user);
	if (cfg.have_pw)
	{
		char pl[PWHASH_LINE];
		pwhash_format(&cfg.pw, pl);
		p += sprintf(p, "%s\r", pl);
	}
	p += sprintf(p, "autostart %d\r", cfg.autostart);
	p += sprintf(p, "hw %d\r", cfg.hw);
	p += sprintf(p, "log %d\r", log_enabled);
	if (cfg.seeded) p += sprintf(p, "seeded 1\r");
	/* only when on: older versions skip the line and keep the exec tab */
	if (cfg.exec_headless) p += sprintf(p, "exec-headless 1\r");
	if (cfg.setupid[0]) p += sprintf(p, "setup %s\r", cfg.setupid);
	if (cfg.relay_ip)
		p += sprintf(p, "%s %lu.%lu.%lu.%lu %u %s\r", cfg.relay_on ? "relay" : "relay-off", cfg.relay_ip >> 24, (cfg.relay_ip >> 16) & 255,
		             (cfg.relay_ip >> 8) & 255, cfg.relay_ip & 255, (unsigned)cfg.relay_port, cfg.relay_secret);
	for (i = 0; i < cfg.nkeys; i++)
	{
		uint8_t blob[51]; char b64[80];
		blob[0] = blob[1] = blob[2] = 0; blob[3] = 11; memcpy(blob + 4, "ssh-ed25519", 11);
		blob[15] = blob[16] = blob[17] = 0; blob[18] = 32; memcpy(blob + 19, cfg.keys[i], 32);
		b64enc(blob, 51, b64);
		p += sprintf(p, "key ssh-ed25519 %s %s\r", b64, cfg.key_comment[i]);
	}
	return write_file(CFG_FILE, text, p - text, 'TEXT');
}

static void save_seed(void)
{
	uint8_t seed[32];
	pool_random(seed, 32);
	write_file(SEED_FILE, seed, 32, 'rand');
}

/* the routine saves (after a connection, at quit): not while the
   background sshd owns the seed file; explicit ones ('sshd seed',
   starting the server) always save */
static void save_seed_owned(void)
{
	if (files_owned()) save_seed();
}

/* ------------------------------------------------------------------ */
/* server state                                                        */
/* ------------------------------------------------------------------ */

#define BIND_TRIES        30    /* s; a handover must finish within this */
#define BIND_TRIES_DAEMON 120
#define BIND_TRIES_HANDOVER 180 /* daemon, while another copy runs: its
                                   handover default (120 s) and a minute */

static struct
{
	int running;            /* thread alive */
	int stop;               /* ask thread to quit */
	ThreadID tid;
	EndpointRef listener, ep;
	sshd_conn* conn;
	char peer[32];
	unsigned long peer_ip;

	int session_idx;        /* SevenTTY session for this login, -1 = none */
	int opening;            /* inside new_session(): adopt the remote tab */
	int want_shell, want_exec, exec_mode, exec_running;
	int has_pty, cols, rows;  /* the client asked for a pty, and its size */
	char exec_cmd[512];
	int closed_pending;     /* connection ended, main thread must clean up */
	int ended;              /* the login's session was ended ("exit", tab closed) */
	int ended_status;       /* its last exit status (0 if closed at the Mac) */
	int shell_exit;         /* the session is ending by "exit" or Ctrl-D */
	int stdin_eof;          /* client sent EOF on the channel (end of stdin) */
	int exec_status;        /* exit status sent when the exec command ends */
	int raw_out;            /* sshd_mac_write_raw() is sending */

	uint8_t* tx; size_t tx_head, tx_len;    /* ring buffer */
	uint8_t* rx; size_t rx_head, rx_len;    /* ring buffer */
	uint8_t* tout; size_t tout_len;         /* linear */

	int esc_state; int esc_num;             /* terminal input decoder */
	unsigned long utf8_cp; int utf8_need;

	char last_error[96];
	long connections;
	int quit_after;         /* "sshd quit": leave SevenTTY when the client is gone */
	int via_relay;          /* this login came through sshd relay */
	long handover_after;    /* "sshd handover": stand by this many s after logout */
	long login_t0;          /* activity tab: when the current connection came in */
	char act_src[24];       /* "relay" or the client's address */
	char act_name[32];      /* exec: the command name */
	int prev_sid;           /* the window's active tab before the ssh tab opened */
	int act_shell;          /* a shell login is open: log its logout */
	int act_quiet;          /* this exec was "sshd note": no line of its own */
	int took_over;          /* port 22 was busy at start: an older copy handed over */
	int listening;          /* port bound, the listener loop runs */
	long listen_since;      /* TickCount when the port was bound */
	int alias_pending;      /* launched beside another copy: startup item not yet moved */
	int bind_tries;         /* seconds the server thread retries a busy port 22 */
} S = {
	.bind_tries = BIND_TRIES,
	.tid = kNoThreadID,
	.listener = kOTInvalidEndpointRef,
	.ep = kOTInvalidEndpointRef,
	.session_idx = -1,
	.prev_sid = -1,
};

static int in_dispatch;
static int daemon_wait;            /* terminal: a background sshd is installed or ran (daemon_poll) */
static long daemon_absent_since;   /* terminal: TickCount since when none runs; 0 = one runs */
static int daemon_no_fallback;     /* terminal: "sshd stop" typed: no fallback server */
#ifdef SSHD_DAEMON
static long boot_t0;               /* TickCount at launch */
static int legacy_quit_ok;         /* first daemon launch (no marker yet), no other daemon */
#endif
static struct { int on; long until; long quit_at; } SB;   /* handover standby ("sshd handover") */
static void flush_output(void);
static int hello_pending;          /* first install: report to setup_block.py */
static void send_hello(void);

static void set_error_quiet(const char* msg) { strncpy(S.last_error, msg, sizeof(S.last_error) - 1); }
static int boot_retrying;           /* daemon: retries after boot log each error once */
static void set_error(const char* msg)
{
	if (!boot_retrying || strcmp(msg, S.last_error) != 0) sshd_log("error: %s", msg);
	set_error_quiet(msg);
}

/* ---- engine callbacks (run in the server thread) ---- */

static int cb_send(void* ctx, const uint8_t* b, size_t n)
{
	if (n > TX_SIZE - S.tx_len) { set_error("tx buffer overflow"); return -1; }
	while (n > 0)
	{
		size_t tail = (S.tx_head + S.tx_len) % TX_SIZE;
		size_t chunk = TX_SIZE - tail;
		if (chunk > n) chunk = n;
		memcpy(S.tx + tail, b, chunk);
		S.tx_len += chunk; b += chunk; n -= chunk;
	}
	return 0;
}

static void cb_random(void* ctx, uint8_t* out, size_t n) { pool_random(out, n); }

static int const_eq(const char* a, const char* b)
{
	size_t la = strlen(a), lb = strlen(b), i; unsigned char d = (la != lb);
	for (i = 0; i < la && i < lb; i++) d |= (unsigned char)(a[i] ^ b[i]);
	return d == 0;
}

/* Failed passwords slow down every later attempt, across connections:
   2, 4, 8, 16, then 30 s per failure, until a correct password or 10
   minutes without failures.  Without it a client could try about 12
   passwords a second by reconnecting after each 6. */
static int pw_fails;
static long pw_last_fail;

static int cb_auth_password(void* ctx, const char* user, const char* pass)
{
	int ok;
	void* work;
	Ptr mem;
	UnsignedWide t_check;
	unsigned long ms;
	char how[64];
	if (!cfg.have_pw) { sshd_log("password auth for '%s': disabled", user); return 0; }
	if (pw_fails && TickCount() - pw_last_fail > 10L * 60 * 60) pw_fails = 0;
	/* the hash runs for every attempt, also for a wrong user name, so
	   the time taken does not tell which part was wrong */
	Microseconds(&t_check);
	mem = pw_work_new(pwhash_work_size(&cfg.pw), &work);
	if (!mem)
	{
		sshd_log("password auth for '%s': out of memory (%lu KiB wanted, largest block %ld)",
		         user, (unsigned long)cfg.pw.blocks, (long)MaxBlock());
		return 0;
	}
	ok = pwhash_check(&cfg.pw, pass, work, pw_yield);
	DisposePtr(mem);
	ms = ms_since(&t_check);
	snprintf(how, sizeof(how), "check %lu ms, %lu KiB, %lu pass%s", ms, (unsigned long)cfg.pw.blocks,
	         (unsigned long)cfg.pw.passes, cfg.pw.passes == 1 ? "" : "es");
	ok = const_eq(user, cfg.user) & ok;
	if (ok)
	{
		pw_fails = 0;
		sshd_log("password auth for '%s': ok (%s)", user, how);
	}
	else
	{
		long delay, t0;
		pw_fails++;
		delay = pw_fails >= 5 ? 30 : 2L << (pw_fails - 1);
		sshd_log("password auth for '%s': wrong user or password (%s; failure %d, waiting %ld s)",
		         user, how, pw_fails, delay);
		t0 = TickCount();
		while (!S.stop && (long)(TickCount() - t0) < delay * 60) YieldToAnyThread();
		pw_last_fail = TickCount();
	}
	return ok;
}

static int cb_auth_pubkey(void* ctx, const char* user, const uint8_t pk[32])
{
	int i;
	if (!const_eq(user, cfg.user)) { sshd_log("key auth: unknown user '%s'", user); return 0; }
	for (i = 0; i < cfg.nkeys; i++)
		if (memcmp(pk, cfg.keys[i], 32) == 0) { sshd_log("key auth for '%s': matches key %d", user, i + 1); return 1; }
	sshd_log("key auth for '%s': key not in list", user);
	return 0;
}

static int cb_on_pty(void* ctx, const char* term, uint32_t cols, uint32_t rows)
{
	S.has_pty = 1;
	S.cols = cols > 1000 ? 1000 : (int)cols;
	S.rows = rows > 1000 ? 1000 : (int)rows;
	return 1;
}
static void cb_on_resize(void* ctx, uint32_t cols, uint32_t rows)
{
	S.cols = cols > 1000 ? 1000 : (int)cols;
	S.rows = rows > 1000 ? 1000 : (int)rows;
}
static int cb_on_shell(void* ctx) { S.want_shell = 1; return 1; }
static int cb_on_exec(void* ctx, const char* cmd)
{
	/* the client sends UTF-8; Mac file names are MacRoman */
	const unsigned char* p = (const unsigned char*)cmd;
	size_t o = 0;
	while (*p && o < sizeof(S.exec_cmd) - 1)
	{
		unsigned long cp; int extra;
		if (*p < 0x80)      { cp = *p; extra = 0; }
		else if (*p >= 0xF0) { cp = *p & 0x07; extra = 3; }
		else if (*p >= 0xE0) { cp = *p & 0x0F; extra = 2; }
		else if (*p >= 0xC0) { cp = *p & 0x1F; extra = 1; }
		else { p++; S.exec_cmd[o++] = '?'; continue; }   /* stray continuation byte */
		p++;
		while (extra > 0 && (*p & 0xC0) == 0x80) { cp = (cp << 6) | (*p & 0x3F); p++; extra--; }
		S.exec_cmd[o++] = extra ? '?' : (char)shell_unicode_to_macroman(cp);
	}
	S.exec_cmd[o] = 0;
	S.want_exec = 1;
	return 1;
}
static void cb_on_data(void* ctx, const uint8_t* d, size_t n)
{
	/* cannot overflow: the receive window is RX_SIZE (guard kept anyway) */
	if (n > RX_SIZE - S.rx_len) set_error("rx overflow (client ignored window)");
	while (n > 0 && S.rx_len < RX_SIZE)
	{
		S.rx[(S.rx_head + S.rx_len) % RX_SIZE] = *d++;
		S.rx_len++; n--;
	}
}
static void cb_on_eof(void* ctx) { S.stdin_eof = 1; }
static void cb_log(void* ctx, const char* msg)
{
	sshd_log("core: %s", msg);
	if (strncmp(msg, "disconnect: ", 12) == 0) set_error_quiet(msg + 12);
}

/* ------------------------------------------------------------------ */
/* server thread                                                       */
/* ------------------------------------------------------------------ */

static void close_ep(EndpointRef* ep)
{
	if (*ep != kOTInvalidEndpointRef)
	{
		OTSetBlocking(*ep);
		OTUnbind(*ep);
		OTCloseProvider(*ep);
		*ep = kOTInvalidEndpointRef;
	}
}

/* An unauthenticated connection may hold the (single) server for at most
   LOGIN_GRACE; after login a client that stops sending gets a keepalive
   every ALIVE_INTERVAL and is dropped after ALIVE_MAX unanswered ones
   (a peer that vanished without closing TCP, e.g. Wi-Fi or VPN gone). */
#define LOGIN_GRACE     (30L * 60)   /* ticks */
#define ALIVE_INTERVAL  (60L * 60)
#define ALIVE_MAX       3

/* A second caller while a login is live.  serve_connection() runs on the
   listener's thread, so without this the call would sit in Open
   Transport's queue with no banner until the client timed out.  The
   caller waits BUSY_WAIT for that login to end (a quick reconnect after
   an exec meets the old connection still closing); after that accept it
   on a spare endpoint, send a version line and an unencrypted SSH
   DISCONNECT ("too many connections"), which OpenSSH prints as
   "Received disconnect ... busy ...", and drop it when the client has
   closed (max 3 s).  Only one such endpoint at a time; further callers
   meanwhile get a plain reject. */
static EndpointRef busy_ep = kOTInvalidEndpointRef;
static long busy_since;

static void busy_close(void)
{
	if (busy_ep != kOTInvalidEndpointRef)
	{
		OTCloseProvider(busy_ep);
		busy_ep = kOTInvalidEndpointRef;
	}
}

/* finish the busy endpoint: read and drop what the client sends until it
   closes, or give up after 3 s */
static void busy_finish(void)
{
	static uint8_t junk[512];
	int n;
	if (busy_ep == kOTInvalidEndpointRef) return;
	for (n = 0; n < 8; n++)
	{
		OTFlags f = 0;
		OTResult r = OTRcv(busy_ep, junk, sizeof(junk), &f);
		if (r > 0) continue;
		if (r == kOTLookErr)
		{
			OTResult ev = OTLook(busy_ep);
			if (ev == T_ORDREL) OTRcvOrderlyDisconnect(busy_ep);
			else if (ev == T_DISCONNECT) OTRcvDisconnect(busy_ep, NULL);
			else break;
			busy_close();
			return;
		}
		if (r != kOTNoDataErr && r != 0) { busy_close(); return; }
		break;
	}
	if (TickCount() - busy_since > 180) busy_close();
}

/* a caller taken off the listener queue while a login was live; it waits
   up to BUSY_WAIT for that login to end (server_thread then serves it)
   and is turned away with a message after that */
#define BUSY_WAIT 300   /* ticks */
static int pend;
static long pend_since;
static TCall pend_call;
static InetAddress pend_addr;

static void busy_poll(void)
{
	static const char version[] = "SSH-2.0-SevenTTYd_busy\r\n";
	static const char why[] = "busy: another ssh login is open on this Mac (one at a time)";
	uint8_t pkt[128];
	OSStatus err;
	size_t wl = sizeof(why) - 1, payload = 1 + 4 + 4 + wl + 4, pad, plen, i;

	busy_finish();

	if (!pend)
	{
		memset(&pend_call, 0, sizeof(pend_call));
		pend_call.addr.buf = (UInt8*)&pend_addr;
		pend_call.addr.maxlen = sizeof(pend_addr);
		err = OTListen(S.listener, &pend_call);
		if (err == kOTLookErr)
		{
			if (OTLook(S.listener) == T_DISCONNECT) OTRcvDisconnect(S.listener, NULL);
			return;
		}
		if (err != noErr) return;
		pend = 1;
		pend_since = TickCount();
		return;
	}
	if (OTLook(S.listener) == T_DISCONNECT)
	{
		/* a queued caller gave up; if it was the waiting one, forget it */
		TDiscon d;
		memset(&d, 0, sizeof(d));
		if (OTRcvDisconnect(S.listener, &d) == noErr && d.sequence == pend_call.sequence) pend = 0;
		return;
	}
	if (TickCount() - pend_since < BUSY_WAIT) return;
	pend = 0;

	{
		unsigned long ip = pend_addr.fHost;
		sshd_log("busy: rejected a connection from %lu.%lu.%lu.%lu (logged in: %s)",
		         (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, S.peer);
	}
	if (busy_ep != kOTInvalidEndpointRef) { OTSndDisconnect(S.listener, &pend_call); return; }

	busy_ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, NULL, &err);
	if (err != noErr) { busy_ep = kOTInvalidEndpointRef; OTSndDisconnect(S.listener, &pend_call); return; }
	OTSetBlocking(S.listener);
	err = OTAccept(S.listener, busy_ep, &pend_call);
	OTSetNonBlocking(S.listener);
	if (err != noErr) { busy_close(); return; }
	OTSetNonBlocking(busy_ep);
	busy_since = TickCount();

	/* binary packet without encryption or MAC: length, padding length,
	   payload, padding to a multiple of 8 (at least 4 bytes) */
	pad = 8 - (4 + 1 + payload) % 8;
	if (pad < 4) pad += 8;
	plen = 1 + payload + pad;
	i = 0;
	pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = (uint8_t)(plen >> 8); pkt[i++] = (uint8_t)plen;
	pkt[i++] = (uint8_t)pad;
	pkt[i++] = 1;                                   /* SSH_MSG_DISCONNECT */
	pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = 12; /* too many connections */
	pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = (uint8_t)wl;
	memcpy(pkt + i, why, wl); i += wl;
	pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = 0; pkt[i++] = 0; /* language */
	memset(pkt + i, 0, pad); i += pad;

	OTSnd(busy_ep, (void*)version, sizeof(version) - 1, 0);
	OTSnd(busy_ep, pkt, i, 0);
	OTSndOrderlyDisconnect(busy_ep);
}

/* ------------------------------------------------------------------ */
/* activity tab: what sshd does, one timestamped line per event        */
/* ------------------------------------------------------------------ */

/* Lines are queued (the server thread produces some of them).  On the
   main thread sshd_mac_idle() appends them to Preferences:SevenTTY
   activity, a text file that keeps the history across launches, and
   writes them into a tab of their own, colored by kind.  A new tab shows
   today's lines from the file first.

   File line: "2026-12-01 10:12:42 +* text": the kind (' ' info, '+' ok,
   '~' warning, '!' failure) and '*' for a note from "sshd note" (bold). */
#define ACT_FILE  "SevenTTY activity"
#define ACT_MAX   (128L * 1024)   /* at launch: keep the last ACT_KEEP when larger */
#define ACT_KEEP  (64L * 1024)
#define ACT_QUEUE 24
#define ACT_SHOW  150             /* at most this many of today's lines in a new tab */

static struct
{
	char q[ACT_QUEUE][ACT_WIDTH];   /* "2026-12-01 10:12:42 +* text" */
	int n;
	int tab;
	int front;
} A = { .tab = -1 };

static void act_add_at(unsigned long secs, int kind, int note, const char* text)
{
	DateTimeRec d;
	char* line;
	int n;
	if (A.n >= ACT_QUEUE) return;
	SecondsToDate(secs, &d);
	line = A.q[A.n++];
	n = snprintf(line, ACT_WIDTH, "%04d-%02d-%02d %02d:%02d:%02d %c%c ", d.year, d.month, d.day,
	             d.hour, d.minute, d.second, kind, note ? '*' : ' ');
	if (n < 0 || n >= ACT_WIDTH) n = 0;
	/* the text is cut to fit; no control characters (a note or a command
	   name from a client): a CR would start a line of its own in the file,
	   an ESC would reach the activity tab's terminal */
	for (; *text && n < ACT_WIDTH - 1; text++, n++)
		line[n] = ((unsigned char)*text < 0x20 || *text == 0x7f) ? '?' : *text;
	line[n] = 0;
}

/* runs of commands from one source become one line ("relay: 7 commands
   (sshd, ps, cd, unbin, open), all status 0"): a script's ten logins are
   one step.  A run ends after GROUP_GAP without a command, or when any
   other line comes. */
#define GROUP_GAP (10L * 60)
static struct
{
	int count, nonzero;
	char src[24];
	char names[80];
	unsigned long first;    /* GetDateTime of the first command */
	long last;              /* TickCount of the last */
	int last_status;
} G;

static void group_flush(void)
{
	char text[ACT_WIDTH];
	if (G.count == 0) return;
	if (G.count == 1)
		snprintf(text, sizeof(text), "%s: %s, status %d", G.src, G.names, G.last_status);
	else if (G.nonzero == 0)
		snprintf(text, sizeof(text), "%s: %d commands (%s), all status 0", G.src, G.count, G.names);
	else
		snprintf(text, sizeof(text), "%s: %d commands (%s), %d with status not 0", G.src, G.count, G.names, G.nonzero);
	G.count = 0;
	act_add_at(G.first, K_INFO, 0, text);
}

static int A_remote_seen;   /* remote work since the last local key (see sshd_mac_local_key) */

static void act_exec(const char* src, const char* name, int status)
{
	if (G.count > 0 && (strcmp(G.src, src) != 0 || TickCount() - G.last > GROUP_GAP)) group_flush();
	if (G.count == 0)
	{
		GetDateTime(&G.first);
		snprintf(G.src, sizeof(G.src), "%s", src);
		G.names[0] = 0;
		G.nonzero = 0;
	}
	/* each name once, in order */
	{
		char key[40];
		size_t len = strlen(G.names);
		int seen = 0;
		const char* p = G.names;
		size_t nl = strlen(name);
		while (*p)
		{
			if (strncmp(p, name, nl) == 0 && (p[nl] == ',' || p[nl] == 0)) { seen = 1; break; }
			while (*p && *p != ',') p++;
			if (*p == ',') p += 2;   /* ", " */
		}
		if (!seen)
		{
			snprintf(key, sizeof(key), "%s%s", len ? ", " : "", name);
			if (len + strlen(key) < sizeof(G.names) - 4) strcat(G.names, key);
			else if (len < sizeof(G.names) - 4 && strcmp(G.names + len - 3, "...") != 0) strcat(G.names, "...");
		}
	}
	G.count++;
	if (status) G.nonzero++;
	G.last_status = status;
	G.last = TickCount();
	A_remote_seen = 1;
}

static void act_add(int kind, int note, const char* text)
{
	unsigned long secs;
	group_flush();
	GetDateTime(&secs);
	act_add_at(secs, kind, note, text);
}

static void actk(int kind, const char* fmt, ...)
{
	char text[ACT_WIDTH];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	act_add(kind, 0, text);
}

static void act_today(char out[11])
{
	unsigned long secs;
	DateTimeRec d;
	GetDateTime(&secs);
	SecondsToDate(secs, &d);
	snprintf(out, 11, "%04u-%02u-%02u", (unsigned)d.year % 10000u, (unsigned)d.month % 100u, (unsigned)d.day % 100u);
}

/* one stored line -> terminal: time, colored by kind; full = with date */
static void act_write_line(int idx, const char* line, int full)
{
	char out[ACT_WIDTH + 32];
	const char* color = "";
	size_t len = strlen(line);
	int kind, note;
	if (len < 23) return;
	kind = line[20]; note = line[21] == '*';
	if (kind == K_OK) color = "\033[32m";
	else if (kind == K_WARN) color = "\033[33m";
	else if (kind == K_FAIL) color = "\033[31m";
	snprintf(out, sizeof(out), "%s%s%.*s  %s\033[0m\r\n", color, note ? "\033[1m" : "",
	         full ? 19 : 8, full ? line : line + 11, line + 23);
	shell_write(idx, out);
}

/* at launch: keep the file from growing without end */
static void act_trim(void)
{
	FSSpec spec; short ref; long eof, n;
	char* buf;
	if (pref_spec(ACT_FILE, &spec) != noErr || FSpOpenDF(&spec, fsRdWrPerm, &ref) != noErr) return;
	if (GetEOF(ref, &eof) == noErr && eof > ACT_MAX && (buf = NewPtr(ACT_KEEP)) != NULL)
	{
		long skip = 0;
		n = ACT_KEEP;
		SetFPos(ref, fsFromStart, eof - ACT_KEEP);
		if (FSRead(ref, &n, buf) == noErr || n > 0)
		{
			while (skip < n && buf[skip] != '\r') skip++;   /* from the next whole line */
			if (skip < n) skip++;
			n -= skip;
			SetFPos(ref, fsFromStart, 0);
			FSWrite(ref, &n, buf + skip);
			SetEOF(ref, n);
		}
		DisposePtr(buf);
	}
	FSClose(ref);
	FlushVol(NULL, spec.vRefNum);
}

#ifndef SSHD_DAEMON
/* terminal: bytes of the activity file shown so far while it follows the
   file for a background sshd (act_tail); -1 = not following */
static long tail_pos = -1;
/* the bytes of our own last append [own_from, own_to): the tail skips
   lines that start there, even when it had not reached the end of the
   file before the append (act_append) */
static long own_from = -1, own_to = -1;
#define ACT_OWN(off) ((off) >= own_from && (off) < own_to)
#endif

static void act_append(void)
{
	FSSpec spec; short ref; long eof = 0, n; OSErr err;
	int i;
	err = pref_spec(ACT_FILE, &spec);
	if (err != noErr && err != fnfErr) return;
	if (err == fnfErr) FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript);
	if (FSpOpenDF(&spec, fsRdWrPerm, &ref) != noErr) return;
	if (GetEOF(ref, &eof) == noErr) SetFPos(ref, fsFromStart, eof);
	for (i = 0; i < A.n; i++)
	{
		n = strlen(A.q[i]);
		FSWrite(ref, &n, A.q[i]);
		n = 1;
		FSWrite(ref, &n, "\r");
	}
#ifndef SSHD_DAEMON
	/* our own lines go to the tab directly: the tail skips them */
	own_from = eof;
	if (GetEOF(ref, &own_to) != noErr) own_to = own_from;
	if (tail_pos == eof) tail_pos = own_to;
#endif
	FSClose(ref);
	FlushVol(NULL, spec.vRefNum);
}

/* the end of the activity file (at most ACT_MAX bytes) in a new block,
   NUL-terminated; NULL if there is none.  *n: its length. */
static char* act_read(long* n)
{
	FSSpec spec; short ref; long eof;
	char* buf;
	if (pref_spec(ACT_FILE, &spec) != noErr || FSpOpenDF(&spec, fsRdPerm, &ref) != noErr) return NULL;
	GetEOF(ref, &eof);
	*n = eof > ACT_MAX ? ACT_MAX : eof;
	buf = NewPtr(*n + 1);
	if (!buf) { FSClose(ref); return NULL; }
	SetFPos(ref, fsFromStart, eof - *n);
	if (FSRead(ref, n, buf) != noErr && *n <= 0) *n = 0;
	FSClose(ref);
	buf[*n] = 0;
	return buf;
}

struct act_out { int idx; int full; };

static void act_out_line(const char* line, void* ctx)
{
	struct act_out* o = (struct act_out*)ctx;
	act_write_line(o->idx, line, o->full);
}

/* print the stored lines of one day ("YYYY-MM-DD"), the last max of them;
   returns how many there were */
static int act_print_day(int idx, const char* day, int max, int full)
{
	long n;
	int total;
	struct act_out o;
	char* buf = act_read(&n);
	if (!buf) return 0;
	o.idx = idx;
	o.full = full;
	total = act_day_lines(buf, n, day, max, act_out_line, &o);
	DisposePtr(buf);
	return total;
}

/* What happened on day (YYYY-MM-DD) from since_tod (seconds of the day)
   on (act_summarize).  "" when nothing. */
static void act_summary(const char* day, long since_tod, int remote_only, char* out, size_t outn)
{
	long n;
	char* buf = act_read(&n);
	out[0] = 0;
	if (!buf) return;
	act_summarize(buf, n, day, since_tod, remote_only, out, outn);
	DisposePtr(buf);
}

#ifdef SSHD_DAEMON

/* the background sshd has no windows: the queued lines go to the
   activity file only ('sshd activity' prints them) */
static void act_flush(void)
{
	if (A.n == 0) return;
	act_append();
	A.n = 0;
	A.front = 0;
}

#else

static int pick_window(void);

/* make a tab the window's active one and redraw it all */
static void act_show(struct window_context* wc, int sid)
{
	if (wc->session_ids[wc->active_session_idx] != sid) switch_session(wc, sid);
	set_window_title(wc->win, sessions[sid].tab_label, strlen(sessions[sid].tab_label));
	console_mark_full_dirty(sid);
	sessions[sid].scrollbar_dirty = 1;
	SetPort(wc->win);
	InvalRect(&wc->win->portRect);
	wc->needs_redraw = 1;
}

static int act_tab_open(void)
{
	return A.tab >= 0 && sessions[A.tab].in_use && sessions[A.tab].log_only;
}

/* today's lines from the file, and what they add up to */
static void act_fill_tab(void)
{
	char day[11];
	char sum[ACT_WIDTH], line[ACT_WIDTH + 48];
	act_today(day);
	act_print_day(A.tab, day, ACT_SHOW, 0);
	act_summary(day, 0, 0, sum, sizeof(sum));
	snprintf(line, sizeof(line), "\033[36m--- today so far: %s ---\033[0m\r\n", sum[0] ? sum : "nothing yet");
	shell_write(A.tab, line);
}

/* (re)open the tab with today's lines from the file, then give the
   window back its active tab (unless A.front).  0 = no tab. */
static int act_open_tab(void)
{
	int wid = pick_window();
	int prev;
	struct window_context* wc;
	A.tab = -1;
	if (wid < 0) return 0;
	wc = &windows[wid];
	prev = wc->num_sessions > 0 ? wc->session_ids[wc->active_session_idx] : -1;
	shell_next_session_log(1);
	A.tab = new_session(wc, SESSION_LOCAL);
	shell_next_session_log(0);
	if (A.tab < 0) return 0;
	snprintf(sessions[A.tab].tab_label, sizeof(sessions[A.tab].tab_label), "sshd activity");
	shell_write(A.tab, "\033[?25l");   /* no cursor: nothing is typed here */
	act_fill_tab();
	if (prev >= 0 && sessions[prev].in_use && !A.front) act_show(wc, prev);
	return 1;
}

/* through the relay: show the tab, unless someone is typing at the Mac
   (a key in the last minute) or a remote shell tab is open */
static void act_front(void)
{
	unsigned long k = shell_last_local_key();
	struct window_context* wc = A.tab >= 0 ? window_for_session(A.tab) : NULL;
	A.front = 0;
	if (wc && S.session_idx < 0 && (k == 0 || TickCount() - k > 60L * 60))
		act_show(wc, A.tab);
}

/* While a background sshd is installed (daemon_wait) the terminal
   follows the activity file, which the daemon writes: once a second
   (force: now) new whole lines go into the tab, which opens on the
   first.  A last line without its CR yet waits.  A file that shrank was
   trimmed (the daemon does that at launch): the tab shows today again.
   A relay login, logout or command line brings the tab to the front,
   as for our own logins (commands come grouped, after GROUP_GAP).
   Lines written before the terminal followed the file are shown only
   when the tab opens. */
#define TAIL_POLL  60L      /* ticks */
#define TAIL_CHUNK 4096L    /* bytes read at a time */
static long tail_next;

/* one look; 1 = it read lines and more are waiting */
static int act_tail_step(int force)
{
	long now = TickCount(), len, n, used = 0, start;
	unsigned long mdat;
	FSSpec spec;
	short ref;
	char* buf;
	int front = 0, any = 0;

	if (!daemon_wait) { tail_pos = -1; return 0; }
	if (!force && now - tail_next < 0) return 0;
	tail_next = now + TAIL_POLL;
	if (!pref_info(ACT_FILE, &len, &mdat)) len = 0;
	if (tail_pos < 0) { tail_pos = len; return 0; }   /* from now on */
	if (len < tail_pos)
	{
		tail_pos = len;
		own_from = own_to = -1;
		if (act_tab_open())
		{
			shell_write(A.tab, "\033[H\033[2J\033[36m--- activity file trimmed ---\033[0m\r\n");
			act_fill_tab();
		}
		return 0;
	}
	if (len == tail_pos) return 0;
	n = len - tail_pos > TAIL_CHUNK ? TAIL_CHUNK : len - tail_pos;
	if (pref_spec(ACT_FILE, &spec) != noErr || FSpOpenDF(&spec, fsRdPerm, &ref) != noErr) return 0;
	buf = NewPtr(n + 1);
	if (!buf) { FSClose(ref); return 0; }
	start = tail_pos;
	SetFPos(ref, fsFromStart, start);
	if (FSRead(ref, &n, buf) != noErr && n <= 0) n = 0;
	FSClose(ref);
	buf[n] = 0;

	/* the whole lines in it; used = bytes up to the last CR */
	{
		long i, b = 0;
		for (i = 0; i < n; i++)
			if (buf[i] == '\r' || buf[i] == 0)
			{
				buf[i] = 0;
				if (i - b >= ACT_MIN_LINE && !ACT_OWN(start + b))
				{
					any = 1;
					/* the relay source's lines (login, logout, commands),
					   as remote_session_opened does for our own; not
					   the link's state ("relay connected") */
					if (strncmp(buf + b + 23, "relay: ", 7) == 0 &&
					    !strstr(buf + b + 23, "turned away")) front = 1;
				}
				used = i + 1;
				b = i + 1;
			}
		/* a full chunk without a line end is no activity line: skip it */
		if (used == 0 && n == TAIL_CHUNK) used = n;
	}
	tail_pos = start + used;
	if (any)
	{
		A_remote_seen = 1;      /* someone else wrote it: work since the last key */
		if (front) A.front = 1;
		if (!act_tab_open())
		{
			act_open_tab();     /* shows today's lines, these with them */
			tail_pos = len;
		}
		else
		{
			long b = 0;
			while (b < used)
			{
				long e = b;
				while (e < used && buf[e]) e++;
				if (e - b >= ACT_MIN_LINE && !ACT_OWN(start + b)) act_write_line(A.tab, buf + b, 0);
				b = e + 1;
			}
		}
		if (A.front) act_front();
	}
	DisposePtr(buf);
	return used > 0 && tail_pos >= 0 && tail_pos < len;
}

/* force: now, and all of it (act_flush needs the tail at the end) */
static void act_tail(int force)
{
	int k;
	if (!act_tail_step(force) || !force) return;
	for (k = 0; k < 64 && act_tail_step(1); k++) {}
}

static void act_flush(void)
{
	int i;
	if (A.n == 0) return;
	/* the daemon's lines first: ours then follow them in the file, and
	   the tail does not read ours back (act_append) */
	if (tail_pos >= 0) act_tail(1);
	act_append();
	if (!act_tab_open())
	{
		/* the queue is in the file now: the new tab shows it */
		if (!act_open_tab()) { A.n = 0; return; }
	}
	else
		for (i = 0; i < A.n; i++) act_write_line(A.tab, A.q[i], 0);
	A.n = 0;
	if (A.front) act_front();
}

#endif /* SSHD_DAEMON */

static void act_duration(char* out, size_t n, long ticks)
{
	long s10 = ticks / 6;    /* tenths of a second */
	if (s10 < 600) snprintf(out, n, "%ld.%ld s", s10 / 10, s10 % 10);
	else if (s10 < 36000) snprintf(out, n, "%ld min %ld s", s10 / 600, (s10 / 10) % 60);
	else snprintf(out, n, "%ld h %ld min", s10 / 36000, (s10 / 600) % 60);
}

/* ------------------------------------------------------------------ */
/* sshd relay: dial out to a relay server and serve ssh over that link */
/* ------------------------------------------------------------------ */

/* For a Mac behind NAT.  SevenTTY keeps one outgoing TCP connection to
   the relay (tools/relay.py):

     relay -> Mac   "SEVENTTY-RELAY1 <nonce>\n"
     Mac -> relay   hex(HMAC-SHA256(secret, that line without \n)) "\n"
     relay -> Mac   "OK\n"
     then, while waiting for a client:
     relay -> Mac   "." every 30 s, answered with "."
     relay -> Mac   "G" when a client connected, answered with "g";
                    after that the link is a plain ssh connection.

   The secret never crosses the wire.  SSH itself is end to end, so the
   relay only sees encrypted bytes.  Logins through the relay never take
   the password, and hardware commands treat them as not local. */
#define RELAY_BACKOFF_MIN (5L * 60)       /* ticks */
#define RELAY_BACKOFF_MAX (60L * 60)        /* back within a minute after an outage */
#define RELAY_HANDSHAKE   (20L * 60)      /* connect + challenge */
#define RELAY_SILENCE     (100L * 60)     /* no keepalive from the relay */
#define RELAY_GO_WAIT     (15L * 60)      /* "G" seen but busy with a local login */

enum { R_OFF, R_IDLE, R_CONNECTING, R_CHALLENGE, R_WAIT_OK, R_WAITING, R_GO, R_SERVING };
static struct
{
	int state;
	int reset;              /* config changed: reconnect */
	EndpointRef ep;
	long next_try;          /* R_IDLE: TickCount of the next attempt */
	long backoff;
	long since;             /* state entered or last byte from the relay */
	char line[96];
	int line_len;
	char status[64];
	int up;                 /* link announced in the activity tab */
} R = { .ep = kOTInvalidEndpointRef };

static void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32])
{
	uint8_t k[64], pad[64], inner[32];
	sha256_ctx c;
	int i;
	memset(k, 0, sizeof(k));
	if (klen > 64) sha256(key, klen, k); else memcpy(k, key, klen);
	for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
	sha256_init(&c); sha256_update(&c, pad, 64); sha256_update(&c, msg, mlen); sha256_final(&c, inner);
	for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
	sha256_init(&c); sha256_update(&c, pad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
}

static void relay_close(void)
{
	if (R.ep != kOTInvalidEndpointRef)
	{
		OTUnbind(R.ep);
		OTCloseProvider(R.ep);
		R.ep = kOTInvalidEndpointRef;
	}
}

static void relay_drop(const char* why)
{
	relay_close();
	sshd_log("relay: %s (next try in %ld s)", why, R.backoff / 60);
	snprintf(R.status, sizeof(R.status), "%s", why);
	if (R.up) { actk(K_WARN, "relay lost (%s), reconnecting", why); R.up = 0; }
	R.state = RELAY_ACTIVE ? R_IDLE : R_OFF;
	R.next_try = TickCount() + R.backoff;
	R.backoff *= 2;
	if (R.backoff > RELAY_BACKOFF_MAX) R.backoff = RELAY_BACKOFF_MAX;
}

static int relay_send(const char* b, size_t n)
{
	OTResult r = OTSnd(R.ep, (void*)b, n, 0);
	return r == (OTResult)n;
}

/* 1 = a byte in *c, 0 = nothing yet, -1 = link gone */
static int relay_byte(int* c)
{
	unsigned char b;
	OTFlags f = 0;
	OTResult r = OTRcv(R.ep, &b, 1, &f);
	if (r == 1) { *c = b; return 1; }
	if (r == kOTNoDataErr || r == 0) return 0;
	if (r == kOTLookErr)
	{
		OTResult ev = OTLook(R.ep);
		if (ev == T_ORDREL) OTRcvOrderlyDisconnect(R.ep);
		else if (ev == T_DISCONNECT) OTRcvDisconnect(R.ep, NULL);
		else return 0;
	}
	return -1;
}

static void relay_answer(void)
{
	static const char hx[] = "0123456789abcdef";
	uint8_t mac[32];
	char reply[66];
	int i;
	if (R.line_len < 20 || strncmp(R.line, "SEVENTTY-RELAY1 ", 16) != 0) { relay_drop("not a SevenTTY relay"); return; }
	hmac_sha256((const uint8_t*)cfg.relay_secret, strlen(cfg.relay_secret),
	            (const uint8_t*)R.line, (size_t)R.line_len, mac);
	for (i = 0; i < 32; i++) { reply[2*i] = hx[mac[i] >> 4]; reply[2*i+1] = hx[mac[i] & 15]; }
	reply[64] = '\n';
	if (!relay_send(reply, 65)) { relay_drop("send failed"); return; }
	R.state = R_WAIT_OK;
	R.line_len = 0;
}

/* advance the relay link; called from the server thread, also while a
   login is being served (keepalives keep flowing) */
static void relay_poll(void)
{
	long now = TickCount();
	int n, c, r;

	if (R.reset && R.state != R_SERVING)
	{
		R.reset = 0;
		if (R.up && !RELAY_ACTIVE) actk(K_WARN, "relay turned off");
		R.up = 0;
		relay_close();
		R.state = RELAY_ACTIVE ? R_IDLE : R_OFF;
		R.next_try = now;
		R.backoff = RELAY_BACKOFF_MIN;
		snprintf(R.status, sizeof(R.status), RELAY_ACTIVE ? "connecting" : "off");
	}
	switch (R.state)
	{
	case R_OFF: case R_SERVING:
		return;
	case R_GO:
		if (now - R.since > RELAY_GO_WAIT) relay_drop("client came while busy, dropped");
		return;
	case R_IDLE:
	{
		OSStatus err;
		TCall call;
		InetAddress addr;
		if (now - R.next_try < 0) return;
		R.ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, NULL, &err);
		if (err != noErr) { R.ep = kOTInvalidEndpointRef; relay_drop("no endpoint"); return; }
		if (OTBind(R.ep, NULL, NULL) != noErr) { relay_drop("bind failed"); return; }
		OTSetNonBlocking(R.ep);
		OTInitInetAddress(&addr, cfg.relay_port, cfg.relay_ip);
		memset(&call, 0, sizeof(call));
		call.addr.buf = (UInt8*)&addr;
		call.addr.len = sizeof(addr);
		err = OTConnect(R.ep, &call, NULL);
		R.since = now;
		R.line_len = 0;
		if (err == noErr) R.state = R_CHALLENGE;
		else if (err == kOTNoDataErr) R.state = R_CONNECTING;
		else relay_drop("connect failed");
		snprintf(R.status, sizeof(R.status), "connecting");
		return;
	}
	case R_CONNECTING:
	{
		OTResult ev = OTLook(R.ep);
		if (ev == T_CONNECT) { OTRcvConnect(R.ep, NULL); R.state = R_CHALLENGE; R.since = now; }
		else if (ev == T_DISCONNECT) { OTRcvDisconnect(R.ep, NULL); relay_drop("relay not reachable"); }
		else if (now - R.since > RELAY_HANDSHAKE) relay_drop("connect timed out");
		return;
	}
	default:
		break;
	}

	/* R_CHALLENGE, R_WAIT_OK, R_WAITING: read what the relay sent */
	for (n = 0; n < 128; n++)
	{
		r = relay_byte(&c);
		if (r < 0) { relay_drop(R.state == R_WAIT_OK ? "relay refused the secret" : "relay closed the link"); return; }
		if (r == 0) break;
		R.since = now;
		if (R.state == R_WAITING)
		{
			if (c == '.') { if (!relay_send(".", 1)) { relay_drop("send failed"); return; } }
			else if (c == 'G') { R.state = R_GO; return; }
			else { relay_drop("protocol error"); return; }
			continue;
		}
		if (c == '\r') continue;
		if (c != '\n')
		{
			if (R.line_len >= (int)sizeof(R.line) - 1) { relay_drop("protocol error"); return; }
			R.line[R.line_len++] = (char)c;
			continue;
		}
		R.line[R.line_len] = 0;
		if (R.state == R_CHALLENGE) { relay_answer(); if (R.state != R_WAIT_OK) return; }
		else if (strcmp(R.line, "OK") == 0)
		{
			R.state = R_WAITING;
			R.backoff = RELAY_BACKOFF_MIN;
			snprintf(R.status, sizeof(R.status), "connected, waiting for a client");
			sshd_log("relay: connected to %lu.%lu.%lu.%lu:%u", cfg.relay_ip >> 24, (cfg.relay_ip >> 16) & 255,
			         (cfg.relay_ip >> 8) & 255, cfg.relay_ip & 255, (unsigned)cfg.relay_port);
			if (!R.up) actk(K_OK, "relay connected (%lu.%lu.%lu.%lu:%u), waiting for logins", cfg.relay_ip >> 24,
			               (cfg.relay_ip >> 16) & 255, (cfg.relay_ip >> 8) & 255, cfg.relay_ip & 255,
			               (unsigned)cfg.relay_port);
			R.up = 1;
		}
		else { relay_drop("relay refused the secret"); return; }
	}
	if (R.state == R_WAITING ? now - R.since > RELAY_SILENCE : now - R.since > RELAY_HANDSHAKE)
		relay_drop(R.state == R_WAITING ? "relay went silent" : "handshake timed out");
}

static void serve_connection(void)
{
	static const sshd_callbacks cbs = {
		NULL, cb_send, cb_random, cb_auth_password, cb_auth_pubkey,
		cb_on_pty, cb_on_shell, cb_on_exec, cb_on_resize, cb_on_data, cb_on_eof, cb_log
	};
	uint8_t buf[2048];
	int done = 0;
	long closing_since = 0;   /* TickCount when the engine dropped the link */
	const char* why = "server stopping";
	long why_code = 0;
	long t_start = TickCount(), last_rx = t_start;
	int alive_sent = 0;

	S.tx_head = S.tx_len = S.rx_head = S.rx_len = S.tout_len = 0;
	S.esc_state = 0; S.utf8_need = 0;
	S.stdin_eof = 0;
	S.has_pty = S.cols = S.rows = 0;
	S.ended = 0;
	{
		/* with the password off, "password" is not even offered; through
		   the relay (the internet) it never is */
		sshd_callbacks cb = cbs;
		if (!cfg.have_pw || S.via_relay) cb.auth_password = NULL;
		S.conn = sshd_new(&cb, cfg.hostkey);
	}
	if (!S.conn) { set_error("out of memory"); return; }
	/* the client may never have more in flight than S.rx can hold;
	   sshd_mac_getkey() re-opens the window as the shell eats bytes */
	sshd_set_receive_window(S.conn, RX_SIZE);
	S.connections++;
	S.login_t0 = TickCount();
	sshd_start(S.conn);

	while (!done && !S.stop)
	{
		OTFlags flags = 0;
		OTResult r;

		/* send what the engine produced */
		while (S.tx_len > 0)
		{
			size_t chunk = TX_SIZE - S.tx_head;
			if (chunk > S.tx_len) chunk = S.tx_len;
			r = OTSnd(S.ep, S.tx + S.tx_head, chunk, 0);
			if (r > 0) { S.tx_head = (S.tx_head + r) % TX_SIZE; S.tx_len -= r; }
			else if (r == kOTFlowErr || r == kOTNoDataErr || r == 0) break;
			else if (r == kOTLookErr) break;
			else { why = "OTSnd error"; why_code = r; done = 1; break; }
		}

		if (sshd_is_closed(S.conn))
		{
			/* flush a final DISCONNECT message (max 3 s), then stop */
			if (closing_since == 0) closing_since = TickCount();
			why = "closed by ssh engine";
			if (S.tx_len == 0 || TickCount() - closing_since > 180) break;
			YieldToAnyThread();
			continue;
		}

		/* receive */
		r = OTRcv(S.ep, buf, sizeof(buf), &flags);
		if (r > 0)
		{
			last_rx = TickCount();
			alive_sent = 0;
			sshd_mac_entropy(&r, sizeof(r));
			if (sshd_feed(S.conn, buf, (size_t)r) < 0 && !sshd_is_closed(S.conn))
			{
				sshd_log("sshd_feed failed (%ld bytes in)", (long)r);
				sshd_disconnect(S.conn, "internal error");
			}
		}
		else if (r == kOTLookErr)
		{
			OTResult ev = OTLook(S.ep);
			if (ev == T_ORDREL) { OTRcvOrderlyDisconnect(S.ep); why = "client closed TCP"; done = 1; }
			else if (ev == T_DISCONNECT) { OTRcvDisconnect(S.ep, NULL); why = "TCP reset"; done = 1; }
		}
		else if (r != kOTNoDataErr && r != 0)
		{
			why = "OTRcv error"; why_code = r;
			done = 1;
		}

		if (!done && !sshd_is_closed(S.conn))
		{
			long now = TickCount();
			if (!sshd_is_authenticated(S.conn))
			{
				if (now - t_start > LOGIN_GRACE)
				{
					sshd_log("no login within %ld s", LOGIN_GRACE / 60);
					sshd_disconnect(S.conn, "login grace time exceeded");
				}
			}
			else if (now - last_rx > ALIVE_INTERVAL * (alive_sent + 1))
			{
				if (alive_sent >= ALIVE_MAX)
				{
					sshd_log("client did not answer %d keepalives", ALIVE_MAX);
					sshd_disconnect(S.conn, "client not responding");
				}
				else
				{
					sshd_keepalive(S.conn);
					alive_sent++;
				}
			}
		}

		busy_poll();
		relay_poll();
		YieldToAnyThread();
	}

	if (why_code) sshd_log("connection closed: %s (%ld)", why, why_code);
	else sshd_log("connection closed: %s", why);
	OTSndOrderlyDisconnect(S.ep);
	sshd_free(S.conn);
	S.conn = NULL;
	S.closed_pending = 1;
}


static pascal void* server_thread(void* arg)
{
	OSStatus err;
	InetAddress addr;
	TBind req;
	int tries;

	S.listener = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, NULL, &err);
	if (err != noErr) { sshd_log("OTOpenEndpoint failed (%ld)", (long)err); set_error("could not open TCP endpoint"); goto out; }

	OTSetBlocking(S.listener);
	OTInitInetAddress(&addr, cfg.port, kOTAnyInetAddress);
	req.addr.buf = (UInt8*)&addr;
	req.addr.len = sizeof(addr);
	req.addr.maxlen = sizeof(addr);
	req.qlen = 1;
	/* the port may still be held by the previous SevenTTY version that is
	   quitting (see "sshd quit"): retry once a second for S.bind_tries s
	   (30; the daemon 120, as TCP/IP may still be starting at boot).  OT
	   may also bind a different port than asked, so check what we got. */
	for (tries = 0; ; tries++)
	{
		TBind ret;
		InetAddress raddr;
		memset(&raddr, 0, sizeof(raddr));
		ret.addr.buf = (UInt8*)&raddr;
		ret.addr.len = 0;
		ret.addr.maxlen = sizeof(raddr);
		ret.qlen = 0;
		err = OTBind(S.listener, &req, &ret);
		if (err == noErr && raddr.fPort == cfg.port)
		{
			if (tries > 0) S.took_over = 1;
#ifdef SSHD_DAEMON
			/* bound at once: nobody handed the port over, and no later
			   takeover in this process is a first launch */
			else legacy_quit_ok = 0;
#endif
			break;
		}
		if (err == noErr) OTUnbind(S.listener);
		if (S.stop || tries >= S.bind_tries) { set_error("could not bind port (in use?)"); goto out; }
		if (tries == 0) { sshd_log("OTBind err %ld, got port %u", (long)err, (unsigned)raddr.fPort); set_error("port busy, retrying"); }
		{
			long t0 = TickCount();
			while (!S.stop && TickCount() - t0 < 60) YieldToAnyThread();
		}
	}
	OTSetNonBlocking(S.listener);
	S.last_error[0] = 0;
	S.listening = 1;
	S.listen_since = TickCount();
	sshd_log("listening on port %u", (unsigned)cfg.port);
	actk(K_INFO, "sshd listening on port %u%s", (unsigned)cfg.port, RELAY_ACTIVE ? ", connecting to the relay" : "");
	R.state = RELAY_ACTIVE ? R_IDLE : R_OFF;
	R.reset = 0;
	R.next_try = TickCount();
	R.backoff = RELAY_BACKOFF_MIN;
	snprintf(R.status, sizeof(R.status), RELAY_ACTIVE ? "connecting" : "off");
	if (hello_pending) { hello_pending = 0; send_hello(); }

	while (!S.stop)
	{
		TCall call;
		InetAddress caddr;
		OSStatus lerr;
		int via;

		memset(&call, 0, sizeof(call));
		call.addr.buf = (UInt8*)&caddr;
		call.addr.maxlen = sizeof(caddr);

		busy_finish();
		relay_poll();
		via = R.state == R_GO;
		if (via) lerr = noErr;
		else if (pend)
		{
			/* a caller that came while the previous login was live */
			pend = 0;
			call = pend_call;
			caddr = pend_addr;
			call.addr.buf = (UInt8*)&caddr;
			lerr = noErr;
		}
		else lerr = OTListen(S.listener, &call);
		if (lerr == kOTNoDataErr) { YieldToAnyThread(); continue; }
		if (lerr == kOTLookErr)
		{
			OTResult ev = OTLook(S.listener);
			if (ev == T_DISCONNECT) OTRcvDisconnect(S.listener, NULL);
			YieldToAnyThread();
			continue;
		}
		if (lerr != noErr) { YieldToAnyThread(); continue; }

		if (!via) sshd_mac_entropy(&caddr, sizeof(caddr));

		/* one login at a time.  serve_connection() runs on this thread,
		   so a new caller can only meet the previous login while the main
		   thread is still cleaning it up (sshd_mac_idle): wait up to 10 s
		   for that instead of turning back a quick reconnect. */
		{
			long t0 = TickCount();
			while ((S.session_idx >= 0 || S.closed_pending) && !S.stop &&
			       TickCount() - t0 < 600)
				YieldToAnyThread();
		}
		if (S.session_idx >= 0 || S.closed_pending)
		{
			sshd_log("busy: rejected a second connection");
			actk(K_WARN, "%s: turned away, another login is open", via ? "relay" : "a client");
			if (via) relay_drop("busy, relay client turned away");
			else OTSndDisconnect(S.listener, &call);
			continue;
		}

		if (via)
		{
			/* the relay has a client for us: acknowledge, then the link
			   is an ordinary ssh connection */
			if (!relay_send("g", 1)) { relay_drop("send failed"); continue; }
			S.ep = R.ep;
			R.ep = kOTInvalidEndpointRef;
			R.state = R_SERVING;
			snprintf(R.status, sizeof(R.status), "serving a client");
			S.via_relay = 1;
			S.peer_ip = 0;
			strcpy(S.peer, "relay");
			sshd_log("connection through the relay");
			serve_connection();
			OTCloseProvider(S.ep);
			S.ep = kOTInvalidEndpointRef;
			S.via_relay = 0;
			/* reconnect at once for the next client */
			R.state = RELAY_ACTIVE ? R_IDLE : R_OFF;
			R.next_try = TickCount();
			R.backoff = RELAY_BACKOFF_MIN;
			snprintf(R.status, sizeof(R.status), RELAY_ACTIVE ? "connecting" : "off");
			continue;
		}

		S.ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, NULL, &err);
		if (err != noErr) { sshd_log("OTOpenEndpoint (accept) failed (%ld)", (long)err); OTSndDisconnect(S.listener, &call); continue; }

		OTSetBlocking(S.listener);
		err = OTAccept(S.listener, S.ep, &call);
		OTSetNonBlocking(S.listener);
		if (err != noErr)
		{
			sshd_log("OTAccept failed (%ld)", (long)err);
			OTCloseProvider(S.ep);
			S.ep = kOTInvalidEndpointRef;
			continue;
		}
		OTSetNonBlocking(S.ep);

		{
			unsigned long ip = caddr.fHost;
			S.peer_ip = ip;
			snprintf(S.peer, sizeof(S.peer), "%lu.%lu.%lu.%lu",
			         (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
		}
		sshd_log("connection from %s", S.peer);

		serve_connection();

		OTCloseProvider(S.ep);
		S.ep = kOTInvalidEndpointRef;
	}

out:
	busy_close();
	relay_close();
	if (R.up) actk(SB.on ? K_INFO : K_WARN, "server stopped, relay disconnected");
	R.up = 0;
	R.state = R_OFF;
	snprintf(R.status, sizeof(R.status), "server stopped");
	close_ep(&S.listener);
	sshd_log("server thread exits");
	S.listening = 0;
	S.running = 0;
	return NULL;
}

/* ------------------------------------------------------------------ */
/* main thread                                                         */
/* ------------------------------------------------------------------ */

static int buffers_ok(void)
{
	if (!S.tx)   S.tx = (uint8_t*)NewPtr(TX_SIZE);
	if (!S.rx)   S.rx = (uint8_t*)NewPtr(RX_SIZE);
	if (!S.tout) S.tout = (uint8_t*)NewPtr(TOUT_SIZE);
	return S.tx && S.rx && S.tout;
}

static int make_hostkey(void)
{
	int i;
	UnsignedWide us;
	/* stir with scheduling jitter before creating a long-lived key */
	for (i = 0; i < 512; i++)
	{
		YieldToAnyThread();
		Microseconds(&us);
		sshd_mac_entropy(&us, sizeof(us));
	}
	pool_random(cfg.hostkey, 32);
	if (write_file(HKEY_FILE, cfg.hostkey, 32, 'skey') != 0) return 0;
	cfg.have_hostkey = 1;
	return 1;
}

static int other_copies(int ask_quit);
static int copies_of(OSType sig, int background, int ask_quit);

static int server_start(void)
{
	OSErr err;
	if (S.running) return 1;
	/* the rest of SevenTTY initializes OT lazily per command; we must too,
	   before the thread touches any OT call (also covers autostart) */
	if (InitOpenTransport() != noErr) { set_error("Open Transport not available"); return 0; }
	if (!buffers_ok()) { set_error("out of memory"); return 0; }
	if (!cfg.have_hostkey && !cfg.seeded)
	{
		/* the pool holds only timing until someone adds real randomness;
		   a host key made from that could be guessed */
		set_error("no host key, and sshd seed has never run");
		return 0;
	}
	if (!cfg.have_hostkey)
	{
		sshd_log("generating host key");
		if (!make_hostkey()) { set_error("could not save host key"); return 0; }
	}
#ifdef SSHD_DAEMON
	/* another daemon or a terminal (an old one with its own server) runs:
	   it may hold port 22 until its "sshd handover" login ends */
	S.bind_tries = other_copies(0) > 0 || copies_of(TERMINAL_CREATOR, 0, 0) > 0
	               ? BIND_TRIES_HANDOVER : BIND_TRIES_DAEMON;
#endif
	sshd_log("starting server (port %u, %d keys, password %s, port retries %d s)", (unsigned)cfg.port,
	         cfg.nkeys, cfg.have_pw ? "set" : "none", S.bind_tries);
	S.stop = 0;
	S.running = 1;
	err = NewThread(kCooperativeThread, server_thread, NULL, THREAD_STACK,
	                kCreateIfNeeded, NULL, &S.tid);
	if (err != noErr) { S.running = 0; set_error("could not create thread"); return 0; }
	save_seed();
	return 1;
}

static void server_stop(void)
{
	long t0 = TickCount();
	if (!S.running) return;
	sshd_log("stopping server");
	S.stop = 1;
	if (S.conn) sshd_disconnect(S.conn, "server shutting down");
	while (S.running && TickCount() - t0 < 300) YieldToAnyThread();
	if (S.running) sshd_log("server thread did not stop within 5 s");
	S.tid = kNoThreadID;
}

/* push one decoded key into the shell.  k = (vkeycode << 8) | charcode,
   the same layout as EventRecord.message. */
static void deliver_key(int k)
{
	if (S.session_idx < 0 || !sessions[S.session_idx].in_use) return;
	shell_input(S.session_idx, (unsigned char)(k & 0xFF), 0, (unsigned char)((k >> 8) & 0xFF));
}

/* Mac virtual key codes, so the shell can tell End (charcode 4) from
   Ctrl-D and arrows from Ctrl-\ ] ^ _ */
#define VK(vk, ch)   (((vk) << 8) | (ch))
#define KEY_UP       VK(0x7E, 0x1E)
#define KEY_DOWN     VK(0x7D, 0x1F)
#define KEY_RIGHT    VK(0x7C, 0x1D)
#define KEY_LEFT     VK(0x7B, 0x1C)
#define KEY_HOME     VK(0x73, 0x01)
#define KEY_END      VK(0x77, 0x04)
#define KEY_FWDDEL   VK(0x75, 0x7F)

/* terminal input bytes (UTF-8 + VT100 escapes) -> Mac keys */
static int decode_byte(unsigned char b)
{
	/* returns (vkeycode << 8) | charcode, -1 for "need more", -2 for "ignore" */
	if (S.utf8_need > 0)
	{
		if ((b & 0xC0) != 0x80) { S.utf8_need = 0; return '?'; }
		S.utf8_cp = (S.utf8_cp << 6) | (b & 0x3F);
		if (--S.utf8_need > 0) return -1;
		return shell_unicode_to_macroman(S.utf8_cp);
	}
	switch (S.esc_state)
	{
	case 1:
		if (b == '[') { S.esc_state = 2; S.esc_num = 0; return -1; }
		if (b == 'O') { S.esc_state = 3; return -1; }
		S.esc_state = 0;
		return b;                 /* lost ESC; deliver the char */
	case 2:
		if (b >= '0' && b <= '9') { S.esc_num = S.esc_num * 10 + (b - '0'); return -1; }
		if (b == ';') return -1;
		S.esc_state = 0;
		switch (b)
		{
		case 'A': return KEY_UP;
		case 'B': return KEY_DOWN;
		case 'C': return KEY_RIGHT;
		case 'D': return KEY_LEFT;
		case 'H': return KEY_HOME;
		case 'F': return KEY_END;
		case '~':
			if (S.esc_num == 1 || S.esc_num == 7) return KEY_HOME;
			if (S.esc_num == 4 || S.esc_num == 8) return KEY_END;
			if (S.esc_num == 3) return KEY_FWDDEL;
			return -2;
		}
		return -2;
	case 3:
		S.esc_state = 0;
		switch (b)
		{
		case 'A': return KEY_UP;    case 'B': return KEY_DOWN;
		case 'C': return KEY_RIGHT; case 'D': return KEY_LEFT;
		case 'H': return KEY_HOME;  case 'F': return KEY_END;
		}
		return -2;
	}
	if (b == 0x1B) { S.esc_state = 1; return -1; }
	if (b == 0x7F) return 0x08;           /* terminals send DEL for backspace */
	if (b == 0x05) return KEY_END;        /* ctrl-E = end of line (not ctrl-D!) */
	if (b == 0x01) return KEY_HOME;       /* ctrl-A = start of line */
	if (b == '\n') return -2;             /* CR is the line ending */
	if (b >= 0xC0 && b < 0xE0) { S.utf8_cp = b & 0x1F; S.utf8_need = 1; return -1; }
	if (b >= 0xE0 && b < 0xF0) { S.utf8_cp = b & 0x0F; S.utf8_need = 2; return -1; }
	if (b >= 0xF0) { S.utf8_cp = b & 0x07; S.utf8_need = 3; return -1; }
	if (b >= 0x80) return -2;
	return b;
}

int sshd_mac_getkey(int session_idx)
{
	/* not the login's session: touch nothing. During auth (the engine
	   yields in cb_auth_password) S.session_idx is -1, so a caller in
	   another thread never runs flush_output or sshd_consumed then */
	if (session_idx < 0 || session_idx != S.session_idx) return -1;
	flush_output();
	while (session_idx == S.session_idx && S.rx_len > 0)
	{
		unsigned char b = S.rx[S.rx_head];
		int k;
		S.rx_head = (S.rx_head + 1) % RX_SIZE;
		S.rx_len--;
		if (S.conn) sshd_consumed(S.conn, 1);  /* re-open the window */
		k = decode_byte(b);
		if (k >= 0) return k;
	}
	return -1;
}

int sshd_mac_stdin(int session_idx, unsigned char* buf, size_t max)
{
	size_t n = 0;
	if (session_idx < 0 || session_idx != S.session_idx || !S.exec_mode) return -2;
	if (!S.conn) return -3;
	while (n < max && S.rx_len > 0)
	{
		size_t chunk = RX_SIZE - S.rx_head;
		if (chunk > S.rx_len) chunk = S.rx_len;
		if (chunk > max - n) chunk = max - n;
		memcpy(buf + n, S.rx + S.rx_head, chunk);
		S.rx_head = (S.rx_head + chunk) % RX_SIZE;
		S.rx_len -= chunk;
		n += chunk;
	}
	if (n > 0) { sshd_consumed(S.conn, n); return (int)n; }
	return S.stdin_eof ? -1 : 0;
}

/* Hardware commands over ssh. Reads (peek, poll, pcicfg reads, vramdump)
   are always allowed, at the Mac, from the LAN and through the relay: a
   key holder can run any program anyway, so a gate only guards against
   mistakes, and those are writes. Writes (poke, membuf, pcicfg write)
   over ssh need "sshd hw on", set at the Mac, and a private address;
   never through the relay. */
int sshd_mac_hw_allowed(int session_idx, int write, char* why, size_t why_len)
{
	unsigned long ip = S.peer_ip;
	int lan;
	if (!sshd_mac_is_remote(session_idx)) return 1;
	if (!write) return 1;
	if (!cfg.hw)
	{
		snprintf(why, why_len, "writes over ssh are off; turn them on at the Mac with 'sshd hw on'");
		return 0;
	}
	if (S.via_relay)
	{
		snprintf(why, why_len, "writes only from the local network, never through the relay");
		return 0;
	}
	lan = (ip >> 24) == 10 || (ip >> 24) == 127 ||
	      (ip >> 20) == ((172UL << 4) | 1) ||          /* 172.16.0.0/12 */
	      (ip >> 16) == ((192UL << 8) | 168) ||        /* 192.168.0.0/16 */
	      (ip >> 16) == ((169UL << 8) | 254);          /* 169.254.0.0/16 */
	if (!lan)
	{
		snprintf(why, why_len, "only from the local network (client is %s)", S.peer);
		return 0;
	}
	return 1;
}

void sshd_mac_logline(const char* msg) { sshd_log("%s", msg); }

const char* sshd_mac_last_error(void) { return S.last_error; }

/* configured to serve: autostart on and a password or key set */
int sshd_mac_wants_server(void) { return cfg.autostart && (cfg.have_pw || cfg.nkeys > 0); }

void sshd_mac_activity(int level, const char* text)
{
	act_add(level >= 2 ? K_FAIL : level == 1 ? K_WARN : K_INFO, 0, text);
}

int sshd_mac_active(void) { return S.conn != NULL || S.closed_pending; }

/* session_teardown(): a session is going away. For the login's own
   session sshd_mac_idle ends the login on its next pass; this replaces
   polling in_use, which missed a slot that new_session() had already
   handed out again. Safe to call twice. */
void sshd_mac_session_closed(int session_idx)
{
	if (session_idx < 0) return;
	if (session_idx == S.session_idx)
	{
		S.session_idx = -1;
		S.ended = 1;
		/* "exit" and Ctrl-D return the last status; a tab closed at
		   the Mac (Cmd-W, close box) returns 0 */
		S.ended_status = S.shell_exit ? shell_get_status(session_idx) : 0;
		S.shell_exit = 0;
	}
	if (session_idx == A.tab) A.tab = -1;
}

/* shell_close_tab(): the login's session ends by "exit" or Ctrl-D, so
   its teardown reports the last status to the client */
void sshd_mac_shell_exit(int session_idx)
{
	if (session_idx >= 0 && session_idx == S.session_idx) S.shell_exit = 1;
}

int sshd_mac_running(void) { return S.running; }

int sshd_mac_has_tty(int session_idx)
{
	return session_idx >= 0 && session_idx == S.session_idx && S.conn != NULL && S.has_pty;
}

int sshd_mac_rows(int session_idx)
{
	if (session_idx < 0 || session_idx != S.session_idx || !S.has_pty) return 0;
	return S.rows;
}

int sshd_mac_is_remote(int session_idx)
{
	return session_idx >= 0 && session_idx == S.session_idx;
}

/* no more keys can come for this session: the client disconnected (the
   server thread clears S.conn), an ssh exec's stdin has ended, or the
   session is no longer the ssh one */
int sshd_mac_no_keys(int session_idx)
{
	if (session_idx < 0 || session_idx != S.session_idx) return 1;
	if (S.rx_len > 0) return 0;
	return S.conn == NULL || (S.exec_mode && S.stdin_eof);
}

/* move buffered shell output into the SSH channel */
static void flush_output(void)
{
	size_t free_tx, n;
	if (!S.conn || S.tout_len == 0) return;
	free_tx = TX_SIZE - S.tx_len;
	if (free_tx < TX_RESERVE) return;
	n = sshd_write(S.conn, S.tout, S.tout_len);
	if (n > 0)
	{
		memmove(S.tout, S.tout + n, S.tout_len - n);
		S.tout_len -= n;
	}
}

static int push_output(const char* utf8, size_t len);

void sshd_mac_output(int session_idx, const char* utf8, size_t len)
{
	/* shell_init() prints banner + prompt before new_session() returns */
	if (S.opening && S.session_idx < 0 && session_idx >= 0 && sessions[session_idx].remote)
		S.session_idx = session_idx;
	if (session_idx != S.session_idx || session_idx < 0) return;
	if (S.raw_out) return;   /* binary stdout in progress: no terminal text mixed in */
	push_output(utf8, len);
}

int sshd_mac_write_raw(int session_idx, const void* data, size_t len)
{
	int r;
	if (session_idx < 0 || session_idx != S.session_idx || !S.exec_mode) return -2;
	S.raw_out = 1;
	r = push_output((const char*)data, len);
	S.raw_out = 0;
	return r;
}

/* into the channel, waiting while it is full; 0 = all sent, -1 = gave up */
static int push_output(const char* utf8, size_t len)
{
	long t0 = TickCount();
	while (len > 0)
	{
		size_t room = TOUT_SIZE - S.tout_len, n = len < room ? len : room;
		if (!S.conn) return -1;  /* connection gone: drop */
		if (n > 0)
		{
			memcpy(S.tout + S.tout_len, utf8, n);
			S.tout_len += n; utf8 += n; len -= n;
			t0 = TickCount();
		}
		flush_output();
		if (len > 0)
		{
			/* backpressure: let the server thread send */
			YieldToAnyThread();
			if (TickCount() - t0 > 60 * 30) return -1; /* stuck 30 s: give up */
		}
	}
	return 0;
}

#ifdef SSHD_DAEMON

/* no tabs in the background sshd: nothing to give back */
static void restore_prev_tab(void)
{
	S.prev_sid = -1;
}

#else

static int pick_window(void)
{
	if (num_windows > 0 && windows[active_window].in_use) return active_window;
	{
		int i;
		for (i = 0; i < MAX_WINDOWS; i++) if (windows[i].in_use) return i;
	}
	return new_window();
}

/* after an ssh tab closed: back to the tab that was active before it */
static void restore_prev_tab(void)
{
	int sid = S.prev_sid;
	struct window_context* wc;
	S.prev_sid = -1;
	if (sid < 0 || !sessions[sid].in_use) return;
	wc = window_for_session(sid);
	if (wc) act_show(wc, sid);
}

#endif /* SSHD_DAEMON */

/* both kinds of login session are open: the activity bookkeeping */
static void remote_session_opened(int exec_mode)
{
	/* an address fits; %.*s tells the compiler so */
	snprintf(S.act_src, sizeof(S.act_src), "%.*s", (int)sizeof(S.act_src) - 1, S.via_relay ? "relay" : S.peer);
	S.act_name[0] = 0;
	if (!exec_mode) { actk(K_INFO, "%s: login, shell", S.act_src); S.act_shell = 1; }
	A_remote_seen = 1;
	if (S.via_relay) A.front = 1;
}

#ifdef SSHD_DAEMON

/* the background sshd: shell logins and exec commands both run in a
   session without window, tab, vterm or scrollback; a shell login gets
   a command history */
static void open_remote_session(int exec_mode)
{
	int idx;
	sshd_log("opening %s session", exec_mode ? "exec" : "shell");
	S.prev_sid = -1;
	S.shell_exit = 0;
	shell_next_session_remote(exec_mode ? 2 : 1);
	S.opening = 1;
	idx = new_headless_session(!exec_mode);
	S.opening = 0;
	shell_next_session_remote(0);
	if (idx < 0) { sshd_log("no free session"); S.session_idx = -1; sshd_disconnect(S.conn, "no free session"); return; }
	S.session_idx = idx;
	snprintf(sessions[idx].tab_label, sizeof(sessions[idx].tab_label), "ssh %s", S.peer);
	remote_session_opened(exec_mode);
}

#else

static void open_remote_session(int exec_mode)
{
	int wid = pick_window();
	int idx;
	if (wid < 0) { sshd_log("could not open a window"); sshd_disconnect(S.conn, "could not open a window"); return; }
	sshd_log("opening %s tab", exec_mode ? "exec" : "shell");
	S.prev_sid = windows[wid].num_sessions > 0 ? windows[wid].session_ids[windows[wid].active_session_idx] : -1;

	shell_next_session_remote(exec_mode ? 2 : 1);
	S.shell_exit = 0;
	S.opening = 1;
	idx = new_session(&windows[wid], SESSION_LOCAL);
	S.opening = 0;
	shell_next_session_remote(0);
	if (idx < 0) { sshd_log("no free session"); S.session_idx = -1; sshd_disconnect(S.conn, "no free session"); return; }
	S.session_idx = idx;
	snprintf(sessions[idx].tab_label, sizeof(sessions[idx].tab_label),
	         "ssh %s", S.peer);
	/* new_session() titled the window with the tab's first name */
	if (windows[wid].session_ids[windows[wid].active_session_idx] == idx)
		set_window_title(windows[wid].win, sessions[idx].tab_label, strlen(sessions[idx].tab_label));
	windows[wid].needs_redraw = 1;
	remote_session_opened(exec_mode);
}

#endif /* SSHD_DAEMON */

/* "sshd exec headless on": an exec runs in a session without window,
   tab, vterm or scrollback; its output goes only to the client, and
   the activity tab gets its line as before. No window is needed. */
static void open_exec_session(void)
{
	int idx;
	sshd_log("opening exec (no tab)");
	S.prev_sid = -1;   /* no tab of ours to give back */

	S.shell_exit = 0;
	shell_next_session_remote(2);
	S.opening = 1;
	idx = new_headless_session(0);
	S.opening = 0;
	shell_next_session_remote(0);
	if (idx < 0) { sshd_log("no free session"); S.session_idx = -1; sshd_disconnect(S.conn, "no free session"); return; }
	S.session_idx = idx;
	remote_session_opened(1);
}

/* ------------------------------------------------------------------ */
/* window titles and the blinking menu bar icon                        */
/* ------------------------------------------------------------------ */

static char title_status[48];

const char* sshd_mac_title_status(void) { return title_status; }

/* The first key typed at the Mac after remote work: a line above the
   prompt with what happened since the last local key (or today), so whoever
   sits at the Mac sees it.  Only at an empty prompt, so nothing being typed
   is disturbed; otherwise it waits for the next empty prompt. */
static long away_since_tod;    /* seconds of the day of the last local key (or launch), 0 = midnight */
static char away_day[11];

/* at launch: the first summary starts here, not at midnight (lines from
   an earlier run, or from a daemon before this launch, are not news) */
static void away_reset(void)
{
	unsigned long secs;
	DateTimeRec d;
	GetDateTime(&secs);
	SecondsToDate(secs, &d);
	act_today(away_day);
	away_since_tod = d.hour * 3600L + d.minute * 60L + d.second;
}

void sshd_mac_local_key(int idx)
{
	unsigned long secs;
	DateTimeRec d;
	char day[11];
	GetDateTime(&secs);
	SecondsToDate(secs, &d);
	act_today(day);
	if (strcmp(day, away_day) != 0) { strcpy(away_day, day); away_since_tod = 0; }
#ifndef SSHD_DAEMON
	act_tail(0);
#endif
	if (A_remote_seen)
	{
		char sum[ACT_WIDTH], line[ACT_WIDTH + 96];
		if (sessions[idx].shell_line_len != 0 || sessions[idx].worker_mode != WORKER_NONE) return;
		group_flush();
		act_flush();
		act_summary(day, away_since_tod, 1, sum, sizeof(sum));
		A_remote_seen = 0;
		if (sum[0])
		{
			snprintf(line, sizeof(line), "\r\033[K\033[36m[since %02ld:%02ld over ssh: %s. See the sshd activity tab.]\033[0m\r\n",
			         away_since_tod / 3600, (away_since_tod / 60) % 60, sum);
			shell_write(idx, line);
			shell_prompt(idx);
		}
	}
	away_since_tod = d.hour * 3600L + d.minute * 60L + d.second;
}

/* 16x16 'SICN': a mast with radio waves, blinks in the menu bar (by the
   application menu) while someone uses the Mac through the relay */
static const unsigned short relay_sicn[16] = {
	0x0000, 0x0000, 0x2004, 0x4002, 0x4422, 0x8811, 0x8991, 0x8991,
	0x8991, 0x45A2, 0x4182, 0x2184, 0x0180, 0x03C0, 0x07E0, 0x0000
};
#define BLINK_AFTER (30L * 60)   /* keep blinking 30 s after the last relay login */
static NMRec nm;
static Handle nm_icon;
static int nm_on;
static long relay_seen;          /* TickCount of the last relay login, 0 = none */

/* The background sshd writes its title status to this file (one line,
   empty when there is nothing to say, and at quit); a terminal under it
   shows the text in its window titles. */
#define STATUS_FILE "SevenTTY sshd status"

#ifndef SSHD_DAEMON

static char ext_status[48];      /* the background sshd's status, "" = none */
static long ext_next;            /* TickCount of the next look at the file */
static long ext_len = -1;        /* the file as last read: length, */
static unsigned long ext_mdat;   /* modification date */
static unsigned long ext_read_at;  /* and when it was read (GetDateTime) */

/* once a second while a background sshd is installed: its status file,
   read again only when it changed.  "" when no daemon runs, so one that
   quit or crashed leaves no stale "relay connected" behind. */
static void ext_status_poll(void)
{
	long now = TickCount(), len, n;
	unsigned long mdat;
	char buf[sizeof(ext_status)];
	if (now - ext_next < 0) return;
	ext_next = now + 60;
	if (!daemon_wait || sshd_daemon_present() != 2 || !pref_info(STATUS_FILE, &len, &mdat))
	{
		ext_status[0] = 0;
		ext_len = -1;
		return;
	}
	/* the date counts whole seconds: a read in the second of the last
	   write may have come before it, so read again then */
	if (len == ext_len && mdat == ext_mdat && ext_read_at > mdat) return;
	GetDateTime(&ext_read_at);
	ext_len = len;
	ext_mdat = mdat;
	n = len > 0 ? read_file(STATUS_FILE, buf, sizeof(buf) - 1) : 0;
	if (n < 0) n = 0;
	buf[n] = 0;
	for (n = 0; buf[n]; n++)
		if ((unsigned char)buf[n] < ' ') { buf[n] = 0; break; }
	strcpy(ext_status, buf);
}

/* every window's title again, with the current status */
static void titles_refresh(void)
{
	int i;
	for (i = 0; i < MAX_WINDOWS; i++)
		if (windows[i].in_use && windows[i].win && windows[i].num_sessions > 0)
		{
			int sid = windows[i].session_ids[windows[i].active_session_idx];
			set_window_title(windows[i].win, sessions[sid].tab_label, strlen(sessions[sid].tab_label));
		}
}

#endif /* !SSHD_DAEMON */

static void status_poll(void)
{
	char now_status[48];
	long now = TickCount();
	int want;

	/* title */
	if (S.conn && S.session_idx >= 0)
		snprintf(now_status, sizeof(now_status), S.via_relay ? "ssh login via relay" : "ssh login from %s", S.peer);
	else if (S.running && RELAY_ACTIVE)
		snprintf(now_status, sizeof(now_status), "%s", R.up ? "relay connected" : "relay not connected");
	else if (SB.on)
		snprintf(now_status, sizeof(now_status), "handing over to a newer copy");
	else now_status[0] = 0;
#ifndef SSHD_DAEMON
	/* nothing of its own: the background sshd's, while it runs */
	ext_status_poll();
	if (!now_status[0]) strcpy(now_status, ext_status);
#endif
	if (strcmp(now_status, title_status) != 0)
	{
		strcpy(title_status, now_status);
#ifdef SSHD_DAEMON
		/* no windows here: the terminal reads it (ext_status_poll) */
		if (write_file(STATUS_FILE, title_status, (long)strlen(title_status), 'TEXT') != 0)
			sshd_log("could not write the status file");
#else
		titles_refresh();
#endif
	}

	/* menu bar icon */
	if (S.conn && S.via_relay) relay_seen = now;
	want = relay_seen && now - relay_seen < BLINK_AFTER;
	if (want && !nm_on)
	{
		if (!nm_icon)
		{
			nm_icon = NewHandle(sizeof(relay_sicn));
			if (nm_icon) memcpy(*nm_icon, relay_sicn, sizeof(relay_sicn));
		}
		if (nm_icon)
		{
			memset(&nm, 0, sizeof(nm));
			nm.qType = nmType;
			nm.nmMark = 0;
			nm.nmIcon = nm_icon;
			nm.nmSound = NULL;    /* silent */
			nm.nmStr = NULL;
			nm.nmResp = NULL;
			if (NMInstall(&nm) == noErr) nm_on = 1;
		}
	}
	else if (!want && nm_on)
	{
		NMRemove(&nm);
		nm_on = 0;
	}
}

/* ------------------------------------------------------------------ */
/* handover between versions ("sshd handover", update scripts)        */
/* ------------------------------------------------------------------ */

/* The old copy stops its server after logout but keeps running.  The new
   copy (already launched, waiting for the port) binds port 22, and once
   it is reachable (relay link up, if a relay is on) it asks the old copy
   to quit.  If that does not happen in time, the old copy asks the new
   one to quit and takes the server back, so a broken version cannot lock
   out a user who is only reachable through the relay. */
#define HANDOVER_DEFAULT 120   /* s */
#define HANDOVER_QUIT_WAIT (20L * 60)


/* the Startup Items alias (startitem_create, further down) */
#ifdef SSHD_DAEMON
/* its own name: older terminals only repoint an alias named
   "SevenTTY sshd".  DAEMON_STARTITEM 0: the daemon makes no startup
   item until its boot behaviour has passed its tests on a Mac
   (MACTEST.md M4.6 and M4.7) */
#define STARTITEM_NAME "SevenTTY sshd daemon"
#ifndef DAEMON_STARTITEM
#define DAEMON_STARTITEM 0
#endif
#else
#define STARTITEM_NAME "SevenTTY sshd"
#define DAEMON_STARTITEM 1
#endif
static int startitem_exists(void);
static OSErr startitem_create(void);

/* The alias an older SevenTTY made, "SevenTTY sshd", while it ran sshd
   itself.  In the daemon: 1 = it is in Startup Items and is an alias to
   a SevenTTY (the Finder and startitem_create give an alias the creator
   of what it points at; the file is not resolved, so no volume is
   mounted and no dialog can come up).  spec may be NULL.  Always 0 in
   the terminal, where that name is its own alias. */
#define LEGACY_STARTITEM "SevenTTY sshd"
static int legacy_alias(FSSpec* spec)
{
#ifdef SSHD_DAEMON
	short vref;
	long dir;
	Str255 pname;
	FSSpec tmp;
	FInfo fi;
	if (!spec) spec = &tmp;
	if (FindFolder(kOnSystemDisk, kStartupFolderType, kDontCreateFolder, &vref, &dir) != noErr) return 0;
	c2pstr_n(pname, LEGACY_STARTITEM);
	if (FSMakeFSSpec(vref, dir, pname, spec) != noErr) return 0;
	if (FSpGetFInfo(spec, &fi) != noErr) return 0;
	return (fi.fdFlags & kIsAlias) != 0 && fi.fdCreator == TERMINAL_CREATOR;
#else
	(void)spec;
	return 0;
#endif
}

/* once the daemon's own alias is made: the old one goes, or the Mac
   would start the terminal at boot too */
static void legacy_alias_remove(void)
{
	FSSpec spec;
	if (!legacy_alias(&spec)) return;
	if (FSpDelete(&spec) != noErr) { sshd_log("could not remove the old startup item '" LEGACY_STARTITEM "'"); return; }
	FlushVol(NULL, spec.vRefNum);
	sshd_log("removed the old startup item '" LEGACY_STARTITEM "' (it started SevenTTY)");
	actk(K_INFO, "startup item: replaced the old SevenTTY alias");
}

/* other running processes with creator sig, either background-only ones
   (background 1) or ones with a user interface (0), not this one;
   ask_quit: send them a quit Apple event.  Returns how many there are. */
static int copies_of(OSType sig, int background, int ask_quit)
{
	ProcessSerialNumber psn, me;
	ProcessInfoRec info;
	Boolean same;
	int n = 0;

	MacGetCurrentProcess(&me);
	psn.highLongOfPSN = 0;
	psn.lowLongOfPSN = kNoProcess;
	while (GetNextProcess(&psn) == noErr)
	{
		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(info);
		if (GetProcessInformation(&psn, &info) != noErr) continue;
		if (info.processSignature != sig) continue;
		if (((info.processMode & modeOnlyBackground) != 0) != (background != 0)) continue;
		if (SameProcess(&psn, &me, &same) == noErr && same) continue;
		n++;
		if (ask_quit)
		{
			AEAddressDesc target;
			AppleEvent ev, reply;
			if (AECreateDesc(typeProcessSerialNumber, &psn, sizeof(psn), &target) == noErr)
			{
				if (AECreateAppleEvent(kCoreEventClass, kAEQuitApplication, &target,
				                       kAutoGenerateReturnID, kAnyTransactionID, &ev) == noErr)
				{
					AESend(&ev, &reply, kAENoReply, kAENormalPriority, kAEDefaultTimeout, NULL, NULL);
					AEDisposeDesc(&ev);
				}
				AEDisposeDesc(&target);
			}
		}
	}
	return n;
}

/* other running copies of this program: in the daemon only background
   copies (DAEMON.md step 7: a handover never quits a terminal, even if
   the two ever shared a creator), in the terminal only terminals */
static int other_copies(int ask_quit)
{
	return copies_of(daemon_self() ? DAEMON_CREATOR : TERMINAL_CREATOR, daemon_self(), ask_quit);
}

static void standby_begin(long secs)
{
	sshd_log("handover: server stopped; the new copy has %ld s to take over", secs);
	runlog_line("sshd handover: waiting %ld s for the new copy", secs);
	actk(K_INFO, "handover: server stopped, a newer copy has %ld s to take over", secs);
	SB.on = 1;                 /* before the stop: its relay line is no warning */
	server_stop();
	SB.until = TickCount() + secs * 60;
	SB.quit_at = 0;
}

#define AE_HAS_SERVER 'yild'   /* event class DAEMON_CREATOR: "I have port 22" */

#ifndef SSHD_DAEMON

/* A background sshd has the server: stand by no longer and leave the
   port, the files and the startup item to it.  SevenTTY keeps running,
   also with its last window hidden: the daemon has not yet served a
   login, and if it quits or dies, daemon_poll serves sshd again after
   DAEMON_GRACE, so the Mac stays reachable. */
static void yield_to_daemon(const char* how)
{
	SB.on = 0;
	daemon_wait = 1;
	daemon_absent_since = 0;
	sshd_log("handover: %s; not taking it back", how);
	runlog_line("sshd handover: %s", how);
	actk(K_INFO, "handover: %s", how);
}

/* The daemon sends this once it has taken port 22 over and is reachable
   (terminals_yield).  Handling it also tells the daemon that this is a
   terminal that knows about it: an older one, which has no handler, is
   asked to quit instead (only at the daemon's first launch). */
static pascal OSErr ae_has_server(const AppleEvent* ev, AppleEvent* reply, long refcon)
{
	(void)ev; (void)reply; (void)refcon;
	if (SB.on && !S.running) yield_to_daemon("the background sshd took over");
	else
	{
		daemon_wait = 1;           /* daemon_poll stops a server of ours */
		daemon_absent_since = 0;
	}
	return noErr;
}

#else /* SSHD_DAEMON */

/* runs on the main thread while AESend waits: the server thread (listener,
   relay keepalives, a new login) keeps running */
static pascal Boolean ae_wait_idle(EventRecord* ev, long* sleep, RgnHandle* rgn)
{
	(void)ev;
	YieldToAnyThread();
	*sleep = 6;
	*rgn = NULL;
	return false;
}

/* After a takeover (S.took_over): tell every terminal (creator 'SSH7',
   not background-only) that this daemon has port 22, and wait up to 3 s
   for each answer.  A terminal with this code ends its handover standby
   (ae_has_server).  One without a handler is older and would take the
   server back when its standby ends; quit_old: ask it to quit (the
   guards are the caller's).  A terminal that does not answer in time is
   left alone. */
static void terminals_yield(int quit_old)
{
	ProcessSerialNumber psn;
	ProcessInfoRec info;
	static AEIdleUPP idle_upp;
	if (!idle_upp) idle_upp = NewAEIdleUPP(ae_wait_idle);
	psn.highLongOfPSN = 0;
	psn.lowLongOfPSN = kNoProcess;
	while (GetNextProcess(&psn) == noErr)
	{
		AEAddressDesc target;
		AppleEvent ev, reply;
		OSErr err, herr = noErr;
		int unhandled;
		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(info);
		if (GetProcessInformation(&psn, &info) != noErr) continue;
		if (info.processSignature != TERMINAL_CREATOR || (info.processMode & modeOnlyBackground) != 0) continue;
		if (AECreateDesc(typeProcessSerialNumber, &psn, sizeof(psn), &target) != noErr) continue;
		err = AECreateAppleEvent(DAEMON_CREATOR, AE_HAS_SERVER, &target, kAutoGenerateReturnID,
		                         kAnyTransactionID, &ev);
		if (err != noErr) { AEDisposeDesc(&target); continue; }
		reply.descriptorType = typeNull;
		reply.dataHandle = NULL;
		err = AESend(&ev, &reply, kAEWaitReply | kAENeverInteract, kAENormalPriority, 3 * 60, idle_upp, NULL);
		if (err == noErr)
		{
			DescType t;
			Size sz;
			long e = 0;
			if (AEGetParamPtr(&reply, keyErrorNumber, typeLongInteger, &t, &e, sizeof(e), &sz) == noErr)
				herr = (OSErr)e;
		}
		unhandled = err == errAEEventNotHandled || herr == errAEEventNotHandled;
		sshd_log("handover: told a SevenTTY (%d): %s", (int)err,
		         err == noErr && herr == noErr ? "it stands by no longer"
		         : unhandled ? "older version, no answer to this" : "no answer");
		if (unhandled && quit_old)
		{
			AppleEvent q, qr;
			if (AECreateAppleEvent(kCoreEventClass, kAEQuitApplication, &target,
			                       kAutoGenerateReturnID, kAnyTransactionID, &q) == noErr)
			{
				AESend(&q, &qr, kAENoReply | kAENeverInteract, kAENormalPriority, kAEDefaultTimeout, NULL, NULL);
				AEDisposeDesc(&q);
				sshd_log("handover: asked the older SevenTTY to quit (first launch of the background sshd)");
				actk(K_INFO, "handover: asked the older SevenTTY to quit");
			}
		}
		if (reply.descriptorType != typeNull) AEDisposeDesc(&reply);
		AEDisposeDesc(&ev);
		AEDisposeDesc(&target);
	}
}

#endif /* SSHD_DAEMON */

static void handover_poll(void)
{
	long now = TickCount();

	/* new copy: reachable now?  Then the old one can go */
	if (S.took_over && S.running &&
	    (!RELAY_ACTIVE || R.state == R_WAITING || R.state == R_GO || R.state == R_SERVING))
	{
		int n;
		S.took_over = 0;
		n = other_copies(1);
		if (n)
		{
			sshd_log("handover: took over; asked %d older cop%s to quit", n, n == 1 ? "y" : "ies");
			actk(K_OK, "handover: took over from the older copy");
		}
#ifdef SSHD_DAEMON
		/* a terminal may have held the port: it stands by no longer.  An
		   older one (no answer to this) is asked to quit only at the
		   first launch of a daemon, when no other daemon ran: then it is
		   the copy that handed the server over (legacy_quit_ok) */
		terminals_yield(legacy_quit_ok);
		legacy_quit_ok = 0;
#endif
	}

	/* old copy, standing by */
	if (!SB.on) return;
	if (S.running) { SB.on = 0; return; }   /* "sshd start" typed meanwhile */
	if (now - SB.until < 0) return;
#ifndef SSHD_DAEMON
	if (!SB.quit_at && sshd_daemon_present() == 2)
	{
		/* a background sshd took over: it keeps the server, the settings
		   and the startup item.  daemon_poll notices if it goes away.
		   Only its marker left (it quit or died) is no reason to stay
		   down: then the server is taken back below. */
		yield_to_daemon("the background sshd has the server");
		return;
	}
#endif
	if (!SB.quit_at)
	{
		int n = other_copies(1);
		sshd_log("handover: no new copy took over; asked %d other cop%s to quit", n, n == 1 ? "y" : "ies");
		runlog_line("sshd handover: the new copy did not take over, taking the server back");
		actk(K_FAIL, "handover: no newer copy took over, taking the server back");
		SB.quit_at = now;
		return;
	}
	if (other_copies(0) > 0 && now - SB.quit_at < HANDOVER_QUIT_WAIT) return;
	SB.on = 0;
	if (DAEMON_STARTITEM && files_owned() && startitem_exists() && startitem_create() != noErr)
		sshd_log("could not take back the startup item");
	if (!daemon_self() && !files_owned())
	{
		/* a daemon is installed but does not run: serve, and leave the
		   port to it if it runs again (daemon_poll) */
		daemon_wait = 1;
		daemon_absent_since = TickCount();
	}
	sshd_log("handover: taking the server back");
	server_start();
}

/* A copy launched while another copy runs (an update: "sshd handover;
   open SevenTTY-test") leaves the startup item on the old copy until it
   has shown that it works: one authenticated login, or ALIAS_PROBATION
   ticks of listening.  If it never binds the port, the alias stays on
   the copy that is known to work. */
#define ALIAS_PROBATION (10L * 60 * 60)

static void alias_poll(void)
{
	OSErr e;
	if (!S.alias_pending || !S.running || !S.listening) return;
	if (!(S.conn && sshd_is_authenticated(S.conn)) &&
	    TickCount() - S.listen_since < ALIAS_PROBATION) return;
	S.alias_pending = 0;
	if (!files_owned()) return;        /* a daemon was installed meanwhile */
	if (!startitem_exists() && !legacy_alias(NULL)) return;   /* removed meanwhile */
	e = startitem_create();
	if (e != noErr) sshd_log("could not update the startup item (%d)", (int)e);
	else
	{
		sshd_log("startup item now points at this copy");
		actk(K_INFO, "startup item now points at this copy");
		legacy_alias_remove();
	}
}

#ifdef SSHD_DAEMON

/* At boot from Startup Items, Open Transport may still be loading
   TCP/IP or waiting for DHCP, so the first start can fail (no OT, no
   endpoint, port not bound in 2 minutes).  For BOOT_RETRY_SECS after
   launch the daemon tries again every 10 s, logging each distinct error
   once; then it gives up with a note.  A missing seed is no passing
   problem: noted at once. */
#define BOOT_RETRY_SECS  600L
#define BOOT_RETRY_EVERY (10L * 60)   /* ticks */
#define SEED_ERROR "no host key, and sshd seed has never run"
static long boot_next;
static int boot_done;

void sshd_mac_boot_retry(void)
{
	long now = TickCount();
	if (boot_done) return;
	if (S.running)
	{
		if (S.listening) { boot_done = 1; boot_retrying = 0; }   /* up: done */
		return;                                                    /* still binding */
	}
	if (!sshd_mac_wants_server()) { boot_done = 1; boot_retrying = 0; return; }   /* noted at launch */
	if (SB.on) return;                                           /* handing over */
	if (strcmp(S.last_error, SEED_ERROR) == 0)
	{
		boot_done = 1;
		boot_retrying = 0;
		daemon_note("SevenTTY sshd cannot make its host key: 'sshd seed' has never run. "
		            "Quit it (quit S7sd), run sshd seed in SevenTTY, open it again.");
		return;
	}
	if (now - boot_t0 > BOOT_RETRY_SECS * 60)
	{
		char m[160];
		boot_done = 1;
		boot_retrying = 0;
		snprintf(m, sizeof(m), "SevenTTY sshd could not start its server in %ld minutes: %s.",
		         BOOT_RETRY_SECS / 60, S.last_error[0] ? S.last_error : "unknown error");
		daemon_note(m);
		actk(K_FAIL, "sshd could not start: %s", S.last_error[0] ? S.last_error : "unknown error");
		return;
	}
	if (now - boot_next < 0) return;
	boot_next = now + BOOT_RETRY_EVERY;
	if (!boot_retrying)
	{
		boot_retrying = 1;
		sshd_log("server not running (%s): trying again every 10 s for up to %ld minutes",
		         S.last_error[0] ? S.last_error : "not started", BOOT_RETRY_SECS / 60);
	}
	server_start();
}

#endif /* SSHD_DAEMON */

/* The terminal while a background sshd is installed or ran (daemon_wait:
   set at launch and by a handover to it).  Checked every 2 s:
   - none installed any more (it quit and its marker was deleted): sshd
     is the terminal's again, with the settings as the daemon left them;
   - it runs: it owns the port.  A server the terminal runs meanwhile
     stops once no client is connected, so the daemon can bind;
   - installed but not running for DAEMON_GRACE (it quit or crashed,
     or nothing launched it after a restart: the daemon makes no
     startup item yet): the terminal serves, if autostart is on, so the
     Mac stays reachable.  The daemon still owns the files: no trims,
     seed saves or startup item here (files_owned). */
#define DAEMON_POLL  (2L * 60)        /* ticks */
#define DAEMON_GRACE (3L * 60 * 60)   /* ticks: 3 minutes */
static long daemon_poll_last;

static void daemon_poll(void)
{
	long now = TickCount();
	int d;
	if (!daemon_wait || now - daemon_poll_last < DAEMON_POLL) return;
	daemon_poll_last = now;
	d = sshd_daemon_present();
	if (d == 0)
	{
		daemon_wait = 0;
		if (S.running)
		{
			/* the settings in memory stay: reloading them under a live
			   server could change them under its thread */
			sshd_log("the background sshd is gone: sshd belongs to SevenTTY again (server already running)");
			return;
		}
		load_config();
		sshd_log("the background sshd is gone: sshd belongs to SevenTTY again, autostart %s",
		         cfg.autostart ? "on" : "off");
		if (cfg.autostart && (cfg.have_pw || cfg.nkeys > 0)) server_start();
		return;
	}
	if (d == 2)
	{
		daemon_absent_since = 0;
		if (S.running && !S.conn && !SB.on)
		{
			sshd_log("the background sshd runs: leaving the server to it");
			actk(K_INFO, "the background sshd runs: SevenTTY stops its server");
			server_stop();
		}
		return;
	}
	/* installed, not running */
	if (!daemon_absent_since) { daemon_absent_since = now; return; }
	if (S.running || SB.on || daemon_no_fallback) return;
	if (now - daemon_absent_since < DAEMON_GRACE) return;
	daemon_absent_since = now;   /* if the start fails: again after DAEMON_GRACE */
	if (!sshd_mac_wants_server()) return;
	sshd_log("the background sshd is installed but has not run for %ld minutes: SevenTTY serves sshd until it runs",
	         DAEMON_GRACE / 3600);
	actk(K_WARN, "the background sshd does not run: SevenTTY serves sshd meanwhile");
	server_start();
}

/* an exec command is done: its status to the client, and a line in the
   activity tab (none for "sshd note") */
static void exec_done(int status)
{
	S.exec_status = status;
	sshd_log("exec finished, status %d", status);
	if (!S.act_quiet) act_exec(S.act_src, S.act_name, status);
	S.act_quiet = 0;
	sshd_exit(S.conn, (uint32_t)status);
}

void sshd_mac_idle(void)
{
	int idx;

	daemon_poll();
	handover_poll();
	alias_poll();
	if (G.count && TickCount() - G.last > GROUP_GAP) group_flush();
#ifndef SSHD_DAEMON
	act_tail(0);     /* a background sshd's lines */
#endif
	act_flush();
	status_poll();
	idx = S.session_idx;

	if (!S.running && !S.closed_pending) return;

	if (S.conn && sshd_is_authenticated(S.conn))
	{
		if (S.want_shell && idx < 0)
		{
			S.want_shell = 0;
			S.exec_mode = 0;
			open_remote_session(0);   /* shell_init prints banner + prompt */
		}
		else if (S.want_exec && idx < 0)
		{
			S.want_exec = 0;
			S.exec_mode = 1;
			if (cfg.exec_headless) open_exec_session();
			else open_remote_session(1);
			if (S.session_idx >= 0)
			{
				/* only the command name: arguments may hold a password */
				char name[32]; int i;
				for (i = 0; i < 31 && S.exec_cmd[i] && S.exec_cmd[i] != ' '; i++) name[i] = S.exec_cmd[i];
				name[i] = 0;
				sshd_log("exec: %s", name);
				snprintf(S.act_name, sizeof(S.act_name), "%s", name);
				S.exec_status = 0;
				S.exec_running = 1;
				in_dispatch = 1;
				shell_run_command(S.session_idx, S.exec_cmd);
				in_dispatch = 0;
			}
		}
	}
	idx = S.session_idx;

	/* the session ended under us ("exit", Ctrl-D, or the tab was closed
	   at the Mac); its output is sent first, then its status */
	if (S.ended)
	{
		idx = -1;
		if (S.conn) flush_output();
		if (!S.conn || S.tout_len == 0)
		{
			S.ended = 0;
			restore_prev_tab();
			if (S.exec_mode)
			{
				S.exec_running = 0;
				sshd_log("exec ended its session");
				if (S.conn) exec_done(S.ended_status);
			}
			else
			{
				sshd_log("shell tab closed");
				if (S.conn) sshd_exit(S.conn, (uint32_t)S.ended_status);
			}
		}
	}

	/* keystrokes from the client; a worker thread that reads them itself
	   (key_reader) gets them from sshd_mac_getkey */
	if (idx >= 0 && !in_dispatch && !S.exec_mode && !sessions[idx].key_reader)
	{
		int k, budget = 64;
		in_dispatch = 1;
		while (budget-- > 0 && S.session_idx >= 0 && sessions[S.session_idx].in_use &&
		       (k = sshd_mac_getkey(S.session_idx)) >= 0)
			deliver_key(k);
		in_dispatch = 0;
	}

	flush_output();

	/* exec finished (including background workers like wget) */
	if (S.exec_mode && S.exec_running && S.session_idx >= 0 &&
	    sessions[S.session_idx].worker_mode == WORKER_NONE &&
	    !shell_chain_pending(S.session_idx) && !in_dispatch)
	{
		int sid = S.session_idx;
		S.exec_running = 0;
		flush_output();
		if (S.tout_len == 0 && S.conn)
		{
			exec_done(shell_get_status(sid));
			S.session_idx = -1;
			end_session(sid);
			restore_prev_tab();
		}
		else S.exec_running = 1;  /* try again next idle */
	}

	/* connection ended */
	if (S.closed_pending)
	{
		S.closed_pending = 0;
		S.ended = 0;
		save_seed_owned();
		if (S.session_idx >= 0)
		{
			int sid = S.session_idx;
			S.session_idx = -1;
			if (sessions[sid].in_use)
			{
				end_session(sid);   /* also a window's last tab */
				restore_prev_tab();
			}
		}
		if (S.act_shell)
		{
			char d[24];
			act_duration(d, sizeof(d), TickCount() - S.login_t0);
			actk(K_INFO, "%s: logout after %s", S.act_src, d);
			S.act_shell = 0;
			if (strcmp(S.act_src, "relay") == 0) A.front = 1;
		}
		S.want_shell = S.want_exec = S.exec_mode = S.exec_running = 0;
		S.has_pty = S.cols = S.rows = 0;
		if (S.quit_after) exit_requested = 1;
		else if (S.handover_after)
		{
			long h = S.handover_after;
			S.handover_after = 0;
			standby_begin(h);
		}
	}
}

/* ------------------------------------------------------------------ */
/* Startup Items alias, so SevenTTY (and sshd) start after a power cut  */
/* ------------------------------------------------------------------ */

static OSErr startitem_spec(FSSpec* spec)
{
	short vref; long dir; Str255 pname; OSErr err;
	err = FindFolder(kOnSystemDisk, kStartupFolderType, kCreateFolder, &vref, &dir);
	if (err != noErr) return err;
	c2pstr_n(pname, STARTITEM_NAME);
	return FSMakeFSSpec(vref, dir, pname, spec);
}

/* a Finder alias file pointing at the running copy of SevenTTY */
static OSErr startitem_create(void)
{
	ProcessSerialNumber psn;
	ProcessInfoRec info;
	FSSpec app, spec;
	AliasHandle alias = NULL;
	FInfo fi;
	short ref;
	OSErr err;

	if (!DAEMON_STARTITEM) return unimpErr;   /* not yet in the daemon */
	memset(&info, 0, sizeof(info));
	info.processInfoLength = sizeof(info);
	info.processAppSpec = &app;
	err = MacGetCurrentProcess(&psn);
	if (err == noErr) err = GetProcessInformation(&psn, &info);
	if (err != noErr) return err;
	err = startitem_spec(&spec);
	if (err != noErr && err != fnfErr) return err;
	if (err == noErr) FSpDelete(&spec);
	err = NewAlias(NULL, &app, &alias);
	if (err != noErr) return err;
	/* an alias carries the creator of what it points at */
	FSpCreateResFile(&spec, daemon_self() ? DAEMON_CREATOR : TERMINAL_CREATOR, 'adrp', smSystemScript);
	err = ResError();
	if (err != noErr) { DisposeHandle((Handle)alias); return err; }
	ref = FSpOpenResFile(&spec, fsRdWrPerm);
	if (ref == -1) { DisposeHandle((Handle)alias); return ResError(); }
	AddResource((Handle)alias, rAliasType, 0, "\p");
	err = ResError();
	if (err == noErr) WriteResource((Handle)alias);
	CloseResFile(ref);          /* also releases the alias handle */
	if (err != noErr) { DisposeHandle((Handle)alias); FSpDelete(&spec); return err; }
	if (FSpGetFInfo(&spec, &fi) == noErr)
	{
		fi.fdFlags |= kIsAlias;
		fi.fdFlags &= ~kHasBeenInited;
		FSpSetFInfo(&spec, &fi);
	}
	FlushVol(NULL, spec.vRefNum);
	return noErr;
}

static int startitem_exists(void)
{
	FSSpec spec;
	return startitem_spec(&spec) == noErr;
}

/* ------------------------------------------------------------------ */
/* first install (tools/setup_block.py)                                */
/* ------------------------------------------------------------------ */

/* tools/setup_block.py add appends a text block to the end of the app's data
   fork, after the code fragment (the Code Fragment Manager loads the
   fragment by the offsets in 'cfrg' and ignores what follows):

     #SevenTTY-setup-1
     id 3f9a...                    (applied once per id)
     key ssh-ed25519 AAAA... name  (added to the allowed keys)
     autostart 1
     startitem 1
     password -                    (no password login)
     seed 9c1f...                  (randomness for the host key)
     hello 192.0.2.10 8001         (report IP and host key there)
     #end

   So the first launch needs no typing: keys, settings and host key are
   set up, sshd starts, and "setup_block.py wait-hello" learns the
   address and host key. */

#define SETUP_MARK "#SevenTTY-setup-1"
#define SETUP_MAX  4096

static unsigned long hello_ip;
static unsigned short hello_port;
static int hello_pending, hello_sid = -1;

static int own_spec(FSSpec* app)
{
	ProcessSerialNumber psn;
	ProcessInfoRec info;
	memset(&info, 0, sizeof(info));
	info.processInfoLength = sizeof(info);
	info.processAppSpec = app;
	return MacGetCurrentProcess(&psn) == noErr && GetProcessInformation(&psn, &info) == noErr;
}

/* the text after the marker at the end of our data fork, or 0 */
static long read_setup(char* text, long max)
{
	static char buf[SETUP_MAX + 1];
	FSSpec app;
	short ref;
	long eof = 0, n, i, ml = (long)strlen(SETUP_MARK);
	if (!own_spec(&app) || FSpOpenDF(&app, fsRdPerm, &ref) != noErr) return 0;
	GetEOF(ref, &eof);
	n = eof < SETUP_MAX ? eof : SETUP_MAX;
	SetFPos(ref, fsFromStart, eof - n);
	if (FSRead(ref, &n, buf) != noErr && n <= 0) n = 0;
	FSClose(ref);
	buf[n] = 0;
	/* a block is the marker followed by a line break; the bare marker,
	   followed by a NUL, is this string constant in our own code */
	for (i = n - ml - 1; i >= 0; i--)
		if (memcmp(buf + i, SETUP_MARK, ml) == 0 && (buf[i + ml] == '\r' || buf[i + ml] == '\n'))
		{
			long len = n - i - ml;
			if (len > max - 1) len = max - 1;
			memcpy(text, buf + i + ml, len);
			text[len] = 0;
			return len;
		}
	return 0;
}

static int parse_ipv4(const char* s, unsigned long* ip)
{
	unsigned long a, b, c, d;
	if (sscanf(s, "%lu.%lu.%lu.%lu", &a, &b, &c, &d) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return 0;
	*ip = (a << 24) | (b << 16) | (c << 8) | d;
	return 1;
}

/* apply the block once (per id); 1 when something was applied */
static int apply_setup(void)
{
	static char text[SETUP_MAX + 1];
	char* line;
	char id[24] = "";
	int startitem = 0, changed = 0;

	if (read_setup(text, sizeof(text)) <= 0) return 0;
	/* first pass: the id decides whether this block is new */
	for (line = strtok(text, "\r\n"); line; line = strtok(NULL, "\r\n"))
	{
		if (strcmp(line, "#end") == 0) break;
		if (strncmp(line, "id ", 3) == 0) { strncpy(id, line + 3, sizeof(id) - 1); break; }
	}
	if (!id[0] || strcmp(id, cfg.setupid) == 0) return 0;
	read_setup(text, sizeof(text));
	for (line = strtok(text, "\r\n"); line; line = strtok(NULL, "\r\n"))
	{
		if (strcmp(line, "#end") == 0) break;
		if (strncmp(line, "key ", 4) == 0 && cfg.nkeys < MAX_KEYS)
		{
			uint8_t k[32]; char comment[48]; int i, have = 0;
			if (!parse_pubkey(line + 4, k, comment, sizeof(comment))) continue;
			for (i = 0; i < cfg.nkeys; i++) if (memcmp(cfg.keys[i], k, 32) == 0) have = 1;
			if (!have)
			{
				memcpy(cfg.keys[cfg.nkeys], k, 32);
				strcpy(cfg.key_comment[cfg.nkeys], comment);
				cfg.nkeys++;
			}
		}
		else if (strncmp(line, "seed ", 5) == 0)
		{
			/* randomness from the computer that made the block, so the
			   first launch can make a host key (see sshd seed) */
			sshd_mac_entropy(line + 5, strlen(line + 5));
			if (strlen(line + 5) >= 16) cfg.seeded = 1;
		}
		else if (strcmp(line, "autostart 1") == 0) cfg.autostart = 1;
		else if (strcmp(line, "password -") == 0) cfg.have_pw = 0;
		else if (strcmp(line, "startitem 1") == 0) startitem = 1;
		else if (strncmp(line, "hello ", 6) == 0)
		{
			char ip[32]; unsigned port = 0;
			if (sscanf(line + 6, "%31s %u", ip, &port) == 2 && port > 0 && port < 65536 &&
			    parse_ipv4(ip, &hello_ip))
			{
				hello_port = (unsigned short)port;
				hello_pending = 1;
			}
		}
	}
	strcpy(cfg.setupid, id);
	save_config();
	changed = 1;
	if (startitem)
	{
		OSErr e = startitem_create();
		if (e != noErr) sshd_log("setup: could not create the startup item (%d)", (int)e);
	}
	sshd_log("setup %s applied: %d key(s), autostart %s, password %s", id, cfg.nkeys,
	         cfg.autostart ? "on" : "off", cfg.have_pw ? "set" : "none");
	return changed;
}

static void url_encode(const char* in, char* out, size_t max)
{
	static const char hex[] = "0123456789ABCDEF";
	size_t o = 0;
	for (; *in && o + 4 < max; in++)
	{
		unsigned char c = (unsigned char)*in;
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')
			out[o++] = (char)c;
		else { out[o++] = '%'; out[o++] = hex[c >> 4]; out[o++] = hex[c & 15]; }
	}
	out[o] = 0;
}

/* report our address and host key to setup_block.py wait-hello (server thread, once) */
static void send_hello(void)
{
	InetInterfaceInfo info;
	EndpointRef ep;
	OSStatus err;
	TCall call;
	InetAddress addr;
	char ip[24] = "0.0.0.0", pk[128], pk_enc[256], fp[64], app[40], app_enc[100], req[600], msg[300];
	long t0;
	int connected = 0, sent = 0;

	if (OTInetGetInterfaceInfo(&info, kDefaultInetInterface) == noErr) OTInetHostToString(info.fAddress, ip);
	sshd_public_key_line(cfg.hostkey, pk);
	sshd_fingerprint(cfg.hostkey, fp);
	{
		StringPtr p = LMGetCurApName();
		int k = p[0] < 39 ? p[0] : 39;
		memcpy(app, p + 1, k); app[k] = 0;
	}
	if (hello_sid >= 0)
	{
		snprintf(msg, sizeof(msg), "\r\n\033[1;32m*** first install: sshd is running\r\n"
		         "*** address:  %s\r\n*** host key: %s\033[0m\r\n", ip, fp);
		shell_write(hello_sid, msg);
	}
	url_encode(pk, pk_enc, sizeof(pk_enc));
	url_encode(app, app_enc, sizeof(app_enc));
	snprintf(req, sizeof(req), "GET /hello?ip=%s&app=%s&key=%s HTTP/1.0\r\nHost: deploy\r\n\r\n", ip, app_enc, pk_enc);

	ep = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, NULL, &err);
	if (err != noErr) { sshd_log("hello: no endpoint (%ld)", (long)err); return; }
	if (OTBind(ep, NULL, NULL) != noErr) { OTCloseProvider(ep); sshd_log("hello: bind failed"); return; }
	OTSetNonBlocking(ep);
	OTInitInetAddress(&addr, hello_port, hello_ip);
	memset(&call, 0, sizeof(call));
	call.addr.buf = (UInt8*)&addr;
	call.addr.len = sizeof(addr);
	err = OTConnect(ep, &call, NULL);
	if (err == noErr) connected = 1;
	t0 = TickCount();
	while (!connected && (err == kOTNoDataErr || err == noErr) && TickCount() - t0 < 10 * 60)
	{
		OTResult ev = OTLook(ep);
		if (ev == T_CONNECT) { OTRcvConnect(ep, NULL); connected = 1; }
		else if (ev == T_DISCONNECT) { OTRcvDisconnect(ep, NULL); break; }
		else YieldToAnyThread();
	}
	if (connected)
	{
		size_t off = 0, len = strlen(req);
		t0 = TickCount();
		while (off < len && TickCount() - t0 < 5 * 60)
		{
			OTResult r = OTSnd(ep, req + off, len - off, 0);
			if (r > 0) off += (size_t)r; else YieldToAnyThread();
		}
		sent = off == len;
		/* give the answer a moment, then close */
		t0 = TickCount();
		while (TickCount() - t0 < 2 * 60)
		{
			char b[256]; OTFlags f = 0;
			OTResult r = OTRcv(ep, b, sizeof(b), &f);
			if (r == kOTLookErr) { OTResult ev = OTLook(ep); if (ev == T_ORDREL) { OTRcvOrderlyDisconnect(ep); break; }
			                       if (ev == T_DISCONNECT) { OTRcvDisconnect(ep, NULL); break; } }
			else if (r <= 0) YieldToAnyThread();
		}
		OTSndOrderlyDisconnect(ep);
	}
	OTUnbind(ep);
	OTCloseProvider(ep);
	sshd_log("hello to %lu.%lu.%lu.%lu:%u: %s", hello_ip >> 24, (hello_ip >> 16) & 255, (hello_ip >> 8) & 255,
	         hello_ip & 255, (unsigned)hello_port, sent ? "sent" : connected ? "send failed" : "no connection");
}

void sshd_mac_init(void)
{
	long n;
	uint8_t seed[32];
	UnsignedWide us;
	unsigned long secs;

	/* seed the pool: previous seed file + clocks */
	n = read_file(SEED_FILE, seed, 32);
	if (n > 0) sshd_mac_entropy(seed, (size_t)n);
	GetDateTime(&secs);
	Microseconds(&us);
	sshd_mac_entropy(&secs, sizeof(secs));
	sshd_mac_entropy(&us, sizeof(us));
	{
		long t = TickCount();
		sshd_mac_entropy(&t, sizeof(t));
	}

	load_config();
	away_reset();
#ifndef SSHD_DAEMON
	{
		/* a background sshd that took over port 22 says so (terminals_yield) */
		static AEEventHandlerUPP has_server_upp;
		if (!has_server_upp) has_server_upp = NewAEEventHandlerUPP(ae_has_server);
		AEInstallEventHandler(DAEMON_CREATOR, AE_HAS_SERVER, has_server_upp, 0, false);
	}
#endif
#ifdef SSHD_DAEMON
	S.bind_tries = BIND_TRIES_DAEMON;
	boot_t0 = TickCount();
	{
		/* the move from a SevenTTY with its own server: no marker yet */
		FSSpec mark;
		legacy_quit_ok = pref_spec(DAEMON_MARK_FILE, &mark) == fnfErr && other_copies(0) == 0;
	}
	{
		static const char mark[] = "The background sshd (SevenTTYd) is installed: SevenTTY leaves the sshd\r"
		                           "settings to it. 'sshd daemon forget' in SevenTTY deletes this file.\r";
		if (write_file(DAEMON_MARK_FILE, mark, sizeof(mark) - 1, 'TEXT') != 0)
			sshd_log("could not write the daemon marker file");
	}
	write_file(STATUS_FILE, "", 0, 'TEXT');   /* nothing left from a crash */
#endif
	if (!files_owned())
	{
		/* a background sshd is installed or runs: it owns the files and
		   the server.  No trims, setup block, startup item or autostart
		   here.  daemon_poll starts the server after all if the marker
		   is deleted, or if no daemon runs within DAEMON_GRACE (after a
		   restart nothing may launch it) */
		int d = sshd_daemon_present();
		sshd_log("--- SevenTTY launched (sshd built %s %s): the background sshd %s, it owns sshd",
		         __DATE__, __TIME__, d == 2 ? "runs" : "is installed (not running)");
		daemon_wait = 1;
		daemon_absent_since = d == 2 ? 0 : TickCount();
		return;
	}
	log_trim();
	act_trim();
#ifdef SSHD_DAEMON
	apply_setup();   /* no tab to report the hello in (hello_sid -1) */
#else
	if (apply_setup()) hello_sid = active_session_global();
#endif
	/* a new version (SevenTTY-NNN) takes over the startup item; while
	   another copy runs, only after it has served a login (alias_poll) */
	if (DAEMON_STARTITEM && startitem_exists())
	{
		if (other_copies(0) > 0)
		{
			S.alias_pending = 1;
			sshd_log("another copy runs: the startup item moves here after the first login");
		}
		else
		{
			OSErr e = startitem_create();
			if (e != noErr) sshd_log("could not update the startup item (%d)", (int)e);
		}
	}
	/* moved here from a SevenTTY with its own server: its alias is
	   replaced by ours once this copy has served a login (alias_poll) */
	if (DAEMON_STARTITEM && legacy_alias(NULL) && !S.alias_pending)
	{
		S.alias_pending = 1;
		sshd_log("'" LEGACY_STARTITEM "' in Startup Items starts SevenTTY: replaced by this program's alias after the first login");
	}
	sshd_log("--- %s launched (sshd built %s %s), autostart %s",
	         daemon_self() ? "SevenTTY sshd" : "SevenTTY", __DATE__, __TIME__, cfg.autostart ? "on" : "off");
	if (cfg.autostart && (cfg.have_pw || cfg.nkeys > 0)) server_start();
}

void sshd_mac_shutdown(void)
{
	sshd_log("%s quitting", daemon_self() ? "SevenTTY sshd" : "SevenTTY");
	server_stop();
	group_flush();
	if (A.n) { act_append(); A.n = 0; }
	if (nm_on) { NMRemove(&nm); nm_on = 0; }
	if (pool_samples > 0) save_seed_owned();
#ifdef SSHD_DAEMON
	write_file(STATUS_FILE, "", 0, 'TEXT');   /* the terminal's titles lose the suffix */
#endif
}

/* ------------------------------------------------------------------ */
/* "sshd" shell command                                                */
/* ------------------------------------------------------------------ */

static void out(int idx, const char* s) { shell_write(idx, s); }
static void fail(int idx, const char* s) { shell_write(idx, s); shell_set_status(idx, 1); }

static void print_status(int idx)
{
	char line[160];
	char fp[64];
	snprintf(line, sizeof(line), "sshd: %s on port %u%s\r\n",
	         S.running ? "running" : "stopped", (unsigned)cfg.port,
	         S.conn ? (sshd_is_authenticated(S.conn) ? ", client logged in" : ", client connecting") : "");
	out(idx, line);
	{
		/* which copy is running (SevenTTY-002 ...) - update scripts check this */
		ProcessSerialNumber psn;
		ProcessInfoRec info;
		FSSpec app;
		char name[32];
		memset(&info, 0, sizeof(info));
		info.processInfoLength = sizeof(info);
		info.processName = NULL;
		info.processAppSpec = &app;
		name[0] = 0;
		if (MacGetCurrentProcess(&psn) == noErr && GetProcessInformation(&psn, &info) == noErr)
		{
			memcpy(name, app.name + 1, app.name[0] < 31 ? app.name[0] : 31);
			name[app.name[0] < 31 ? app.name[0] : 31] = 0;
		}
		snprintf(line, sizeof(line), "  app: %s   sshd built %s %s\r\n", name, __DATE__, __TIME__);
		out(idx, line);
	}
	snprintf(line, sizeof(line), "  user: %s   password: %s   keys: %d   autostart: %s   hw: %s\r\n",
	         cfg.user, cfg.have_pw ? "set" : "none", cfg.nkeys, cfg.autostart ? "on" : "off", cfg.hw ? "on" : "off");
	out(idx, line);
	snprintf(line, sizeof(line), "  startup item: %s   last run: %s\r\n",
	         S.alias_pending && (startitem_exists() || legacy_alias(NULL)) ? "on (older copy until a login here)"
	         : !startitem_exists() ? "off" : "on",
	         runlog_prev_state() == 0 ? "quit normally" : runlog_prev_state() == 3 ? "no log" :
	         runlog_prev_state() == 4 ? "old copy was running" : "CRASHED ('lastrun')");
	out(idx, line);
	if (cfg.exec_headless && !daemon_self()) out(idx, "  exec: headless (no tab; 'sshd exec headless off' to go back)\r\n");
	{
		int d = sshd_daemon_present();
		if (daemon_self())
		{
			out(idx, "  background sshd: this program (no windows; logins and exec run without tabs)\r\n");
			if (legacy_alias(NULL))
				out(idx, DAEMON_STARTITEM && !S.alias_pending
				    ? "  warning: '" LEGACY_STARTITEM "' in Startup Items starts SevenTTY at boot too\r\n"
				      "           ('sshd startitem on' here removes it)\r\n"
				    : "  '" LEGACY_STARTITEM "' in Startup Items starts SevenTTY at boot; it serves sshd\r\n"
				      "  after 3 minutes while this program does not run\r\n");
		}
		else if (d)
		{
			snprintf(line, sizeof(line), "  background sshd: %s\r\n",
			         d == 2 ? "running, it owns the sshd settings" : "installed (not running), it owns the sshd settings");
			out(idx, line);
		}
	}
	if (cfg.have_hostkey)
	{
		sshd_fingerprint(cfg.hostkey, fp);
		snprintf(line, sizeof(line), "  host key: ED25519 %s\r\n", fp);
		out(idx, line);
	}
	if (cfg.relay_ip)
	{
		snprintf(line, sizeof(line), "  relay: %lu.%lu.%lu.%lu:%u   %s\r\n", cfg.relay_ip >> 24, (cfg.relay_ip >> 16) & 255,
		         (cfg.relay_ip >> 8) & 255, cfg.relay_ip & 255, (unsigned)cfg.relay_port,
		         !cfg.relay_on ? "off ('sshd relay on')" : S.running ? R.status : "(starts with the server)");
		out(idx, line);
	}
	if (SB.on)
	{
		snprintf(line, sizeof(line), "  handover: waiting for a newer copy, %ld s left\r\n",
		         (SB.until - TickCount()) / 60 > 0 ? (SB.until - TickCount()) / 60 : 0);
		out(idx, line);
	}
	if (S.connections)
	{
		snprintf(line, sizeof(line), "  connections since launch: %ld (last from %s)\r\n", S.connections, S.peer);
		out(idx, line);
	}
	if (S.last_error[0])
	{
		snprintf(line, sizeof(line), "  last error: %s\r\n", S.last_error);
		out(idx, line);
	}
}

static void usage(int idx)
{
	out(idx, "usage: sshd start | stop | status\r\n"
	         "       sshd quit               quit SevenTTY (over ssh: after logout)\r\n"
	         "       sshd note [-ok|-warn|-fail] <text>   a line of its own in the activity tab\r\n"
	         "       sshd activity [summary] [YYYY-MM-DD]   what sshd did that day (default today)\r\n"
	         "       sshd handover [s]       stop the server (over ssh: after logout) and let a newer\r\n"
	         "                               copy take over; take it back if none does in s (120)\r\n"
	         "       sshd password <pw>      set login password (\"sshd password -\" disables)\r\n"
	         "       sshd user <name>        set login user name (default: mac)\r\n"
	         "       sshd port <n>           set TCP port (default: 22)\r\n"
	         "       sshd addkey ssh-ed25519 AAAA... [comment]\r\n"
	         "       sshd keys | delkey <n>  list / remove authorized keys\r\n"
	         "       sshd autostart on|off   start the server when SevenTTY launches\r\n"
	         "       sshd hw on|off          allow writes (poke/membuf/pcicfg write) over ssh (LAN only; set at the Mac)\r\n"
	         "       sshd exec headless [on|off]   run 'ssh mac <command>' without a tab (default off)\r\n"
	         "       sshd startitem [on|off] alias in Startup Items: start SevenTTY at boot\r\n"
	         "       sshd relay <ip> <port> <secret>   also serve through a relay server\r\n"
	         "       sshd relay on | off [-f] | forget   use the saved relay / pause it / delete it\r\n"
	         "       sshd daemon [forget]    the background sshd (SevenTTYd): state / let SevenTTY\r\n"
	         "                               run sshd again (delete its marker file)\r\n"
	         "       sshd seed <text>        mix extra randomness into the pool\r\n"
	         "       sshd hostkey            show the public host key\r\n"
	         "       sshd log [on|off]       show the end of the debug log / turn it on or off\r\n");
}

/* subcommands that only read (or only act on this process) are allowed
   in the terminal while the background sshd owns the files */
static int changes_files(int argc, char* argv[])
{
	const char* sub = argc > 1 ? argv[1] : "status";
	if (strcmp(sub, "status") == 0 || strcmp(sub, "keys") == 0 || strcmp(sub, "hostkey") == 0 ||
	    strcmp(sub, "activity") == 0 || strcmp(sub, "quit") == 0 || strcmp(sub, "stop") == 0 ||
	    strcmp(sub, "daemon") == 0)
		return 0;
	if (argc == 2 && (strcmp(sub, "log") == 0 || strcmp(sub, "relay") == 0 || strcmp(sub, "startitem") == 0))
		return 0;
	if (argc == 3 && strcmp(sub, "exec") == 0) return 0;   /* "sshd exec headless": show */
	return 1;
}

void sshd_mac_command(int idx, int argc, char* argv[])
{
	const char* sub = argc > 1 ? argv[1] : "status";

	/* while the daemon runs it may write the same files any time;
	   installed but not running, explicit changes here are allowed
	   (to fix a daemon that cannot start), only the routine writes
	   are skipped (files_owned) */
	if (changes_files(argc, argv) && !daemon_self() && sshd_daemon_present() == 2)
	{
		char m[200];
		snprintf(m, sizeof(m), "sshd: the background sshd runs and owns the settings; use: ssh %s@127.0.0.1,\r\n"
		         "      then sshd %s there (or quit it first: quit S7sd)\r\n", cfg.user, sub);
		fail(idx, m);
		return;
	}

	if (strcmp(sub, "status") == 0) print_status(idx);
	else if (strcmp(sub, "start") == 0)
	{
		if (!cfg.have_pw && cfg.nkeys == 0)
		{
			fail(idx, "sshd: set a password or add a key first (sshd password ... / sshd addkey ...)\r\n");
			return;
		}
		daemon_no_fallback = 0;
		if (!cfg.have_hostkey && !cfg.seeded)
		{
			fail(idx, "sshd: no host key yet, and sshd seed has never run.\r\n"
			          "      Classic Mac OS has no random number generator, so the host key\r\n"
			          "      needs randomness from you first, for example from\r\n"
			          "      'openssl rand -hex 16' on another computer:\r\n"
			          "        sshd seed <32 random hex characters>\r\n"
			          "      then sshd start again.\r\n");
			return;
		}
		if (!cfg.have_hostkey) out(idx, "sshd: generating host key...\r\n");
		if (server_start())
		{
			long t0 = TickCount();
			while (TickCount() - t0 < 30) YieldToAnyThread(); /* let it bind */
		}
		print_status(idx);
	}
	else if (strcmp(sub, "stop") == 0)
	{
		if (sshd_mac_is_remote(idx)) { fail(idx, "sshd: refusing to stop from inside the ssh session\r\n"); return; }
		daemon_no_fallback = 1;   /* no fallback server while a daemon is installed */
		server_stop();
		print_status(idx);
	}
	else if (strcmp(sub, "quit") == 0)
	{
		if (sshd_mac_is_remote(idx))
		{
			S.quit_after = 1;
			out(idx, "sshd: SevenTTY quits when this ssh connection closes\r\n");
		}
		else exit_requested = 1;
	}
	else if (strcmp(sub, "note") == 0 && argc > 2)
	{
		/* a line of its own in the activity tab, for scripts: what was done */
		char text[ACT_WIDTH];
		int i = 2, kind = K_INFO;
		if (strcmp(argv[2], "-ok") == 0) { kind = K_OK; i++; }
		else if (strcmp(argv[2], "-fail") == 0) { kind = K_FAIL; i++; }
		else if (strcmp(argv[2], "-warn") == 0) { kind = K_WARN; i++; }
		if (i >= argc) { fail(idx, "sshd: note needs a text\r\n"); return; }
		text[0] = 0;
		for (; i < argc; i++)
		{
			if (text[0]) strncat(text, " ", sizeof(text) - strlen(text) - 1);
			strncat(text, argv[i], sizeof(text) - strlen(text) - 1);
		}
		act_add(kind, 1, text);
		if (sshd_mac_is_remote(idx)) { S.act_quiet = 1; A_remote_seen = 1; }
	}
	else if (strcmp(sub, "activity") == 0)
	{
		/* the stored activity of one day: today, or YYYY-MM-DD */
		char day[11];
		int summary = argc > 2 && strcmp(argv[2], "summary") == 0;
		const char* d = argc > 2 + summary ? argv[2 + summary] : NULL;
		if (d)
		{
			if (strlen(d) != 10 || d[4] != '-' || d[7] != '-')
			{ fail(idx, "sshd: activity [summary] [YYYY-MM-DD]\r\n"); return; }
			strcpy(day, d);
		}
		else act_today(day);
		group_flush();
		act_flush();   /* lines still queued go to the file first */
		if (summary)
		{
			char sum[ACT_WIDTH], line[ACT_WIDTH + 32];
			act_summary(day, 0, 0, sum, sizeof(sum));
			snprintf(line, sizeof(line), "%s: %s\r\n", day, sum[0] ? sum : "nothing");
			out(idx, line);
		}
		else if (act_print_day(idx, day, 100000, 0) == 0)
		{
			char m[48];
			snprintf(m, sizeof(m), "sshd: no activity on %s\r\n", day);
			out(idx, m);
		}
	}
	else if (strcmp(sub, "handover") == 0)
	{
		long secs = argc > 2 ? atol(argv[2]) : HANDOVER_DEFAULT;
		char m[200];
		if (secs < 10 || secs > 3600) { fail(idx, "sshd: handover time is 10-3600 seconds\r\n"); return; }
		snprintf(m, sizeof(m), "sshd: %sthe server stops; a newer copy has %ld s to take over,\r\n"
		         "      otherwise this copy takes the server back\r\n",
		         sshd_mac_is_remote(idx) ? "when this ssh connection closes " : "", secs);
		out(idx, m);
		if (sshd_mac_is_remote(idx)) S.handover_after = secs;
		else standby_begin(secs);
	}
	else if (strcmp(sub, "password") == 0 && argc > 2)
	{
		if (strcmp(argv[2], "-") == 0) cfg.have_pw = 0;
		else
		{
			/* the old version kept 63 characters; keep the same limit */
			char pw[PWHASH_PLAIN_MAX + 1];
			strncpy(pw, argv[2], PWHASH_PLAIN_MAX);
			pw[PWHASH_PLAIN_MAX] = 0;
			if (!pw_set(pw))
			{
				memset(pw, 0, sizeof(pw));
				fail(idx, "sshd: out of memory, password not changed\r\n");
				return;
			}
			memset(pw, 0, sizeof(pw));
		}
		save_config();
		out(idx, cfg.have_pw ? "sshd: password set\r\n" : "sshd: password login disabled\r\n");
	}
	else if (strcmp(sub, "user") == 0 && argc > 2)
	{
		strncpy(cfg.user, argv[2], sizeof(cfg.user) - 1); cfg.user[sizeof(cfg.user) - 1] = 0;
		save_config();
		out(idx, "sshd: user set\r\n");
	}
	else if (strcmp(sub, "port") == 0 && argc > 2)
	{
		int p = atoi(argv[2]);
		if (p <= 0 || p > 65535) { fail(idx, "sshd: bad port\r\n"); return; }
		cfg.port = (unsigned short)p;
		save_config();
		out(idx, S.running ? "sshd: port saved; restart the server to use it\r\n" : "sshd: port saved\r\n");
	}
	else if (strcmp(sub, "startitem") == 0)
	{
		FSSpec spec;
		if (argc > 2 && strcmp(argv[2], "on") == 0)
		{
			OSErr e;
			if (!DAEMON_STARTITEM)
			{
				fail(idx, "sshd: the background sshd makes no startup item yet (see SSHD.md)\r\n");
				return;
			}
			e = startitem_create();
			S.alias_pending = 0;
			if (e != noErr) { char m[80]; snprintf(m, sizeof(m), "sshd: could not create the startup item (%d)\r\n", (int)e); fail(idx, m); return; }
			out(idx, "sshd: alias '" STARTITEM_NAME "' in Startup Items points at this copy\r\n");
			if (legacy_alias(NULL))
			{
				legacy_alias_remove();
				out(idx, "sshd: the old alias '" LEGACY_STARTITEM "' (SevenTTY) is removed\r\n");
			}
			if (!cfg.autostart) out(idx, "sshd: note: autostart is off ('sshd autostart on')\r\n");
		}
		else if (argc > 2 && strcmp(argv[2], "off") == 0)
		{
			if (startitem_spec(&spec) == noErr) FSpDelete(&spec);
			S.alias_pending = 0;
			out(idx, "sshd: startup item removed\r\n");
		}
		else out(idx, !startitem_exists() ? "sshd: startup item off\r\n"
		              : S.alias_pending ? "sshd: startup item on (older copy until a login here)\r\n"
		              : "sshd: startup item on\r\n");
	}
	else if (strcmp(sub, "autostart") == 0 && argc > 2)
	{
		cfg.autostart = strcmp(argv[2], "on") == 0;
		save_config();
		out(idx, cfg.autostart ? "sshd: autostart on\r\n" : "sshd: autostart off\r\n");
	}
	else if (strcmp(sub, "exec") == 0 && argc > 2 && strcmp(argv[2], "headless") == 0)
	{
		if (argc > 3 && (strcmp(argv[3], "on") == 0 || strcmp(argv[3], "off") == 0))
		{
			int old = cfg.exec_headless;
			cfg.exec_headless = strcmp(argv[3], "on") == 0;
			if (save_config() != 0)
			{
				cfg.exec_headless = old;   /* unchanged, as the message says */
				fail(idx, "sshd: could not save the settings\r\n");
				return;
			}
			sshd_log("exec headless %s", cfg.exec_headless ? "on" : "off");
			out(idx, cfg.exec_headless ? "sshd: exec runs without a tab, from the next command on\r\n"
			                           : "sshd: exec opens a tab again, from the next command on\r\n");
		}
		else if (argc == 3)
			out(idx, cfg.exec_headless ? "sshd: exec headless on\r\n" : "sshd: exec headless off (a tab per command)\r\n");
		else { usage(idx); shell_set_status(idx, 2); }
	}
	else if (strcmp(sub, "hw") == 0 && argc > 2 && strcmp(argv[2], "relay") == 0)
	{
		/* removed: reads are always allowed now */
		out(idx, "sshd: 'sshd hw relay' is no longer needed; hardware reads are always allowed\r\n");
	}
	else if (strcmp(sub, "hw") == 0 && argc > 2)
	{
		/* only at the Mac itself: a remote user must not unlock it */
		if (sshd_mac_is_remote(idx)) { fail(idx, "sshd: 'sshd hw' can only be changed at the Mac itself\r\n"); return; }
		cfg.hw = strcmp(argv[2], "on") == 0;
		save_config();
		sshd_log("hardware access over ssh turned %s", cfg.hw ? "on" : "off");
		runlog_line("sshd hw %s (at the Mac)", cfg.hw ? "on" : "off");
		out(idx, cfg.hw ? "sshd: hardware writes (poke/membuf/pcicfg write) allowed over ssh from the local network (kept after restart)\r\n"
		               : "sshd: hardware writes over ssh off (reads stay allowed)\r\n");
	}
	else if (strcmp(sub, "addkey") == 0 && argc > 3)
	{
		char line[600];
		int i;
		snprintf(line, sizeof(line), "%s %s", argv[2], argv[3]);
		for (i = 4; i < argc; i++) { strncat(line, " ", sizeof(line) - strlen(line) - 1); strncat(line, argv[i], sizeof(line) - strlen(line) - 1); }
		if (cfg.nkeys >= MAX_KEYS) { fail(idx, "sshd: too many keys\r\n"); return; }
		if (!parse_pubkey(line, cfg.keys[cfg.nkeys], cfg.key_comment[cfg.nkeys], sizeof(cfg.key_comment[0])))
		{
			fail(idx, "sshd: not an ssh-ed25519 public key\r\n");
			return;
		}
		cfg.nkeys++;
		save_config();
		out(idx, "sshd: key added\r\n");
	}
	else if (strcmp(sub, "keys") == 0)
	{
		int i; char line[96];
		if (cfg.nkeys == 0) out(idx, "sshd: no authorized keys\r\n");
		for (i = 0; i < cfg.nkeys; i++)
		{
			snprintf(line, sizeof(line), "  %d: ssh-ed25519 %s\r\n", i + 1, cfg.key_comment[i][0] ? cfg.key_comment[i] : "(no comment)");
			out(idx, line);
		}
	}
	else if (strcmp(sub, "delkey") == 0 && argc > 2)
	{
		int k = atoi(argv[2]) - 1;
		if (k < 0 || k >= cfg.nkeys) { fail(idx, "sshd: no such key\r\n"); return; }
		memmove(cfg.keys[k], cfg.keys[k + 1], (cfg.nkeys - k - 1) * 32);
		memmove(cfg.key_comment[k], cfg.key_comment[k + 1], (cfg.nkeys - k - 1) * sizeof(cfg.key_comment[0]));
		cfg.nkeys--;
		save_config();
		out(idx, "sshd: key removed\r\n");
	}
	else if (strcmp(sub, "seed") == 0 && argc > 2)
	{
		int i;
		size_t total = 0;
		for (i = 2; i < argc; i++) { sshd_mac_entropy(argv[i], strlen(argv[i])); total += strlen(argv[i]); }
		save_seed();
		/* 16 characters is the least that can carry 64 bits even as hex;
		   less is mixed in but does not allow a host key */
		if (total >= 16 && !cfg.seeded) { cfg.seeded = 1; save_config(); }
		if (total >= 16 || cfg.seeded) out(idx, "sshd: entropy added\r\n");
		else out(idx, "sshd: entropy added, but too little to make a host key: give at least 16 characters\r\n");
	}
	else if (strcmp(sub, "log") == 0)
	{
		if (argc > 2 && (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "off") == 0))
		{
			if (strcmp(argv[2], "off") == 0) sshd_log("log turned off");
			log_enabled = strcmp(argv[2], "on") == 0;
			save_config();
			sshd_log("log turned on");
			out(idx, log_enabled ? "sshd: log on\r\n" : "sshd: log off\r\n");
		}
		else log_show(idx);
	}
	else if (strcmp(sub, "relay") == 0)
	{
		if (argc == 3 && strcmp(argv[2], "on") == 0)
		{
			if (!cfg.relay_ip) { fail(idx, "sshd: no relay saved ('sshd relay <ip> <port> <secret>')\r\n"); return; }
			cfg.relay_on = 1;
			save_config();
			R.reset = 1;
			out(idx, S.running ? "sshd: relay on, connecting\r\n" : "sshd: relay on; it is used while the server runs\r\n");
		}
		else if ((argc == 3 || (argc == 4 && strcmp(argv[3], "-f") == 0)) &&
		         (strcmp(argv[2], "off") == 0 || strcmp(argv[2], "forget") == 0))
		{
			int forget = strcmp(argv[2], "forget") == 0;
			/* through the relay this would end the only way in */
			if (S.via_relay && sshd_mac_is_remote(idx) && argc == 3)
			{
				fail(idx, "sshd: you are logged in through the relay: after logout you cannot get back in\r\n"
				          "      until 'sshd relay on' is typed at the Mac.  Add -f to do it anyway.\r\n");
				return;
			}
			cfg.relay_on = 0;
			if (forget) { cfg.relay_ip = 0; cfg.relay_port = 0; cfg.relay_secret[0] = 0; }
			save_config();
			R.reset = 1;
			out(idx, forget ? "sshd: relay deleted" : "sshd: relay off (address and secret kept: 'sshd relay on')");
			out(idx, S.via_relay && sshd_mac_is_remote(idx) ? "; this session stays until logout\r\n" : "\r\n");
		}
		else if (argc == 5)
		{
			unsigned long ip;
			long port = atol(argv[3]);
			size_t i, n = strlen(argv[4]);
			if (!parse_ipv4(argv[2], &ip) || ip == 0) { fail(idx, "sshd: relay address must be an IPv4 address\r\n"); return; }
			if (port <= 0 || port > 65535) { fail(idx, "sshd: bad port\r\n"); return; }
			for (i = 0; i < n; i++)
				if (!((argv[4][i] >= '0' && argv[4][i] <= '9') || (argv[4][i] >= 'a' && argv[4][i] <= 'f'))) break;
			if (n < 32 || n > 64 || i < n) { fail(idx, "sshd: the secret is 32-64 lowercase hex digits (from relay.py)\r\n"); return; }
			cfg.relay_ip = ip;
			cfg.relay_port = (unsigned short)port;
			strcpy(cfg.relay_secret, argv[4]);
			cfg.relay_on = 1;
			save_config();
			R.reset = 1;
			out(idx, S.running ? "sshd: relay saved, connecting\r\n" : "sshd: relay saved; it is used while the server runs\r\n");
			if (cfg.nkeys == 0) out(idx, "sshd: note: logins through the relay need a key ('sshd addkey ...')\r\n");
		}
		else if (argc == 2)
		{
			print_status(idx);
		}
		else { usage(idx); shell_set_status(idx, 2); }
	}
	else if (strcmp(sub, "daemon") == 0 && argc <= 3)
	{
		int d = sshd_daemon_present();
		if (argc == 3 && strcmp(argv[2], "forget") == 0)
		{
			FSSpec spec;
			if (d == 2 && !daemon_self())
			{
				fail(idx, "sshd: the background sshd is running; quit it first\r\n"
				          "      ('quit S7sd', or 'sshd quit' in an ssh login to it)\r\n");
				return;
			}
			if (pref_spec(DAEMON_MARK_FILE, &spec) != noErr)
			{
				out(idx, "sshd: no marker file\r\n");
				return;
			}
			if (FSpDelete(&spec) != noErr)
			{
				fail(idx, "sshd: could not delete the marker file\r\n");
				return;
			}
			sshd_log("daemon marker deleted");
			out(idx, daemon_self()
			    ? "sshd: marker deleted: once this background sshd quits, SevenTTY may run sshd again\r\n"
			      "      (the next launch of the background sshd writes it again)\r\n"
			    : "sshd: marker deleted: SevenTTY runs sshd again ('sshd start', or autostart)\r\n");
		}
		else if (argc == 2)
			out(idx, daemon_self() ? "sshd: this is the background sshd\r\n"
			         : d == 2 ? "sshd: the background sshd is running; it owns the sshd settings\r\n"
			         : d == 1 ? "sshd: the background sshd is installed (not running); it owns the sshd settings\r\n"
			         : "sshd: no background sshd\r\n");
		else { usage(idx); shell_set_status(idx, 2); }
	}
	else if (strcmp(sub, "hostkey") == 0)
	{
		char line[128];
		if (!cfg.have_hostkey) { fail(idx, "sshd: no host key yet (run sshd start)\r\n"); return; }
		sshd_public_key_line(cfg.hostkey, line);
		out(idx, line);
		out(idx, "\r\n");
	}
	else { usage(idx); shell_set_status(idx, 2); }
}
