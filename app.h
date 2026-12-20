/*
 * SevenTTYd: session slots shared by the shell, nc, sshd and session.c
 *
 * Based on SevenTTY and ssheven.
 * Copyright (c) 2020 by cy384 <cy384@cy384.com>
 * See LICENSE file for details
 */

#pragma once

#include <Files.h>
#include <OpenTransport.h>
#include <OpenTptInternet.h>
#include <Folders.h>
#include <Threads.h>

/* longest shell command line over ssh (sshd-core and sshd_mac.c use 512 too) */
#define SHELL_LINE_MAX 512

#include "constants.r"

#define MAX_SESSIONS 8

/* SESSION_LOCAL: a shell session (every session is an ssh login or exec) */
enum SESSION_TYPE { SESSION_NONE, SESSION_LOCAL };
enum THREAD_COMMAND { WAIT, READ, EXIT };
enum THREAD_STATE { UNINITIALIZED, OPEN, CLEANUP, DONE };
enum WORKER_MODE { WORKER_NONE, WORKER_NC, WORKER_WGET, WORKER_FTP, WORKER_RUN, WORKER_RX, WORKER_WAIT };

/* per-session state: shell, worker thread, nc/ftp/wget connection */
struct session
{
	int in_use;
	enum SESSION_TYPE type;

	/* Open Transport endpoint of nc, ftp or wget (cancelled at teardown) */
	EndpointRef endpoint;
	/* nc buffers (NC_BUFFER_SIZE each) */
	char* recv_buffer;
	char* send_buffer;

	/* nc connection */
	char nc_host[256];
	unsigned short nc_port;

	/* thread state */
	enum THREAD_COMMAND thread_command;
	enum THREAD_STATE thread_state;
	ThreadID thread_id;
	enum WORKER_MODE worker_mode;

	/* shell state */
	short shell_vRefNum;
	long shell_dirID;
	char shell_line[SHELL_LINE_MAX]; /* line buffer */
	int shell_line_len;
	int shell_cursor_pos;            /* cursor position within line buffer */

	/* command history (shell logins only) */
	#define SHELL_HISTORY_SIZE 32
	char (*shell_history)[SHELL_LINE_MAX]; /* malloc'd, or NULL */
	int shell_history_count;         /* total entries stored */
	int shell_history_pos;           /* current browse position (-1 = editing new line) */
	char shell_saved_line[SHELL_LINE_MAX]; /* saved line when browsing history */
	int shell_saved_len;
	char wget_url[512];              /* last/active wget URL for the wget worker */
	unsigned char wget_no_progress;  /* wget -n disables live progress redraw */
	char wget_name[32];              /* wget's NAME argument, "" for the server's name */

	/* FTP state: set by cmd_ftp()/cmd_wget() before worker spawn */
	char ftp_host[256];
	char ftp_user[256];
	char ftp_password[256];
	unsigned short ftp_port;          /* default 21 */
	char ftp_remote_path[512];
	char ftp_local_path[64];          /* HFS-friendly local name */
	FSSpec ftp_local_spec;            /* upload source */
	long ftp_local_file_size;         /* upload source size */
	unsigned char ftp_direction;      /* 0=get, 1=put, 2=ls */
	unsigned char ftp_no_progress;

	/* multi-file FTP upload (glob expansion) */
	char ftp_glob_pattern[64];   /* glob pattern, "" = single file */
	short ftp_glob_vRefNum;      /* directory to enumerate */
	long ftp_glob_dirID;         /* directory to enumerate */

	/* output redirection: > file / >> file in shell */
	short redir_refnum;   /* open file refnum, 0 = no redirect */
	int redir_quiet;      /* 1 = suppress client output (> only) */

	/* sshd: 1 = ssh shell login, 2 = ssh exec (no banner/prompt).
	   0 only while a slot is free or being set up */
	int remote;

	/* 1 = a worker thread reads this session's ssh keys itself
	   (shell_read_line): sshd_mac_idle leaves them in its buffer */
	int key_reader;
};

extern struct session sessions[MAX_SESSIONS];
extern int exit_requested;

/* session.c: session slots */
#define SESSION_WORKER_WAIT 120   /* ticks a worker gets to clean up at close */
void init_session(struct session* s);
int session_reap_thread(int session_idx, int force_stop);
int find_free_session_slot(int avoid);   /* -1 = none; avoid = slot to skip, or -1 */
void session_teardown(int idx);          /* disconnect and free */
void session_teardown_by(int idx, unsigned long deadline);
void reap_detached_sessions(void);
int session_any_local_worker(void);
int new_headless_session(int history);   /* -1 = no slot */
/* end a session (exit, Ctrl-D, lost client).  Main thread only. */
void end_session(int idx);
