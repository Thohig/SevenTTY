/*
 * SevenTTYd - session slots
 *
 * The sessions[] array: slot reuse, worker thread reaping,
 * session_teardown() and new_headless_session(). Every session is an
 * ssh login or exec; its output goes only to the client.
 *
 * Parts from SevenTTY's app.c: Copyright (c) 2020 by cy384 <cy384@cy384.com>
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */

#include "app.h"
#include "nc.h"
#include "shell.h"
#include "sshd_mac.h"

#include <Threads.h>
#include <MacMemory.h>
#include <OpenTransport.h>
#include <string.h>

struct session sessions[MAX_SESSIONS] = {0};
int exit_requested = 0;

void init_session(struct session* s)
{
	s->in_use = 0;
	s->type = SESSION_NONE;
	s->remote = 0;
	s->key_reader = 0;
	s->endpoint = kOTInvalidEndpointRef;
	s->recv_buffer = NULL;
	s->send_buffer = NULL;
	s->nc_host[0] = '\0';
	s->nc_port = 0;
	s->thread_command = WAIT;
	s->thread_state = UNINITIALIZED;
	s->thread_id = kNoThreadID;
	s->worker_mode = WORKER_NONE;
	s->shell_vRefNum = 0;
	s->shell_dirID = 0;
	s->shell_line[0] = '\0';
	s->shell_line_len = 0;
	s->shell_cursor_pos = 0;
	s->shell_history = NULL;
	s->wget_url[0] = '\0';
	s->wget_no_progress = 0;
	s->ftp_host[0] = '\0';
	s->ftp_user[0] = '\0';
	s->ftp_password[0] = '\0';
	s->ftp_port = 21;
	s->ftp_remote_path[0] = '\0';
	s->ftp_local_path[0] = '\0';
	memset(&s->ftp_local_spec, 0, sizeof(s->ftp_local_spec));
	s->ftp_local_file_size = 0;
	s->ftp_direction = 0;
	s->ftp_no_progress = 0;
	s->ftp_glob_pattern[0] = '\0';
	s->ftp_glob_vRefNum = 0;
	s->ftp_glob_dirID = 0;
	s->redir_refnum = 0;
	s->redir_quiet = 0;
}

int session_reap_thread(int session_idx, int force_stop)
{
	struct session* s;
	OSErr err = noErr;
	ThreadID current = kNoThreadID;
	ThreadState state = kReadyThreadState;
	void* thread_result = NULL;

	if (session_idx < 0 || session_idx >= MAX_SESSIONS) return 0;
	s = &sessions[session_idx];
	if (s->thread_id == kNoThreadID) return 1;

	/* Never try to dispose the currently-running thread. */
	err = MacGetCurrentThread(&current);
	if (err == noErr && current == s->thread_id) return 0;

	err = GetThreadState(s->thread_id, &state);
	if (err == threadNotFoundErr)
	{
		s->thread_id = kNoThreadID;
		s->worker_mode = WORKER_NONE;
		if (s->thread_state != UNINITIALIZED)
			s->thread_state = DONE;
		return 1;
	}
	if (err != noErr) return 0;

	if (!force_stop && state != kStoppedThreadState) return 0;

	if (force_stop && state != kStoppedThreadState)
	{
		SetThreadState(s->thread_id, kStoppedThreadState, kNoThreadID);
		YieldToAnyThread();

		err = GetThreadState(s->thread_id, &state);
		if (err != noErr || state != kStoppedThreadState) return 0;
	}

	err = DisposeThread(s->thread_id, &thread_result, true);
	if (err == noErr || err == threadNotFoundErr)
	{
		s->thread_id = kNoThreadID;
		s->worker_mode = WORKER_NONE;
		if (s->thread_state != UNINITIALIZED)
			s->thread_state = DONE;
		return 1;
	}

	return 0;
}

/* a free slot: not in use and no thread left; avoid (or -1) is skipped */
int find_free_session_slot(int avoid)
{
	int i;
	for (i = 0; i < MAX_SESSIONS; i++)
	{
		if (i != avoid && !sessions[i].in_use &&
			sessions[i].thread_state == DONE &&
			sessions[i].thread_id == kNoThreadID)
			return i;
	}
	return -1;
}

/* End a session: stop its nc connection or worker thread, free its
   buffers and mark the slot free. in_use stays 1 until the end, because
   shell_session_closed() and sshd_mac_session_closed() look at the slot.
   A worker gets until deadline (TickCount) to close and delete a
   half-written file before it is stopped by force; callers that end
   several sessions share one deadline. */
void session_teardown_by(int idx, unsigned long deadline)
{
	struct session* s;

	if (idx < 0 || idx >= MAX_SESSIONS) return;
	s = &sessions[idx];
	if (!s->in_use) return;

	/* nc inline mode has its own disconnect lifecycle */
	if (s->worker_mode == WORKER_NC)
		nc_inline_disconnect(idx);
	else if (s->thread_state == DONE && s->thread_id != kNoThreadID)
		session_reap_thread(idx, 0);
	else if (s->thread_id != kNoThreadID)
	{
		/* workers (wget, ftp, ...) share the thread fields */
		s->thread_command = EXIT;
		if (s->endpoint != kOTInvalidEndpointRef)
			OTCancelSynchronousCalls(s->endpoint, kOTCanceledErr);

		while (s->thread_state != DONE && TickCount() < deadline)
			YieldToAnyThread();

		if (!session_reap_thread(idx, 0))
			session_reap_thread(idx, 1);

		if (s->thread_id != kNoThreadID)
			printf_s(idx, "Warning: worker thread could not be reclaimed.\r\n");
	}
	/* no thread left (plain shell, or nc done): the slot is reusable */
	if (s->thread_id == kNoThreadID)
		s->thread_state = DONE;

	if (s->shell_history != NULL)
	{
		DisposePtr((Ptr)s->shell_history);
		s->shell_history = NULL;
	}

	/* while in_use is still 1: the shell closes its redirect file and
	   script, sshd notes that its login session has ended */
	shell_session_closed(idx);
	sshd_mac_session_closed(idx);

	s->in_use = 0;
}

void session_teardown(int idx)
{
	session_teardown_by(idx, TickCount() + SESSION_WORKER_WAIT);
}

/* A shell session for an ssh login or exec: its output goes only to
   the client. history: 1 = command history (16 KB, a shell login),
   0 = none (an exec). The caller sets shell_next_session_remote() first.
   Returns the slot or -1. */
int new_headless_session(int history)
{
	int idx = find_free_session_slot(-1);
	if (idx < 0) return -1;
	init_session(&sessions[idx]);
	sessions[idx].in_use = 1;
	sessions[idx].type = SESSION_LOCAL;
	if (history)
	{
		/* a login without history still works */
		sessions[idx].shell_history = (char (*)[SHELL_LINE_MAX])
			NewPtr(SHELL_HISTORY_SIZE * SHELL_LINE_MAX);
		if (sessions[idx].shell_history != NULL)
			memset(sessions[idx].shell_history, 0, SHELL_HISTORY_SIZE * SHELL_LINE_MAX);
	}
	shell_init(idx);
	return idx;
}

/* End any session: "exit", Ctrl-D or a lost client in an ssh login, a
   finished ssh exec. Never quits SevenTTYd. */
void end_session(int idx)
{
	if (idx < 0 || idx >= MAX_SESSIONS || !sessions[idx].in_use) return;
	session_teardown(idx);
}

/* slots whose thread outlived their session (it timed out at close) */
void reap_detached_sessions(void)
{
	int i;
	for (i = 0; i < MAX_SESSIONS; i++)
	{
		struct session* s = &sessions[i];

		if (s->in_use) continue;

		if (s->thread_id != kNoThreadID)
		{
			if (s->thread_state == DONE)
				session_reap_thread(i, 0);
			else if (s->thread_command == EXIT)
				session_reap_thread(i, 1);
		}

		if (s->thread_state == DONE && s->thread_id == kNoThreadID)
		{
			s->worker_mode = WORKER_NONE;
			if (s->recv_buffer != NULL)
			{
				OTFreeMem(s->recv_buffer);
				s->recv_buffer = NULL;
			}
			if (s->send_buffer != NULL)
			{
				OTFreeMem(s->send_buffer);
				s->send_buffer = NULL;
			}
			if (s->shell_history != NULL)
			{
				DisposePtr((Ptr)s->shell_history);
				s->shell_history = NULL;
			}
		}
	}
}

/* Workers (e.g. wget) need low-latency scheduling while active;
   otherwise WaitNextEvent sleep can make cooperative yields feel like stalls. */
int session_any_local_worker(void)
{
	int i;
	for (i = 0; i < MAX_SESSIONS; i++)
	{
		struct session* s = &sessions[i];
		if (!s->in_use) continue;
		if (s->type != SESSION_LOCAL) continue;
		if (s->worker_mode == WORKER_NC) continue; /* nc inline has separate behavior */
		if (s->worker_mode == WORKER_RUN) continue; /* polls twice a second: no need to keep WaitNextEvent short */
		if (s->thread_id == kNoThreadID) continue;
		if (s->thread_state == DONE || s->thread_state == UNINITIALIZED) continue;
		return 1;
	}
	return 0;
}
