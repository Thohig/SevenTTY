/*
 * SevenTTY - session slots, independent of windows
 *
 * The sessions[] array and what a session needs without a window: slot
 * reuse, worker thread reaping and session_teardown(). app.c keeps the
 * windows and tabs. The background daemon (DAEMON.md step 4) links this
 * file too, so it must not open windows or dialogs.
 *
 * Parts moved from app.c: Copyright (c) 2020 by cy384 <cy384@cy384.com>
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */

#include "app.h"
#include "console.h"
#include "net.h"
#include "telnet.h"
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
	s->log_only = 0;
	s->tab_label[0] = '\0';
	s->vterm = NULL;
	s->vts = NULL;
	s->cursor_x = 0;
	s->cursor_y = 0;
	s->cursor_state = 0;
	s->last_cursor_blink = 0;
	s->cursor_visible = 1;
	s->select_start_x = 0;
	s->select_start_y = 0;
	s->select_end_x = 0;
	s->select_end_y = 0;
	s->mouse_state = 0;
	s->mouse_mode = CLICK_SELECT;
	s->channel = NULL;
	s->ssh_session = NULL;
	s->endpoint = kOTInvalidEndpointRef;
	s->recv_buffer = NULL;
	s->send_buffer = NULL;
	s->telnet_host[0] = '\0';
	s->telnet_port = 0;
	s->telnet_state = 0;
	s->telnet_sb_len = 0;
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
	s->scp_user[0] = '\0';
	s->scp_host[0] = '\0';
	s->scp_port[0] = '\0';
	s->scp_remote_path[0] = '\0';
	s->scp_local_path[0] = '\0';
	s->scp_direction = 0;
	s->scp_no_progress = 0;
	s->scp_local_file_size = 0;
	s->scp_password[0] = '\0';
	s->scp_pubkey_path[0] = '\0';
	s->scp_privkey_path[0] = '\0';
	s->scp_use_key = 0;
	s->scp_glob_pattern[0] = '\0';
	s->scp_glob_vRefNum = 0;
	s->scp_glob_dirID = 0;
	s->ftp_host[0] = '\0';
	s->ftp_user[0] = '\0';
	s->ftp_password[0] = '\0';
	s->ftp_port = 21;
	s->ftp_remote_path[0] = '\0';
	s->ftp_local_path[0] = '\0';
	s->ftp_local_file_size = 0;
	s->ftp_direction = 0;
	s->ftp_no_progress = 0;
	s->ftp_glob_pattern[0] = '\0';
	s->ftp_glob_vRefNum = 0;
	s->ftp_glob_dirID = 0;
	s->scrollback = NULL;
	s->sb_head = 0;
	s->sb_count = 0;
	s->scroll_offset = 0;
	s->dirty_start_row = -1;
	s->dirty_end_row = -1;
	s->force_full_redraw = 1;
	s->scrollbar_dirty = 1;
	s->redir_refnum = 0;
	s->redir_quiet = 0;
	s->window_id = -1;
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

/* End a session: disconnect it by type, stop its worker thread, free
   its vterm and buffers, and mark the slot free. Windows, tabs, menus
   and titles are the caller's business (close_session, close_window).
   in_use stays 1 until the end: ssh_disconnect and telnet_disconnect
   look up the session's window. A worker gets until deadline
   (TickCount) to close and delete a half-written file before it is
   stopped by force; callers that end several sessions share one
   deadline. */
void session_teardown_by(int idx, unsigned long deadline)
{
	struct session* s;

	if (idx < 0 || idx >= MAX_SESSIONS) return;
	s = &sessions[idx];
	if (!s->in_use) return;

	/* disconnect networked sessions (waits for the thread to reach DONE) */
	if (s->type == SESSION_SSH &&
		(s->thread_state != DONE || s->thread_id != kNoThreadID))
		ssh_disconnect(idx);
	else if (s->type == SESSION_TELNET &&
		(s->thread_state != DONE || s->thread_id != kNoThreadID))
		telnet_disconnect(idx);
	else if (s->type == SESSION_LOCAL)
	{
		/* nc inline mode has its own disconnect lifecycle */
		if (s->worker_mode == WORKER_NC)
			nc_inline_disconnect(idx);
		else if (s->thread_state == DONE && s->thread_id != kNoThreadID)
			session_reap_thread(idx, 0);
		else if (s->thread_id != kNoThreadID)
		{
			/* local workers (wget, scp, ...) share the thread fields */
			s->thread_command = EXIT;
			if (s->endpoint != kOTInvalidEndpointRef)
				OTCancelSynchronousCalls(s->endpoint, kOTCanceledErr);

			while (s->thread_state != DONE && TickCount() < deadline)
				YieldToAnyThread();

			if (!session_reap_thread(idx, 0))
				session_reap_thread(idx, 1);

			if (s->thread_id != kNoThreadID)
				printf_s(idx, "Warning: local worker thread could not be reclaimed.\r\n");
		}
		/* no thread left (plain shell, or nc done): the slot is reusable */
		if (s->thread_id == kNoThreadID)
			s->thread_state = DONE;
	}

	/* no vterm callbacks during teardown */
	if (s->vterm != NULL)
	{
		VTermScreen* vts = vterm_obtain_screen(s->vterm);
		vterm_screen_set_callbacks(vts, NULL, NULL);
		vterm_output_set_callback(s->vterm, NULL, NULL);
	}

	/* free the vterm only if the thread is confirmed done; if it timed
	   out, leak it rather than risk a use after free
	   (reap_detached_sessions frees it later) */
	if (s->vterm != NULL && s->thread_state == DONE && s->thread_id == kNoThreadID)
	{
		vterm_free(s->vterm);
		s->vterm = NULL;
	}

	if (s->scrollback != NULL)
	{
		DisposePtr((Ptr)s->scrollback);
		s->scrollback = NULL;
	}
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

/* A local shell session with no window, vterm, scrollback or tab
   (window_id -1), for an ssh exec or, in the background sshd, an ssh
   shell login: its output goes only to the client (term_write skips a
   missing vterm). history: 1 = command history (16 KB, a shell login),
   0 = none (an exec). The caller sets shell_next_session_remote() first,
   as for new_session. Returns the slot or -1. */
int new_headless_session(int history)
{
	int idx = find_free_session_slot(-1);
	if (idx < 0) return -1;
	init_session(&sessions[idx]);
	sessions[idx].in_use = 1;
	sessions[idx].type = SESSION_LOCAL;
	sessions[idx].window_id = -1;
	strcpy(sessions[idx].tab_label, history ? "ssh" : "exec");
	if (history)
	{
		/* as new_session: a login without history still works */
		sessions[idx].shell_history = (char (*)[SHELL_LINE_MAX])
			NewPtr(SHELL_HISTORY_SIZE * SHELL_LINE_MAX);
		if (sessions[idx].shell_history != NULL)
			memset(sessions[idx].shell_history, 0, SHELL_HISTORY_SIZE * SHELL_LINE_MAX);
	}
	shell_init(idx);
	return idx;
}

/* End any session: "exit", Ctrl-D or a lost client in an ssh login, a
   finished ssh exec. A session without a window is torn down here; one
   with a window goes to app.c, which closes its tab or window, or gives
   the last window a fresh local tab. Never quits SevenTTY. */
void end_session(int idx)
{
	if (idx < 0 || idx >= MAX_SESSIONS || !sessions[idx].in_use) return;
	if (window_for_session(idx) == NULL) session_teardown(idx);
	else window_end_session(idx);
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
			if (s->vterm != NULL)
			{
				vterm_free(s->vterm);
				s->vterm = NULL;
			}
			if (s->scrollback != NULL)
			{
				DisposePtr((Ptr)s->scrollback);
				s->scrollback = NULL;
			}
			if (s->shell_history != NULL)
			{
				DisposePtr((Ptr)s->shell_history);
				s->shell_history = NULL;
			}
		}
	}
}

/* Local shell workers (e.g. wget) need low-latency scheduling while active;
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

/* derived from More Files sample code */
OSErr
FSpPathFromLocation(
FSSpec *spec,		/* The location we want a path for. */
int *length,		/* Length of the resulting path. */
Handle *fullPath)		/* Handle to path. */
{
	OSErr err;
	FSSpec tempSpec;
	CInfoPBRec pb;

	*fullPath = NULL;

	/*
	* Make a copy of the input FSSpec that can be modified.
	*/
	BlockMoveData(spec, &tempSpec, sizeof(FSSpec));

	if (tempSpec.parID == fsRtParID) {
		/*
		* The object is a volume.  Add a colon to make it a full
		* pathname.  Allocate a handle for it and we are done.
		*/
		tempSpec.name[0] += 2;
		tempSpec.name[tempSpec.name[0] - 1] = ':';
		tempSpec.name[tempSpec.name[0]] = '\0';

		err = PtrToHand(&tempSpec.name[1], fullPath, tempSpec.name[0]);
	} else {
		/*
		* The object isn't a volume.  Is the object a file or a directory?
		*/
		pb.dirInfo.ioNamePtr = tempSpec.name;
		pb.dirInfo.ioVRefNum = tempSpec.vRefNum;
		pb.dirInfo.ioDrDirID = tempSpec.parID;
		pb.dirInfo.ioFDirIndex = 0;
		err = PBGetCatInfoSync(&pb);

		if ((err == noErr) || (err == fnfErr)) {
			/*
			* If the file doesn't currently exist we start over.  If the
			* directory exists everything will work just fine.  Otherwise we
			* will just fail later.  If the object is a directory, append a
			* colon so full pathname ends with colon.
			*/
			if (err == fnfErr) {
			BlockMoveData(spec, &tempSpec, sizeof(FSSpec));
			} else if ( (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0 ) {
			tempSpec.name[0] += 1;
			tempSpec.name[tempSpec.name[0]] = ':';
			}

			/*
			* Create a new Handle for the object - make it a C string
			*/
			tempSpec.name[0] += 1;
			tempSpec.name[tempSpec.name[0]] = '\0';
			err = PtrToHand(&tempSpec.name[1], fullPath, tempSpec.name[0]);
			if (err == noErr) {
				/*
				* Get the ancestor directory names - loop until we have an
				* error or find the root directory.
				*/
				pb.dirInfo.ioNamePtr = tempSpec.name;
				pb.dirInfo.ioVRefNum = tempSpec.vRefNum;
				pb.dirInfo.ioDrParID = tempSpec.parID;
				do {
					pb.dirInfo.ioFDirIndex = -1;
					pb.dirInfo.ioDrDirID = pb.dirInfo.ioDrParID;
					err = PBGetCatInfoSync(&pb);
					if (err == noErr) {
						/*
						* Append colon to directory name and add
						* directory name to beginning of fullPath
						*/
						++tempSpec.name[0];
						tempSpec.name[tempSpec.name[0]] = ':';

						(void) Munger(*fullPath, 0, NULL, 0, &tempSpec.name[1],
						tempSpec.name[0]);
						err = MemError();
					}
				} while ( (err == noErr) && (pb.dirInfo.ioDrDirID != fsRtDirID) );
			}
		}
	}

	/*
	* On error Dispose the handle, set it to NULL & return the err.
	* Otherwise, set the length & return.
	*/
	if (err == noErr) {
	*length = GetHandleSize(*fullPath) - 1;
	} else {
	if ( *fullPath != NULL ) {
	DisposeHandle(*fullPath);
	}
	*fullPath = NULL;
	*length = 0;
	}

	return err;
}
