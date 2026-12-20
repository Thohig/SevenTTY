/*
 * SevenTTYd - nc: raw TCP for the shell's nc command
 *
 * Connects with Open Transport in a worker thread of the shell session
 * that ran nc; what the peer sends goes to the ssh client (and the
 * redirect file), what the client types goes to the peer.
 */

#include "app.h"
#include "nc.h"
#include "shell.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <Threads.h>
#include <OpenTransport.h>
#include <OpenTptInternet.h>

/* ------------------------------------------------------------------ */
/* raw TCP write                                                      */
/* ------------------------------------------------------------------ */

void tcp_write_s(int session_idx, char* buf, size_t len)
{
	struct session* s = &sessions[session_idx];

	if (s->thread_state == OPEN && s->thread_command != EXIT)
	{
		OTResult r = OTSnd(s->endpoint, buf, len, 0);

		if (r == kOTFlowErr)
			return;  /* flow control, not fatal */

		if (r == kOTLookErr)
		{
			/* pending event — let the read thread handle it */
			return;
		}

		if (r < 0)
		{
			printf_s(session_idx, "\r\nTCP send error %d, closing.\r\n", (int)r);
			s->thread_command = EXIT;
		}
	}
}

/* ------------------------------------------------------------------ */
/* TCP connection setup/teardown                                      */
/* ------------------------------------------------------------------ */

/* connect timeout: 30 seconds (1800 ticks).  set before OTConnect,
   cleared after.  the notifier cancels the blocking call if exceeded. */
#define TCP_CONNECT_TIMEOUT  1800
static unsigned long tcp_connect_deadline = 0;
static EndpointRef tcp_connect_ep = kOTInvalidEndpointRef;
static int tcp_connect_session_idx = -1;

/* OT notifier: yields to cooperative threads during blocking calls.
   Called at system task time with kOTSyncIdleEvent when
   OTUseSyncIdleEvents is true, keeping the machine responsive.
   Also cancels on timeout or when disconnect sets thread_command=EXIT. */
static pascal void tcp_ot_notifier(void* context, OTEventCode event,
                                   OTResult result, void* cookie)
{
	(void)context;
	(void)result;
	(void)cookie;
	if (event == kOTSyncIdleEvent)
	{
		YieldToAnyThread();
		if (tcp_connect_ep != kOTInvalidEndpointRef)
		{
			int cancel = 0;

			/* timeout expired */
			if (tcp_connect_deadline > 0 &&
			    TickCount() > tcp_connect_deadline)
				cancel = 1;

			/* disconnect requested */
			if (tcp_connect_session_idx >= 0 &&
			    sessions[tcp_connect_session_idx].thread_command == EXIT)
				cancel = 1;

			if (cancel)
				OTCancelSynchronousCalls(tcp_connect_ep, kOTCanceledErr);
		}
	}
}

static int tcp_init_connection(int session_idx, char* hostname)
{
	struct session* s = &sessions[session_idx];
	OSStatus err = noErr;
	TCall sndCall;
	DNSAddress hostDNSAddress;

	s->endpoint = OTOpenEndpoint(OTCreateConfiguration(kTCPName), 0, nil, &err);
	if (err != noErr || s->endpoint == kOTInvalidEndpointRef)
	{
		printf_s(session_idx, "Failed to open TCP endpoint.\r\n");
		return 0;
	}

	err = OTSetSynchronous(s->endpoint);
	if (err == noErr) err = OTSetBlocking(s->endpoint);
	if (err == noErr) err = OTInstallNotifier(s->endpoint, tcp_ot_notifier, nil);
	if (err == noErr) err = OTUseSyncIdleEvents(s->endpoint, true);
	if (err != noErr)
	{
		printf_s(session_idx, "Failed to set up TCP endpoint (err=%d).\r\n", (int)err);
		OTCloseProvider(s->endpoint);
		s->endpoint = kOTInvalidEndpointRef;
		return 0;
	}
	err = OTBind(s->endpoint, nil, nil);
	if (err != noErr)
	{
		printf_s(session_idx, "Failed to bind TCP endpoint (err=%d).\r\n", (int)err);
		OTCloseProvider(s->endpoint);
		s->endpoint = kOTInvalidEndpointRef;
		return 0;
	}

	OTMemzero(&sndCall, sizeof(TCall));
	sndCall.addr.buf = (UInt8 *) &hostDNSAddress;
	sndCall.addr.len = OTInitDNSAddress(&hostDNSAddress, hostname);

	/* nc in an ssh exec (remote 2): errors only */
	if (s->remote != 2)
		printf_s(session_idx, "Connecting to \"%s\"... ", hostname);
	YieldToAnyThread();

	/* OTConnect blocks during DNS + TCP handshake.
	   The idle notifier yields to other threads during the wait.
	   A 30-second timeout prevents hanging on unreachable hosts. */
	tcp_connect_ep = s->endpoint;
	tcp_connect_session_idx = session_idx;
	tcp_connect_deadline = TickCount() + TCP_CONNECT_TIMEOUT;

	err = OTConnect(s->endpoint, &sndCall, nil);

	tcp_connect_deadline = 0;
	tcp_connect_ep = kOTInvalidEndpointRef;
	tcp_connect_session_idx = -1;

	if (err == kOTCanceledErr)
	{
		if (s->thread_command == EXIT)
			printf_s(session_idx, "cancelled.\r\n");
		else
			printf_s(session_idx, "timed out.\r\n");
		OTUnbind(s->endpoint);
		OTCloseProvider(s->endpoint);
		s->endpoint = kOTInvalidEndpointRef;
		return 0;
	}

	if (err == kOTLookErr)
	{
		/* event arrived during connect (e.g. connection refused) */
		OTResult ev = OTLook(s->endpoint);
		if (ev == T_DISCONNECT)
		{
			OTRcvDisconnect(s->endpoint, nil);
			printf_s(session_idx, "connection refused.\r\n");
		}
		else
		{
			printf_s(session_idx, "failed (event=%d)\r\n", (int)ev);
		}
		OTUnbind(s->endpoint);
		OTCloseProvider(s->endpoint);
		s->endpoint = kOTInvalidEndpointRef;
		return 0;
	}

	if (err != noErr)
	{
		printf_s(session_idx, "failed (err=%d)\r\n", (int)err);
		OTUnbind(s->endpoint);
		OTCloseProvider(s->endpoint);
		s->endpoint = kOTInvalidEndpointRef;
		return 0;
	}

	if (s->remote != 2)
		printf_s(session_idx, "done.\r\n");
	YieldToAnyThread();

	/* switch to non-blocking for reads — disable idle events so OTRcv
	   returns kOTNoDataErr instead of blocking with idle callbacks */
	OTUseSyncIdleEvents(s->endpoint, false);
	OTSetNonBlocking(s->endpoint);

	return 1;
}

static void tcp_end_connection(int session_idx)
{
	struct session* s = &sessions[session_idx];
	s->thread_state = CLEANUP;

	if (s->endpoint != kOTInvalidEndpointRef)
	{
		OTSndOrderlyDisconnect(s->endpoint);

		/* drain remaining data */
		{
			int rc = 1;
			int drain_count = 0;
			OTFlags ot_flags;
			while (rc != kOTLookErr && drain_count < 1000)
			{
				rc = OTRcv(s->endpoint, s->recv_buffer, 1, &ot_flags);
				drain_count++;
			}
		}

		/* finish closing */
		{
			OSStatus result = OTLook(s->endpoint);
			OSStatus err;
			switch (result)
			{
				case T_DISCONNECT:
					OTRcvDisconnect(s->endpoint, nil);
					break;
				case T_ORDREL:
					err = OTRcvOrderlyDisconnect(s->endpoint);
					if (err == noErr)
						OTSndOrderlyDisconnect(s->endpoint);
					break;
				default:
					break;
			}
		}

		OTUnbind(s->endpoint);
		OTCloseProvider(s->endpoint);
		s->endpoint = kOTInvalidEndpointRef;
	}

	s->thread_state = DONE;
}

static int tcp_check_events(int session_idx)
{
	struct session* s = &sessions[session_idx];
	int ok = 1;
	OTResult look_result = OTLook(s->endpoint);

	switch (look_result)
	{
		case T_DATA:
		case T_EXDATA:
			break;

		case T_RESET:
			printf_s(session_idx, "\r\nConnection reset.\r\n");
			tcp_end_connection(session_idx);
			ok = 0;
			break;

		case T_DISCONNECT:
			OTRcvDisconnect(s->endpoint, nil);
			printf_s(session_idx, "\r\nConnection reset by peer.\r\n");
			tcp_end_connection(session_idx);
			ok = 0;
			break;

		case T_ORDREL:
		{
			OSStatus err = OTRcvOrderlyDisconnect(s->endpoint);
			if (err == noErr)
				OTSndOrderlyDisconnect(s->endpoint);
			/* ssh exec (remote 2): the output holds only the data */
			if (s->remote != 2)
				printf_s(session_idx, "\r\nConnection closed by peer.\r\n");
			tcp_end_connection(session_idx);
			ok = 0;
			break;
		}

		default:
			break;
	}

	return ok;
}

/* convert bare LF to CRLF, for the client's terminal and the redirect
   file alike (so nc's output is not binary-safe) */
static int lf_to_crlf(const char* in, int in_len, char* out)
{
	int oi = 0;
	int i;
	int prev_cr = 0;

	for (i = 0; i < in_len; i++)
	{
		if (in[i] == '\n' && !prev_cr)
			out[oi++] = '\r';
		out[oi++] = in[i];
		prev_cr = (in[i] == '\r');
	}

	return oi;
}

static void nc_raw_read(int session_idx)
{
	struct session* s = &sessions[session_idx];
	OTFlags ot_flags = 0;
	OTResult rc;
	char clean[NC_BUFFER_SIZE];
	int clean_len;

	/* read half-buffer so CRLF expansion fits in clean[] */
	rc = OTRcv(s->endpoint, s->recv_buffer, NC_BUFFER_SIZE / 2, &ot_flags);

	if (rc == kOTNoDataErr) return;

	if (rc == kOTLookErr)
	{
		tcp_check_events(session_idx);
		return;
	}

	if (rc <= 0)
	{
		if (s->thread_command != EXIT)
		{
			/* ssh exec (remote 2): the output holds only the data */
			if (s->remote != 2)
				printf_s(session_idx, "\r\nConnection closed (rc=%d).\r\n", (int)rc);
			s->thread_command = EXIT;
		}
		return;
	}

	clean_len = lf_to_crlf(s->recv_buffer, (int)rc, clean);

	/* write to redirect file if active (nc > file) */
	if (s->redir_refnum != 0)
	{
		long count = (long)clean_len;
		FSWrite(s->redir_refnum, &count, clean);
	}

	/* to the ssh client; the redirect file is written above only, and
	   the peer's data never sets nc's exit status */
	if (!s->redir_quiet)
		shell_term_out(session_idx, clean, (size_t)clean_len, 0);
}

/* ------------------------------------------------------------------ */
/* thread functions                                                   */
/* ------------------------------------------------------------------ */

/* free buffers owned by this thread (used when disconnect timed out) */
static void tcp_free_buffers(struct session* s)
{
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
}

static void* nc_read_thread(void* arg)
{
	int session_idx = (int)(intptr_t)arg;
	struct session* s = &sessions[session_idx];
	char hostport[280];

	while (s->thread_command == WAIT) YieldToAnyThread();
	if (s->thread_command == EXIT) { s->thread_state = DONE; return 0; }

	/* mark thread active so disconnect can cancel OTConnect */
	s->thread_state = CLEANUP;

	snprintf(hostport, sizeof(hostport), "%s:%d", s->nc_host,
	         (int)s->nc_port);

	if (!tcp_init_connection(session_idx, hostport))
	{
		/* not cancelled by the user: a line that sets nc's status to 1 */
		if (s->thread_command != EXIT)
			printf_s(session_idx, "nc: cannot connect to %s\r\n", hostport);
		if (s->thread_command == EXIT)
			tcp_free_buffers(s);
		s->thread_state = DONE;
		return 0;
	}

	if (s->thread_command == EXIT)
	{
		tcp_end_connection(session_idx);
		tcp_free_buffers(s);
		s->thread_state = DONE;
		return 0;
	}

	s->thread_state = OPEN;

	while (s->thread_command == READ && s->thread_state == OPEN)
	{
		nc_raw_read(session_idx);
		YieldToAnyThread();
	}

	if (s->thread_state != DONE)
		tcp_end_connection(session_idx);

	/* if disconnect gave up waiting for us, we own the buffers */
	if (s->thread_command == EXIT)
		tcp_free_buffers(s);

	s->thread_state = DONE;
	return 0;
}

/* ------------------------------------------------------------------ */
/* nc (inline): runs in the shell session that ran it                 */
/* ------------------------------------------------------------------ */

int nc_inline_connect(int session_idx)
{
	struct session* s = &sessions[session_idx];
	OSStatus err = noErr;
	ThreadID tid = 0;

	/* If a previous worker finished, dispose it before spawning another. */
	if (s->thread_state == DONE && s->thread_id != kNoThreadID)
	{
		session_reap_thread(session_idx, 0);
		if (s->thread_id != kNoThreadID)
		{
			printf_s(session_idx, "Previous worker thread could not be reclaimed.\r\n");
			return 0;
		}
	}

	if (InitOpenTransport() != noErr)
	{
		printf_s(session_idx, "Failed to initialize Open Transport.\r\n");
		return 0;
	}

	s->recv_buffer = OTAllocMem(NC_BUFFER_SIZE);
	s->send_buffer = OTAllocMem(NC_BUFFER_SIZE);
	if (s->recv_buffer == NULL || s->send_buffer == NULL)
	{
		if (s->recv_buffer) { OTFreeMem(s->recv_buffer); s->recv_buffer = NULL; }
		if (s->send_buffer) { OTFreeMem(s->send_buffer); s->send_buffer = NULL; }
		printf_s(session_idx, "Failed to allocate buffers.\r\n");
		return 0;
	}

	s->thread_command = WAIT;

	err = NewThread(kCooperativeThread, nc_read_thread,
	                (void*)(intptr_t)session_idx, THREAD_STACK_READ,
	                kCreateIfNeeded, NULL, &tid);
	if (err != noErr)
	{
		OTFreeMem(s->recv_buffer); s->recv_buffer = NULL;
		OTFreeMem(s->send_buffer); s->send_buffer = NULL;
		printf_s(session_idx, "Failed to create read thread.\r\n");
		return 0;
	}
	s->thread_id = tid;
	s->worker_mode = WORKER_NC;

	s->thread_command = READ;
	return 1;
}

void nc_inline_disconnect(int session_idx)
{
	struct session* s = &sessions[session_idx];

	s->thread_command = EXIT;

	if (s->thread_state != UNINITIALIZED && s->thread_state != DONE)
	{
		/* force the connect timeout notifier to cancel immediately */
		if (tcp_connect_ep == s->endpoint)
			tcp_connect_deadline = 1;

		if (s->endpoint != kOTInvalidEndpointRef)
			OTCancelSynchronousCalls(s->endpoint, kOTCanceledErr);

		/* let the thread notice EXIT and close its endpoint: after the
		   cancel it still runs OTUnbind and OTCloseProvider, which take
		   more than a few yields.  Bounded like session_teardown's wait
		   (2 s); disposing it earlier would leak the endpoint. */
		{
			long t0 = TickCount();
			while (s->thread_state != DONE && TickCount() - t0 < 120)
				YieldToAnyThread();
		}
	}

	if (s->thread_id != kNoThreadID)
	{
		if (!session_reap_thread(session_idx, 0))
			session_reap_thread(session_idx, 1);
		if (s->thread_id != kNoThreadID)
			printf_s(session_idx, "Warning: worker thread could not be reclaimed.\r\n");
	}

	/* only free buffers if thread is done; otherwise thread owns them.
	   If thread is still running, DON'T reset state — let the thread
	   finish and set DONE, then shell_input's DONE check will clean up. */
	if ((s->thread_state == DONE && s->thread_id == kNoThreadID) ||
		s->thread_state == UNINITIALIZED)
	{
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
		s->worker_mode = WORKER_NONE;
		s->thread_state = UNINITIALIZED;
		s->thread_command = WAIT;
	}
}
