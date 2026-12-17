/*
 * SevenTTYd, the background-only sshd (DAEMON.md step 4): main() and
 * its event loop.  SIZE onlyBackground (daemon.r): no menu bar, no
 * windows, no dialogs.  It runs sshd, the relay link and the shell
 * sessions of ssh logins, none of which has a window.
 *
 * Only InitGraf: the Font, Window, Menu, TextEdit and Dialog Managers are
 * never set up, and tools/check_daemon_link.sh fails the build if their
 * calls are linked in.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef SSHD_DAEMON
#error daemon_main.c belongs to the daemon target only
#endif

#include <Quickdraw.h>
#include <Events.h>
#include <AppleEvents.h>
#include <AERegistry.h>
#include <Threads.h>
#include <MacMemory.h>

#include "app.h"
#include "shell.h"
#include "sshd_mac.h"
#include "runlog.h"
#include "daemon.h"

/* WaitNextEvent sleep in ticks with no client and no worker: the server
   thread and the relay only move while this loop yields, so an idle
   login waits up to this long for its first answer.  1 tick while a
   client is connected or a worker runs, as in the terminal. */
#define DAEMON_IDLE_SLEEP 8

/* Apple events (SIZE isHighLevelEventAware): quit from the Finder at
   Shut Down or Restart, from "quit" in a shell or from another copy at
   a handover.  Open and print documents are accepted and ignored. */
static pascal OSErr ae_ignore(const AppleEvent* ev, AppleEvent* reply, long refcon)
{
	(void)ev; (void)reply; (void)refcon;
	return noErr;
}

static pascal OSErr ae_quit(const AppleEvent* ev, AppleEvent* reply, long refcon)
{
	(void)ev; (void)reply; (void)refcon;
	exit_requested = 1;
	return noErr;
}

static void install_ae_handlers(void)
{
	static AEEventHandlerUPP ignore_upp, quit_upp;
	ignore_upp = NewAEEventHandlerUPP(ae_ignore);
	quit_upp = NewAEEventHandlerUPP(ae_quit);
	AEInstallEventHandler(kCoreEventClass, kAEOpenApplication, ignore_upp, 0, false);
	AEInstallEventHandler(kCoreEventClass, kAEReopenApplication, ignore_upp, 0, false);
	AEInstallEventHandler(kCoreEventClass, kAEOpenDocuments, ignore_upp, 0, false);
	AEInstallEventHandler(kCoreEventClass, kAEPrintDocuments, ignore_upp, 0, false);
	AEInstallEventHandler(kCoreEventClass, kAEQuitApplication, quit_upp, 0, false);
}

int main(void)
{
	EventRecord ev;
	int i;
	unsigned long deadline;

	/* all session slots free, with no thread */
	for (i = 0; i < MAX_SESSIONS; i++)
	{
		sessions[i].thread_state = DONE;
		sessions[i].thread_id = kNoThreadID;
	}

	/* the whole partition as heap, before any thread is made */
	MaxApplZone();
	MoreMasters();
	MoreMasters();

	InitGraf(&qd.thePort);

	daemon_prefs_defaults();
	runlog_init();
	install_ae_handlers();
	sshd_mac_init();

	while (!exit_requested)
	{
		long sleep = (session_any_local_worker() || sshd_mac_active()) ? 1 : DAEMON_IDLE_SLEEP;
		if (WaitNextEvent(everyEvent, &ev, sleep, NULL))
		{
			/* no windows, menus or keyboard: only Apple events matter */
			if (ev.what == kHighLevelEvent) AEProcessAppleEvent(&ev);
			sshd_mac_entropy(&ev, sizeof(ev));
		}
		YieldToAnyThread();
		reap_detached_sessions();
		sshd_mac_idle();
		shell_idle();
	}

	/* the same order as the terminal's main() */
	sshd_mac_shutdown();
	shell_hw_shutdown();
	runlog_quit();
	deadline = TickCount() + SESSION_WORKER_WAIT;
	for (i = 0; i < MAX_SESSIONS; i++)
		if (sessions[i].in_use) session_teardown_by(i, deadline);

	/* restart or shut down asked for in a shell: now ask the Finder */
	shell_power_finish();
	return 0;
}
