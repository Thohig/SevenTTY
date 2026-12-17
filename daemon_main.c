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
#include <Notification.h>
#include <Gestalt.h>
#include <string.h>
#include <stdio.h>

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

/* how long a daemon that cannot run stays, so its note is seen (ticks) */
#define DAEMON_FATAL_WAIT (60L * 60)
#define DAEMON_NOTES_MAX  4

/* A Notification Manager note: an alert with the text (and a beep) at
   the Mac, the only way a background-only program can say something
   there.  The record and the string are in the system heap, so a note
   still queued when the daemon quits points at nothing freed; nmResp -1
   asks the Notification Manager to remove the request once the alert
   is dismissed (Inside Macintosh: Processes).  A few hundred bytes of
   system heap stay allocated per note, so there are at most
   DAEMON_NOTES_MAX per run; every note also goes to the run log and the
   sshd log. */
static int notes_posted;

void daemon_note(const char* text)
{
	NMRecPtr nm;
	StringPtr str;
	size_t n = strlen(text);

	runlog_line("note: %s", text);
	sshd_mac_logline(text);
	if (notes_posted >= DAEMON_NOTES_MAX) return;
	if (n > 255) n = 255;
	nm = (NMRecPtr)NewPtrSysClear(sizeof(NMRec));
	str = (StringPtr)NewPtrSys((Size)n + 1);
	if (nm == NULL || str == NULL)
	{
		if (nm) DisposePtr((Ptr)nm);
		if (str) DisposePtr((Ptr)str);
		return;
	}
	str[0] = (unsigned char)n;
	memcpy(str + 1, text, n);
	nm->qType = nmType;
	nm->nmMark = 0;
	nm->nmIcon = NULL;
	nm->nmSound = (Handle)-1;   /* the system beep */
	nm->nmStr = str;
	nm->nmResp = (NMUPP)-1;     /* removed after the alert */
	if (NMInstall(nm) != noErr)
	{
		DisposePtr((Ptr)nm);
		DisposePtr((Ptr)str);
		return;
	}
	notes_posted++;
}

/* Thread Manager and Open Transport: without them sshd cannot run.  As
   the terminal's safety_checks(), but with notes instead of alerts. */
static int daemon_checks(void)
{
	long attr = 0, any = 0, vers = 0;

	if (Gestalt(gestaltThreadMgrAttr, &attr) != noErr ||
	    (attr & (1L << gestaltThreadMgrPresent)) == 0)
	{
		daemon_note("SevenTTY sshd needs the Thread Manager, which is not available. It has quit.");
		return 0;
	}
	if (Gestalt(gestaltOpenTpt, &any) != noErr) any = 0;
	if (Gestalt(gestaltOpenTptVersions, &vers) != noErr) vers = 0;
	if (any == 0 && vers == 0)
	{
		daemon_note("SevenTTY sshd needs Open Transport, which is not available. It has quit.");
		return 0;
	}
	runlog_line("daemon: Thread Manager and Open Transport %08lx present", (unsigned long)vers);
	return 1;
}

/* the daemon cannot run: wait a while (quit events still end it), so
   the note is up before the program is gone */
static void fatal_wait(void)
{
	EventRecord ev;
	unsigned long until = TickCount() + DAEMON_FATAL_WAIT;
	while (!exit_requested && TickCount() < until)
		if (WaitNextEvent(everyEvent, &ev, 60, NULL) && ev.what == kHighLevelEvent)
			AEProcessAppleEvent(&ev);
}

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
	if (!daemon_checks())
	{
		fatal_wait();
		runlog_quit();
		return 1;
	}
	sshd_mac_init();

	/* the last run ended without quitting: a crash or power loss */
	if (runlog_prev_state() == 1 || runlog_prev_state() == 2)
	{
		daemon_note("SevenTTY sshd did not quit normally last time (crash or power loss). "
		            "Log in over ssh and type lastrun for its last lines.");
		sshd_mac_activity(2, runlog_prev_summary());
	}

	/* a daemon that does not serve is of no use: say why */
	if (!sshd_mac_wants_server())
		daemon_note("SevenTTY sshd does not start its server: sshd autostart is off, or there is "
		            "no password or key. Quit it (quit S7sd in SevenTTY), set them there, open it again.");
	else if (!sshd_mac_running() && sshd_mac_last_error()[0])
	{
		char m[160];
		snprintf(m, sizeof(m), "SevenTTY sshd could not start its server: %s.", sshd_mac_last_error());
		daemon_note(m);
	}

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
