/* input.c - synthetic mouse and keyboard events

   The steps of a script (move, press, release, key) run from a Time
   Manager task, one step per firing with the step's delay in between.
   That matters for clicks: once the front application gets a mouseDown
   it may track the mouse (MenuSelect, TrackControl, DragWindow) without
   calling WaitNextEvent, and then SevenTTYd gets no time. A release
   queued in SevenTTYd's own loop would never come and the Mac would hang
   with the button held. The timer fires anyway, like a mouse driver.

   Mouse position: the low-memory globals a mouse driver writes (MTemp,
   RawMouse, Mouse) and CrsrNew = CrsrCouple, so the cursor task redraws
   the cursor. Button: MBState (0 = down, 0x80 = up), which Button(),
   StillDown and WaitMouseUp read. Events: PPostEvent, then the queue
   element's where and modifiers are set, since PPostEvent fills them in
   from the real keyboard and mouse. All of this may be done at
   interrupt time. */

#include "input.h"

#include <CursorDevices.h>
#include <Events.h>
#include <LowMem.h>
#include <OSUtils.h>
#include <Timer.h>
#include <string.h>

/* GCC reads the fixed low-memory addresses as zero-length arrays */
#pragma GCC diagnostic ignored "-Warray-bounds"

#define LM_MBSTATE    ((volatile UInt8*)0x0172)
#define LM_MTEMP      ((volatile Point*)0x0828)
#define LM_RAWMOUSE   ((volatile Point*)0x082C)
#define LM_MOUSE      ((volatile Point*)0x0830)
#define LM_CRSRNEW    ((volatile UInt8*)0x08CE)
#define LM_CRSRCOUPLE ((volatile UInt8*)0x08CF)

enum { OP_MOVE, OP_DOWN, OP_UP, OP_KEY };

struct step
{
	unsigned char op;
	unsigned char ch, vkey;
	unsigned short mods;
	short h, v;
	short ms;          /* delay after this step */
};

#define MAX_STEPS 600

static struct step steps[MAX_STEPS];
static volatile short nsteps, next_step;
static volatile Boolean running, installed, held;
static TMTask tm;
static TimerUPP tm_upp;
static CursorDevicePtr cdm_dev;      /* first cursor device, or NULL */
static Boolean cdm_checked;

static void set_mouse(short h, short v)
{
	Point p;
	/* through the Cursor Device Manager as a driver would; the Menu
	   Manager's tracking does not see the low-memory globals alone */
	if (cdm_dev != NULL && CursorDeviceMoveTo(cdm_dev, h, v) == noErr) return;
	p.h = h; p.v = v;
	*LM_MTEMP = p;
	*LM_RAWMOUSE = p;
	*LM_MOUSE = p;
	*LM_CRSRNEW = *LM_CRSRCOUPLE;
}

static void post(EventKind what, UInt32 msg, unsigned short mods)
{
	EvQElPtr q = NULL;
	Point p = *LM_MOUSE;
	if (PPostEvent(what, msg, &q) == noErr && q != NULL)
	{
		q->evtQWhere = p;
		/* btnState is set while the button is up */
		q->evtQModifiers = (EventModifiers)(mods | (*LM_MBSTATE ? btnState : 0));
	}
}

static void run_step(const struct step* s)
{
	switch (s->op)
	{
	case OP_MOVE:
		set_mouse(s->h, s->v);
		break;
	case OP_DOWN:
		*LM_MBSTATE = 0;
		held = true;
		post(mouseDown, 0, s->mods);
		break;
	case OP_UP:
		*LM_MBSTATE = 0x80;
		held = false;
		post(mouseUp, 0, s->mods);
		break;
	case OP_KEY:
		post(keyDown, ((UInt32)s->vkey << 8) | s->ch, s->mods);
		break;
	}
}

static pascal void timer_proc(TMTaskPtr t)
{
	(void)t;
	if (!running) return;
	while (next_step < nsteps)
	{
		const struct step* s = &steps[next_step++];
		run_step(s);
		if (s->ms > 0)    /* the last delay too, so Mouse is current when the script ends */
		{
			PrimeTime((QElemPtr)&tm, s->ms);
			return;
		}
	}
	if (held) { *LM_MBSTATE = 0x80; held = false; post(mouseUp, 0, 0); }
	running = false;
}

void input_clear(void)
{
	if (!running) nsteps = 0;
}

static int add(unsigned char op, short h, short v, unsigned char ch, unsigned char vkey,
               unsigned short mods, short ms)
{
	struct step* s;
	if (running || nsteps >= MAX_STEPS) return -1;
	s = &steps[nsteps];
	s->op = op; s->h = h; s->v = v; s->ch = ch; s->vkey = vkey; s->mods = mods; s->ms = ms;
	nsteps++;
	return 0;
}

int input_move(short h, short v, short ms) { return add(OP_MOVE, h, v, 0, 0, 0, ms); }
int input_button(int down, unsigned short mods, short ms) { return add(down ? OP_DOWN : OP_UP, 0, 0, 0, 0, mods, ms); }
int input_key(unsigned char ch, unsigned char vkey, unsigned short mods, short ms) { return add(OP_KEY, 0, 0, ch, vkey, mods, ms); }

int input_start(void)
{
	if (running) return -1;
	if (nsteps == 0) return 0;
	if (tm_upp == NULL) tm_upp = NewTimerUPP((TimerProcPtr)timer_proc);
	if (tm_upp == NULL) return -2;
	if (!cdm_checked)
	{
		CursorDevicePtr d = NULL;
		cdm_checked = true;
		if (CursorDeviceNextDevice(&d) == noErr) cdm_dev = d;
	}
	if (!installed)
	{
		memset(&tm, 0, sizeof(tm));
		tm.tmAddr = tm_upp;
		InsTime((QElemPtr)&tm);
		installed = true;
	}
	next_step = 0;
	running = true;
	PrimeTime((QElemPtr)&tm, 1);
	return 0;
}

int input_running(void) { return running; }

void input_finish(void)
{
	if (running || !installed) return;
	RmvTime((QElemPtr)&tm);
	installed = false;
	nsteps = 0;
}

void input_shutdown(void)
{
	running = false;
	if (installed) { RmvTime((QElemPtr)&tm); installed = false; }
	if (held) { *LM_MBSTATE = 0x80; held = false; post(mouseUp, 0, 0); }
	nsteps = 0;
	if (tm_upp != NULL) { DisposeTimerUPP(tm_upp); tm_upp = NULL; }
}

void input_where(short* h, short* v, int* down)
{
	Point p = *LM_MOUSE;
	*h = p.h; *v = p.v;
	*down = *LM_MBSTATE == 0;
}

/* ---- key names ---- */

/* virtual key codes of a US keyboard, for ASCII 0x20..0x7E */
static const unsigned char us_vkey[95] = {
	0x31, 0x12, 0x27, 0x14, 0x15, 0x17, 0x1A, 0x27,   /* space ! " # $ % & ' */
	0x19, 0x1D, 0x1C, 0x18, 0x2B, 0x1B, 0x2F, 0x2C,   /* ( ) * + , - . / */
	0x1D, 0x12, 0x13, 0x14, 0x15, 0x17, 0x16, 0x1A,   /* 0-7 */
	0x1C, 0x19, 0x29, 0x29, 0x2B, 0x18, 0x2F, 0x2C,   /* 8 9 : ; < = > ? */
	0x13, 0x00, 0x0B, 0x08, 0x02, 0x0E, 0x03, 0x05,   /* @ A-G */
	0x04, 0x22, 0x26, 0x28, 0x25, 0x2E, 0x2D, 0x1F,   /* H-O */
	0x23, 0x0C, 0x0F, 0x01, 0x11, 0x20, 0x09, 0x0D,   /* P-W */
	0x07, 0x10, 0x06, 0x21, 0x2A, 0x1E, 0x16, 0x1B,   /* X Y Z [ \ ] ^ _ */
	0x32, 0x00, 0x0B, 0x08, 0x02, 0x0E, 0x03, 0x05,   /* ` a-g */
	0x04, 0x22, 0x26, 0x28, 0x25, 0x2E, 0x2D, 0x1F,   /* h-o */
	0x23, 0x0C, 0x0F, 0x01, 0x11, 0x20, 0x09, 0x0D,   /* p-w */
	0x07, 0x10, 0x06, 0x21, 0x2A, 0x1E, 0x32          /* x y z { | } ~ */
};
static const char us_shifted[] = "~!@#$%^&*()_+{}|:\"<>?";

void input_char_key(unsigned char c, unsigned char* vkey, unsigned short* mods)
{
	*mods = 0;
	*vkey = 0;
	if (c == '\r' || c == '\n') { *vkey = 0x24; return; }
	if (c == '\t') { *vkey = 0x30; return; }
	if (c < 0x20 || c > 0x7E) return;
	*vkey = us_vkey[c - 0x20];
	if ((c >= 'A' && c <= 'Z') || strchr(us_shifted, c) != NULL) *mods = IN_SHIFT;
}

static const struct { const char* name; unsigned char ch, vkey; } named[] = {
	{ "return", 0x0D, 0x24 }, { "enter", 0x03, 0x4C }, { "tab", 0x09, 0x30 },
	{ "space", 0x20, 0x31 }, { "esc", 0x1B, 0x35 }, { "escape", 0x1B, 0x35 },
	{ "delete", 0x08, 0x33 }, { "backspace", 0x08, 0x33 }, { "fwddel", 0x7F, 0x75 },
	{ "left", 0x1C, 0x7B }, { "right", 0x1D, 0x7C }, { "up", 0x1E, 0x7E }, { "down", 0x1F, 0x7D },
	{ "home", 0x01, 0x73 }, { "end", 0x04, 0x77 }, { "pgup", 0x0B, 0x74 }, { "pgdn", 0x0C, 0x79 },
	{ NULL, 0, 0 }
};

unsigned short input_mod_bit(const char* n)
{
	if (strcmp(n, "cmd") == 0 || strcmp(n, "command") == 0) return IN_CMD;
	if (strcmp(n, "shift") == 0) return IN_SHIFT;
	if (strcmp(n, "opt") == 0 || strcmp(n, "option") == 0 || strcmp(n, "alt") == 0) return IN_OPT;
	if (strcmp(n, "ctrl") == 0 || strcmp(n, "control") == 0) return IN_CTRL;
	return 0;
}

int input_parse_key(const char* spec, unsigned char* ch, unsigned char* vkey, unsigned short* mods)
{
	char part[16];
	const char* p = spec;
	unsigned short m = 0, cm;
	int i;

	/* modifiers: "cmd-shift-s"; a lone "-" is the minus key */
	for (;;)
	{
		const char* dash = strchr(p, '-');
		size_t n;
		if (dash == NULL || dash == p) break;
		n = (size_t)(dash - p);
		if (n >= sizeof(part)) return -1;
		memcpy(part, p, n); part[n] = 0;
		if (input_mod_bit(part) == 0) return -1;
		m |= input_mod_bit(part);
		p = dash + 1;
	}
	if (*p == 0) return -1;
	if (p[1] == 0)
	{
		unsigned char c = (unsigned char)p[0];
		input_char_key(c, vkey, &cm);
		if (*vkey == 0 && c != 'a' && c != 'A') return -1;
		*ch = c;
		*mods = m | cm;
		return 0;
	}
	for (i = 0; named[i].name != NULL; i++)
		if (strcmp(named[i].name, p) == 0)
		{
			*ch = named[i].ch; *vkey = named[i].vkey; *mods = m;
			return 0;
		}
	return -1;
}
