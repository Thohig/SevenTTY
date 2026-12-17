#!/bin/sh
# Fail if the linked background sshd (SevenTTYd.xcoff) can reach the
# Dialog, Window, Menu, TextEdit or Font Manager, Standard File or
# Navigation Services. It has none of them set up (InitGraf only) and no
# one to answer a dialog, so such a call hangs or crashes the Mac.
#   tools/check_daemon_link.sh <xcoff> <nm> [<object files>...]
# <nm>: the toolchain's nm (powerpc-apple-macos-nm). The linker cannot
# catch these calls: every Toolbox name resolves against InterfaceLib.
# But the link drops glue nobody calls (-Wl,-gc-sections), so a glue
# symbol in the linked file means a call to it can be reached.
# With object files (the daemon's), it also prints which symbols
# daemon_stubs.c supplies to the others: the stub surface to review.
# CMake runs it after every SevenTTYd link. Exit status 1 on a hit, 2 on
# a usage error.
if [ $# -lt 2 ]; then
	echo "usage: check_daemon_link.sh <xcoff> <nm> [<object files>...]" >&2
	exit 2
fi
xcoff=$1
nm=$2
shift 2
if [ ! -f "$xcoff" ]; then
	echo "check_daemon_link: $xcoff: no such file" >&2
	exit 2
fi

names='GetNewDialog|NewDialog|NewColorDialog|NewFeaturesDialog|ModalDialog|IsDialogEvent|DialogSelect|Alert|StopAlert|CautionAlert|NoteAlert|InitDialogs'
names="$names|InitWindows|NewWindow|NewCWindow|GetNewWindow|GetNewCWindow|SelectWindow|ShowWindow|HideWindow|DragWindow|SetWTitle"
names="$names|InitMenus|GetNewMBar|SetMenuBar|DrawMenuBar|GetMenuHandle|EnableItem|DisableItem|MenuSelect|AppendResMenu|InsertMenu"
names="$names|TEInit|TENew|InitFonts|InitCursor"
names="$names|StandardGetFile|StandardPutFile|CustomGetFile|CustomPutFile|NavGetFile|NavPutFile|NavChooseFile|NavChooseFolder"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/daemonlink.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT

if ! "$nm" "$xcoff" > "$tmp/syms"; then
	echo "check_daemon_link: $nm failed on $xcoff" >&2
	exit 2
fi
LC_ALL=C grep -E " T \.($names)\$" "$tmp/syms" | awk '{print $3}' | sed 's/^\.//' | sort -u > "$tmp/hits"

if [ $# -gt 0 ]; then
	stubs=
	: > "$tmp/undef"
	for o in "$@"; do
		case "$o" in
		*daemon_stubs.c.o*) stubs=$o ;;
		*) "$nm" -u "$o" | awk '{print $NF}' >> "$tmp/undef" ;;
		esac
	done
	if [ -n "$stubs" ]; then
		"$nm" --defined-only -g "$stubs" | awk 'NF >= 3 {print $3}' | sort -u > "$tmp/def"
		sort -u "$tmp/undef" > "$tmp/undef.s"
		surface=$(LC_ALL=C comm -12 "$tmp/def" "$tmp/undef.s" | sed 's/^\.//' | sort -u | tr '\n' ' ')
		echo "check_daemon_link: daemon_stubs.c supplies: $surface"
	fi
fi

if [ -s "$tmp/hits" ]; then
	echo "check_daemon_link: $xcoff can call:" >&2
	sed 's/^/  /' "$tmp/hits" >&2
	echo "check_daemon_link: keep these out of the background sshd (#ifndef SSHD_DAEMON, or app.c)" >&2
	exit 1
fi
echo "check_daemon_link: no dialog, window, menu or TextEdit calls in $xcoff"
exit 0
