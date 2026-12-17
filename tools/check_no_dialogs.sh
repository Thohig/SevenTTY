#!/bin/sh
# Fail if a source the background daemon compiles calls the Dialog
# Manager, TextEdit init, an alert, Standard File or Navigation Services.
# In a background-only application these have no DLOG resources and no
# one to answer, and the linker cannot catch them: they resolve against
# InterfaceLib. The calls belong in app.c, which the daemon stubs.
#   tools/check_no_dialogs.sh tools/daemon_sources.txt
# The list holds one path per line ('#' starts a comment), relative to the
# current folder. Prints each hit; exit status 1 if there is any, 2 if the
# list or a file in it is missing.
# Only calls are matched (a name followed by '('), so comments that name
# a function without parentheses pass. A tripwire, not a parser: macros
# or function pointers get past it.
if [ $# -ne 1 ]; then
	echo "usage: check_no_dialogs.sh <list of files>" >&2
	exit 2
fi
list=$1
if [ ! -f "$list" ]; then
	echo "check_no_dialogs: $list: no such file" >&2
	exit 2
fi
names='GetNewDialog|NewDialog|NewColorDialog|NewFeaturesDialog|ModalDialog|IsDialogEvent|DialogSelect|DisposeDialog|CloseDialog|GetDialogItem|SetDialogItem|GetDialogItemText|SetDialogItemText|ParamText|InitDialogs|TEInit|Alert|StopAlert|NoteAlert|CautionAlert|StandardGetFile|StandardPutFile|CustomGetFile|CustomPutFile|NavGetFile|NavPutFile|NavChooseFile|NavChooseFolder'
pattern="(^|[^A-Za-z0-9_])($names)[[:space:]]*\\("
status=0
files=$(sed -e 's/#.*//' -e 's/[[:space:]]*$//' -e '/^$/d' "$list")
for f in $files; do
	if [ ! -f "$f" ]; then
		echo "check_no_dialogs: $f: no such file" >&2
		status=2
		continue
	fi
	hits=$(LC_ALL=C grep -n -E "$pattern" "$f")
	if [ -n "$hits" ]; then
		printf '%s\n' "$hits" | sed "s|^|$f:|"
		[ $status -eq 0 ] && status=1
	fi
done
if [ $status -eq 1 ]; then
	echo "check_no_dialogs: dialog calls in daemon sources; move them into app.c" >&2
fi
exit $status
