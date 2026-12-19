#!/bin/sh
# Refuse to hand out a build that names folders of the build host: a
# home folder path (/Users/<name>/ or /home/<name>/) gives away a user
# name. /Users/Shared/ is no user's folder and is accepted, so a toolchain
# built there (a neutral folder on a Mac) passes. __FILE__ puts such
# paths into the binary; CMakeLists.txt maps the source folder to '.'.
#   tools/check_host_paths.sh [--allow FILE] build-ppc/SevenTTYd.bin [more files...]
# --allow FILE: paths that contain one of its lines are accepted (one
# fixed string per line; '#' starts a comment). tools/host_paths_allow.txt
# lists the newlib sources compiled into the Retro68 toolchain, which
# only a toolchain built under a neutral folder avoids.
# Exit status 1 if any file holds such a path, 2 if a file is missing
# or none is given.
allow=
if [ "$1" = "--allow" ]; then
	allow=$2
	shift 2
	if [ ! -f "$allow" ]; then
		echo "check_host_paths: $allow: no such file" >&2
		exit 2
	fi
fi
if [ $# -eq 0 ]; then
	echo "usage: check_host_paths.sh [--allow FILE] file..." >&2
	exit 2
fi
pats=$(mktemp "${TMPDIR:-/tmp}/check_host_paths.XXXXXX") || exit 2
trap 'rm -f "$pats"' EXIT
if [ -n "$allow" ]; then
	# no empty patterns: an empty line would match every path
	sed -e 's/#.*//' -e 's/[[:space:]]*$//' "$allow" | grep -v '^$' > "$pats"
fi
status=0
for f in "$@"; do
	if [ ! -f "$f" ]; then
		echo "check_host_paths: $f: no such file" >&2
		status=2
		continue
	fi
	# /Users/Shared/ is masked first: a string may hold it and a home
	# path after it (a compiler command line), and the match below runs
	# to the end of the string
	found=$(LC_ALL=C tr '\000' '\n' < "$f" | LC_ALL=C sed 's#/Users/Shared/#/Users-Shared/#g' | LC_ALL=C grep -a -o -E '/(Users|home)/[^/]+/[[:print:]]*' | sort -u)
	if [ -s "$pats" ] && [ -n "$found" ]; then
		found=$(printf '%s\n' "$found" | LC_ALL=C grep -v -F -f "$pats")
	fi
	if [ -n "$found" ]; then
		echo "check_host_paths: $f names folders of the build host:" >&2
		printf '%s\n' "$found" | sed 's/^/  /' >&2
		[ $status -eq 0 ] && status=1
	fi
done
exit $status
