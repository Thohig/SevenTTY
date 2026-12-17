#!/bin/sh
# Refuse to hand out a build that carries a setup block (see CLAUDE.md,
# "Install over ssh"): whoever launches such a build turns on sshd with
# the key in it.
#   tools/check_no_setup_block.sh build-ppc/SevenTTY.bin [more files...]
# Exit status 1 if any file contains a block, 2 if a file is missing.
# A block is the marker followed by a line break (setup_block.py ends its
# lines with CR). Every build holds the bare marker, followed by a NUL,
# as the string read_setup() in sshd_mac.c looks for: that is no block.
# NUL becomes '.' first, since some greps end a line at a NUL.
status=0
for f in "$@"; do
	if [ ! -f "$f" ]; then
		echo "check_no_setup_block: $f: no such file" >&2
		status=2
		continue
	fi
	if LC_ALL=C tr '\r\000' '\n.' < "$f" | LC_ALL=C grep -q -a -E '#SevenTTY-setup-[0-9]+$'; then
		echo "check_no_setup_block: $f carries a setup block; do not hand it out" >&2
		[ $status -eq 0 ] && status=1
	fi
done
exit $status
