#!/bin/sh
# Refuse to hand out a build that carries a setup block (see CLAUDE.md,
# "Install over ssh"): whoever launches such a build turns on sshd with
# the key in it.
#   tools/check_no_setup_block.sh build-ppc/SevenTTY.bin [more files...]
# Exit status 1 if any file contains the marker, 2 if a file is missing.
status=0
for f in "$@"; do
	if [ ! -f "$f" ]; then
		echo "check_no_setup_block: $f: no such file" >&2
		status=2
		continue
	fi
	if grep -q -a -F '#SevenTTY-setup-' "$f"; then
		echo "check_no_setup_block: $f carries a setup block; do not hand it out" >&2
		[ $status -eq 0 ] && status=1
	fi
done
exit $status
