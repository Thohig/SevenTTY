#!/usr/bin/env python3
"""Worst-case stack use of each thread of SevenTTYd, from GCC's call graph.

    python3 -I tools/stack_report.py BUILD_OBJ_DIR [--margin BYTES] [--top N]

BUILD_OBJ_DIR holds the .ci files that -fcallgraph-info=su writes next to
the objects (build-ppc/CMakeFiles/SevenTTYd.dir with
SEVENTTY_STACK_REPORT=ON). For each thread entry point below the longest
call chain is added up from the frame sizes GCC reports. Exit status 1 if
a thread's chain plus the margin does not fit in its stack: on classic
Mac OS a thread that runs past its stack writes over the heap without
any fault, and interrupt code (Time Manager, Open Transport notifiers)
runs on whatever stack is current, hence the margin.

Calls through a function pointer are resolved with INDIRECT below: the
table of shell commands, the engine callbacks, and so on. A pointer call
that the table does not name is reported, and counts as the largest
function the program has, so nothing is missed. Recursion is reported
and counted once.
"""
import os
import re
import sys

# thread entry -> stack in bytes (constants.r, sshd_mac.c THREAD_STACK)
THREADS = {
    "server_thread": 96 * 1024,
    "nc_read_thread": 48 * 1024,           # THREAD_STACK_READ
    "ftp_worker_thread": 64 * 1024,        # THREAD_STACK_WORKER
    "wget_worker_thread": 64 * 1024,
    "run_worker_thread": 64 * 1024,
    "rx_worker_thread": 64 * 1024,
    "follow_worker_thread": 64 * 1024,
    "hw_wait_thread": 64 * 1024,
}
# the main thread's stack is set by the system, not by us: reported, and
# checked against this guess (the Process Manager gives a PowerPC
# application at least this much)
MAIN = ("main", 64 * 1024)

# callers whose function pointer calls go to the functions matched by
# the pattern (re.fullmatch on the function name). None: the pointer is
# a system routine looked up at run time (PCI, Name Registry, exception
# handler, OSA); those count as SYSTEM_CALL bytes, our guess for them.
SYSTEM_CALL = 2048
# "@cmds": the functions in shell_cmds[] (read from shell.c)
INDIRECT = [
    ("shell_dispatch", "@cmds"),
    ("shell_execute_one", "@cmds"),
    ("glob_prepare", "@cmds"),
    ("glob_run_each", "@cmds"),
    # the engine's callbacks (sshd_mac.c, the cbs table); log is cb_log
    ("handle_packet", r"cb_.*"),
    ("handle_ecdh_init", r"cb_random|cb_log"),
    ("send_kexinit", r"cb_random|cb_log"),
    ("send_packet", r"cb_random|cb_send|cb_log"),
    ("sshd_start", r"cb_send|cb_random|cb_log"),
    ("sshd_disconnect", r"cb_log"),
    ("sshd_feed", r"cb_log"),
    ("log_msg", r"cb_log"),
    ("derive", r"pw_yield"),
    ("keydec_byte", r"shell_unicode_to_macroman"),
    ("act_day_lines", r"act_out_line"),
    ("selftest_run", r"selftest_out"),
    ("put_byte", r"hqx_on_.*"),
    ("sp_expand_vars", r"expand_var"),
    ("hw_exception", None),
    ("hw_write", None),
    ("hw_wait_thread", None),
    ("cmd_peek", None),
    ("cmd_osa", None),
    ("cmd_pcicfg", None),
    ("cmd_vramdump", None),
    ("pci_next", None),
    ("pci_open", None),
    ("pci_print_ranges", None),
]

NODE = re.compile(r'node: \{ title: "([^"]+)" label: "([^"]*)"')
EDGE = re.compile(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"(?: label: "([^"]*)")?')
SIZE = re.compile(r'\\n(\d+) bytes \((static|dynamic[^)]*)\)')


def short(title):
    """function name without the file"""
    return title.rsplit(":", 1)[-1]


def base(fn):
    """the source function of a GCC clone (.isra.0, .part.0, .constprop.0)"""
    return re.sub(r"\.(isra|part|constprop|cold)(\.\d+)?", "", fn)


def load(objdir):
    frames, kinds, calls, sites = {}, {}, {}, {}
    for name in sorted(os.listdir(objdir)):
        path = os.path.join(objdir, name)
        if os.path.isdir(path):
            sub = load(path)
            for a, b in zip((frames, kinds, calls, sites), sub):
                for k, v in b.items():
                    if isinstance(v, set):
                        a.setdefault(k, set()).update(v)
                    elif isinstance(v, list):
                        a.setdefault(k, []).extend(v)
                    else:
                        a[k] = v
            continue
        if not name.endswith(".ci"):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = NODE.search(line)
                if m:
                    s = SIZE.search(m.group(2))
                    if s:
                        fn = short(m.group(1))
                        frames[fn] = max(frames.get(fn, 0), int(s.group(1)))
                        kinds[fn] = s.group(2)
                    continue
                m = EDGE.search(line)
                if m:
                    src, dst = short(m.group(1)), short(m.group(2))
                    calls.setdefault(src, set()).add(dst)
                    if dst == "__indirect_call":
                        sites.setdefault(src, []).append(m.group(3) or "?")
    return frames, kinds, calls, sites


CMD_ROW = re.compile(r'^\s*\{\s*"[^"]*",\s*(\w+)\s*,')


def shell_commands():
    """the command functions in shell_cmds[] of shell.c"""
    top = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shell.c")
    names, inside = set(), False
    with open(top, encoding="latin-1") as f:
        for line in f:
            if "shell_cmds[] = {" in line:
                inside = True
            elif inside:
                if line.startswith("};"):
                    break
                m = CMD_ROW.match(line)
                if m:
                    names.add(m.group(1))
    return names


def analyse(objdir, margin, top):
    frames, kinds, calls, sites = load(objdir)
    cmds = shell_commands()
    if not frames:
        print("stack_report: no .ci files with frame sizes in %s" % objdir)
        print("  (configure with -DSEVENTTY_STACK_REPORT=ON)")
        return 2

    unresolved = {}
    targets = {}
    for caller in sites:
        pats = [p for c, p in INDIRECT if c == base(caller)]
        if pats:
            targets[caller] = {f for f in frames for p in pats
                               if p and (base(f) in cmds if p == "@cmds" else re.fullmatch(p, base(f)))}
            if None in pats:
                targets[caller].add("<system routine>")
        else:
            unresolved[caller] = sites[caller]
    biggest = max(frames.values())

    memo, cycles = {}, set()

    def depth(fn, stack):
        """(bytes, chain) of the deepest path from fn"""
        if fn in memo:
            return memo[fn]
        if fn in stack:
            cycles.add(" -> ".join(stack[stack.index(fn):] + [fn]))
            return (0, [])
        stack.append(fn)
        best = (0, [])
        for callee in calls.get(fn, ()):
            if callee == "__indirect_call":
                if fn in targets:
                    for t in targets[fn]:
                        if t == "<system routine>":
                            d = (SYSTEM_CALL, ["<system routine: %d assumed>" % SYSTEM_CALL])
                        else:
                            d = depth(t, stack)
                        if d[0] > best[0]:
                            best = d
                else:
                    if biggest > best[0]:
                        best = (biggest, ["<pointer call: %d assumed>" % biggest])
                continue
            d = depth(callee, stack)
            if d[0] > best[0]:
                best = d
        stack.pop()
        own = frames.get(fn, 0)
        r = (own + best[0], [fn] + best[1])
        memo[fn] = r
        return r

    fail = 0
    rows = sorted(THREADS.items()) + [MAIN]
    for fn, limit in rows:
        if fn not in frames:
            print("%-22s not found in the call graph" % fn)
            fail = 1
            continue
        used, chain = depth(fn, [])
        ok = used + margin <= limit
        print("%-22s %6d of %6d bytes%s" % (fn, used, limit, "" if ok else "  TOO DEEP"))
        if not ok or top:
            for f in chain:
                print("    %6d  %s" % (frames.get(f, 0), f))
        if not ok:
            fail = 1

    dyn = sorted(f for f, k in kinds.items() if k != "static")
    if dyn:
        print("frames of dynamic size (alloca, VLA): " + ", ".join(dyn))
        fail = 1
    for c in sorted(cycles):
        print("recursion (counted once): " + c)
    for caller, s in sorted(unresolved.items()):
        print("pointer call not in INDIRECT, counted as %d: %s (%s)" % (biggest, caller, ", ".join(s)))
    if top:
        print("largest frames:")
        for f, n in sorted(frames.items(), key=lambda x: -x[1])[:top]:
            print("    %6d  %s" % (n, f))
    print("margin for interrupt code: %d bytes" % margin)
    return fail


def main(argv):
    margin, top, objdir = 16 * 1024, 0, None
    i = 1
    while i < len(argv):
        if argv[i] == "--margin":
            margin = int(argv[i + 1]); i += 2
        elif argv[i] == "--top":
            top = int(argv[i + 1]); i += 2
        else:
            objdir = argv[i]; i += 1
    if not objdir:
        print(__doc__)
        return 2
    return analyse(objdir, margin, top)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
