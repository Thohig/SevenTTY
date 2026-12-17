/*
 * selftest - known-answer tests of the crypto and parsers SevenTTYd
 * runs, for "sshd selftest" on the Mac (its compiler, byte order and
 * CPU) and tools/test_selftest.c on a host. No Toolbox calls.
 *
 * Copyright (c) 2026 SevenTTY contributors.  BSD 2-clause (see LICENSE).
 */
#ifndef SELFTEST_H
#define SELFTEST_H

#include <stddef.h>

/* the work area the Argon2 tests need (bytes) */
size_t selftest_work_size(void);

/* runs every test; line() gets one line per test ("ok   name" or
   "FAIL name"), without a line end. Returns the number of failures. */
typedef void (*selftest_line_fn)(void* ctx, const char* text);
int selftest_run(selftest_line_fn line, void* ctx, void* work);

#endif
