/*
 * SevenTTY (based on ssheven by cy384)
 *
 * Copyright (c) 2020 by cy384 <cy384@cy384.com>
 * See LICENSE file for details
 */

#pragma once

void shell_init(int session_idx);
void shell_input(int session_idx, unsigned char c, int modifiers, unsigned char vkeycode);
void shell_prompt(int idx);

/* used by the ssh server (sshd_mac.c) */
void shell_write(int session_idx, const char* s);
void shell_run_command(int session_idx, const char* line);
void shell_next_session_remote(int mode);
unsigned char shell_unicode_to_macroman(unsigned long cp);

/* restart/shutdown: called from the main loop and at the end of main() */
void shell_power_idle(void);
void shell_power_finish(void);
