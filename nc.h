/*
 * SevenTTYd - nc: raw TCP for the shell's nc command
 */

#pragma once

#include <stddef.h>

void tcp_write_s(int session_idx, char* buf, size_t len);
int nc_inline_connect(int session_idx);
void nc_inline_disconnect(int session_idx);
