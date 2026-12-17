/*
 * SevenTTYd: functions of daemon_main.c used by the other files.
 */
#pragma once

/* a Notification Manager note at the Mac (an alert with this text),
   also written to the run log and the sshd log */
void daemon_note(const char* text);
