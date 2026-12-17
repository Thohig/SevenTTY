/* used as both a C and resource file include */

#ifndef __CONSTANTS_R__
#define __CONSTANTS_R__

/* so many versions */
#define APP_VERSION             "2.0.0"
#define APP_LONG_VERSION        "2.0.0, background sshd for Mac OS 9 (from SevenTTY)"
#define APP_VERSION_MAJOR       0x02
/* 'vers' keeps minor and bug-fix version as two BCD digits: 0x00 = .0.0 */
#define APP_VERSION_MINOR       0x00
#define APP_VERSION_PRERELEASE  0x00

/* options: development, alpha, beta, release */
#define APP_RELEASE_TYPE        release
#define APP_RELEASE_REGION      verUS

/* SevenTTYd, the background-only sshd. Its creator code tells it apart
   in the Finder and the Process Manager ("quit"/"ps", handover between
   two copies). Its data files other than text keep SevenTTY's creator
   'SSH7'. Partition: a first guess (with VM off the code fragment loads
   into the partition too), to be set from 'free' measured on a Mac */
#define DAEMON_CREATOR              'S7sd'
#define DAEMON_MINIMUM_PARTITION    (2*1024*1024 + 512*1024)
#define DAEMON_PREFERRED_PARTITION  3*1024*1024

/* size in bytes of nc's receive and send buffers */
#define NC_BUFFER_SIZE 4*1024

/* thread stack sizes (allocated from app heap) */
#define THREAD_STACK_READ   48*1024
#define THREAD_STACK_WORKER 64*1024

/* application icon set (icons.r) */
#define APP_ICON 128

#endif
