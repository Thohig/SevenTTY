# SevenTTYd: background-only sshd for classic Mac OS (PowerPC)
#
# Based on SevenTTY by LXXero and ssheven by cy384 <cy384@cy384.com>
# See LICENSE file for details

cmake_minimum_required(VERSION 3.9)

project(SevenTTYd)

# PowerPC only: there is no 68K build.
if(NOT CMAKE_SYSTEM_NAME MATCHES RetroPPC)
  message(FATAL_ERROR "SevenTTYd builds for PowerPC only: configure with Retro68's powerpc-apple-macos/cmake/retroppc.toolchain.cmake")
endif()

# __FILE__ (asserts, debug strings) would name the source folder; map it
# to '.' so no path of the build host is in the binary.
add_compile_options(-ffile-prefix-map=${CMAKE_SOURCE_DIR}=.)

# frame sizes and call graph for tools/stack_report.py (build-ppc.bash
# turns it on); the code itself is the same
option(SEVENTTY_STACK_REPORT "write .su and .ci files for tools/stack_report.py" OFF)
if(SEVENTTY_STACK_REPORT)
  add_compile_options(-fstack-usage -fcallgraph-info=su)
endif()

add_application(SevenTTYd CREATOR "S7sd"
  daemon_main.c daemon.r session.c nc.c shell.c act_file.c cfg_file.c keydecode.c shell_parse.c net_parse.c relay_proto.c setup_parse.c selftest.c
  macbinary.c binhex.c rsrcfork.c runlog.c input.c lineprompt.c sshd_mac.c
  sshd-core/sshd.c sshd-core/pwhash.c sshd-core/sha256.c
  sshd-core/monocypher.c sshd-core/monocypher-ed25519.c)
set_target_properties(SevenTTYd PROPERTIES
  COMPILE_FLAGS "-ffunction-sections -mcpu=601 -O3 -Wall -Wextra -Wno-unused-parameter -Wformat-overflow=2 -Wformat-truncation=2 -Wstringop-overflow=4 -Wnull-dereference -Wduplicated-cond -Wlogical-op -Warray-bounds=2"
  LINK_FLAGS "-Wl,-gc-sections")
# ThreadsLib: Thread Manager (server thread, workers). CursorDevicesGlue:
# input.c (mouse, click, drag). Open Transport: listener, relay link, nc,
# ftp, wget. AppleScriptLib, PCILib and NameRegistryLib are loaded at run
# time by shell.c, not linked.
target_link_libraries(SevenTTYd ThreadsLib CursorDevicesGlue OpenTransportAppPPC OpenTransportLib OpenTptInternetLib OpenTptInetPPC retrocrt)

# after every link: no dialog, window, menu or TextEdit calls can be reached,
# and no symbol is left undefined (tools/check_daemon_link.sh)
add_custom_command(TARGET SevenTTYd POST_BUILD
  COMMAND sh ${CMAKE_SOURCE_DIR}/tools/check_daemon_link.sh $<TARGET_FILE:SevenTTYd> ${CMAKE_NM}
  VERBATIM)
