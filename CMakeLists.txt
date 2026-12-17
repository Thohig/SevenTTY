# SevenTTY
#
# Based on ssheven by cy384 <cy384@cy384.com>
# See LICENSE file for details

cmake_minimum_required(VERSION 3.9)

project(SevenTTY)
# __FILE__ (asserts and debug strings in libssh2 and mbedtls) names the
# source folder; map it to '.' so no path of the build host is in the
# binary. Before add_application, so that our own sources get it too.
add_compile_options(-ffile-prefix-map=${CMAKE_SOURCE_DIR}=.)
# sources of both programs: the terminal SevenTTY and the background-only
# sshd SevenTTYd (DAEMON.md step 4). Each target compiles them itself.
set(SEVENTTY_CORE_SOURCES session.c net.c telnet.c debug.c shell.c act_file.c
    macbinary.c binhex.c rsrcfork.c runlog.c input.c lineprompt.c sshd_mac.c sshd-core/sshd.c sshd-core/pwhash.c sshd-core/sha256.c sshd-core/monocypher.c sshd-core/monocypher-ed25519.c)
add_application(SevenTTY CREATOR "SSH7" app.c console.c resources.r symbolfont.r ${SEVENTTY_CORE_SOURCES})

# set up and build mbedtls
set(ENABLE_PROGRAMS OFF CACHE BOOL "disable mbedtls programs" FORCE)
set(UNSAFE_BUILD ON CACHE BOOL "ignore mac os jank for mbedtls" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "disable mbedtls tests" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "newer Retro68 gcc warns in mbedtls headers" FORCE)
add_subdirectory(opentransport-mbedtls)

# set up and build libssh2
set(CRYPTO_BACKEND mbedTLS)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "disable libssh2 shared libs" FORCE)
set(BUILD_EXAMPLES OFF CACHE BOOL "disable libssh2 examples" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "disable libssh2 tests" FORCE)
add_subdirectory(opentransport-libssh2)

# set up and build libvterm
add_subdirectory(libvterm)

IF(CMAKE_SYSTEM_NAME MATCHES Retro68)
# for 68k (upstream; not built here). There is no 68K daemon.
  set_target_properties(SevenTTY PROPERTIES COMPILE_FLAGS "-ffunction-sections -mcpu=68020 -O3 -Wall -Wextra -Wno-unused-parameter")
  set_target_properties(SevenTTY PROPERTIES LINK_FLAGS "-Wl,-gc-sections")
  target_link_libraries(SevenTTY libssh2 mbedtls mbedx509 mbedcrypto OpenTransportApp OpenTransport OpenTptInet vterm retrocrt)
ELSE()
# for PPC
  set(SEVENTTY_COMPILE_FLAGS "-ffunction-sections -mcpu=601 -O3 -Wall -Wextra -Wno-unused-parameter")
  set(SEVENTTY_LINK_FLAGS "-Wl,-gc-sections")
  set(SEVENTTY_LIBS ThreadsLib CursorDevicesGlue libssh2 mbedtls mbedx509 mbedcrypto OpenTransportAppPPC OpenTransportLib OpenTptInternetLib OpenTptInetPPC vterm retrocrt)
  set_target_properties(SevenTTY PROPERTIES COMPILE_FLAGS "${SEVENTTY_COMPILE_FLAGS}")
  set_target_properties(SevenTTY PROPERTIES LINK_FLAGS "${SEVENTTY_LINK_FLAGS}")
  target_link_libraries(SevenTTY ${SEVENTTY_LIBS})

# SevenTTYd: the background-only sshd, the same sources with SSHD_DAEMON
# and without app.c and console.c (daemon_stubs.c stands in for them).
# vterm stays linked: shell.c, net.c and telnet.c still call it for
# sessions that have a vterm, which the daemon never makes.
  add_application(SevenTTYd CREATOR "S7sd" daemon_main.c daemon_stubs.c daemon.r ${SEVENTTY_CORE_SOURCES})
  target_compile_definitions(SevenTTYd PRIVATE SSHD_DAEMON)
  set_target_properties(SevenTTYd PROPERTIES COMPILE_FLAGS "${SEVENTTY_COMPILE_FLAGS}")
  set_target_properties(SevenTTYd PROPERTIES LINK_FLAGS "${SEVENTTY_LINK_FLAGS}")
  target_link_libraries(SevenTTYd ${SEVENTTY_LIBS})
# after every link: no dialog, window, menu or TextEdit calls can be reached,
# and no symbol is left undefined (tools/check_daemon_link.sh)
  add_custom_command(TARGET SevenTTYd POST_BUILD
    COMMAND sh ${CMAKE_SOURCE_DIR}/tools/check_daemon_link.sh $<TARGET_FILE:SevenTTYd> ${CMAKE_NM} $<TARGET_OBJECTS:SevenTTYd>
    COMMAND_EXPAND_LISTS VERBATIM)
ENDIF()
