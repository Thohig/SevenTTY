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
add_application(SevenTTY CREATOR "SSH7" app.c session.c console.c resources.r symbolfont.r net.c telnet.c debug.c shell.c
    macbinary.c binhex.c rsrcfork.c runlog.c input.c lineprompt.c sshd_mac.c sshd-core/sshd.c sshd-core/pwhash.c sshd-core/sha256.c sshd-core/monocypher.c sshd-core/monocypher-ed25519.c)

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
# for 68k
  set_target_properties(SevenTTY PROPERTIES COMPILE_FLAGS "-ffunction-sections -mcpu=68020 -O3 -Wall -Wextra -Wno-unused-parameter")
  set_target_properties(SevenTTY PROPERTIES LINK_FLAGS "-Wl,-gc-sections")
  target_link_libraries(SevenTTY libssh2 mbedtls mbedx509 mbedcrypto OpenTransportApp OpenTransport OpenTptInet vterm retrocrt)
ELSE()
# for PPC
  set_target_properties(SevenTTY PROPERTIES COMPILE_FLAGS "-ffunction-sections -mcpu=601 -O3 -Wall -Wextra -Wno-unused-parameter")
  set_target_properties(SevenTTY PROPERTIES LINK_FLAGS "-Wl,-gc-sections")
  target_link_libraries(SevenTTY ThreadsLib CursorDevicesGlue libssh2 mbedtls mbedx509 mbedcrypto OpenTransportAppPPC OpenTransportLib OpenTptInternetLib OpenTptInetPPC vterm retrocrt)
ENDIF()
