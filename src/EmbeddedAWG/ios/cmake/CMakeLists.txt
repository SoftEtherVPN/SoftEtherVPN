cmake_minimum_required(VERSION 3.20)
project(SECedar LANGUAGES C)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "iOS" OR NOT CMAKE_OSX_ARCHITECTURES STREQUAL "arm64")
  message(FATAL_ERROR "Select arm64 and the iOS device or simulator SDK")
endif()
get_filename_component(root "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
set(src "${root}/src")
set(cfg "${root}/SoftEtherVPN-Android/app/src/main/cpp")
set(blake "${root}/3rdparty/BLAKE2/neon")
foreach(header openssl/ssl.h sodium.h)
  if(NOT EXISTS "${SE_PREFIX}/include/${header}")
    message(FATAL_ERROR "Missing ${header} in the target prefix")
  endif()
endforeach()
add_subdirectory("${src}/libhamcore" hamcore EXCLUDE_FROM_ALL)
file(GLOB sources CONFIGURE_DEPENDS "${src}/Cedar/*.c" "${src}/Mayaqua/*.c" "${src}/Mayaqua/Crypto/*.c")
add_library(SECedar STATIC ${sources} "${blake}/blake2s-neon.c"
  "${cfg}/se_cfg.c" ../SessionOwner.c ../CedarAdapter.c ../PacketChannel.c)
target_compile_features(SECedar PRIVATE c_std_11)
target_compile_options(SECedar PRIVATE -fapplication-extension -ffunction-sections -fdata-sections)
target_include_directories(SECedar PRIVATE "${src}" "${src}/Mayaqua" "${src}/Cedar"
  "${cfg}" "${blake}" "${SE_PREFIX}/include")
target_compile_definitions(SECedar PRIVATE UNIX OS_UNIX UNIX_BSD UNIX_MACOS SE_IOS_EXTENSION CPU_64
  NO_VLAN SKIP_CPU_FEATURES SKIP_OQS_PROVIDER SE_IOS_PACKET_FLOW SE_EMBEDDED_AWG
  _REENTRANT _THREAD_SAFE VPN_SPEED BUILDER_NAME="ios" BUILD_PLACE="xcode")
foreach(field D M Y HO MI SE)
  set(fmt_D d)
  set(fmt_M m)
  set(fmt_Y Y)
  set(fmt_HO H)
  set(fmt_MI M)
  set(fmt_SE S)
  string(TIMESTAMP stamp "%${fmt_${field}}" UTC)
  string(REGEX REPLACE "^0([0-9])$" "\\1" stamp "${stamp}")
  target_compile_definitions(SECedar PRIVATE BUILD_DATE_${field}=${stamp})
endforeach()
target_link_libraries(SECedar PRIVATE libhamcore)
add_custom_command(TARGET SECedar POST_BUILD
  COMMAND /usr/bin/libtool -static -o "${CMAKE_BINARY_DIR}/libSECedarBundle.a"
    "$<TARGET_FILE:SECedar>" "$<TARGET_FILE:libhamcore>"
    "${SE_PREFIX}/lib/libssl.a" "${SE_PREFIX}/lib/libcrypto.a" "${SE_PREFIX}/lib/libsodium.a"
  VERBATIM)
