cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET OR CMAKE_OSX_DEPLOYMENT_TARGET STREQUAL "")
  set(CMAKE_OSX_DEPLOYMENT_TARGET "13.0" CACHE STRING "Minimum macOS deployment version")
endif()

project(SoftEtherVPNMacOS C)
set(CMAKE_C_STANDARD 99)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  message(FATAL_ERROR "SoftEtherVPN-macOS is only supported on macOS (Darwin).")
endif()

get_filename_component(SE_REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)

# Append common Homebrew/MacPorts OpenSSL prefixes if OPENSSL_ROOT_DIR is not set
if(NOT DEFINED OPENSSL_ROOT_DIR)
  foreach(_se_ossl_hint IN ITEMS
    "/opt/homebrew/opt/openssl@3"
    "/opt/homebrew/opt/openssl"
    "/usr/local/opt/openssl@3"
    "/usr/local/opt/openssl"
    "/opt/local/libexec/openssl3"
  )
    if(EXISTS "${_se_ossl_hint}")
      list(APPEND CMAKE_PREFIX_PATH "${_se_ossl_hint}")
    endif()
  endforeach()
endif()

# Dependencies: OpenSSL, libsodium (vcpkg or pkg-config/Homebrew/MacPorts), ZLIB
find_package(OpenSSL REQUIRED)
find_package(unofficial-sodium CONFIG QUIET)
if(NOT TARGET unofficial-sodium::sodium)
  find_package(PkgConfig REQUIRED)
  set(_se_pkg_path "$ENV{PKG_CONFIG_PATH}")
  foreach(_se_pc_dir IN ITEMS
    "/opt/homebrew/lib/pkgconfig"
    "/usr/local/lib/pkgconfig"
    "/opt/local/lib/pkgconfig"
  )
    if(EXISTS "${_se_pc_dir}")
      if(_se_pkg_path STREQUAL "")
        set(_se_pkg_path "${_se_pc_dir}")
      else()
        set(_se_pkg_path "${_se_pkg_path}:${_se_pc_dir}")
      endif()
    endif()
  endforeach()
  if(NOT _se_pkg_path STREQUAL "")
    set(ENV{PKG_CONFIG_PATH} "${_se_pkg_path}")
  endif()
  pkg_check_modules(SODIUM REQUIRED libsodium)
endif()
find_package(ZLIB REQUIRED)

# Platform & build-type defines matching SoftEther core (src/CMakeLists.txt) on macOS
set(SE_MACOS_COMPILE_DEFS
  UNIX
  OS_UNIX
  UNIX_BSD
  UNIX_MACOS
  BRIDGE_PCAP
  _REENTRANT
  REENTRANT
  _THREAD_SAFE
  _THREADSAFE
  THREAD_SAFE
  THREADSAFE
  _FILE_OFFSET_BITS=64
)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  list(APPEND SE_MACOS_COMPILE_DEFS CPU_64)
endif()
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  list(APPEND SE_MACOS_COMPILE_DEFS _DEBUG DEBUG)
else()
  list(APPEND SE_MACOS_COMPILE_DEFS NDEBUG VPN_SPEED)
endif()

set(SE_MACOS_SUBPROJECT ON CACHE BOOL "Build SoftEther core for macOS subproject" FORCE)

# Pull SoftEther core as a subproject
add_subdirectory("${SE_REPO_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/softether-core")

enable_testing()

add_executable(se_macos_smoke
  "${CMAKE_CURRENT_SOURCE_DIR}/Tests/se_macos_smoke.c"
)

target_compile_definitions(se_macos_smoke PRIVATE ${SE_MACOS_COMPILE_DEFS})

target_include_directories(se_macos_smoke PRIVATE
  "${SE_REPO_ROOT}/src"
  "${SE_REPO_ROOT}/src/Cedar"
  "${SE_REPO_ROOT}/src/Mayaqua"
  "${SE_REPO_ROOT}/src/libhamcore/include"
)

target_link_libraries(se_macos_smoke PRIVATE
  cedar
  mayaqua
  "-framework CoreFoundation"
  "-framework SystemConfiguration"
  "-framework Security"
)

add_test(NAME se_macos_smoke COMMAND se_macos_smoke)

add_executable(test_hooks
  "${CMAKE_CURRENT_SOURCE_DIR}/Tests/c_tests/test_hooks.c"
)

target_compile_definitions(test_hooks PRIVATE ${SE_MACOS_COMPILE_DEFS})

target_include_directories(test_hooks PRIVATE
  "${SE_REPO_ROOT}/src"
  "${SE_REPO_ROOT}/src/Cedar"
  "${SE_REPO_ROOT}/src/Mayaqua"
  "${SE_REPO_ROOT}/src/libhamcore/include"
)

target_link_libraries(test_hooks PRIVATE
  cedar
  mayaqua
  "-framework CoreFoundation"
  "-framework SystemConfiguration"
  "-framework Security"
)

add_test(NAME test_hooks COMMAND test_hooks)

add_executable(test_vlan_macos
  "${CMAKE_CURRENT_SOURCE_DIR}/Tests/c_tests/test_vlan_macos.c"
)

target_compile_definitions(test_vlan_macos PRIVATE ${SE_MACOS_COMPILE_DEFS})

target_include_directories(test_vlan_macos PRIVATE
  "${SE_REPO_ROOT}/src"
  "${SE_REPO_ROOT}/src/Cedar"
  "${SE_REPO_ROOT}/src/Mayaqua"
  "${SE_REPO_ROOT}/src/libhamcore/include"
)

target_link_libraries(test_vlan_macos PRIVATE
  cedar
  mayaqua
  "-framework CoreFoundation"
  "-framework SystemConfiguration"
  "-framework Security"
)

add_test(NAME test_vlan_macos COMMAND test_vlan_macos)

add_library(se_macos STATIC
  "${CMAKE_CURRENT_SOURCE_DIR}/cshim/se_macos.c"
)

target_compile_definitions(se_macos PRIVATE ${SE_MACOS_COMPILE_DEFS})

target_include_directories(se_macos
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
  PRIVATE
    "${SE_REPO_ROOT}/src"
    "${SE_REPO_ROOT}/src/Cedar"
    "${SE_REPO_ROOT}/src/Mayaqua"
    "${SE_REPO_ROOT}/src/libhamcore/include"
)

if(TARGET unofficial-sodium::sodium)
  set(_se_sodium_lib unofficial-sodium::sodium)
else()
  set(_se_sodium_lib ${SODIUM_LIBRARIES})
  target_link_directories(se_macos PUBLIC ${SODIUM_LIBRARY_DIRS})
endif()

target_link_libraries(se_macos
  PUBLIC
    cedar
    mayaqua
    libhamcore
    OpenSSL::SSL
    OpenSSL::Crypto
    ${_se_sodium_lib}
    ZLIB::ZLIB
    "-framework CoreFoundation"
    "-framework SystemConfiguration"
    "-framework Security"
)

add_executable(test_se_macos_loopback
  "${CMAKE_CURRENT_SOURCE_DIR}/Tests/c_tests/test_se_macos_loopback.c"
)

target_compile_definitions(test_se_macos_loopback PRIVATE ${SE_MACOS_COMPILE_DEFS})

target_link_libraries(test_se_macos_loopback PRIVATE
  se_macos
)

add_test(NAME test_se_macos_loopback COMMAND test_se_macos_loopback)

add_library(se_macos_helper_lib STATIC
  "${CMAKE_CURRENT_SOURCE_DIR}/helper/se_macos_helper.c"
)

target_compile_definitions(se_macos_helper_lib PRIVATE SE_HELPER_NO_MAIN)
target_include_directories(se_macos_helper_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/helper")

add_executable(se-macos-helper
  "${CMAKE_CURRENT_SOURCE_DIR}/helper/se_macos_helper.c"
)

target_include_directories(se-macos-helper PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/helper")

add_executable(test_helper_validation
  "${CMAKE_CURRENT_SOURCE_DIR}/Tests/c_tests/test_helper_validation.c"
)

target_link_libraries(test_helper_validation PRIVATE se_macos_helper_lib)
add_test(NAME test_helper_validation COMMAND test_helper_validation)
