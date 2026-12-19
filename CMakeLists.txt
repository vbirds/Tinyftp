cmake_minimum_required(VERSION 3.13)

project(tinyftpd VERSION 1.0 LANGUAGES C)

# Tinyftpd relies on Linux-only interfaces (sendfile, capabilities, shadow passwords).
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR
    "Tinyftpd only builds on Linux. On other systems use the Docker based workflow: tests/run.sh")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)   # glibc extensions (_GNU_SOURCE) are required

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(WERROR   "Treat compiler warnings as errors" OFF)
option(SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(BUILD_TESTING "Build the unit tests" ON)

add_compile_options(-Wall -Wextra -Wno-unused-parameter -Wformat -Wformat-security)
if(WERROR)
  add_compile_options(-Werror)
endif()
if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
else()
  # hardening (probe the flags: older compilers such as gcc 4.8 on CentOS 7 lack -fstack-protector-strong)
  include(CheckCCompilerFlag)
  check_c_compiler_flag(-fstack-protector-strong HAVE_STACK_PROTECTOR_STRONG)
  if(HAVE_STACK_PROTECTOR_STRONG)
    add_compile_options(-fstack-protector-strong)
  else()
    check_c_compiler_flag(-fstack-protector HAVE_STACK_PROTECTOR)
    if(HAVE_STACK_PROTECTOR)
      add_compile_options(-fstack-protector)
    endif()
  endif()
  add_compile_definitions($<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
  add_link_options(-Wl,-z,relro,-z,now)
endif()

find_library(CRYPT_LIBRARY NAMES crypt)
if(NOT CRYPT_LIBRARY)
  message(FATAL_ERROR "libcrypt not found (install libcrypt-dev / libxcrypt-devel)")
endif()

set(CORE_SOURCES
  src/commsocket.c
  src/ftpproto.c
  src/hash.c
  src/log.c
  src/parseconf.c
  src/privparent.c
  src/privsock.c
  src/sckutil.c
  src/session.c
  src/str.c
  src/tunable.c)

# Everything except main() lives in a library so the unit tests can link it.
add_library(tinyftpd_core STATIC ${CORE_SOURCES})
target_include_directories(tinyftpd_core PUBLIC src)
target_link_libraries(tinyftpd_core PUBLIC ${CRYPT_LIBRARY})

add_executable(tinyftpd src/main.c)
target_link_libraries(tinyftpd PRIVATE tinyftpd_core)

install(TARGETS tinyftpd RUNTIME DESTINATION sbin)
install(FILES tinyftpd.conf DESTINATION share/tinyftpd RENAME tinyftpd.conf.sample)

if(BUILD_TESTING)
  enable_testing()
  add_executable(unit_tests tests/unit_tests.c)
  target_link_libraries(unit_tests PRIVATE tinyftpd_core)
  add_test(NAME unit COMMAND unit_tests)
endif()
