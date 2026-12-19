cmake_minimum_required(VERSION 2.6)

project(ftp)

set(TARGET tinyftp)
add_compile_options(-Wall -Wextra -Wno-unused-parameter)

option(SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()
set(CMAKE_C_COMPILER  "gcc")

aux_source_directory(./src DIRSRCS)

find_library(LCRYPT  NAMES crypt)

add_executable(${TARGET} ${DIRSRCS})
target_link_libraries(${TARGET} ${LCRYPT})

install(TARGETS ${TARGET} DESTINATION ./bin)
