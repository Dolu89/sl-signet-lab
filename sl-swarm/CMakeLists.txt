cmake_minimum_required(VERSION 3.16)
project(sl-swarm CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(SLC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../libslclient/src)
add_library(slc STATIC
  ${SLC_DIR}/slc_sha256.cpp
  ${SLC_DIR}/slc_wire.cpp
  ${SLC_DIR}/slc_work.cpp
  ${SLC_DIR}/slc_address.cpp)
target_include_directories(slc PUBLIC ${SLC_DIR})
target_compile_options(slc PRIVATE -Wall -Wextra)

find_package(Threads REQUIRED)
add_executable(sl-swarm src/main.cpp)
target_link_libraries(sl-swarm PRIVATE slc Threads::Threads)

# stratum-local+tls:// support (optional).
option(SLSWARM_TLS "Build with OpenSSL for stratum-local+tls:// URLs" ON)
if(SLSWARM_TLS)
  find_package(OpenSSL REQUIRED)
  target_compile_definitions(sl-swarm PRIVATE SLSWARM_TLS=1)
  target_link_libraries(sl-swarm PRIVATE OpenSSL::SSL)
endif()
target_compile_options(sl-swarm PRIVATE -Wall -Wextra)
install(TARGETS sl-swarm RUNTIME DESTINATION bin)

# Library tests (spec test vectors, addresses, decoder fuzz).
enable_testing()
add_executable(test_slc ${CMAKE_CURRENT_SOURCE_DIR}/../libslclient/tests/test_slc.cpp)
target_link_libraries(test_slc PRIVATE slc)
add_test(NAME libslclient COMMAND test_slc)
