cmake_minimum_required(VERSION 3.20)
project(sa_service LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_compile_options(-Wall -Wextra -Wconversion -Wshadow -Wpedantic)

add_library(sa-wire STATIC src/probe/wire.cpp src/probe/exchange.cpp)
target_include_directories(sa-wire PUBLIC src/probe/include)

add_library(sa-socket STATIC src/probe/socket.cpp)
target_link_libraries(sa-socket PUBLIC sa-wire)
add_executable(sa-probe src/probe/sender.cpp)
add_executable(sa-echo src/probe/echo.cpp)
add_executable(sa-mtu src/probe/mtu.cpp)
foreach(program sa-probe sa-echo sa-mtu)
  target_link_libraries(${program} PRIVATE sa-socket)
  target_link_options(${program} PRIVATE "$<$<CONFIG:Release>:-static>")
endforeach()

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 3.12 REQUIRED COMPONENTS Interpreter)
  add_executable(wire-check tests/codec/wire_check.cpp)
  target_link_libraries(wire-check PRIVATE sa-wire)
  add_test(NAME probe.wire COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/codec/oracle.py" "$<TARGET_FILE:wire-check>")
  add_executable(exchange-check tests/codec/exchange_check.cpp)
  target_link_libraries(exchange-check PRIVATE sa-wire)
  add_test(NAME probe.exchange COMMAND exchange-check)
  add_test(NAME probe.sockets COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/codec/socket_check.py" "$<TARGET_FILE:sa-probe>" "$<TARGET_FILE:sa-echo>")
  add_test(NAME transport.mtu COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/codec/mtu_check.py" "$<TARGET_FILE:sa-mtu>")
  set_tests_properties(probe.sockets transport.mtu PROPERTIES TIMEOUT 45 RESOURCE_LOCK udp46000)
endif()
