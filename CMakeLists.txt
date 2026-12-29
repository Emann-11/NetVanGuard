cmake_minimum_required(VERSION 3.10)
project(NetVanguard CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(rules src/detector/syn_flood_rule.cpp src/detector/ping_flood_rule.cpp)
target_include_directories(rules PUBLIC src/detector)

add_executable(netvanguard src/main.cpp)
target_link_libraries(netvanguard rules)
if(WIN32)
  target_link_libraries(netvanguard ws2_32)
endif()

enable_testing()
foreach(name attack_rules blocklist_portscan ip_blocklist_trie report)
  add_executable(test_${name} tests/test_${name}.cpp)
  target_link_libraries(test_${name} rules)
  # The tests use assert(), so keep it active in Release builds too.
  target_compile_options(test_${name} PRIVATE -UNDEBUG)
  add_test(NAME ${name} COMMAND test_${name} WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endforeach()
if(MSVC)
  foreach(name attack_rules blocklist_portscan ip_blocklist_trie report)
    set_target_properties(test_${name} PROPERTIES COMPILE_OPTIONS "/UNDEBUG")
  endforeach()
endif()
