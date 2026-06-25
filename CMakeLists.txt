cmake_minimum_required(VERSION 3.16)
project(auth_event_source LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(auth_monitoring
    src/event_queue/event_queue.cpp
    src/sources/threaded_source.cpp
    src/sources/auth_event_source.cpp
    src/sources/monitors/auth_monitor.cpp
)

target_include_directories(auth_monitoring PUBLIC include)
target_compile_options(auth_monitoring PRIVATE -Wall -Wextra -Wpedantic)

target_link_libraries(auth_monitoring PUBLIC pthread)

add_executable(auth_monitor_example
    src/examples/auth_monitor_main.cpp
)
target_link_libraries(auth_monitor_example PRIVATE auth_monitoring)
target_compile_options(auth_monitor_example PRIVATE -Wall -Wextra -Wpedantic)

enable_testing()
add_executable(auth_monitor_tests
    tests/auth_monitor_tests.cpp
)
target_link_libraries(auth_monitor_tests PRIVATE auth_monitoring)
target_compile_options(auth_monitor_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME auth_monitor_tests COMMAND auth_monitor_tests)
