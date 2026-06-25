cmake_minimum_required(VERSION 3.16)
project(fanotify_monitor_example LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(fs_monitor
    src/event_queue/event_queue.cpp
    src/sources/threaded_source.cpp
    src/sources/users_event_source.cpp
    src/sources/monitors/users_monitor.cpp

    src/examples/users_monitor_main.cpp
)

target_include_directories(fs_monitor PRIVATE include)
target_compile_options(fs_monitor PRIVATE -Wall -Wextra -Wpedantic)
