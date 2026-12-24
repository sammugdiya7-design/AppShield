cmake_minimum_required(VERSION 3.22.1)
project("appshield_native_sample" LANGUAGES C CXX)

add_library(appshield_native_sample SHARED
    native_bridge.cpp
)

find_library(log-lib log)

target_link_libraries(appshield_native_sample
    ${log-lib}
)

target_link_options(appshield_native_sample PRIVATE "-Wl,-z,max-page-size=16384")
