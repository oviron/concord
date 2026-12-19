cmake_minimum_required(VERSION 3.22.1)
project(concord_jni C)

set(CONCORD_LIB_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}/libconcord.so")

add_library(concord SHARED IMPORTED)
set_target_properties(concord PROPERTIES
    IMPORTED_LOCATION "${CONCORD_LIB_PATH}"
)

add_library(concord-jni SHARED concord_jni.c)

target_link_options(concord-jni PRIVATE
    "-Wl,-z,max-page-size=16384"
)

find_library(log-lib log)

target_link_libraries(concord-jni
    concord
    ${log-lib}
)
