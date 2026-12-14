cmake_minimum_required(VERSION 3.16)

project(mwine
    VERSION 0.2.0
    DESCRIPTION "Minimal Windows PE64 Loader & Win32 ABI Bridge on Linux"
    LANGUAGES C
)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    message(FATAL_ERROR "mwine requires a Linux x86_64 host environment.")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)
enable_testing()

# 自动探测根目录下的 llvm-mingw 工具链或系统 PATH 中的 MinGW 编译器
file(GLOB LOCAL_MINGW_BINS "${CMAKE_SOURCE_DIR}/llvm-mingw-*/bin")
find_program(MINGW_CC
    NAMES x86_64-w64-mingw32-gcc
    HINTS ${LOCAL_MINGW_BINS}
)

if(MINGW_CC)
    message(STATUS "Found MinGW-w64 compiler: ${MINGW_CC}")
else()
    message(WARNING "x86_64-w64-mingw32-gcc not found; Windows PE targets will be skipped.")
endif()

# 公共函数：同时兼容 3 参数 (STAGE TARGET_NAME SRC_FILE ...) 与 4 参数 (STAGE TARGET_NAME EXE_NAME SRC_FILE ...)
function(mwine_add_pe_target STAGE TARGET_NAME ARG2)
    if(NOT MINGW_CC)
        return()
    endif()

    if(ARG2 MATCHES "\\.(c|cpp|cc|cxx)$")
        set(EXE_NAME "${TARGET_NAME}.exe")
        set(SRC_FILE "${ARG2}")
        set(EXTRA_FLAGS ${ARGN})
    else()
        set(EXE_NAME "${ARG2}")
        list(GET ARGN 0 SRC_FILE)
        list(SUBLIST ARGN 1 -1 EXTRA_FLAGS)
    endif()

    set(OUT_DIR "${CMAKE_BINARY_DIR}/${STAGE}")
    set(SRC_PATH "${CMAKE_CURRENT_SOURCE_DIR}/${SRC_FILE}")
    set(EXE_PATH "${OUT_DIR}/${EXE_NAME}")

    file(MAKE_DIRECTORY "${OUT_DIR}")

    add_custom_command(
        OUTPUT "${EXE_PATH}"
        COMMAND "${MINGW_CC}" "${SRC_PATH}"
                -o "${EXE_PATH}"
                ${EXTRA_FLAGS}
        DEPENDS "${SRC_PATH}"
        COMMENT "[${STAGE}] Cross-compiling ${EXE_NAME}"
        VERBATIM
    )

    add_custom_target("${STAGE}_${TARGET_NAME}" ALL
        DEPENDS "${EXE_PATH}"
    )

    set(LOADER_TARGET "pe_loader_${STAGE}")
    if(TARGET "${LOADER_TARGET}")
        add_test(
            NAME "${STAGE}.${TARGET_NAME}"
            COMMAND "$<TARGET_FILE:${LOADER_TARGET}>" "${EXE_PATH}"
        )
    endif()
endfunction()

# 00_raw 阶段
add_subdirectory(00_raw/loader)
add_subdirectory(00_raw/win)

# 01_crt 阶段
add_subdirectory(01_crt/loader)
add_subdirectory(01_crt/win)
