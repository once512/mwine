file(GLOB LOADER_SOURCES CONFIGURE_DEPENDS "*.c")

if(NOT LOADER_SOURCES)
    message(STATUS "[01_crt] No .c files in 01_crt/loader yet; skipping pe_loader_01_crt.")
    return()
endif()

add_executable(pe_loader_01_crt ${LOADER_SOURCES})

set_target_properties(pe_loader_01_crt PROPERTIES
    OUTPUT_NAME "pe_loader"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/01_crt"
)

target_include_directories(pe_loader_01_crt PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_definitions(pe_loader_01_crt PRIVATE
    _GNU_SOURCE
)

target_compile_options(pe_loader_01_crt PRIVATE
    -Wall
    -Wextra
)

target_link_libraries(pe_loader_01_crt PRIVATE
    Threads::Threads
    ${CMAKE_DL_LIBS}
)
