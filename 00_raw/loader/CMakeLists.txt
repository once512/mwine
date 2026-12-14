file(GLOB LOADER_SOURCES CONFIGURE_DEPENDS "*.c")

add_executable(pe_loader_00_raw ${LOADER_SOURCES})

set_target_properties(pe_loader_00_raw PROPERTIES
    OUTPUT_NAME "pe_loader"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/00_raw"
)

target_include_directories(pe_loader_00_raw PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_definitions(pe_loader_00_raw PRIVATE
    _GNU_SOURCE
)

target_compile_options(pe_loader_00_raw PRIVATE
    -Wall
    -Wextra
)

target_link_libraries(pe_loader_00_raw PRIVATE
    Threads::Threads
    ${CMAKE_DL_LIBS}
)
