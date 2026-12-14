mwine_add_pe_target(00_raw hello_raw "hello_raw.exe" "hello_raw.c"
    -nostdlib
    -lkernel32
    -Wl,--subsystem,console
    -Wl,-e,mainCRTStartup
    -Wl,--dynamicbase
)
