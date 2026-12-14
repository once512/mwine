#include "trampoline.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct missing_api_info {
    char dll_name[128];
    char func_name[128];
};

static uint8_t* g_stub_page = NULL;
static size_t g_stub_offset = 0;

static __attribute__((noreturn)) void on_missing_api_called(const struct missing_api_info* info) {
    fflush(stdout);
    fprintf(stderr, "\n[TRAP] Unimplemented Win32/CRT API called: %s!%s\n",
            info->dll_name, info->func_name);
    _exit(127);
}

void* trampoline_create_stub(const char* dll_name, const char* func_name) {
    const size_t slot_size = 32;
    const size_t page_size = 4096;

    if (!g_stub_page || g_stub_offset + slot_size > page_size) {
        g_stub_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_stub_page == MAP_FAILED) {
            perror("mmap trampoline");
            return NULL;
        }
        g_stub_offset = 0;
    }

    struct missing_api_info* info = calloc(1, sizeof(*info));
    if (!info) {
        return NULL;
    }
    snprintf(info->dll_name, sizeof(info->dll_name), "%s", dll_name);
    snprintf(info->func_name, sizeof(info->func_name), "%s", func_name);

    uint8_t* stub = g_stub_page + g_stub_offset;
    g_stub_offset += slot_size;

    uint64_t info_addr = (uint64_t)(uintptr_t)info;
    uint64_t handler_addr = (uint64_t)(uintptr_t)&on_missing_api_called;

    size_t p = 0;
    stub[p++] = 0x48; stub[p++] = 0xBF;
    memcpy(stub + p, &info_addr, 8); p += 8;

    stub[p++] = 0x48; stub[p++] = 0xB8;
    memcpy(stub + p, &handler_addr, 8); p += 8;

    stub[p++] = 0x48; stub[p++] = 0x83; stub[p++] = 0xE4; stub[p++] = 0xF0;
    stub[p++] = 0xFF; stub[p++] = 0xD0;

    return stub;
}
