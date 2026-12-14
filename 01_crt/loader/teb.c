#include "teb.h"

#include <asm/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct win_teb* g_main_teb = NULL;
static struct win_peb* g_main_peb = NULL;

int teb_init_main_thread(void* image_base) {
    g_main_peb = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    g_main_teb = mmap(NULL, 0x2000, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_main_peb == MAP_FAILED || g_main_teb == MAP_FAILED) {
        perror("mmap teb/peb");
        return -1;
    }

    memset(g_main_peb, 0, 0x1000);
    memset(g_main_teb, 0, 0x2000);

    g_main_peb->being_debugged = 0;
    g_main_peb->image_base_address = image_base;
    g_main_peb->process_heap = (void*)0x1;

    uintptr_t rsp_approx = (uintptr_t)__builtin_frame_address(0);
    g_main_teb->exception_list = (void*)(intptr_t)-1;
    g_main_teb->stack_base = (void*)((rsp_approx + 0x1000) & ~0xFFFULL);
    g_main_teb->stack_limit = (void*)((uintptr_t)g_main_teb->stack_base - 0x100000);
    g_main_teb->self = g_main_teb;
    g_main_teb->process_id = (void*)(uintptr_t)getpid();
    g_main_teb->thread_id = (void*)(uintptr_t)syscall(SYS_gettid);
    g_main_teb->tls_pointer = g_main_teb->tls_slots;
    g_main_teb->peb = g_main_peb;

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, g_main_teb) < 0) {
        perror("arch_prctl(ARCH_SET_GS)");
        return -1;
    }
    return 0;
}

struct win_teb* teb_get_current(void) {
    return g_main_teb;
}
