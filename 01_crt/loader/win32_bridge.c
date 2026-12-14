#include "win32_bridge.h"
#include "teb.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MS_ABI __attribute__((ms_abi))

static void* g_image_base = NULL;

static int g_win_argc = 1;
static char g_win_arg0[] = "hello_crt.exe";
static uint16_t g_win_arg0_w[] = { 'h','e','l','l','o','_','c','r','t','.','e','x','e', 0 };
static char* g_win_argv[] = { g_win_arg0, NULL };
static char** g_win_argv_ptr = g_win_argv;
static char* g_win_env[] = { NULL };
static char** g_win_env_ptr = g_win_env;
static int g_win_commode = 0;
static int g_win_fmode = 0;
static int g_new_mode = 0;

void win32_bridge_set_image_base(void* base) {
    g_image_base = base;
}

static void* MS_ABI win_GetStdHandle(uint32_t std_handle) {
    switch (std_handle) {
        case (uint32_t)-10: return (void*)(uintptr_t)STDIN_FILENO;
        case (uint32_t)-11: return (void*)(uintptr_t)STDOUT_FILENO;
        case (uint32_t)-12: return (void*)(uintptr_t)STDERR_FILENO;
        default:            return (void*)(intptr_t)-1;
    }
}

static int MS_ABI win_WriteFile(void* file, const void* buf,
                                uint32_t bytes_to_write,
                                uint32_t* bytes_written,
                                void* overlapped) {
    (void)overlapped;
    ssize_t ret = write((int)(uintptr_t)file, buf, bytes_to_write);
    if (ret < 0) return 0;
    if (bytes_written) *bytes_written = (uint32_t)ret;
    return 1;
}

static __attribute__((noreturn)) void MS_ABI win_ExitProcess(uint32_t exit_code) {
    fflush(NULL);
    _exit((int)exit_code);
}

static uint32_t MS_ABI win_GetLastError(void) {
    struct win_teb* teb = teb_get_current();
    return teb ? teb->last_error_value : 0;
}

static void MS_ABI win_SetLastError(uint32_t err) {
    struct win_teb* teb = teb_get_current();
    if (teb) teb->last_error_value = err;
}

static void* MS_ABI win_GetModuleHandleA(const char* module_name) {
    if (!module_name) return g_image_base;
    if (strcasecmp(module_name, "kernel32.dll") == 0 ||
        strcasecmp(module_name, "kernel32") == 0) {
        return (void*)0x7FFF0001ULL;
    }
    return NULL;
}

static void* MS_ABI win_GetModuleHandleW(const uint16_t* module_name) {
    if (!module_name) return g_image_base;
    return NULL;
}

static void* MS_ABI win_GetProcAddress(void* module, const char* proc_name) {
    if (!proc_name || ((uintptr_t)proc_name >> 16) == 0) return NULL;
    if (module == (void*)0x7FFF0001ULL) {
        return win32_bridge_resolve("kernel32.dll", proc_name);
    }
    return NULL;
}

static char* MS_ABI win_GetCommandLineA(void) {
    return g_win_arg0;
}

static uint16_t* MS_ABI win_GetCommandLineW(void) {
    return g_win_arg0_w;
}

static void MS_ABI win_GetStartupInfoA(void* startup_info) {
    if (startup_info) {
        memset(startup_info, 0, 104);
    }
}

static void MS_ABI win_GetStartupInfoW(void* startup_info) {
    if (startup_info) {
        memset(startup_info, 0, 104);
    }
}

static void* MS_ABI win_SetUnhandledExceptionFilter(void* filter) {
    (void)filter;
    return NULL;
}

static uint32_t MS_ABI win_UnhandledExceptionFilter(void* info) {
    (void)info;
    return 0;
}

static void* MS_ABI win_GetCurrentProcess(void) {
    return (void*)(intptr_t)-1;
}

static int MS_ABI win_TerminateProcess(void* proc, uint32_t exit_code) {
    (void)proc;
    fflush(NULL);
    _exit((int)exit_code);
}

static int MS_ABI win_IsDebuggerPresent(void) {
    return 0;
}

static int MS_ABI win_IsProcessorFeaturePresent(uint32_t feature) {
    (void)feature;
    return 0;
}

static void* MS_ABI win_EncodePointer(void* ptr) {
    return (void*)((uintptr_t)ptr ^ 0x5A5A5A5A5A5A5A5AULL);
}

static void* MS_ABI win_DecodePointer(void* ptr) {
    return (void*)((uintptr_t)ptr ^ 0x5A5A5A5A5A5A5A5AULL);
}

static uint8_t MS_ABI win_RtlAddFunctionTable(void* table, uint32_t count, uint64_t base) {
    (void)table; (void)count; (void)base;
    return 1;
}

static void MS_ABI win_RtlCaptureContext(void* ctx) {
    (void)ctx;
}

static void* MS_ABI win_RtlLookupFunctionEntry(uint64_t pc, uint64_t* base, void* hist) {
    (void)pc;
    if (base) *base = 0;
    (void)hist;
    return NULL;
}

static void* MS_ABI win_RtlVirtualUnwind(uint32_t type, uint64_t base, uint64_t pc,
                                         void* entry, void* ctx, void** handler_data,
                                         uint64_t* establisher, void* nv_ctx) {
    (void)type; (void)base; (void)pc; (void)entry;
    (void)ctx; (void)handler_data; (void)establisher; (void)nv_ctx;
    return NULL;
}

struct win_memory_basic_info {
    void*    base_address;
    void*    allocation_base;
    uint32_t allocation_protect;
    uint16_t partition_id;
    uint16_t pad0;
    size_t   region_size;
    uint32_t state;
    uint32_t protect;
    uint32_t type;
    uint32_t pad1;
};

static size_t MS_ABI win_VirtualQuery(const void* addr, void* buf, size_t len) {
    if (!buf || len < sizeof(struct win_memory_basic_info)) return 0;
    struct win_memory_basic_info* mbi = (struct win_memory_basic_info*)buf;
    memset(mbi, 0, sizeof(*mbi));
    mbi->base_address = (void*)((uintptr_t)addr & ~0xFFFULL);
    mbi->allocation_base = g_image_base;
    mbi->allocation_protect = 0x40;
    mbi->region_size = 0x10000;
    mbi->state = 0x1000;
    mbi->protect = 0x40;
    mbi->type = 0x1000000;
    return sizeof(*mbi);
}

static int MS_ABI win_VirtualProtect(void* addr, size_t size,
                                     uint32_t new_protect, uint32_t* old_protect) {
    if (old_protect) *old_protect = 0x40;
    int prot = PROT_READ;
    if (new_protect & 0x04) prot |= PROT_WRITE;
    if (new_protect & 0x08) prot |= PROT_WRITE;
    if (new_protect & 0x20) prot |= PROT_EXEC;
    if (new_protect & 0x40) prot |= PROT_WRITE | PROT_EXEC;
    if (new_protect & 0x80) prot |= PROT_WRITE | PROT_EXEC;

    uintptr_t page_start = (uintptr_t)addr & ~0xFFFULL;
    size_t page_len = (((uintptr_t)addr + size + 0xFFFULL) & ~0xFFFULL) - page_start;
    return mprotect((void*)page_start, page_len, prot) == 0 ? 1 : 0;
}

static void MS_ABI win_Sleep(uint32_t ms) {
    usleep((useconds_t)ms * 1000);
}

static uint32_t MS_ABI win_GetCurrentProcessId(void) {
    return (uint32_t)getpid();
}

static uint32_t MS_ABI win_GetCurrentThreadId(void) {
    return (uint32_t)syscall(SYS_gettid);
}

static void MS_ABI win_GetSystemTimeAsFileTime(uint64_t* ft) {
    if (!ft) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    *ft = ((uint64_t)ts.tv_sec + 11644473600ULL) * 10000000ULL +
          (uint64_t)(ts.tv_nsec / 100);
}

static int MS_ABI win_QueryPerformanceCounter(int64_t* count) {
    if (!count) return 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    *count = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    return 1;
}

static uint32_t MS_ABI win_TlsAlloc(void) {
    static uint32_t next_slot = 0;
    if (next_slot >= WIN_TLS_SLOT_COUNT) return 0xFFFFFFFFU;
    return next_slot++;
}

static void* MS_ABI win_TlsGetValue(uint32_t index) {
    struct win_teb* teb = teb_get_current();
    if (!teb || index >= WIN_TLS_SLOT_COUNT) return NULL;
    teb->last_error_value = 0;
    return teb->tls_slots[index];
}

static int MS_ABI win_TlsSetValue(uint32_t index, void* val) {
    struct win_teb* teb = teb_get_current();
    if (!teb || index >= WIN_TLS_SLOT_COUNT) return 0;
    teb->tls_slots[index] = val;
    return 1;
}

static int MS_ABI win_TlsFree(uint32_t index) {
    struct win_teb* teb = teb_get_current();
    if (!teb || index >= WIN_TLS_SLOT_COUNT) return 0;
    teb->tls_slots[index] = NULL;
    return 1;
}

struct win_critsec_wrapper {
    pthread_mutex_t* mtx;
    uint8_t pad[32];
};

static pthread_mutex_t* ensure_critsec_mutex(void* cs_ptr) {
    struct win_critsec_wrapper* cs = (struct win_critsec_wrapper*)cs_ptr;
    if (!cs->mtx) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        cs->mtx = malloc(sizeof(pthread_mutex_t));
        pthread_mutex_init(cs->mtx, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    return cs->mtx;
}

static void MS_ABI win_InitializeCriticalSection(void* cs) {
    if (!cs) return;
    memset(cs, 0, sizeof(struct win_critsec_wrapper));
    ensure_critsec_mutex(cs);
}

static int MS_ABI win_InitializeCriticalSectionEx(void* cs, uint32_t spin, uint32_t flags) {
    (void)spin; (void)flags;
    win_InitializeCriticalSection(cs);
    return 1;
}

static void MS_ABI win_EnterCriticalSection(void* cs) {
    if (!cs) return;
    pthread_mutex_lock(ensure_critsec_mutex(cs));
}

static void MS_ABI win_LeaveCriticalSection(void* cs) {
    if (!cs) return;
    pthread_mutex_unlock(ensure_critsec_mutex(cs));
}

static void MS_ABI win_DeleteCriticalSection(void* cs_ptr) {
    if (!cs_ptr) return;
    struct win_critsec_wrapper* cs = (struct win_critsec_wrapper*)cs_ptr;
    if (cs->mtx) {
        pthread_mutex_destroy(cs->mtx);
        free(cs->mtx);
        cs->mtx = NULL;
    }
}

typedef void (MS_ABI *win_pvfv_t)(void);
typedef int  (MS_ABI *win_pifv_t)(void);

struct win_onexit_table {
    void* _first;
    void* _last;
    void* _end;
};

static void MS_ABI crt_initterm(win_pvfv_t* begin, win_pvfv_t* end) {
    for (win_pvfv_t* fn = begin; fn && fn < end; fn++) {
        if (*fn) (*fn)();
    }
}

static int MS_ABI crt_initterm_e(win_pifv_t* begin, win_pifv_t* end) {
    for (win_pifv_t* fn = begin; fn && fn < end; fn++) {
        if (*fn) {
            int ret = (*fn)();
            if (ret != 0) return ret;
        }
    }
    return 0;
}

static int* MS_ABI crt_p_argc(void) { return &g_win_argc; }
static char*** MS_ABI crt_p_argv(void) { return &g_win_argv_ptr; }
static char*** MS_ABI crt_p_environ(void) { return &g_win_env_ptr; }
static char** MS_ABI crt_get_initial_narrow_environment(void) { return g_win_env; }
static int MS_ABI crt_configure_narrow_argv(int mode) { (void)mode; return 0; }
static int MS_ABI crt_initialize_narrow_environment(void) { return 0; }
static void MS_ABI crt_set_app_type(int type) { (void)type; }
static void MS_ABI crt_setusermatherr(void* fn) { (void)fn; }
static int* MS_ABI crt_p_commode(void) { return &g_win_commode; }
static int* MS_ABI crt_p_fmode(void) { return &g_win_fmode; }
static int MS_ABI crt_configthreadlocale(int type) { (void)type; return 0; }
static void* MS_ABI crt_set_invalid_parameter_handler(void* fn) { (void)fn; return NULL; }

static int MS_ABI crt_set_new_mode(int mode) {
    int old = g_new_mode;
    g_new_mode = mode;
    return old;
}

static int MS_ABI crt_initialize_onexit_table(struct win_onexit_table* table) {
    if (!table) return -1;
    table->_first = NULL;
    table->_last = NULL;
    table->_end = NULL;
    return 0;
}

static int MS_ABI crt_execute_onexit_table(struct win_onexit_table* table) {
    (void)table;
    return 0;
}

static int MS_ABI crt_atexit(win_pvfv_t fn) {
    (void)fn;
    return 0;
}

static int MS_ABI crt_register_onexit_function(void* table, void* fn) {
    (void)table; (void)fn;
    return 0;
}

static void* MS_ABI crt_signal(int sig, void* func) {
    (void)sig; (void)func;
    return NULL;
}

static int MS_ABI crt_seh_filter_exe(uint32_t code, void* ep) {
    (void)code; (void)ep;
    return 0;
}

static __attribute__((noreturn)) void MS_ABI crt_amsg_exit(int err) {
    fprintf(stderr, "[UCRT] _amsg_exit(%d)\n", err);
    _exit(err);
}

static __attribute__((noreturn)) void MS_ABI crt_abort(void) {
    fflush(NULL);
    _exit(3);
}

static void MS_ABI crt_cexit(void) {
    fflush(NULL);
}

static __attribute__((noreturn)) void MS_ABI crt_exit(int code) {
    fflush(NULL);
    exit(code);
}

static void* MS_ABI crt_acrt_iob_func(uint32_t index) {
    return (void*)(uintptr_t)(index + 1);
}

static FILE* stream_to_fp(void* stream) {
    switch ((uintptr_t)stream) {
        case 1:  return stdin;
        case 2:  return stdout;
        case 3:  return stderr;
        default: return stdout;
    }
}

static int MS_ABI crt_puts(const char* s) {
    return puts(s);
}

static int MS_ABI crt_putchar(int c) {
    return putchar(c);
}

static size_t MS_ABI crt_fwrite(const void* ptr, size_t size, size_t count, void* stream) {
    return fwrite(ptr, size, count, stream_to_fp(stream));
}

static int MS_ABI crt_stdio_common_vfprintf(uint64_t options, void* stream,
                                            const char* fmt, void* locale,
                                            void* arglist) {
    (void)options; (void)locale;
    FILE* fp = stream_to_fp(stream);
    const uint64_t* args = (const uint64_t*)arglist;
    size_t idx = 0;
    int written = 0;

    for (const char* p = fmt; *p; p++) {
        if (*p != '%') {
            fputc(*p, fp);
            written++;
            continue;
        }
        p++;
        if (*p == '%') {
            fputc('%', fp);
            written++;
            continue;
        }
        int is_long = 0;
        while (*p == 'l' || *p == 'z') {
            is_long++;
            p++;
        }
        switch (*p) {
            case 's': {
                const char* s = (const char*)(uintptr_t)args[idx++];
                written += fprintf(fp, "%s", s ? s : "(null)");
                break;
            }
            case 'd':
            case 'i': {
                if (is_long >= 2) written += fprintf(fp, "%lld", (long long)args[idx++]);
                else              written += fprintf(fp, "%d", (int)args[idx++]);
                break;
            }
            case 'u': {
                if (is_long >= 2) written += fprintf(fp, "%llu", (unsigned long long)args[idx++]);
                else              written += fprintf(fp, "%u", (unsigned int)args[idx++]);
                break;
            }
            case 'x': {
                written += fprintf(fp, "%llx", (unsigned long long)args[idx++]);
                break;
            }
            case 'X': {
                written += fprintf(fp, "%llX", (unsigned long long)args[idx++]);
                break;
            }
            case 'p': {
                written += fprintf(fp, "%p", (void*)(uintptr_t)args[idx++]);
                break;
            }
            case 'c': {
                fputc((int)args[idx++], fp);
                written++;
                break;
            }
            case 'f': {
                double d = 0.0;
                memcpy(&d, &args[idx++], sizeof(d));
                written += fprintf(fp, "%f", d);
                break;
            }
            default:
                fputc('%', fp);
                fputc(*p, fp);
                written += 2;
                break;
        }
    }
    return written;
}

static void* MS_ABI crt_malloc(size_t size) { return malloc(size); }
static void* MS_ABI crt_calloc(size_t n, size_t size) { return calloc(n, size); }
static void* MS_ABI crt_realloc(void* p, size_t size) { return realloc(p, size); }
static void  MS_ABI crt_free(void* p) { free(p); }

static void* MS_ABI crt_memcpy(void* dst, const void* src, size_t n) { return memcpy(dst, src, n); }
static void* MS_ABI crt_memset(void* dst, int c, size_t n) { return memset(dst, c, n); }
static size_t MS_ABI crt_strlen(const char* s) { return strlen(s); }
static int MS_ABI crt_strncmp(const char* a, const char* b, size_t n) { return strncmp(a, b, n); }

static uint32_t MS_ABI crt_C_specific_handler(void* a, void* b, void* c, void* d) {
    (void)a; (void)b; (void)c; (void)d;
    return 1;
}

void* win32_bridge_resolve(const char* dll_name, const char* func_name) {
    if (strcasecmp(dll_name, "kernel32.dll") == 0) {
        if (strcmp(func_name, "GetStdHandle") == 0)                return (void*)win_GetStdHandle;
        if (strcmp(func_name, "WriteFile") == 0)                   return (void*)win_WriteFile;
        if (strcmp(func_name, "ExitProcess") == 0)                 return (void*)win_ExitProcess;
        if (strcmp(func_name, "GetLastError") == 0)                return (void*)win_GetLastError;
        if (strcmp(func_name, "SetLastError") == 0)                return (void*)win_SetLastError;
        if (strcmp(func_name, "GetModuleHandleA") == 0)            return (void*)win_GetModuleHandleA;
        if (strcmp(func_name, "GetModuleHandleW") == 0)            return (void*)win_GetModuleHandleW;
        if (strcmp(func_name, "GetProcAddress") == 0)              return (void*)win_GetProcAddress;
        if (strcmp(func_name, "GetCommandLineA") == 0)             return (void*)win_GetCommandLineA;
        if (strcmp(func_name, "GetCommandLineW") == 0)             return (void*)win_GetCommandLineW;
        if (strcmp(func_name, "GetStartupInfoA") == 0)             return (void*)win_GetStartupInfoA;
        if (strcmp(func_name, "GetStartupInfoW") == 0)             return (void*)win_GetStartupInfoW;
        if (strcmp(func_name, "SetUnhandledExceptionFilter") == 0) return (void*)win_SetUnhandledExceptionFilter;
        if (strcmp(func_name, "UnhandledExceptionFilter") == 0)    return (void*)win_UnhandledExceptionFilter;
        if (strcmp(func_name, "GetCurrentProcess") == 0)           return (void*)win_GetCurrentProcess;
        if (strcmp(func_name, "TerminateProcess") == 0)            return (void*)win_TerminateProcess;
        if (strcmp(func_name, "IsDebuggerPresent") == 0)           return (void*)win_IsDebuggerPresent;
        if (strcmp(func_name, "IsProcessorFeaturePresent") == 0)   return (void*)win_IsProcessorFeaturePresent;
        if (strcmp(func_name, "EncodePointer") == 0)               return (void*)win_EncodePointer;
        if (strcmp(func_name, "DecodePointer") == 0)               return (void*)win_DecodePointer;
        if (strcmp(func_name, "RtlAddFunctionTable") == 0)         return (void*)win_RtlAddFunctionTable;
        if (strcmp(func_name, "RtlCaptureContext") == 0)           return (void*)win_RtlCaptureContext;
        if (strcmp(func_name, "RtlLookupFunctionEntry") == 0)      return (void*)win_RtlLookupFunctionEntry;
        if (strcmp(func_name, "RtlVirtualUnwind") == 0)            return (void*)win_RtlVirtualUnwind;
        if (strcmp(func_name, "VirtualQuery") == 0)                return (void*)win_VirtualQuery;
        if (strcmp(func_name, "VirtualProtect") == 0)              return (void*)win_VirtualProtect;
        if (strcmp(func_name, "Sleep") == 0)                       return (void*)win_Sleep;
        if (strcmp(func_name, "GetCurrentProcessId") == 0)         return (void*)win_GetCurrentProcessId;
        if (strcmp(func_name, "GetCurrentThreadId") == 0)          return (void*)win_GetCurrentThreadId;
        if (strcmp(func_name, "GetSystemTimeAsFileTime") == 0)     return (void*)win_GetSystemTimeAsFileTime;
        if (strcmp(func_name, "QueryPerformanceCounter") == 0)     return (void*)win_QueryPerformanceCounter;
        if (strcmp(func_name, "TlsAlloc") == 0)                    return (void*)win_TlsAlloc;
        if (strcmp(func_name, "TlsGetValue") == 0)                 return (void*)win_TlsGetValue;
        if (strcmp(func_name, "TlsSetValue") == 0)                 return (void*)win_TlsSetValue;
        if (strcmp(func_name, "TlsFree") == 0)                     return (void*)win_TlsFree;
        if (strcmp(func_name, "InitializeCriticalSection") == 0)   return (void*)win_InitializeCriticalSection;
        if (strcmp(func_name, "InitializeCriticalSectionEx") == 0) return (void*)win_InitializeCriticalSectionEx;
        if (strcmp(func_name, "EnterCriticalSection") == 0)        return (void*)win_EnterCriticalSection;
        if (strcmp(func_name, "LeaveCriticalSection") == 0)        return (void*)win_LeaveCriticalSection;
        if (strcmp(func_name, "DeleteCriticalSection") == 0)       return (void*)win_DeleteCriticalSection;
    }

    if (strncasecmp(dll_name, "api-ms-win-crt-", 15) == 0 ||
        strcasecmp(dll_name, "ucrtbase.dll") == 0) {
        if (strcmp(func_name, "_initterm") == 0)                        return (void*)crt_initterm;
        if (strcmp(func_name, "_initterm_e") == 0)                      return (void*)crt_initterm_e;
        if (strcmp(func_name, "__p___argc") == 0)                       return (void*)crt_p_argc;
        if (strcmp(func_name, "__p___argv") == 0)                       return (void*)crt_p_argv;
        if (strcmp(func_name, "__p__environ") == 0)                     return (void*)crt_p_environ;
        if (strcmp(func_name, "_get_initial_narrow_environment") == 0)  return (void*)crt_get_initial_narrow_environment;
        if (strcmp(func_name, "_configure_narrow_argv") == 0)           return (void*)crt_configure_narrow_argv;
        if (strcmp(func_name, "_initialize_narrow_environment") == 0)   return (void*)crt_initialize_narrow_environment;
        if (strcmp(func_name, "_set_app_type") == 0)                    return (void*)crt_set_app_type;
        if (strcmp(func_name, "__setusermatherr") == 0)                 return (void*)crt_setusermatherr;
        if (strcmp(func_name, "__p__commode") == 0)                     return (void*)crt_p_commode;
        if (strcmp(func_name, "__p__fmode") == 0)                       return (void*)crt_p_fmode;
        if (strcmp(func_name, "_configthreadlocale") == 0)              return (void*)crt_configthreadlocale;
        if (strcmp(func_name, "_set_invalid_parameter_handler") == 0)   return (void*)crt_set_invalid_parameter_handler;
        if (strcmp(func_name, "_set_new_mode") == 0)                    return (void*)crt_set_new_mode;
        if (strcmp(func_name, "_initialize_onexit_table") == 0)         return (void*)crt_initialize_onexit_table;
        if (strcmp(func_name, "_execute_onexit_table") == 0)            return (void*)crt_execute_onexit_table;
        if (strcmp(func_name, "_crt_atexit") == 0)                      return (void*)crt_atexit;
        if (strcmp(func_name, "_register_onexit_function") == 0)        return (void*)crt_register_onexit_function;
        if (strcmp(func_name, "signal") == 0)                           return (void*)crt_signal;
        if (strcmp(func_name, "_seh_filter_exe") == 0)                  return (void*)crt_seh_filter_exe;
        if (strcmp(func_name, "_amsg_exit") == 0)                       return (void*)crt_amsg_exit;
        if (strcmp(func_name, "abort") == 0)                            return (void*)crt_abort;
        if (strcmp(func_name, "terminate") == 0)                        return (void*)crt_abort;
        if (strcmp(func_name, "_cexit") == 0)                           return (void*)crt_cexit;
        if (strcmp(func_name, "exit") == 0)                             return (void*)crt_exit;
        if (strcmp(func_name, "_exit") == 0)                            return (void*)crt_exit;
        if (strcmp(func_name, "__acrt_iob_func") == 0)                  return (void*)crt_acrt_iob_func;
        if (strcmp(func_name, "puts") == 0)                             return (void*)crt_puts;
        if (strcmp(func_name, "putchar") == 0)                          return (void*)crt_putchar;
        if (strcmp(func_name, "fwrite") == 0)                           return (void*)crt_fwrite;
        if (strcmp(func_name, "__stdio_common_vfprintf") == 0)          return (void*)crt_stdio_common_vfprintf;
        if (strcmp(func_name, "malloc") == 0)                           return (void*)crt_malloc;
        if (strcmp(func_name, "calloc") == 0)                           return (void*)crt_calloc;
        if (strcmp(func_name, "realloc") == 0)                          return (void*)crt_realloc;
        if (strcmp(func_name, "free") == 0)                             return (void*)crt_free;
        if (strcmp(func_name, "memcpy") == 0)                           return (void*)crt_memcpy;
        if (strcmp(func_name, "memset") == 0)                           return (void*)crt_memset;
        if (strcmp(func_name, "strlen") == 0)                           return (void*)crt_strlen;
        if (strcmp(func_name, "strncmp") == 0)                          return (void*)crt_strncmp;
        if (strcmp(func_name, "__C_specific_handler") == 0)             return (void*)crt_C_specific_handler;
    }

    return NULL;
}
