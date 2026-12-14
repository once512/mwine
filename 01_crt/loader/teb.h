#ifndef MWINE_TEB_H
#define MWINE_TEB_H

#include <stdint.h>

#define WIN_TLS_SLOT_COUNT 64

struct win_peb {
    uint8_t  inherited_address_space;
    uint8_t  read_image_file_exec_options;
    uint8_t  being_debugged;
    uint8_t  bit_field;
    uint8_t  pad0[4];
    void*    mutant;
    void*    image_base_address;     /* +0x10 */
    void*    ldr;                    /* +0x18 */
    void*    process_parameters;     /* +0x20 */
    void*    sub_system_data;        /* +0x28 */
    void*    process_heap;           /* +0x30 */
};

struct win_teb {
    void*    exception_list;         /* +0x00: NT_TIB.ExceptionList */
    void*    stack_base;             /* +0x08: NT_TIB.StackBase */
    void*    stack_limit;            /* +0x10: NT_TIB.StackLimit */
    void*    sub_system_tib;         /* +0x18 */
    void*    fiber_data;             /* +0x20 */
    void*    arbitrary_user_pointer; /* +0x28 */
    void*    self;                   /* +0x30: 指向自身线性地址 */
    void*    environment_pointer;    /* +0x38 */
    void*    process_id;             /* +0x40: ClientId.UniqueProcess */
    void*    thread_id;              /* +0x48: ClientId.UniqueThread */
    void*    active_rpc_handle;      /* +0x50 */
    void*    tls_pointer;            /* +0x58: ThreadLocalStoragePointer */
    struct win_peb* peb;             /* +0x60: ProcessEnvironmentBlock */
    uint32_t last_error_value;       /* +0x68: LastErrorValue */
    uint32_t count_of_owned_critsec; /* +0x6C */
    void*    tls_slots[WIN_TLS_SLOT_COUNT];
};

int teb_init_main_thread(void* image_base);
struct win_teb* teb_get_current(void);

#endif
