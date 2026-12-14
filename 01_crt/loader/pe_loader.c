#include "teb.h"
#include "trampoline.h"
#include "win32_bridge.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MS_ABI __attribute__((ms_abi))

#pragma pack(push, 1)

struct pe_dos_header {
    uint16_t e_magic;
    uint8_t  pad[58];
    uint32_t e_lfanew;
};

struct pe_file_header {
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t time_date_stamp;
    uint32_t pointer_to_symbol_table;
    uint32_t number_of_symbols;
    uint16_t size_of_optional_header;
    uint16_t characteristics;
};

struct pe_data_dir {
    uint32_t rva;
    uint32_t size;
};

struct pe_opt_header64 {
    uint16_t magic;
    uint8_t  major_linker_version;
    uint8_t  minor_linker_version;
    uint32_t size_of_code;
    uint32_t size_of_initialized_data;
    uint32_t size_of_uninitialized_data;
    uint32_t address_of_entry_point;
    uint32_t base_of_code;
    uint64_t image_base;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint16_t major_os_version;
    uint16_t minor_os_version;
    uint16_t major_image_version;
    uint16_t minor_image_version;
    uint16_t major_subsystem_version;
    uint16_t minor_subsystem_version;
    uint32_t win32_version_value;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t check_sum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint64_t size_of_stack_reserve;
    uint64_t size_of_stack_commit;
    uint64_t size_of_heap_reserve;
    uint64_t size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;
    struct pe_data_dir data_directory[16];
};

struct pe_nt_headers64 {
    uint32_t signature;
    struct pe_file_header file;
    struct pe_opt_header64 opt;
};

struct pe_section_header {
    char     name[8];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;
};

struct pe_import_desc {
    uint32_t original_first_thunk;
    uint32_t time_date_stamp;
    uint32_t forwarder_chain;
    uint32_t name_rva;
    uint32_t first_thunk;
};

struct pe_reloc_block {
    uint32_t page_rva;
    uint32_t block_size;
};

#pragma pack(pop)

static int apply_relocations(uint8_t* base, struct pe_nt_headers64* nt) {
    int64_t delta = (int64_t)((uintptr_t)base - nt->opt.image_base);
    if (delta == 0) return 0;

    struct pe_data_dir reloc_dir = nt->opt.data_directory[5];
    if (reloc_dir.rva == 0 || reloc_dir.size == 0) return 0;

    uint8_t* ptr = base + reloc_dir.rva;
    uint8_t* end = ptr + reloc_dir.size;

    while (ptr < end) {
        struct pe_reloc_block* block = (struct pe_reloc_block*)ptr;
        if (block->block_size < sizeof(struct pe_reloc_block)) break;

        uint32_t count = (block->block_size - sizeof(struct pe_reloc_block)) / sizeof(uint16_t);
        uint16_t* entries = (uint16_t*)(ptr + sizeof(struct pe_reloc_block));

        for (uint32_t i = 0; i < count; i++) {
            uint16_t type = entries[i] >> 12;
            uint16_t offset = entries[i] & 0x0FFF;
            if (type == 10) {
                uint64_t* target = (uint64_t*)(base + block->page_rva + offset);
                *target += (uint64_t)delta;
            } else if (type != 0) {
                fprintf(stderr, "[!] Unsupported relocation type: %u\n", type);
                return -1;
            }
        }
        ptr += block->block_size;
    }
    return 0;
}

static int resolve_imports(uint8_t* base, struct pe_nt_headers64* nt) {
    struct pe_data_dir imp_dir = nt->opt.data_directory[1];
    if (imp_dir.rva == 0 || imp_dir.size == 0) return 0;

    size_t bound_count = 0;
    size_t stub_count = 0;

    struct pe_import_desc* desc = (struct pe_import_desc*)(base + imp_dir.rva);
    for (; desc->name_rva != 0; desc++) {
        const char* dll_name = (const char*)(base + desc->name_rva);
        uint32_t ilt_rva = desc->original_first_thunk ? desc->original_first_thunk : desc->first_thunk;
        uint64_t* ilt = (uint64_t*)(base + ilt_rva);
        uint64_t* iat = (uint64_t*)(base + desc->first_thunk);

        for (size_t i = 0; ilt[i] != 0; i++) {
            if (ilt[i] & (1ULL << 63)) {
                fprintf(stderr, "[!] Ordinal import not supported in %s\n", dll_name);
                return -1;
            }
            const char* func_name = (const char*)(base + (uint32_t)ilt[i] + 2);
            void* fn = win32_bridge_resolve(dll_name, func_name);
            if (fn) {
                iat[i] = (uint64_t)(uintptr_t)fn;
                bound_count++;
            } else {
                void* stub = trampoline_create_stub(dll_name, func_name);
                if (!stub) return -1;
                iat[i] = (uint64_t)(uintptr_t)stub;
                stub_count++;
            }
        }
    }

    printf("[*] IAT resolved: %zu bridged, %zu lazy-trapped\n", bound_count, stub_count);
    return 0;
}

static void apply_section_protections(uint8_t* base, struct pe_nt_headers64* nt,
                                      struct pe_section_header* sections) {
    long page_size = sysconf(_SC_PAGESIZE);
    for (uint16_t i = 0; i < nt->file.number_of_sections; i++) {
        uint32_t flags = sections[i].characteristics;
        int prot = 0;
        if (flags & 0x40000000) prot |= PROT_READ;
        if (flags & 0x80000000) prot |= PROT_WRITE;
        if (flags & 0x20000000) prot |= PROT_EXEC;

        uintptr_t start = ((uintptr_t)base + sections[i].virtual_address) & ~(page_size - 1);
        size_t size = sections[i].virtual_size ? sections[i].virtual_size : sections[i].size_of_raw_data;
        if (size > 0) {
            mprotect((void*)start, size, prot);
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path_to_pe64.exe>\n", argv[0]);
        return 1;
    }

    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("fstat");
        close(fd);
        return 1;
    }

    uint8_t* file_buf = malloc((size_t)st.st_size);
    if (!file_buf || read(fd, file_buf, (size_t)st.st_size) != st.st_size) {
        perror("read");
        close(fd);
        return 1;
    }
    close(fd);

    struct pe_dos_header* dos = (struct pe_dos_header*)file_buf;
    if (dos->e_magic != 0x5A4D) {
        fprintf(stderr, "[!] Invalid DOS signature\n");
        return 1;
    }

    struct pe_nt_headers64* nt = (struct pe_nt_headers64*)(file_buf + dos->e_lfanew);
    if (nt->signature != 0x00004550 || nt->file.machine != 0x8664 || nt->opt.magic != 0x020B) {
        fprintf(stderr, "[!] Not a valid x86_64 PE32+ executable\n");
        return 1;
    }

    uint8_t* image_base = mmap(NULL, nt->opt.size_of_image,
                               PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (image_base == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    win32_bridge_set_image_base(image_base);

    memcpy(image_base, file_buf, nt->opt.size_of_headers);

    struct pe_section_header* sections =
        (struct pe_section_header*)((uint8_t*)&nt->opt + nt->file.size_of_optional_header);

    for (uint16_t i = 0; i < nt->file.number_of_sections; i++) {
        if (sections[i].size_of_raw_data > 0) {
            memcpy(image_base + sections[i].virtual_address,
                   file_buf + sections[i].pointer_to_raw_data,
                   sections[i].size_of_raw_data);
        }
    }

    if (apply_relocations(image_base, nt) < 0 || resolve_imports(image_base, nt) < 0) {
        return 1;
    }

    apply_section_protections(image_base, nt, sections);

    if (teb_init_main_thread(image_base) < 0) {
        return 1;
    }

    typedef void (MS_ABI *pe_entry_t)(void);
    pe_entry_t entry = (pe_entry_t)(image_base + nt->opt.address_of_entry_point);
    printf("[*] Jumping to PE entry at %p...\n\n", (void*)entry);
    fflush(stdout);

    entry();
    return 0;
}
