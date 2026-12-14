#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MS_ABI __attribute__((ms_abi))

/* ---------- 1. PE32+ 二进制布局定义 ---------- */

#pragma pack(push, 1)

struct pe_dos_header {
    uint16_t e_magic;      /* 'MZ' = 0x5A4D */
    uint8_t  pad[58];
    uint32_t e_lfanew;     /* PE 头在文件中的偏移 */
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
    uint16_t magic;        /* PE32+ = 0x020B */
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
    uint32_t signature;    /* 'PE\0\0' = 0x00004550 */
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
    uint32_t original_first_thunk; /* ILT RVA */
    uint32_t time_date_stamp;
    uint32_t forwarder_chain;
    uint32_t name_rva;             /* DLL 名称 RVA */
    uint32_t first_thunk;          /* IAT RVA */
};

struct pe_reloc_block {
    uint32_t page_rva;
    uint32_t block_size;
};

#pragma pack(pop)

/* ---------- 2. Win32 API 桥接实现 (MS ABI -> System V ABI) ---------- */

static void* MS_ABI bridge_GetStdHandle(uint32_t std_handle) {
    switch (std_handle) {
        case (uint32_t)-10: return (void*)(uintptr_t)STDIN_FILENO;
        case (uint32_t)-11: return (void*)(uintptr_t)STDOUT_FILENO;
        case (uint32_t)-12: return (void*)(uintptr_t)STDERR_FILENO;
        default:            return (void*)(intptr_t)-1;
    }
}

static int MS_ABI bridge_WriteFile(void* file, const void* buf,
                                   uint32_t bytes_to_write,
                                   uint32_t* bytes_written,
                                   void* overlapped) {
    (void)overlapped;
    int fd = (int)(uintptr_t)file;
    ssize_t ret = write(fd, buf, bytes_to_write);
    if (ret < 0) {
        return 0;
    }
    if (bytes_written) {
        *bytes_written = (uint32_t)ret;
    }
    return 1;
}

static __attribute__((noreturn)) void MS_ABI bridge_ExitProcess(uint32_t exit_code) {
    fflush(NULL);
    _exit((int)exit_code);
}

static void* resolve_win32_symbol(const char* dll, const char* func) {
    if (strcasecmp(dll, "kernel32.dll") == 0) {
        if (strcmp(func, "GetStdHandle") == 0) return (void*)bridge_GetStdHandle;
        if (strcmp(func, "WriteFile") == 0)    return (void*)bridge_WriteFile;
        if (strcmp(func, "ExitProcess") == 0)  return (void*)bridge_ExitProcess;
    }
    return NULL;
}

/* ---------- 3. PE 映射、重定位与导入表修复 ---------- */

static int apply_relocations(uint8_t* base, struct pe_nt_headers64* nt) {
    int64_t delta = (int64_t)((uintptr_t)base - nt->opt.image_base);
    if (delta == 0) {
        return 0;
    }

    struct pe_data_dir reloc_dir = nt->opt.data_directory[5]; /* Base Relocation Table */
    if (reloc_dir.rva == 0 || reloc_dir.size == 0) {
        fprintf(stderr, "[!] Image relocated (delta=0x%lx) but no .reloc table found\n", delta);
        return -1;
    }

    uint8_t* ptr = base + reloc_dir.rva;
    uint8_t* end = ptr + reloc_dir.size;

    while (ptr < end) {
        struct pe_reloc_block* block = (struct pe_reloc_block*)ptr;
        if (block->block_size < sizeof(struct pe_reloc_block)) {
            break;
        }
        uint32_t count = (block->block_size - sizeof(struct pe_reloc_block)) / sizeof(uint16_t);
        uint16_t* entries = (uint16_t*)(ptr + sizeof(struct pe_reloc_block));

        for (uint32_t i = 0; i < count; i++) {
            uint16_t type = entries[i] >> 12;
            uint16_t offset = entries[i] & 0x0FFF;
            if (type == 10) { /* DIR64: 64位绝对地址修正 */
                uint64_t* target = (uint64_t*)(base + block->page_rva + offset);
                *target += (uint64_t)delta;
            } else if (type != 0) { /* 0 为对齐填充，其他类型暂不支持 */
                fprintf(stderr, "[!] Unsupported relocation type: %u\n", type);
                return -1;
            }
        }
        ptr += block->block_size;
    }
    return 0;
}

static int resolve_imports(uint8_t* base, struct pe_nt_headers64* nt) {
    struct pe_data_dir imp_dir = nt->opt.data_directory[1]; /* Import Table */
    if (imp_dir.rva == 0 || imp_dir.size == 0) {
        return 0;
    }

    struct pe_import_desc* desc = (struct pe_import_desc*)(base + imp_dir.rva);
    for (; desc->name_rva != 0; desc++) {
        const char* dll_name = (const char*)(base + desc->name_rva);
        /* lld-link 等链接器有时会将 original_first_thunk 置 0，直接复用 first_thunk */
        uint32_t ilt_rva = desc->original_first_thunk ? desc->original_first_thunk : desc->first_thunk;
        uint64_t* ilt = (uint64_t*)(base + ilt_rva);
        uint64_t* iat = (uint64_t*)(base + desc->first_thunk);

        for (size_t i = 0; ilt[i] != 0; i++) {
            if (ilt[i] & (1ULL << 63)) {
                fprintf(stderr, "[!] Ordinal import not supported in %s\n", dll_name);
                return -1;
            }
            /* Hint/Name 表前 2 字节为 Hint，紧随其后为以 '\0' 结尾的函数名 */
            const char* func_name = (const char*)(base + (uint32_t)ilt[i] + 2);
            void* fn = resolve_win32_symbol(dll_name, func_name);
            if (!fn) {
                fprintf(stderr, "[MISSING API] %s!%s\n", dll_name, func_name);
                return -1;
            }
            iat[i] = (uint64_t)(uintptr_t)fn;
            printf("[*] Bound %s!%s -> %p\n", dll_name, func_name, fn);
        }
    }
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

    /* 申请 SizeOfImage 大小的连续虚拟内存 */
    uint8_t* image_base = mmap(NULL, nt->opt.size_of_image,
                               PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (image_base == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    /* 1. 拷贝 PE 头部 */
    memcpy(image_base, file_buf, nt->opt.size_of_headers);

    /* 2. 按 VirtualAddress 展开各个节区 (.text, .rdata, .data, .reloc 等) */
    struct pe_section_header* sections =
        (struct pe_section_header*)((uint8_t*)&nt->opt + nt->file.size_of_optional_header);

    for (uint16_t i = 0; i < nt->file.number_of_sections; i++) {
        if (sections[i].size_of_raw_data > 0) {
            memcpy(image_base + sections[i].virtual_address,
                   file_buf + sections[i].pointer_to_raw_data,
                   sections[i].size_of_raw_data);
        }
    }

    /* 3. 修复基址重定位与导入表 */
    if (apply_relocations(image_base, nt) < 0 || resolve_imports(image_base, nt) < 0) {
        return 1;
    }

    /* 4. 设置各节区最终的页表读写执行权限 (W^X) */
    apply_section_protections(image_base, nt, sections);

    /* 5. 按 MS ABI 跳转到 PE 入口点执行 */
    typedef void (MS_ABI *pe_entry_t)(void);
    pe_entry_t entry = (pe_entry_t)(image_base + nt->opt.address_of_entry_point);
    printf("[*] Jumping to PE entry at %p...\n\n", (void*)entry);
    fflush(stdout);

    entry();
    return 0;
}
