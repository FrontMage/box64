#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <setjmp.h>
#ifndef ANDROID
#include <execinfo.h>
#endif

#include "x64_signals.h"
#include "box64context.h"
#include "custommem.h"
#include "debug.h"
#include "elfloader.h"
#include "emit_signals.h"
#include "emu/x64emu_private.h"
#include "emu/x87emu_private.h"
#include "regs.h"
#include "x64emu.h"
#include "signals.h"
#include "libtools/signal_private.h"
#include "box64cpu_util.h"
#include "env.h"

#define IMAGE_DOS_SIGNATURE         0x5A4D
#define IMAGE_NT_SIGNATURE          0x00004550
#define IMAGE_SCN_MEM_EXECUTE       0x20000000

typedef struct pe_dos_header_s {
    uint16_t e_magic;
    uint8_t  unused[58];
    int32_t  e_lfanew;
} pe_dos_header_t;

typedef struct pe_file_header_s {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} pe_file_header_t;

typedef struct pe_section_header_s {
    uint8_t  Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} pe_section_header_t;

static int ntdll_probe_checkexec_hot_addr(uintptr_t addr)
{
    return addr >= 0x140000000ULL && addr < 0x145900000ULL;
}

static int ntdll_probe_checkexec_parse_map_line(const char* line, uintptr_t* start, uintptr_t* end,
                                                char* perms, size_t perms_sz,
                                                unsigned long long* offset,
                                                unsigned long long* inode,
                                                char* path, size_t path_sz)
{
    unsigned long long s = 0, e = 0, o = 0, ino = 0;
    char p[8] = {0};
    char dev[32] = {0};
    char name[512] = {0};
    int n = sscanf(line, "%llx-%llx %7s %llx %31s %llu %511[^\n]", &s, &e, p, &o, dev, &ino, name);
    if(n < 6)
        return 0;
    if(start) *start = (uintptr_t)s;
    if(end) *end = (uintptr_t)e;
    if(perms && perms_sz) {
        strncpy(perms, p, perms_sz - 1);
        perms[perms_sz - 1] = 0;
    }
    if(offset) *offset = o;
    if(inode) *inode = ino;
    if(path && path_sz) {
        path[0] = 0;
        if(n >= 7) {
            strncpy(path, name, path_sz - 1);
            path[path_sz - 1] = 0;
        }
    }
    return 1;
}

static const char* ntdll_probe_checkexec_tag(const uint8_t* b, size_t n)
{
    if(!b || !n)
        return "unreadable";
    if(n >= 2 && b[0] == 0x0f && b[1] == 0x05)
        return "syscall";
    if(n >= 2 && b[0] == 0x0f && b[1] == 0x08)
        return "invd";
    if(n >= 2 && b[0] == 0x0f && b[1] == 0x09)
        return "wbinvd";
    if(n >= 2 && b[0] == 0xcd) {
        if(b[1] == 0x2c)
            return "int2c";
        if(b[1] == 0x2d)
            return "int2d";
        if(b[1] == 0x29)
            return "int29";
        return "int";
    }
    if(b[0] == 0xcc)
        return "int3";
    if(b[0] == 0xc3 || b[0] == 0xcb)
        return "ret";
    if(b[0] == 0xe9 || b[0] == 0xeb || (n >= 2 && b[0] == 0xff && (b[1] & 0x38) == 0x20))
        return "jmp";
    if(n >= 8 && b[0] == 0x4c && b[1] == 0x8b && b[2] == 0xd1 && b[3] == 0xb8)
        return "ntdll_syscall_thunk";
    return "other";
}

static int ntdll_probe_checkexec_lookup(uintptr_t addr, uintptr_t* start, uintptr_t* end,
                                        char* perms, size_t perms_sz,
                                        unsigned long long* offset,
                                        unsigned long long* inode,
                                        char* path, size_t path_sz,
                                        uintptr_t* alias_addr, char* alias_perms, size_t alias_perms_sz,
                                        char* alias_path, size_t alias_path_sz)
{
    FILE* maps = fopen("/proc/self/maps", "r");
    if(!maps)
        return 0;
    char line[1024];
    uintptr_t ms = 0, me = 0;
    unsigned long long mo = 0, mi = 0;
    char mp[8] = {0};
    char mpath[512] = {0};
    int found = 0;
    while(fgets(line, sizeof(line), maps)) {
        uintptr_t s = 0, e = 0;
        unsigned long long o = 0, ino = 0;
        char p[8] = {0};
        char name[512] = {0};
        if(!ntdll_probe_checkexec_parse_map_line(line, &s, &e, p, sizeof(p), &o, &ino, name, sizeof(name)))
            continue;
        if(addr < s || addr >= e)
            continue;
        ms = s; me = e; mo = o; mi = ino;
        strncpy(mp, p, sizeof(mp) - 1);
        strncpy(mpath, name, sizeof(mpath) - 1);
        found = 1;
        break;
    }
    if(found && alias_addr) {
        *alias_addr = 0;
        if(alias_perms && alias_perms_sz) alias_perms[0] = 0;
        if(alias_path && alias_path_sz) alias_path[0] = 0;
        if(mi) {
            unsigned long long target_offset = mo + (addr - ms);
            rewind(maps);
            while(fgets(line, sizeof(line), maps)) {
                uintptr_t s = 0, e = 0;
                unsigned long long o = 0, ino = 0;
                char p[8] = {0};
                char name[512] = {0};
                if(!ntdll_probe_checkexec_parse_map_line(line, &s, &e, p, sizeof(p), &o, &ino, name, sizeof(name)))
                    continue;
                if(ino != mi || target_offset < o || target_offset >= o + (e - s) || !strchr(p, 'r'))
                    continue;
                *alias_addr = s + (target_offset - o);
                if(alias_perms && alias_perms_sz) {
                    strncpy(alias_perms, p, alias_perms_sz - 1);
                    alias_perms[alias_perms_sz - 1] = 0;
                }
                if(alias_path && alias_path_sz) {
                    strncpy(alias_path, name, alias_path_sz - 1);
                    alias_path[alias_path_sz - 1] = 0;
                }
                break;
            }
        }
    }
    fclose(maps);
    if(!found)
        return 0;
    if(start) *start = ms;
    if(end) *end = me;
    if(perms && perms_sz) {
        strncpy(perms, mp, perms_sz - 1);
        perms[perms_sz - 1] = 0;
    }
    if(offset) *offset = mo;
    if(inode) *inode = mi;
    if(path && path_sz) {
        strncpy(path, mpath, path_sz - 1);
        path[path_sz - 1] = 0;
    }
    return 1;
}

static void ntdll_probe_trace_checkexec(const char* stage, uintptr_t addr, uint32_t raw, uint32_t effective, int refreshed)
{
    int copy_trace = BOX64ENV(wine_copy_thunk_trace);
    if(!(BOX64ENV(wine_ntdll_probe_trace) || copy_trace) || !addr)
        return;

    uintptr_t start = 0, end = 0, alias_addr = 0;
    unsigned long long offset = 0, inode = 0;
    char perms[8] = {0};
    char path[512] = {0};
    char alias_perms[8] = {0};
    char alias_path[512] = {0};
    int found = ntdll_probe_checkexec_lookup(addr, &start, &end, perms, sizeof(perms), &offset, &inode,
                                             path, sizeof(path), &alias_addr, alias_perms, sizeof(alias_perms),
                                             alias_path, sizeof(alias_path));
    int is_tmpmap = found && strstr(path, "tmpmap");
    if(!ntdll_probe_checkexec_hot_addr(addr) && (!found || !(is_tmpmap || strstr(path, "ntdll.dll") || strstr(path, "crypt32.dll") || strstr(path, "WowClassic.exe") || strstr(path, "wowclassic"))))
        return;
    if(!BOX64ENV(wine_ntdll_probe_trace) && (!copy_trace || !is_tmpmap))
        return;

    printf_log(LOG_INFO, "%04d|NTDLL_PROBE_CHECKEXEC stage=%s addr=%p raw=0x%x effective=0x%x neverclean=%d refreshed=%d map=%p-%p perms=%s off=0x%llx inode=%llu path=%s alias=%p alias_perms=%s alias_path=%s\n",
        GetTID(), stage, (void*)addr, raw, effective, !!(raw & PROT_NEVERCLEAN), refreshed,
        found?(void*)start:NULL, found?(void*)end:NULL, found?perms:"-",
        found?offset:0, found?inode:0, found?path:"-", (void*)alias_addr,
        alias_perms[0]?alias_perms:"-", alias_path[0]?alias_path:"-");

    uintptr_t read_addr = 0;
    if(raw & PROT_READ)
        read_addr = addr;
    else if(alias_addr && (getProtection(alias_addr) & PROT_READ))
        read_addr = alias_addr;
    if(!read_addr)
        return;
    uint8_t bytes[16] = {0};
    memcpy(bytes, (void*)read_addr, sizeof(bytes));
    const char* tag = ntdll_probe_checkexec_tag(bytes, sizeof(bytes));
    printf_log(LOG_INFO, "%04d|NTDLL_PROBE_CHECKEXEC_BYTES stage=%s addr=%p read_addr=%p tag=%s bytes=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
        GetTID(), stage, (void*)addr, (void*)read_addr, tag,
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    if(copy_trace && is_tmpmap) {
        unsigned long long file_off = found ? offset + (addr - start) : 0;
        printf_log(LOG_INFO, "%04d|TMPMAP_COPY_TRACE stage=checkexec/%s addr=%p file_off=0x%llx raw=0x%x effective=0x%x neverclean=%d tag=%s map=%p-%p perms=%s inode=%llu path=%s alias=%p alias_perms=%s alias_path=%s bytes=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
            GetTID(), stage, (void*)addr, file_off, raw, effective, !!(raw & PROT_NEVERCLEAN), tag,
            found?(void*)start:NULL, found?(void*)end:NULL, found?perms:"-", found?inode:0, found?path:"-",
            (void*)alias_addr, alias_perms[0]?alias_perms:"-", alias_path[0]?alias_path:"-",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
        if(strcmp(tag, "other") && strcmp(tag, "unreadable"))
            printf_log(LOG_INFO, "%04d|TMPMAP_THUNK_PATTERN stage=checkexec/%s addr=%p file_off=0x%llx tag=%s path=%s alias=%p alias_path=%s\n",
                GetTID(), stage, (void*)addr, file_off, tag, path, (void*)alias_addr, alias_path);
    }
    if(found && strstr(path, "tmpmap") && strcmp(tag, "other") && strcmp(tag, "unreadable"))
        printf_log(LOG_INFO, "%04d|NTDLL_PRIVATE_THUNK_PROBE stage=checkexec addr=%p tag=%s path=%s alias=%p alias_path=%s\n",
            GetTID(), (void*)addr, tag, path, (void*)alias_addr, alias_path);
}

void my_sigactionhandler_oldcode(x64emu_t* emu, int32_t sig, int simple, siginfo_t* info, void * ucntx, int* old_code, void* cur_db, uintptr_t x64pc);

static int path_looks_like_wine_pe(const char* path)
{
    if(!path)
        return 0;
    const char* ext = strrchr(path, '.');
    if(!ext || (strcasecmp(ext, ".dll") && strcasecmp(ext, ".exe")))
        return 0;
    return strstr(path, "/x86_64-windows/") || strstr(path, "/i386-windows/") || strstr(path, "\\windows\\");
}

static int reconcile_wine_pe_exec_protection(uintptr_t addr, uint32_t before)
{
    const char* filename = NULL;
    uintptr_t start = 0;
    if(!IsAddrFileMapped(addr, &filename, &start) || !path_looks_like_wine_pe(filename))
        return 0;
    if(!(getProtection_effective(start) & PROT_READ))
        return 0;

    pe_dos_header_t* dos = (pe_dos_header_t*)start;
    if(dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000)
        return 0;

    uint8_t* nt = (uint8_t*)(start + dos->e_lfanew);
    if(*(uint32_t*)nt != IMAGE_NT_SIGNATURE)
        return 0;

    pe_file_header_t* file = (pe_file_header_t*)(nt + sizeof(uint32_t));
    if(!file->NumberOfSections || file->NumberOfSections > 96)
        return 0;

    pe_section_header_t* section = (pe_section_header_t*)((uint8_t*)file + sizeof(*file) + file->SizeOfOptionalHeader);
    uintptr_t rva = addr - start;
    for(uint16_t i = 0; i < file->NumberOfSections; ++i) {
        uint32_t vsize = section[i].VirtualSize ? section[i].VirtualSize : section[i].SizeOfRawData;
        if(rva < section[i].VirtualAddress || rva >= section[i].VirtualAddress + vsize)
            continue;
        if(!(section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
            return 0;

        uintptr_t sec_start = start + section[i].VirtualAddress;
        size_t sec_size = vsize;
        uint32_t new_prot = (before | PROT_READ | PROT_EXEC) & ~PROT_CUSTOM;
        if(!new_prot)
            new_prot = PROT_READ | PROT_EXEC;
        updateProtection(sec_start, sec_size, new_prot);
        #ifdef DYNAREC
        if(BOX64ENV(dynarec))
            addDBFromAddressRange(sec_start, sec_size);
        #endif
        uint32_t after = getProtection_effective(addr);
        char secname[9] = {0};
        memcpy(secname, section[i].Name, sizeof(section[i].Name));
        printf_log(LOG_INFO, "%04d|CheckExec PE exec reconcile: addr=%p file=%s section=%s old_prot=0x%x new_prot=0x%x\n",
            GetTID(), (void*)addr, filename, secname, before, after);
        return (after & (PROT_EXEC | PROT_READ)) == (PROT_EXEC | PROT_READ);
    }
    return 0;
}

void EmitSignal(x64emu_t* emu, int sig, void* addr, int code)
{
    siginfo_t info = { 0 };
    info.si_signo = sig;
    info.si_errno = (sig == X64_SIGSEGV) ? 0x1234 : 0; // Mark as a sign this is a #GP(0) (like privileged instruction)
    info.si_code = code;
    if (sig == X64_SIGSEGV && code == 0xbad0) {
        info.si_errno = 0xbad0;
        info.si_code = 0;
    } else if (sig == X64_SIGSEGV && code == 0xecec) {
        info.si_errno = 0xecec;
        info.si_code = SEGV_ACCERR;
    } else if (sig == X64_SIGSEGV && code == 0xb09d) {
        info.si_errno = 0xb09d;
        info.si_code = 0;
    }
    info.si_addr = addr;
    const char* x64name = NULL;
    const char* elfname = NULL;
    if (BOX64ENV(log) > LOG_INFO || BOX64ENV(dynarec_dump) || BOX64ENV(showsegv)) {
        x64name = getAddrFunctionName(R_RIP);
        elfheader_t* elf = FindElfAddress(my_context, R_RIP);
        if (elf)
            elfname = ElfName(elf);
        printf_log(LOG_NONE, "%04d|Emit Signal %d at IP=%p(%s / %s) / addr=%p, code=0x%x\n", GetTID(), sig, (void*)R_RIP, x64name ? x64name : "???", elfname ? elfname : "?", addr, code);
        if(sig==5)
            printf_log(LOG_INFO, "\t Opcode (%02X %02X %02X %02X) %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X\n",
                Peek(emu, -4), Peek(emu, -3), Peek(emu, -2), Peek(emu, -1),
                Peek(emu, 0), Peek(emu, 1), Peek(emu, 2), Peek(emu, 3),
                Peek(emu, 4), Peek(emu, 5), Peek(emu, 6), Peek(emu, 7),
                Peek(emu, 8), Peek(emu, 9), Peek(emu,10), Peek(emu,11),
                Peek(emu,12), Peek(emu,13), Peek(emu,14));

        print_rolling_log(LOG_INFO);

        if ((BOX64ENV(showbt) || sig == X64_SIGABRT) && BOX64ENV(log) >= LOG_INFO) {
            // show native bt
            #define BT_BUF_SIZE 100
            int nptrs;
            void* buffer[BT_BUF_SIZE];
            char** strings;

            #ifndef ANDROID
            nptrs = backtrace(buffer, BT_BUF_SIZE);
            strings = backtrace_symbols(buffer, nptrs);
            if (strings) {
                for (int j = 0; j < nptrs; j++)
                    printf_log(LOG_INFO, "NativeBT: %s\n", strings[j]);
                free(strings);
            } else
                printf_log(LOG_INFO, "NativeBT: none (%d/%s)\n", errno, strerror(errno));
            #endif
            extern int my_backtrace_ip(x64emu_t * emu, void** buffer, int size); // in wrappedlibc
            extern char** my_backtrace_symbols(x64emu_t * emu, uintptr_t * buffer, int size);
            // save and set real RIP/RSP
            nptrs = my_backtrace_ip(emu, buffer, BT_BUF_SIZE);
            strings = my_backtrace_symbols(emu, (uintptr_t*)buffer, nptrs);
            if (strings) {
                for (int j = 0; j < nptrs; j++)
                    printf_log(LOG_INFO, "EmulatedBT: %s\n", strings[j]);
                free(strings);
            } else
                printf_log(LOG_INFO, "EmulatedBT: none\n");
        }
        printf_log(LOG_NONE, DumpCPURegs(emu, R_RIP, emu->segs[_CS] == 0x23));
        printf_log_prefix(0, LOG_NONE, "Emu Stack: %p 0x%lx%s\n", emu->init_stack, emu->size_stack, emu->stack2free ? " owned" : "");
        // if(!elf) {
        //     FILE* f = fopen("/proc/self/maps", "r");
        //     if(f) {
        //         char line[1024];
        //         while(!feof(f)) {
        //             char* ret = fgets(line, sizeof(line), f);
        //             printf_log(LOG_NONE, "\t%s", ret);
        //         }
        //         fclose(f);
        //     }
        // }
        if (sig == X64_SIGILL) {
            uint8_t* mem = (uint8_t*)R_RIP;
            printf_log(LOG_NONE, "SIGILL: Opcode at ip is %02hhx %02hhx %02hhx %02hhx %02hhx %02hhx\n", mem[0], mem[1], mem[2], mem[3], mem[4], mem[5]);
        }
    }
    my_sigactionhandler_oldcode(emu, sig, 0, &info, NULL, NULL, NULL, R_RIP);
}

extern __thread uintptr_t box64_guest_trap_opcode_start;
extern __thread uintptr_t box64_guest_trap_next_ip;
extern __thread const char* box64_guest_trap_source;
extern __thread uintptr_t box64_guest_trap_context_ip;

void EmitTrapAt(x64emu_t* emu, const char* source, uintptr_t opcode_start, uintptr_t next_ip, int code)
{
    uintptr_t old_opcode_start = box64_guest_trap_opcode_start;
    uintptr_t old_next_ip = box64_guest_trap_next_ip;
    uintptr_t old_context_ip = box64_guest_trap_context_ip;
    const char* old_source = box64_guest_trap_source;
    box64_guest_trap_opcode_start = opcode_start;
    box64_guest_trap_next_ip = next_ip;
    box64_guest_trap_source = source;
    if(code == 3) {
        /* Match Wine/native x86 breakpoint fixup expectations:
         *  - CC reaches Wine with RIP on the byte after the opcode, Wine then backs up by 1.
         *  - CD 03 reaches Wine with RIP on the second byte, Wine then backs up by 1 to the opcode start.
         */
        if(next_ip == opcode_start + 1)
            box64_guest_trap_context_ip = next_ip;
        else if(next_ip == opcode_start + 2)
            box64_guest_trap_context_ip = opcode_start + 1;
        else
            box64_guest_trap_context_ip = next_ip;
    } else
        box64_guest_trap_context_ip = next_ip;
    if(BOX64ENV(wine_trap_rip_trace))
        printf_log(LOG_INFO, "%04d|TRAP_RIP_EMIT source=%s rip_before_emit=%p opcode_start=%p next_ip=%p context_ip=%p code=0x%x\n",
            GetTID(), source?source:"?", (void*)R_RIP, (void*)opcode_start, (void*)next_ip, (void*)box64_guest_trap_context_ip, code);
    EmitSignal(emu, X64_SIGTRAP, NULL, code);
    if(BOX64ENV(wine_trap_rip_trace))
        printf_log(LOG_INFO, "%04d|TRAP_RIP_RETURN source=%s opcode_start=%p next_ip=%p context_ip=%p new_rip=%p new_rsp=%p\n",
            GetTID(), source?source:"?", (void*)opcode_start, (void*)next_ip, (void*)box64_guest_trap_context_ip, (void*)R_RIP, (void*)R_RSP);
    box64_guest_trap_opcode_start = old_opcode_start;
    box64_guest_trap_next_ip = old_next_ip;
    box64_guest_trap_context_ip = old_context_ip;
    box64_guest_trap_source = old_source;
}

void CheckExec(x64emu_t* emu, uintptr_t addr)
{
    if (box64_pagesize != 4096)
        return; // disabling the test, 4K pagesize simlation isn't good enough for this
    while ((getProtection_effective(addr) & (PROT_EXEC | PROT_READ)) != (PROT_EXEC | PROT_READ)) {
        uintptr_t fault_ip = addr;
        uint32_t before_raw = getProtection(addr);
        uint32_t before = before_raw & ~PROT_CUSTOM;
        ntdll_probe_trace_checkexec("before_refresh", addr, before_raw, before, 0);
        if(!before && (before_raw & PROT_NEVERCLEAN) && refreshProtectionFromMap(addr)) {
            before_raw = getProtection(addr);
            before = before_raw & ~PROT_CUSTOM;
            ntdll_probe_trace_checkexec("after_refresh", addr, before_raw, before, 1);
            if((before & (PROT_EXEC | PROT_READ)) == (PROT_EXEC | PROT_READ)) {
                printf_log(LOG_INFO, "%04d|CheckExec recovered effective protection from maps: addr=%p raw=0x%x effective=0x%x\n",
                    GetTID(), (void*)addr, before_raw, before);
                return;
            }
        }
        if(reconcile_wine_pe_exec_protection(addr, before)) {
            ntdll_probe_trace_checkexec("after_pe_reconcile", addr, getProtection(addr), getProtection_effective(addr), 0);
            return;
        }
        R_RIP = addr; // incase there is a slight difference
        ntdll_probe_trace_checkexec("before_emit", addr, before_raw, before, 0);
        EmitSignal(emu, X64_SIGSEGV, (void*)addr, 0xecec);
        refreshProtectionFromMap(addr);
        uint32_t after_raw = getProtection(addr);
        uint32_t after = after_raw & ~PROT_CUSTOM;
        ntdll_probe_trace_checkexec("after_emit", addr, after_raw, after, 1);
        if(emu->quit)
            return;
        if(R_RIP != fault_ip) {
            printf_log(LOG_INFO, "%04d|CheckExec context advanced: fault_ip=%p new_ip=%p before_raw=0x%x before_effective=0x%x after_raw=0x%x after_effective=0x%x\n",
                GetTID(), (void*)fault_ip, (void*)R_RIP, before_raw, before, after_raw, after);
            ntdll_probe_trace_checkexec("context_advanced_newip", R_RIP, getProtection(R_RIP), getProtection_effective(R_RIP), 0);
            return;
        }
        if(before == after)
            printf_log(LOG_INFO, "%04d|CheckExec retry without effective prot change: fault_ip=%p raw=0x%x effective=0x%x\n",
                GetTID(), (void*)fault_ip, after_raw, after);
    }
}

void EmitInterruption(x64emu_t* emu, int num, void* addr)
{
    siginfo_t info = { 0 };
    info.si_signo = X64_SIGSEGV;
    info.si_errno = 0xdead;
    info.si_code = num;
    info.si_addr = NULL; // addr;
    const char* x64name = NULL;
    const char* elfname = NULL;
    if (BOX64ENV(log) > LOG_INFO || BOX64ENV(dynarec_dump) || BOX64ENV(showsegv)) {
        x64name = getAddrFunctionName(R_RIP);
        elfheader_t* elf = FindElfAddress(my_context, R_RIP);
        if (elf)
            elfname = ElfName(elf);
        printf_log(LOG_NONE, "Emit Interruption 0x%x at IP=%p(%s / %s) / addr=%p\n", num, (void*)R_RIP, x64name ? x64name : "???", elfname ? elfname : "?", addr);
    }
    my_sigactionhandler_oldcode(emu, X64_SIGSEGV, 0, &info, NULL, NULL, NULL, R_RIP);
}

extern __thread uintptr_t box64_guest_interrupt_ip;

void EmitWineIntAt(x64emu_t* emu, int num, void* addr, uintptr_t interrupt_ip)
{
    uintptr_t old_interrupt_ip = box64_guest_interrupt_ip;
    box64_guest_interrupt_ip = interrupt_ip;
    if(BOX64ENV(wine_exception_trace))
        printf_log(LOG_INFO, "%04d|WINE_INT emit int=0x%x interrupt_ip=%p current_rip=%p addr=%p\n",
            GetTID(), num, (void*)interrupt_ip, (void*)R_RIP, addr);
    EmitInterruption(emu, num, addr);
    if(BOX64ENV(wine_exception_trace))
        printf_log(LOG_INFO, "%04d|WINE_INT return int=0x%x interrupt_ip=%p new_rip=%p new_rsp=%p\n",
            GetTID(), num, (void*)interrupt_ip, (void*)R_RIP, (void*)R_RSP);
    box64_guest_interrupt_ip = old_interrupt_ip;
}

void EmitDiv0(x64emu_t* emu, void* addr, int code)
{
    siginfo_t info = { 0 };
    info.si_signo = X64_SIGSEGV;
    info.si_errno = 0xcafe;
    info.si_code = code;
    info.si_addr = addr;
    const char* x64name = NULL;
    const char* elfname = NULL;
    if (BOX64ENV(log) > LOG_INFO || BOX64ENV(dynarec_dump) || BOX64ENV(showsegv)) {
        x64name = getAddrFunctionName(R_RIP);
        elfheader_t* elf = FindElfAddress(my_context, R_RIP);
        if (elf)
            elfname = ElfName(elf);
        printf_log(LOG_NONE, "Emit Divide by 0 at IP=%p(%s / %s) / addr=%p\n", (void*)R_RIP, x64name ? x64name : "???", elfname ? elfname : "?", addr);
    }
    my_sigactionhandler_oldcode(emu, X64_SIGSEGV, 0, &info, NULL, NULL, NULL, R_RIP);
}

void EmitWineInt(x64emu_t* emu, int num, void* addr)
{
    siginfo_t info = { 0 };
    info.si_signo = X64_SIGSEGV;
    info.si_errno = 0xdead;
    info.si_code = num;
    info.si_addr = NULL; // addr;
    const char* x64name = NULL;
    const char* elfname = NULL;
    if (BOX64ENV(log) > LOG_INFO || BOX64ENV(dynarec_dump) || BOX64ENV(showsegv)) {
        x64name = getAddrFunctionName(R_RIP);
        elfheader_t* elf = FindElfAddress(my_context, R_RIP);
        if (elf)
            elfname = ElfName(elf);
        printf_log(LOG_NONE, "Emit Interruption 0x%x at IP=%p(%s / %s) / addr=%p\n", num, (void*)R_RIP, x64name ? x64name : "???", elfname ? elfname : "?", addr);
    }
    if(box64_is32bits)
        my_sigactionhandler_oldcode(emu, X64_SIGSEGV, 0, &info, NULL, NULL, NULL, R_RIP);
    else {
        uintptr_t frame = R_RSP;
        int sig = X64_SIGSEGV;
        // stack tracking
        x64_stack_t *new_ss = my_context->onstack[sig]?sigstack_getstack():NULL;
        int used_stack = 0;
        if(new_ss) {
            if(new_ss->ss_flags == SS_ONSTACK) { // already using it!
                frame = ((uintptr_t)emu->regs[_SP].q[0] - 128) & ~0x0f;
            } else {
                frame = (uintptr_t)(((uintptr_t)new_ss->ss_sp + new_ss->ss_size - 16) & ~0x0f);
                used_stack = 1;
                new_ss->ss_flags = SS_ONSTACK;
            }
        } else {
            frame -= 0x200; // redzone
        }

        // TODO: do I need to really setup 2 stack frame? That doesn't seems right!
        // setup stack frame
        frame -= 512+64+16*16;
        void* xstate = (void*)frame;
        frame -= sizeof(siginfo_t);
        siginfo_t* info2 = (siginfo_t*)frame;
        memcpy(info2, &info, sizeof(siginfo_t));
        // try to fill some sigcontext....
        frame -= sizeof(x64_ucontext_t);
        x64_ucontext_t   *sigcontext = (x64_ucontext_t*)frame;
        // get general register
        sigcontext->uc_mcontext.gregs[X64_R8] = R_R8;
        sigcontext->uc_mcontext.gregs[X64_R9] = R_R9;
        sigcontext->uc_mcontext.gregs[X64_R10] = R_R10;
        sigcontext->uc_mcontext.gregs[X64_R11] = R_R11;
        sigcontext->uc_mcontext.gregs[X64_R12] = R_R12;
        sigcontext->uc_mcontext.gregs[X64_R13] = R_R13;
        sigcontext->uc_mcontext.gregs[X64_R14] = R_R14;
        sigcontext->uc_mcontext.gregs[X64_R15] = R_R15;
        sigcontext->uc_mcontext.gregs[X64_RAX] = R_RAX;
        sigcontext->uc_mcontext.gregs[X64_RCX] = R_RCX;
        sigcontext->uc_mcontext.gregs[X64_RDX] = R_RDX;
        sigcontext->uc_mcontext.gregs[X64_RDI] = R_RDI;
        sigcontext->uc_mcontext.gregs[X64_RSI] = R_RSI;
        sigcontext->uc_mcontext.gregs[X64_RBP] = R_RBP;
        sigcontext->uc_mcontext.gregs[X64_RSP] = R_RSP;
        sigcontext->uc_mcontext.gregs[X64_RBX] = R_RBX;
        sigcontext->uc_mcontext.gregs[X64_RIP] = R_RIP;
        // flags
        ResetFlags(emu);
        sigcontext->uc_mcontext.gregs[X64_EFL] = emu->eflags.x64;
        // get segments
        sigcontext->uc_mcontext.gregs[X64_CSGSFS] = ((uint64_t)(R_CS)) | (((uint64_t)(R_GS))<<16) | (((uint64_t)(R_FS))<<32) | (((uint64_t)(R_SS))<<48);
        if(R_CS==0x23) {
            // trucate regs to 32bits, just in case
            #define GO(R)   sigcontext->uc_mcontext.gregs[X64_R##R]&=0xFFFFFFFF
            GO(AX);
            GO(CX);
            GO(DX);
            GO(DI);
            GO(SI);
            GO(BP);
            GO(SP);
            GO(BX);
            GO(IP);
            #undef GO
        }
        // get FloatPoint status
        sigcontext->uc_mcontext.fpregs = xstate;//(struct x64_libc_fpstate*)&sigcontext->xstate;
        fpu_xsave_mask(emu, xstate, 0, 0b111);
        memcpy(&sigcontext->xstate, xstate, sizeof(sigcontext->xstate));
        ((struct x64_fpstate*)xstate)->res[12] = 0x46505853;   // magic number to signal an XSTATE type of fpregs
        ((struct x64_fpstate*)xstate)->res[13] = 0; // offset to xstate after this?
        // get signal mask
        if(new_ss) {
            sigcontext->uc_stack.ss_sp = new_ss->ss_sp;
            sigcontext->uc_stack.ss_size = new_ss->ss_size;
            sigcontext->uc_stack.ss_flags = new_ss->ss_flags;
        } else
            sigcontext->uc_stack.ss_flags = SS_DISABLE;        
        // prepare info2
        info2->si_errno = 0;
        info2->si_code = 128;
        info2->si_addr = NULL;
        sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 13;
        sigcontext->uc_mcontext.gregs[X64_ERR] = 0x02|(num<<3);
        int exits = 0;
        int ret;
        ret = RunFunctionHandler(emu, &exits, 2, sigcontext, my_context->signals[info2->si_signo], 3, info2->si_signo, info2, sigcontext);
        if(used_stack)  // release stack
            new_ss->ss_flags = 0;
        // restore values
        // general regs
        R_R8 = sigcontext->uc_mcontext.gregs[X64_R8];
        R_R9 = sigcontext->uc_mcontext.gregs[X64_R9];
        R_R10 = sigcontext->uc_mcontext.gregs[X64_R10];
        R_R11 = sigcontext->uc_mcontext.gregs[X64_R11];
        R_R12 = sigcontext->uc_mcontext.gregs[X64_R12];
        R_R13 = sigcontext->uc_mcontext.gregs[X64_R13];
        R_R14 = sigcontext->uc_mcontext.gregs[X64_R14];
        R_R15 = sigcontext->uc_mcontext.gregs[X64_R15];
        R_RAX = sigcontext->uc_mcontext.gregs[X64_RAX];
        R_RCX = sigcontext->uc_mcontext.gregs[X64_RCX];
        R_RDX = sigcontext->uc_mcontext.gregs[X64_RDX];
        R_RDI = sigcontext->uc_mcontext.gregs[X64_RDI];
        R_RSI = sigcontext->uc_mcontext.gregs[X64_RSI];
        R_RBP = sigcontext->uc_mcontext.gregs[X64_RBP];
        R_RSP = sigcontext->uc_mcontext.gregs[X64_RSP];
        R_RBX = sigcontext->uc_mcontext.gregs[X64_RBX];
        R_RIP = sigcontext->uc_mcontext.gregs[X64_RIP];
        // flags
        emu->eflags.x64 = sigcontext->uc_mcontext.gregs[X64_EFL];
        // get segments
        R_CS = sigcontext->uc_mcontext.gregs[X64_CSGSFS]&0xffff;
        R_GS = (sigcontext->uc_mcontext.gregs[X64_CSGSFS]>>16)&0xffff;
        R_FS = (sigcontext->uc_mcontext.gregs[X64_CSGSFS]>>32)&0xffff;
        R_SS = (sigcontext->uc_mcontext.gregs[X64_CSGSFS]>>48)&0xffff;
        // fpu
        fpu_xrstor_mask(emu, xstate, 0, 0b111);
    }
}
