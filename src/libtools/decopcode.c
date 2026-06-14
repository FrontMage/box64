#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "debug.h"
#include "x64emu.h"
#include "emu/x64run_private.h"
#include "custommem.h"
#include "env.h"
#include "os.h"

#define OPCODE_READ  (1<<0)
#define OPCODE_WRITE (1<<1)
#define OPCODE_STACK (1<<2)

#define MODREG  ((nextop&0xC0)==0xC0)

int decode_opcode(uintptr_t rip, int is32bits);

typedef struct pageend_probe_map_s {
    uintptr_t start;
    uintptr_t end;
    unsigned long long offset;
    unsigned long long inode;
    char perms[8];
    char path[512];
    uintptr_t alias_addr;
    uintptr_t alias_start;
    uintptr_t alias_end;
    unsigned long long alias_offset;
    char alias_perms[8];
    char alias_path[512];
} pageend_probe_map_t;

static int pageend_probe_parse_map_line(const char* line, uintptr_t* start, uintptr_t* end,
                                        char* perms, size_t perms_sz, unsigned long long* offset,
                                        unsigned long long* inode, char* path, size_t path_sz)
{
    char dev[32] = {0};
    int consumed = 0;
    int n = sscanf(line, "%lx-%lx %7s %llx %31s %llu %n",
        start, end, perms, offset, dev, inode, &consumed);
    if(n < 6)
        return 0;
    if(path && path_sz) {
        path[0] = '\0';
        const char* p = line + consumed;
        while(*p == ' ' || *p == '\t')
            ++p;
        strncpy(path, p, path_sz - 1);
        path[path_sz - 1] = '\0';
        size_t len = strlen(path);
        while(len && (path[len - 1] == '\n' || path[len - 1] == '\r'))
            path[--len] = '\0';
    }
    if(perms && perms_sz)
        perms[perms_sz - 1] = '\0';
    return 1;
}

static int pageend_probe_lookup_map(uintptr_t addr, pageend_probe_map_t* out)
{
    memset(out, 0, sizeof(*out));
    FILE* maps = fopen("/proc/self/maps", "r");
    if(!maps)
        return 0;

    char line[1024];
    int found = 0;
    while(fgets(line, sizeof(line), maps)) {
        uintptr_t start = 0, end = 0;
        unsigned long long offset = 0, inode = 0;
        char perms[8] = {0};
        char path[512] = {0};
        if(!pageend_probe_parse_map_line(line, &start, &end, perms, sizeof(perms), &offset, &inode, path, sizeof(path)))
            continue;
        if(addr < start || addr >= end)
            continue;
        out->start = start;
        out->end = end;
        out->offset = offset;
        out->inode = inode;
        strncpy(out->perms, perms, sizeof(out->perms) - 1);
        strncpy(out->path, path, sizeof(out->path) - 1);
        found = 1;
        break;
    }

    if(found && out->inode) {
        unsigned long long target_offset = out->offset + (addr - out->start);
        rewind(maps);
        while(fgets(line, sizeof(line), maps)) {
            uintptr_t start = 0, end = 0;
            unsigned long long offset = 0, inode = 0;
            char perms[8] = {0};
            char path[512] = {0};
            if(!pageend_probe_parse_map_line(line, &start, &end, perms, sizeof(perms), &offset, &inode, path, sizeof(path)))
                continue;
            if(inode != out->inode)
                continue;
            if(target_offset < offset || target_offset >= offset + (end - start))
                continue;
            if(!strchr(perms, 'r'))
                continue;
            out->alias_addr = start + (target_offset - offset);
            out->alias_start = start;
            out->alias_end = end;
            out->alias_offset = offset;
            strncpy(out->alias_perms, perms, sizeof(out->alias_perms) - 1);
            strncpy(out->alias_path, path, sizeof(out->alias_path) - 1);
            break;
        }
    }
    fclose(maps);
    return found;
}

static const char* pageend_probe_class(int flags)
{
    if((flags & OPCODE_WRITE) && (flags & OPCODE_READ))
        return "readwrite";
    if(flags & OPCODE_WRITE)
        return "write";
    if(flags & OPCODE_READ)
        return "read";
    if(flags & OPCODE_STACK)
        return "stack";
    return "other";
}

static void pageend_probe_log_proof(uintptr_t rip, uintptr_t native_ip, int is32bits, uintptr_t next_page, size_t readable_len)
{
    if(!BOX64ENV(wine_pageend_probe_proof))
        return;

    pageend_probe_map_t map;
    int found = pageend_probe_lookup_map(rip, &map);
    uint8_t bytes[64] = {0};
    uintptr_t alias_base = 0;
    uintptr_t alias_rip = 0;
    size_t got = 0;
    if(found && map.alias_addr) {
        alias_rip = map.alias_addr;
        alias_base = alias_rip >= 32 ? alias_rip - 32 : alias_rip;
        if(alias_base >= map.alias_start) {
            size_t wanted = sizeof(bytes);
            if(alias_base + wanted > map.alias_end)
                wanted = map.alias_end - alias_base;
            if(wanted) {
                memcpy(bytes, (void*)alias_base, wanted);
                got = wanted;
            }
        }
    }

    int decode_flags = 0;
    if(alias_rip && alias_rip + 16 <= map.alias_end)
        decode_flags = decode_opcode(alias_rip, is32bits);
    printf_log(LOG_INFO,
        "%04d|PAGEEND_PROBE_PROOF rip=%p native_ip=%p is32bits=%d next_page=%p readable_len=%zu raw=0x%x next_raw=0x%x map=%p-%p perms=%s off=0x%llx inode=%llu path=%s alias=%p alias_base=%p alias_map=%p-%p alias_perms=%s alias_off=0x%llx alias_path=%s bytes_len=%zu decode_flags=0x%x decode_class=%s crosses=1 bytes=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
        GetTID(), (void*)rip, (void*)native_ip, is32bits, (void*)next_page, readable_len,
        getProtection(rip), getProtection(next_page),
        found?(void*)map.start:NULL, found?(void*)map.end:NULL, found?map.perms:"-",
        found?map.offset:0, found?map.inode:0, found?map.path:"-",
        (void*)map.alias_addr, (void*)alias_base, (void*)map.alias_start, (void*)map.alias_end,
        map.alias_perms[0]?map.alias_perms:"-", map.alias_offset, map.alias_path[0]?map.alias_path:"-",
        got, decode_flags, pageend_probe_class(decode_flags),
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55],
        bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63]);
}

int decode_avx(uint8_t* addr, int idx, vex_t vex)
{
    return 0;
}

int decode_0f(uint8_t* addr, int idx, rex_t rex)
{
    uint8_t nextop;
    switch(addr[idx++]) {
        case 0x00:
            return OPCODE_READ;
        case 0x01:
            return OPCODE_WRITE;
        case 0x10:
        case 0x12:
        case 0x14:
        case 0x15:
        case 0x16:
        case 0x28:
        case 0x2A:
        case 0x2C:
        case 0x2D:
        case 0x2E:
        case 0x2F:
        case 0x50 ... 0x6B:
        case 0x6E:
        case 0x6F:
        case 0x70:
        case 0x74:
        case 0x75:
        case 0x76:
        case 0xA3:
        case 0xAF:
        case 0xB6:
        case 0xB7:
        case 0xBC:
        case 0xBD:
        case 0xBE:
        case 0xBF:
        case 0xC2:
        case 0xC4 ... 0xC6:
        case 0xD1 ... 0xD5:
        case 0xD7 ... 0xE5:
        case 0xE8 ... 0xEF:
        case 0xF1 ... 0xFE:
            nextop = addr[idx++];
            return (MODREG)?0:OPCODE_READ;
        case 0x11:
        case 0x13:
        case 0x17:
        case 0x29:
        case 0x2B:
        case 0x7E:
        case 0x7F:
        case 0x90 ... 0x9F:
        case 0xAE:
        case 0xC3:
        case 0xE7:
            nextop = addr[idx++];
            return (MODREG)?0:OPCODE_WRITE;
        case 0x71:
        case 0x72:
        case 0x73:
        case 0xA4:
        case 0xA5:
        case 0xAB:
        case 0xAC:
        case 0xAD:
        case 0xB0:
        case 0xB1:
        case 0xB3:
        case 0xBA:
        case 0xBB:
        case 0xC0:
        case 0xC1:
        case 0xC7:
            nextop = addr[idx++];
            return (MODREG)?0:(OPCODE_READ|OPCODE_WRITE);
        case 0xA0:
        case 0xA8:
            return OPCODE_WRITE|OPCODE_STACK;
        case 0xA1:
        case 0xA9:
            return OPCODE_READ|OPCODE_STACK;
        case 0x38:  //todo
            return 0;
        case 0x3A:  //todo
            return 0;
    }
    return 0;
}
int decode_660f(uint8_t* addr, int idx, rex_t rex)
{
    return 0;
}
int decode_f20f(uint8_t* addr, int idx, rex_t rex)
{
    return 0;
}
int decode_f30f(uint8_t* addr, int idx, rex_t rex)
{
    return 0;
}

int decode_opcode(uintptr_t rip, int is32bits)
{
    if(!(getProtection(rip)&PROT_READ))
        return 0;
    // check if opcode is one that write to memory... pretty crude for now.
    uint8_t* addr = (uint8_t*)rip;
    int idx = 0;
    rex_t rex = {0};
    int is66 = 0, is67 = 0, rep = 0;
    int lock = 0;
    vex_t vex = {0};
    uint8_t nextop;
    if(is32bits) {
        rex.is32bits = 1;
        while(addr[idx]==0x66 || addr[idx]==0xF2 || addr[idx]==0xF3 || (addr[idx]==0x2E)|| (addr[idx]==0x3E) || (addr[idx]==0x26)|| (addr[idx]==0x36) || (addr[idx]==0xf0) || (addr[idx]==0x64)|| (addr[idx]==0x65)) {
            switch(addr[idx++]) {
                case 0x66: is66=1; break;
                case 0xF0: lock=1; break;
                case 0xF2: rep=1; break;
                case 0xF3: rep=2; break;
            }
        }
    } else {
        while((addr[idx]>=0x40 && addr[idx]<0x4f) || (addr[idx]==0x66 || addr[idx]==0xF2 || addr[idx]==0xF3 || (addr[idx]==0x3E) || (addr[idx]==0x26) || (addr[idx]==0xf0)) || (addr[idx]==0x64)|| (addr[idx]==0x65)) {
            switch(addr[idx++]) {
                case 0x66: is66=1; break;
                case 0xF0: lock=1; break;
                case 0xF2: rep=1; break;
                case 0xF3: rep=2; break;
                case 0x40 ... 0x4f: rex.rex = addr[idx-1]; break;
            }
        }
    }
    if((addr[idx]==0xC4 || addr[idx]==0xC5) && (!is32bits || ((addr[idx+1]&0xc0)!=0xc0))) {
        uint8_t tmp8u;
        switch(addr[idx++]) {
            case 0xC4:
                vex.rex = rex;
                tmp8u = nextop;
                vex.m = tmp8u&0b00011111;
                vex.rex.b = (tmp8u&0b00100000)?0:1;
                vex.rex.x = (tmp8u&0b01000000)?0:1;
                vex.rex.r = (tmp8u&0b10000000)?0:1;
                tmp8u = addr[idx++];
                vex.p = tmp8u&0b00000011;
                vex.l = (tmp8u>>2)&1;
                vex.v = ((~tmp8u)>>3)&0b1111;
                vex.rex.w = (tmp8u>>7)&1;
                break;
            case 0xC5:
                vex.rex = rex;
                tmp8u = nextop;
                vex.p = tmp8u&0b00000011;
                vex.l = (tmp8u>>2)&1;
                vex.v = ((~tmp8u)>>3)&0b1111;
                vex.rex.r = (tmp8u&0b10000000)?0:1;
                vex.rex.b = 0;
                vex.rex.x = 0;
                vex.rex.w = 0;
                vex.m = VEX_M_0F;
                break;
        }
        return decode_avx(addr, idx, vex);
    }
    switch(addr[idx++]) {
        case 0x00:
        case 0x01:
        case 0x08:
        case 0x09:
        case 0x10:
        case 0x11:
        case 0x18:
        case 0x19:
        case 0x20:
        case 0x21:
        case 0x28:
        case 0x29:
        case 0x30:
        case 0x31:
        case 0x86:
        case 0x87:
        case 0x88:
        case 0x89:
        case 0x8C:
        case 0xC0:
        case 0xC1:
        case 0xC6:
        case 0xC7:
        case 0xD0:
        case 0xD1:
        case 0xD2:
        case 0xD3:
            nextop = addr[idx++];
            return (MODREG)?0:(OPCODE_WRITE|OPCODE_READ);
        case 0x02:
        case 0x03:
        case 0x0a:
        case 0x0b:
        case 0x12:
        case 0x13:
        case 0x1a:
        case 0x1b:
        case 0x22:
        case 0x23:
        case 0x2a:
        case 0x2b:
        case 0x32:
        case 0x33:
        case 0x38:
        case 0x39:
        case 0x3a:
        case 0x3b:
        case 0x69:
        case 0x6B:
        case 0x84:
        case 0x85:
        case 0x8A:
        case 0x8B:
        case 0x8E:
            nextop = addr[idx++];
            return (MODREG)?0:(OPCODE_READ);
        case 0x63:
            // In 32-bit mode this opcode is ARPL Ew, Gw (read + conditional write to r/m16).
            // In 64-bit mode this opcode is MOVSXD Gd, Ed (read-only).
            nextop = addr[idx++];
            if(is32bits)
                return (MODREG)?0:(OPCODE_WRITE|OPCODE_READ);
            return (MODREG)?0:(OPCODE_READ);
        case 0x06: 
        case 0x0E: 
        case 0x16: 
        case 0x1E: 
        case 0x60:
            return is32bits?(OPCODE_WRITE|OPCODE_STACK):0;
        case 0x07: 
        case 0x17: 
        case 0x1F:
        case 0x61: 
            return is32bits?(OPCODE_READ|OPCODE_STACK):0;
        case 0x50 ... 0x57:
        case 0x68:
        case 0x6A:
        case 0x9C:
        case 0xC8:
        case 0xE8:
            return OPCODE_WRITE|OPCODE_STACK;
        case 0x58 ... 0x5F:
        case 0x9D:
        case 0xC2:
        case 0xC3:
        case 0xC9:
        case 0xCA:
        case 0xCB:
        case 0xCF:
            return OPCODE_READ|OPCODE_STACK;
        case 0x80 ... 0x83:
            nextop = addr[idx++];
            return (MODREG)?0:(((((nextop>>3)&7)!=7)?OPCODE_WRITE:0)|OPCODE_READ);
        case 0x8F:
            nextop = addr[idx++];
            return ((MODREG)?0:(OPCODE_WRITE))|OPCODE_READ|OPCODE_STACK;
        case 0xA0:
        case 0xA1:
        case 0xA6:
        case 0xA7:
        case 0xAC:
        case 0xAD:
        case 0xAE:
        case 0xAF:
        case 0xD7:
            return OPCODE_READ;
        case 0xA2:
        case 0xA3:
        case 0xA4:
        case 0xA5:
        case 0xAA:
        case 0xAB:
            return OPCODE_WRITE;
        case 0xF6:
        case 0xF7:
            nextop = addr[idx++];
            if(MODREG) return 0;
            switch((nextop>>3)&7) {
                case 2:
                case 3:
                    return OPCODE_WRITE;
                default:
                    return OPCODE_READ;
            }
        case 0xFE:
        case 0xFF:
            nextop = addr[idx++];
            if(MODREG) return 0;
            switch((nextop>>3)&7) {
                case 0:
                case 1:
                    return OPCODE_WRITE;
                case 2:
                case 3:
                case 6:
                    return OPCODE_READ|OPCODE_WRITE|OPCODE_STACK;
                default:
                    return OPCODE_READ;
            }

        case 0x0F: 
            if(is66) return decode_660f(addr, idx, rex);
            if(rep==1) return decode_f20f(addr, idx, rex);
            if(rep==2) return decode_f30f(addr, idx, rex);
            return decode_0f(addr, idx, rex);
        case 0xD8 ... 0xDF:
            nextop = addr[idx++];
            if(nextop<0xC0) {
                switch(addr[idx-2]) {
                    case 0xD8: 
                    case 0xDA: 
                    case 0xDC:
                    case 0xDE:
                        return OPCODE_READ;
                    case 0xD9: 
                        switch((nextop>>3)&7) {
                            case 0:
                            case 4:
                            case 5:
                                return OPCODE_READ;
                            case 2:
                            case 3:
                            case 6:
                            case 7:
                                return OPCODE_WRITE;
                        }
                        return 0;
                    case 0xDB:
                        switch((nextop>>3)&7) {
                            case 0:
                            case 1:
                            case 2:
                            case 3:
                            case 7:
                                return OPCODE_WRITE;
                            case 5:
                                return OPCODE_READ;
                        }
                        return 0;
                    case 0xDF: 
                        switch((nextop>>3)&7) {
                            case 0:
                            case 4:
                            case 5:
                                return OPCODE_READ;
                            case 1:
                            case 2:
                            case 3:
                            case 6:
                            case 7:
                                return OPCODE_WRITE;
                        }
                }
            }
            return 0;

    }
    return 0;
}

int write_opcode(uintptr_t rip, uintptr_t native_ip, int is32bits)
{
    // TODO, on ARM64, RiSCV and LoongArch, it would be easier to analyse the opcode at the native IP instead, as opcode that write to memory are more limited in quantity
    uintptr_t page_end = (rip + 0x1000) & ~0xfffUL;
    if(rip < page_end && page_end < rip + 16 && !(getProtection_fast_effective(page_end) & PROT_READ)) {
        pageend_probe_log_proof(rip, native_ip, is32bits, page_end, page_end - rip);
        printf_log(LOG_INFO, "%04d|WRITE_OPCODE_SAFE_TRUNCATED rip=%p native_ip=%p is32bits=%d readable_len=%lu next_page=%p next_page_prot=0x%x decision=read_fault\n",
            GetTID(), (void*)rip, (void*)native_ip, is32bits,
            (unsigned long)(page_end - rip), (void*)page_end, getProtection(page_end));
        return 0;
    }
    return (decode_opcode(rip, is32bits)&OPCODE_WRITE)?1:0;
}
