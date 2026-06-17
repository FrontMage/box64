#define _GNU_SOURCE
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <syscall.h>
#include <stddef.h>
#include <stdarg.h>
#include <ucontext.h>
#include <setjmp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <pthread.h>
#include <time.h>
#ifndef ANDROID
#include <execinfo.h>
#endif

#include "x64_signals.h"
#include "os.h"
#include "backtrace.h"
#include "box64context.h"
#include "debug.h"
#include "x64emu.h"
#include "emu/x64emu_private.h"
#include "emu/x64run_private.h"
#include "signals.h"
#include "box64stack.h"
#include "box64cpu.h"
#include "callback.h"
#include "elfloader.h"
#include "threads.h"
#include "emu/x87emu_private.h"
#include "custommem.h"
#include "bridge.h"
#include "khash.h"
#include "x64trace.h"
#ifdef DYNAREC
#include "dynablock.h"
#include "../dynarec/dynablock_private.h"
#include "dynarec_native.h"
#include "dynarec/dynarec_arch.h"
#include "dynarec/dynarec_next.h"
#include "gdbjit.h"
#endif
#include "sigtools.h"

#include "signal_private.h"

static void sigstack_destroy(void* p)
{
    x64_stack_t *ss = (x64_stack_t*)p;
    box_free(ss);
}

static pthread_key_t sigstack_key;
static pthread_once_t sigstack_key_once = PTHREAD_ONCE_INIT;

static void sigstack_key_alloc() {
    pthread_key_create(&sigstack_key, sigstack_destroy);
}

x64_stack_t* sigstack_getstack() {
    return (x64_stack_t*)pthread_getspecific(sigstack_key);
}

#ifndef DYNAREC
dynablock_t* FindDynablockFromNativeAddress(void* addr) {return NULL;}
uintptr_t getX64Address(dynablock_t* db, uintptr_t pc) {return 0;}
#endif

// this allow handling "safe" function that just abort if accessing a bad address
static __thread JUMPBUFF signal_jmpbuf;
#ifdef ANDROID
#define SIG_JMPBUF signal_jmpbuf
#else
#define SIG_JMPBUF &signal_jmpbuf
#endif
static __thread int signal_jmpbuf_active = 0;
__thread uintptr_t box64_guest_fault_ip = 0;
__thread uintptr_t box64_guest_interrupt_ip = 0;
__thread uintptr_t box64_guest_trap_opcode_start = 0;
__thread uintptr_t box64_guest_trap_next_ip = 0;
__thread const char* box64_guest_trap_source = NULL;
__thread uintptr_t box64_guest_trap_context_ip = 0;

static void synth_exec_pagefault_64(x64_ucontext_t* sigcontext, siginfo_t* info2,
    siginfo_t* info, uintptr_t fault_ip, uint32_t mmapped, uint32_t sysmapped, uint32_t real_prot)
{
    (void)info;
    sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 14;
    /* x86 #PF execute fault: protection violation/user/instruction fetch. */
    sigcontext->uc_mcontext.gregs[X64_ERR] = 0x14 | ((sysmapped && !(real_prot & PROT_READ)) ? 0 : 1);
    info2->si_errno = 0;
    info2->si_addr = (void*)fault_ip;
    info2->si_code = mmapped ? SEGV_ACCERR : SEGV_MAPERR;
    if(BOX64ENV(wine_exception_trace))
        printf_log(LOG_INFO, "%04d|SYNTH_EXEC_PF64 fault_ip=%p si_addr=%p si_code=0x%x trapno=0x%llx err=0x%llx projected_info0=8 projected_info1=%p\n",
            GetTID(), (void*)fault_ip, info2->si_addr, info2->si_code,
            (unsigned long long)sigcontext->uc_mcontext.gregs[X64_TRAPNO],
            (unsigned long long)sigcontext->uc_mcontext.gregs[X64_ERR],
            info2->si_addr);
}

typedef struct wine_continue_trace_s {
    int pending;
    int printed_first;
    int sig;
    int code;
    int trapno;
    int err;
    int skip;
    int dynarec;
    void* db;
    const char* source;
    uintptr_t target_rip;
    uintptr_t target_rsp;
    uint64_t target_eflags;
    uintptr_t target_rax;
    uintptr_t target_rbx;
    uintptr_t target_rcx;
    uintptr_t target_rdx;
    uintptr_t target_rsi;
    uintptr_t target_rdi;
    uintptr_t target_rbp;
    uintptr_t target_r8;
    uintptr_t target_r9;
    uintptr_t target_r10;
    uintptr_t target_r11;
    uintptr_t target_r12;
    uintptr_t target_r13;
    uintptr_t target_r14;
    uintptr_t target_r15;
    uint16_t target_cs;
    uint16_t target_ss;
    uintptr_t first_rip;
    uintptr_t first_rsp;
    uint64_t first_eflags;
    const char* first_mode;
} wine_continue_trace_t;

static __thread wine_continue_trace_t wine_continue_trace_state = {0};

typedef struct wine_exception_tx_s {
    int active;
    int id;
    int sig;
    int code;
    int err;
    int trapno;
    int si_errno;
    int changed;
    int skip;
    int dynarec;
    int first_seen;
    int rip_match;
    int rsp_match;
    int regs_match;
    const char* source;
    const char* first_mode;
    void* db;
    uintptr_t old_rip;
    uintptr_t old_rsp;
    uint64_t old_eflags;
    uintptr_t fault_addr;
    uintptr_t new_rip;
    uintptr_t new_rsp;
    uint64_t new_eflags;
    uintptr_t apply_rip;
    uintptr_t apply_rsp;
    uint64_t apply_eflags;
    uintptr_t first_rip;
    uintptr_t first_rsp;
    uint64_t first_eflags;
    uintptr_t rax;
    uintptr_t rbx;
    uintptr_t rcx;
    uintptr_t rdx;
    uintptr_t rsi;
    uintptr_t rdi;
    uintptr_t rbp;
    uintptr_t r8;
    uintptr_t r9;
    uintptr_t r10;
    uintptr_t r11;
    uintptr_t r12;
    uintptr_t r13;
    uintptr_t r14;
    uintptr_t r15;
} wine_exception_tx_t;

typedef struct wine_exception_tx_counter_s {
    uintptr_t old_rip;
    uintptr_t new_rip;
    uintptr_t fault_addr;
    int sig;
    int code;
    int err;
    uint64_t count;
    uint64_t last_printed_bucket;
} wine_exception_tx_counter_t;

#define WINE_EXCEPTION_TX_COUNTER_SLOTS 32
#define WINE_EXCEPTION_TX_TOP 8
#define WINE_EXCEPTION_TX_INTERVAL_US 10000000LL
#define WINE_EXCEPTION_TX_REPEAT_FIRST 32ULL
#define WINE_EXCEPTION_TX_REPEAT_STEP 256ULL

static __thread wine_exception_tx_t wine_exception_tx_state = {0};
static __thread wine_exception_tx_counter_t wine_exception_tx_counters[WINE_EXCEPTION_TX_COUNTER_SLOTS] = {0};
static __thread int wine_exception_tx_next_id = 0;
static __thread int64_t wine_exception_tx_last_summary = 0;

typedef struct wine_probe_counter_s {
    uintptr_t old_rip;
    uintptr_t new_rip;
    uintptr_t fault;
    int sig;
    int code;
    int err;
    uint64_t count;
    uint64_t snapshot_count;
} wine_probe_counter_t;

#define WINE_PROBE_COUNTER_SLOTS 32
#define WINE_PROBE_COUNTER_TOP 8
#define WINE_PROBE_COUNTER_INTERVAL_US 10000000LL
#define WINE_PROBE_HOT_OLD_RIP 0x6ffdb92f53ULL
#define WINE_PROBE_HOT_OPCODE 0x6ffdb92f52ULL
#define WINE_PROBE_HOT_SAMPLE_EVERY 1000ULL

static __thread wine_probe_counter_t wine_probe_counters[WINE_PROBE_COUNTER_SLOTS] = {0};
static __thread int64_t wine_probe_counter_last_dump = 0;
static __thread uint64_t wine_probe_hot_snapshot_count = 0;

typedef struct wine_semantic_fpstate_s {
    int active;
    uint64_t before_ucontext_hash;
    uint64_t after_ucontext_hash;
    uint64_t before_emu_hash;
    uint32_t before_mxcsr;
    uint32_t after_mxcsr;
    uint32_t before_emu_mxcsr;
    uint32_t after_emu_mxcsr;
} wine_semantic_fpstate_t;

static __thread wine_semantic_fpstate_t wine_semantic_fpstate = {0};

static int wine_semantic_trace_has(const char* name)
{
    const char* trace = BOX64ENV(wine_semantic_trace);
    if(!trace || !name)
        return 0;
    return strstr(trace, "all") || strstr(trace, name);
}

#define WINE_SEMANTIC_EFLAGS_INTERESTING (0x100ULL | 0x400ULL | 0x4000ULL | 0x10000ULL)
#define WINE_SEMANTIC_EFLAGS_PROTON_RESET_MASK (0x100ULL | 0x10000ULL)
#define WINE_SEMANTIC_EFLAGS_PROTON_CONTINUE_MASK (0x100ULL | 0x400ULL | 0x10000ULL)
#define WINE_EFLAGS_RESTORE_CLEAR_MASK (0x100ULL | 0x400ULL | 0x10000ULL)

static void wine_sanitize_restore_eflags(x64_ucontext_t* ctx, const char* source)
{
    if(!ctx)
        return;
    uint64_t old = ctx->uc_mcontext.gregs[X64_EFL];
    uint64_t sanitized = old & ~WINE_EFLAGS_RESTORE_CLEAR_MASK;
    if(old == sanitized)
        return;
    ctx->uc_mcontext.gregs[X64_EFL] = sanitized;
    if(wine_semantic_trace_has("eflags"))
        printf_log(LOG_INFO, "%04d|SEMANTIC_EFLAGS_SANITIZE source=%s old=0x%llx new=0x%llx cleared=0x%llx rip=%p rsp=%p\n",
            GetTID(), source?source:"?", (unsigned long long)old,
            (unsigned long long)sanitized,
            (unsigned long long)(old & WINE_EFLAGS_RESTORE_CLEAR_MASK),
            (void*)ctx->uc_mcontext.gregs[X64_RIP],
            (void*)ctx->uc_mcontext.gregs[X64_RSP]);
}

static uint64_t wine_semantic_hash_bytes(const void* data, size_t size)
{
    const uint8_t* p = (const uint8_t*)data;
    uint64_t h = 1469598103934665603ULL;
    for(size_t i = 0; i < size; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t wine_semantic_hash_mix(uint64_t h, const void* data, size_t size)
{
    uint64_t v = wine_semantic_hash_bytes(data, size);
    h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}

static struct x64_libc_fpstate* wine_semantic_ucontext_fp(x64_ucontext_t* ctx)
{
    if(!ctx)
        return NULL;
    if(ctx->uc_mcontext.fpregs)
        return ctx->uc_mcontext.fpregs;
    return &ctx->xstate;
}

static uint64_t wine_semantic_hash_ucontext_fp(x64_ucontext_t* ctx)
{
    struct x64_libc_fpstate* fp = wine_semantic_ucontext_fp(ctx);
    if(!fp)
        return 0;
    uint64_t h = 1469598103934665603ULL;
    h = wine_semantic_hash_mix(h, &fp->cwd, sizeof(fp->cwd));
    h = wine_semantic_hash_mix(h, &fp->swd, sizeof(fp->swd));
    h = wine_semantic_hash_mix(h, &fp->mxcsr, sizeof(fp->mxcsr));
    h = wine_semantic_hash_mix(h, fp->st, sizeof(fp->st));
    h = wine_semantic_hash_mix(h, fp->xmm, sizeof(fp->xmm));
    return h;
}

static uint64_t wine_semantic_hash_emu_fp(x64emu_t* emu)
{
    if(!emu)
        return 0;
    uint64_t h = 1469598103934665603ULL;
    h = wine_semantic_hash_mix(h, &emu->cw, sizeof(emu->cw));
    h = wine_semantic_hash_mix(h, &emu->sw, sizeof(emu->sw));
    h = wine_semantic_hash_mix(h, &emu->mxcsr, sizeof(emu->mxcsr));
    h = wine_semantic_hash_mix(h, emu->x87, sizeof(emu->x87));
    h = wine_semantic_hash_mix(h, emu->xmm, sizeof(emu->xmm));
    return h;
}

static uint32_t wine_semantic_ucontext_mxcsr(x64_ucontext_t* ctx)
{
    struct x64_libc_fpstate* fp = wine_semantic_ucontext_fp(ctx);
    return fp ? fp->mxcsr : 0;
}

static void wine_semantic_trace_eflags(const char* stage, x64_ucontext_t* old_ctx, x64_ucontext_t* new_ctx, x64emu_t* emu, int sig, siginfo_t* info)
{
    if(!wine_semantic_trace_has("eflags"))
        return;
    uint64_t old_flags = old_ctx ? old_ctx->uc_mcontext.gregs[X64_EFL] : (emu ? emu->eflags.x64 : 0);
    uint64_t new_flags = new_ctx ? new_ctx->uc_mcontext.gregs[X64_EFL] : (emu ? emu->eflags.x64 : 0);
    uint64_t unexpected_reset = new_flags & WINE_SEMANTIC_EFLAGS_PROTON_RESET_MASK;
    uint64_t unexpected_continue = new_flags & WINE_SEMANTIC_EFLAGS_PROTON_CONTINUE_MASK;
    printf_log(LOG_INFO, "%04d|SEMANTIC_EFLAGS stage=%s sig=%d errno=0x%x code=0x%x old=0x%llx new=0x%llx emu=0x%llx interesting_old=0x%llx interesting_new=0x%llx proton_reset_uncleared=0x%llx proton_continue_uncleared=0x%llx tf=%d df=%d nt=%d rf=%d\n",
        GetTID(), stage?stage:"?", sig, info?info->si_errno:0, info?info->si_code:0,
        (unsigned long long)old_flags, (unsigned long long)new_flags,
        (unsigned long long)(emu ? emu->eflags.x64 : 0),
        (unsigned long long)(old_flags & WINE_SEMANTIC_EFLAGS_INTERESTING),
        (unsigned long long)(new_flags & WINE_SEMANTIC_EFLAGS_INTERESTING),
        (unsigned long long)unexpected_reset, (unsigned long long)unexpected_continue,
        !!(new_flags & 0x100), !!(new_flags & 0x400), !!(new_flags & 0x4000), !!(new_flags & 0x10000));
    int restore_stage = stage && strstr(stage, "after_mctx2emu");
    if(restore_stage && (unexpected_reset || unexpected_continue))
        printf_log(LOG_INFO, "%04d|SEMANTIC_EFLAGS_MISMATCH stage=%s new=0x%llx proton_reset_uncleared=0x%llx proton_continue_uncleared=0x%llx rip=%p rsp=%p\n",
            GetTID(), stage?stage:"?", (unsigned long long)new_flags,
            (unsigned long long)unexpected_reset, (unsigned long long)unexpected_continue,
            new_ctx ? (void*)new_ctx->uc_mcontext.gregs[X64_RIP] : (emu ? (void*)R_RIP : NULL),
            new_ctx ? (void*)new_ctx->uc_mcontext.gregs[X64_RSP] : (emu ? (void*)R_RSP : NULL));
}

static void wine_semantic_trace_fp_before(x64emu_t* emu, x64_ucontext_t* ctx, int sig, siginfo_t* info)
{
    if(!wine_semantic_trace_has("fpstate"))
        return;
    wine_semantic_fpstate_t* s = &wine_semantic_fpstate;
    memset(s, 0, sizeof(*s));
    s->active = 1;
    s->before_ucontext_hash = wine_semantic_hash_ucontext_fp(ctx);
    s->before_emu_hash = wine_semantic_hash_emu_fp(emu);
    s->before_mxcsr = wine_semantic_ucontext_mxcsr(ctx);
    s->before_emu_mxcsr = emu ? emu->mxcsr.x32 : 0;
    printf_log(LOG_INFO, "%04d|SEMANTIC_FPSTATE stage=before_handler sig=%d errno=0x%x code=0x%x uctx_hash=0x%llx emu_hash=0x%llx uctx_mxcsr=0x%x emu_mxcsr=0x%x rip=%p\n",
        GetTID(), sig, info?info->si_errno:0, info?info->si_code:0,
        (unsigned long long)s->before_ucontext_hash, (unsigned long long)s->before_emu_hash,
        s->before_mxcsr, s->before_emu_mxcsr,
        ctx ? (void*)ctx->uc_mcontext.gregs[X64_RIP] : NULL);
}

static void wine_semantic_trace_fp_after_handler(x64emu_t* emu, x64_ucontext_t* old_ctx, x64_ucontext_t* new_ctx, int context_changed, int sig, siginfo_t* info)
{
    if(!wine_semantic_trace_has("fpstate") || !wine_semantic_fpstate.active)
        return;
    wine_semantic_fpstate_t* s = &wine_semantic_fpstate;
    s->after_ucontext_hash = wine_semantic_hash_ucontext_fp(new_ctx);
    s->after_mxcsr = wine_semantic_ucontext_mxcsr(new_ctx);
    int fp_changed = s->after_ucontext_hash != s->before_ucontext_hash;
    printf_log(LOG_INFO, "%04d|SEMANTIC_FPSTATE stage=after_handler sig=%d errno=0x%x code=0x%x changed=%d context_changed=%d old_hash=0x%llx new_hash=0x%llx old_mxcsr=0x%x new_mxcsr=0x%x old_rip=%p new_rip=%p\n",
        GetTID(), sig, info?info->si_errno:0, info?info->si_code:0,
        fp_changed, context_changed ? 1 : 0,
        (unsigned long long)s->before_ucontext_hash,
        (unsigned long long)s->after_ucontext_hash,
        s->before_mxcsr, s->after_mxcsr,
        old_ctx ? (void*)old_ctx->uc_mcontext.gregs[X64_RIP] : NULL,
        new_ctx ? (void*)new_ctx->uc_mcontext.gregs[X64_RIP] : NULL);
}

static void wine_semantic_trace_fp_after_apply(x64emu_t* emu, const char* source)
{
    if(!wine_semantic_trace_has("fpstate") || !wine_semantic_fpstate.active || !emu)
        return;
    wine_semantic_fpstate_t* s = &wine_semantic_fpstate;
    uint64_t after_emu_hash = wine_semantic_hash_emu_fp(emu);
    s->after_emu_mxcsr = emu->mxcsr.x32;
    int handler_changed = s->after_ucontext_hash != s->before_ucontext_hash;
    int emu_matches_handler = after_emu_hash == s->after_ucontext_hash;
    printf_log(LOG_INFO, "%04d|SEMANTIC_FPSTATE stage=after_apply source=%s handler_changed=%d emu_matches_handler=%d handler_hash=0x%llx emu_hash=0x%llx handler_mxcsr=0x%x emu_mxcsr=0x%x rip=%p rsp=%p\n",
        GetTID(), source?source:"?", handler_changed, emu_matches_handler,
        (unsigned long long)s->after_ucontext_hash,
        (unsigned long long)after_emu_hash,
        s->after_mxcsr, s->after_emu_mxcsr,
        (void*)R_RIP, (void*)R_RSP);
    if(handler_changed && !emu_matches_handler)
        printf_log(LOG_INFO, "%04d|SEMANTIC_FPSTATE_MISMATCH source=%s before_handler=0x%llx after_handler=0x%llx after_emu=0x%llx handler_mxcsr=0x%x emu_mxcsr=0x%x\n",
            GetTID(), source?source:"?",
            (unsigned long long)s->before_ucontext_hash,
            (unsigned long long)s->after_ucontext_hash,
            (unsigned long long)after_emu_hash,
            s->after_mxcsr, s->after_emu_mxcsr);
}

static int64_t wine_probe_counter_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static int64_t wine_exception_tx_now_us(void)
{
    return wine_probe_counter_now_us();
}

static int wine_continue_trace_regs_match(x64emu_t* emu)
{
    wine_continue_trace_t* s = &wine_continue_trace_state;
    return s->target_rip == R_RIP
        && s->target_rsp == R_RSP
        && s->target_eflags == emu->eflags.x64
        && s->target_rax == R_RAX
        && s->target_rbx == R_RBX
        && s->target_rcx == R_RCX
        && s->target_rdx == R_RDX
        && s->target_rsi == R_RSI
        && s->target_rdi == R_RDI
        && s->target_rbp == R_RBP
        && s->target_r8 == R_R8
        && s->target_r9 == R_R9
        && s->target_r10 == R_R10
        && s->target_r11 == R_R11
        && s->target_r12 == R_R12
        && s->target_r13 == R_R13
        && s->target_r14 == R_R14
        && s->target_r15 == R_R15;
}

static int wine_exception_tx_regs_match(x64emu_t* emu, wine_exception_tx_t* tx)
{
    return tx->new_rip == R_RIP
        && tx->new_rsp == R_RSP
        && tx->new_eflags == emu->eflags.x64
        && tx->rax == R_RAX
        && tx->rbx == R_RBX
        && tx->rcx == R_RCX
        && tx->rdx == R_RDX
        && tx->rsi == R_RSI
        && tx->rdi == R_RDI
        && tx->rbp == R_RBP
        && tx->r8 == R_R8
        && tx->r9 == R_R9
        && tx->r10 == R_R10
        && tx->r11 == R_R11
        && tx->r12 == R_R12
        && tx->r13 == R_R13
        && tx->r14 == R_R14
        && tx->r15 == R_R15;
}

static void wine_exception_tx_print(const char* tag, wine_exception_tx_t* tx, const char* extra)
{
    printf_log(LOG_INFO, "%04d|%s id=%d sig=%d errno=0x%x code=0x%x trapno=0x%x err=0x%x old_rip=%p fault=%p new_rip=%p old_rsp=%p new_rsp=%p old_eflags=0x%llx new_eflags=0x%llx source=%s changed=%d skip=%d dynarec=%d db=%p apply_rip=%p apply_rsp=%p apply_eflags=0x%llx first_seen=%d first_rip=%p first_rsp=%p first_eflags=0x%llx first_mode=%s rip_match=%d rsp_match=%d regs_match=%d rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p %s\n",
        GetTID(), tag?tag:"EXCEPTION_TX", tx->id, tx->sig, tx->si_errno, tx->code,
        tx->trapno, tx->err, (void*)tx->old_rip, (void*)tx->fault_addr,
        (void*)tx->new_rip, (void*)tx->old_rsp, (void*)tx->new_rsp,
        (unsigned long long)tx->old_eflags, (unsigned long long)tx->new_eflags,
        tx->source?tx->source:"?", tx->changed, tx->skip, tx->dynarec, tx->db,
        (void*)tx->apply_rip, (void*)tx->apply_rsp, (unsigned long long)tx->apply_eflags,
        tx->first_seen, (void*)tx->first_rip, (void*)tx->first_rsp,
        (unsigned long long)tx->first_eflags, tx->first_mode?tx->first_mode:"?",
        tx->rip_match, tx->rsp_match, tx->regs_match,
        (void*)tx->rax, (void*)tx->rbx, (void*)tx->rcx, (void*)tx->rdx,
        (void*)tx->rsi, (void*)tx->rdi, (void*)tx->rbp,
        (void*)tx->r8, (void*)tx->r9, (void*)tx->r10, (void*)tx->r11,
        (void*)tx->r12, (void*)tx->r13, (void*)tx->r14, (void*)tx->r15,
        extra?extra:"");
}

static wine_exception_tx_counter_t* wine_exception_tx_counter_get(wine_exception_tx_t* tx)
{
    int empty = -1;
    int replace = 0;
    for(int i = 0; i < WINE_EXCEPTION_TX_COUNTER_SLOTS; ++i) {
        wine_exception_tx_counter_t* c = &wine_exception_tx_counters[i];
        if(!c->count) {
            if(empty < 0)
                empty = i;
            continue;
        }
        if(c->old_rip == tx->old_rip && c->new_rip == tx->new_rip &&
           c->fault_addr == tx->fault_addr && c->sig == tx->sig &&
           c->code == tx->code && c->err == tx->err)
            return c;
        if(c->count < wine_exception_tx_counters[replace].count)
            replace = i;
    }
    int slot = (empty >= 0) ? empty : replace;
    wine_exception_tx_counters[slot] = (wine_exception_tx_counter_t){
        .old_rip = tx->old_rip,
        .new_rip = tx->new_rip,
        .fault_addr = tx->fault_addr,
        .sig = tx->sig,
        .code = tx->code,
        .err = tx->err,
    };
    return &wine_exception_tx_counters[slot];
}

static void wine_exception_tx_summary(void)
{
    uint64_t printed_mask = 0;
    printf_log(LOG_INFO, "%04d|EXCEPTION_TX_SUMMARY top=%d\n", GetTID(), WINE_EXCEPTION_TX_TOP);
    for(int rank = 0; rank < WINE_EXCEPTION_TX_TOP; ++rank) {
        int best = -1;
        for(int i = 0; i < WINE_EXCEPTION_TX_COUNTER_SLOTS; ++i) {
            if((printed_mask & (1ULL << i)) || !wine_exception_tx_counters[i].count)
                continue;
            if(best < 0 || wine_exception_tx_counters[i].count > wine_exception_tx_counters[best].count)
                best = i;
        }
        if(best < 0)
            break;
        printed_mask |= (1ULL << best);
        wine_exception_tx_counter_t* c = &wine_exception_tx_counters[best];
        printf_log(LOG_INFO, "%04d|EXCEPTION_TX_TOP rank=%d count=%llu sig=%d code=0x%x err=0x%x old_rip=%p fault=%p new_rip=%p\n",
            GetTID(), rank + 1, (unsigned long long)c->count, c->sig, c->code,
            c->err, (void*)c->old_rip, (void*)c->fault_addr, (void*)c->new_rip);
    }
}

static void wine_exception_tx_maybe_summary(void)
{
    int64_t now = wine_exception_tx_now_us();
    if(!wine_exception_tx_last_summary) {
        wine_exception_tx_last_summary = now;
        return;
    }
    if(now - wine_exception_tx_last_summary < WINE_EXCEPTION_TX_INTERVAL_US)
        return;
    wine_exception_tx_summary();
    wine_exception_tx_last_summary = now;
}

static void wine_exception_tx_record_fault(x64emu_t* emu, int sig, siginfo_t* info, x64_ucontext_t* ctx, uintptr_t fault_addr)
{
    if(!BOX64ENV(wine_exception_tx_trace) || !ctx || !emu)
        return;
    wine_exception_tx_t* tx = &wine_exception_tx_state;
    memset(tx, 0, sizeof(*tx));
    tx->active = 1;
    tx->id = ++wine_exception_tx_next_id;
    tx->sig = sig;
    tx->si_errno = info ? info->si_errno : 0;
    tx->code = info ? info->si_code : 0;
    tx->trapno = ctx->uc_mcontext.gregs[X64_TRAPNO];
    tx->err = ctx->uc_mcontext.gregs[X64_ERR];
    tx->old_rip = ctx->uc_mcontext.gregs[X64_RIP];
    tx->old_rsp = ctx->uc_mcontext.gregs[X64_RSP];
    tx->old_eflags = ctx->uc_mcontext.gregs[X64_EFL];
    tx->fault_addr = fault_addr;
}

static void wine_exception_tx_record_after_handler(x64emu_t* emu, x64_ucontext_t* old_ctx, x64_ucontext_t* new_ctx, int changed, int ret, int exits, int skip, int dynarec, void* db)
{
    if(!BOX64ENV(wine_exception_tx_trace) || !wine_exception_tx_state.active || !new_ctx || !emu)
        return;
    wine_exception_tx_t* tx = &wine_exception_tx_state;
    tx->changed = changed ? 1 : 0;
    tx->skip = skip;
    tx->dynarec = dynarec;
    tx->db = db;
    tx->new_rip = new_ctx->uc_mcontext.gregs[X64_RIP];
    tx->new_rsp = new_ctx->uc_mcontext.gregs[X64_RSP];
    tx->new_eflags = new_ctx->uc_mcontext.gregs[X64_EFL];
    tx->rax = new_ctx->uc_mcontext.gregs[X64_RAX];
    tx->rbx = new_ctx->uc_mcontext.gregs[X64_RBX];
    tx->rcx = new_ctx->uc_mcontext.gregs[X64_RCX];
    tx->rdx = new_ctx->uc_mcontext.gregs[X64_RDX];
    tx->rsi = new_ctx->uc_mcontext.gregs[X64_RSI];
    tx->rdi = new_ctx->uc_mcontext.gregs[X64_RDI];
    tx->rbp = new_ctx->uc_mcontext.gregs[X64_RBP];
    tx->r8 = new_ctx->uc_mcontext.gregs[X64_R8];
    tx->r9 = new_ctx->uc_mcontext.gregs[X64_R9];
    tx->r10 = new_ctx->uc_mcontext.gregs[X64_R10];
    tx->r11 = new_ctx->uc_mcontext.gregs[X64_R11];
    tx->r12 = new_ctx->uc_mcontext.gregs[X64_R12];
    tx->r13 = new_ctx->uc_mcontext.gregs[X64_R13];
    tx->r14 = new_ctx->uc_mcontext.gregs[X64_R14];
    tx->r15 = new_ctx->uc_mcontext.gregs[X64_R15];
    if(!changed || !tx->new_rip) {
        tx->active = 0;
        return;
    }
    if(BOX64ENV(wine_exception_tx_trace)) {
        printf_log(LOG_INFO, "%04d|EXCEPTION_TX_AFTER_HANDLER id=%d changed=1 sig=%d errno=0x%x code=0x%x trapno=0x%x err=0x%x old_rip=%p new_rip=%p old_rsp=%p new_rsp=%p old_eflags=0x%llx new_eflags=0x%llx ret=%d exits=%d skip=%d dynarec=%d db=%p fault=%p\n",
            GetTID(), tx->id, tx->sig, tx->si_errno, tx->code,
            tx->trapno, tx->err, (void*)tx->old_rip, (void*)tx->new_rip,
            (void*)tx->old_rsp, (void*)tx->new_rsp,
            (unsigned long long)tx->old_eflags, (unsigned long long)tx->new_eflags,
            ret, exits, skip, dynarec, db, (void*)tx->fault_addr);
    }
    if(old_ctx && tx->new_rip == old_ctx->uc_mcontext.gregs[X64_RIP]) {
        char extra[96];
        snprintf(extra, sizeof(extra), "ret=%d exits=%d", ret, exits);
        wine_exception_tx_print("EXCEPTION_TX_SAME_RIP", tx, extra);
    }
}

static void wine_exception_tx_record_apply(x64emu_t* emu, const char* source)
{
    if(!BOX64ENV(wine_exception_tx_trace) || !wine_exception_tx_state.active || !emu)
        return;
    wine_exception_tx_t* tx = &wine_exception_tx_state;
    tx->source = source;
    tx->apply_rip = R_RIP;
    tx->apply_rsp = R_RSP;
    tx->apply_eflags = emu->eflags.x64;
    if(BOX64ENV(wine_exception_tx_trace)) {
        printf_log(LOG_INFO, "%04d|EXCEPTION_TX_APPLY source=%s id=%d target_rip=%p target_rsp=%p target_eflags=0x%llx apply_rip=%p apply_rsp=%p apply_eflags=0x%llx changed=%d dynarec=%d db=%p regs_match=%d fault=%p\n",
            GetTID(), source?source:"?", tx->id,
            (void*)tx->new_rip, (void*)tx->new_rsp, (unsigned long long)tx->new_eflags,
            (void*)tx->apply_rip, (void*)tx->apply_rsp, (unsigned long long)tx->apply_eflags,
            tx->changed, tx->dynarec, tx->db, wine_exception_tx_regs_match(emu, tx), (void*)tx->fault_addr);
    }
    if(tx->new_rip && (tx->apply_rip != tx->new_rip || tx->apply_rsp != tx->new_rsp || tx->apply_eflags != tx->new_eflags || !wine_exception_tx_regs_match(emu, tx))) {
        tx->rip_match = (tx->apply_rip == tx->new_rip);
        tx->rsp_match = (tx->apply_rsp == tx->new_rsp);
        tx->regs_match = wine_exception_tx_regs_match(emu, tx);
        wine_exception_tx_print("EXCEPTION_TX_MISMATCH stage=apply", tx, "");
    }
}

static void wine_exception_tx_first_exec(x64emu_t* emu, const char* mode, void* db)
{
    if(!BOX64ENV(wine_exception_tx_trace) || !wine_exception_tx_state.active || !emu || wine_exception_tx_state.first_seen)
        return;
    wine_exception_tx_t* tx = &wine_exception_tx_state;
    tx->first_seen = 1;
    tx->first_mode = mode;
    tx->db = tx->db ? tx->db : db;
    tx->first_rip = R_RIP;
    tx->first_rsp = R_RSP;
    tx->first_eflags = emu->eflags.x64;
    tx->rip_match = (tx->new_rip == R_RIP);
    tx->rsp_match = (tx->new_rsp == R_RSP);
    tx->regs_match = wine_exception_tx_regs_match(emu, tx);
    if(!tx->changed || !tx->new_rip)
        return;
    if(!tx->rip_match || !tx->rsp_match || !tx->regs_match || !tx->first_rip)
        wine_exception_tx_print("EXCEPTION_TX_MISMATCH stage=first_exec", tx, "");
    wine_exception_tx_counter_t* c = wine_exception_tx_counter_get(tx);
    ++c->count;
    if(c->count == WINE_EXCEPTION_TX_REPEAT_FIRST ||
       (c->count > WINE_EXCEPTION_TX_REPEAT_FIRST && (c->count % WINE_EXCEPTION_TX_REPEAT_STEP) == 0)) {
        c->last_printed_bucket = c->count;
        char extra[64];
        snprintf(extra, sizeof(extra), "repeat_count=%llu", (unsigned long long)c->count);
        wine_exception_tx_print("EXCEPTION_TX_REPEAT", tx, extra);
    }
    wine_exception_tx_maybe_summary();
}

static void wine_probe_counter_dump(void)
{
    uint64_t printed_mask = 0;
    for(int rank = 0; rank < WINE_PROBE_COUNTER_TOP; ++rank) {
        int best = -1;
        for(int i = 0; i < WINE_PROBE_COUNTER_SLOTS; ++i) {
            if((printed_mask & (1ULL << i)) || !wine_probe_counters[i].count)
                continue;
            if(best < 0 || wine_probe_counters[i].count > wine_probe_counters[best].count)
                best = i;
        }
        if(best < 0)
            break;
        printed_mask |= (1ULL << best);
        wine_probe_counter_t* c = &wine_probe_counters[best];
        printf_log(LOG_INFO, "%04d|PROBE_COUNTER rank=%d count=%llu sig=%d code=0x%x err=0x%x old_rip=%p new_rip=%p fault=%p\n",
            GetTID(), rank + 1, (unsigned long long)c->count, c->sig, c->code, c->err,
            (void*)c->old_rip, (void*)c->new_rip, (void*)c->fault);
    }
}

static void wine_probe_counter_maybe_dump(void)
{
    int64_t now = wine_probe_counter_now_us();
    if(!wine_probe_counter_last_dump) {
        wine_probe_counter_last_dump = now;
        return;
    }
    if(now - wine_probe_counter_last_dump < WINE_PROBE_COUNTER_INTERVAL_US)
        return;
    wine_probe_counter_dump();
    wine_probe_counter_last_dump = now;
}

static wine_probe_counter_t* wine_probe_counter_get(uintptr_t old_rip, uintptr_t new_rip, uintptr_t fault, int sig, int code, int err)
{
    int empty = -1;
    int replace = 0;
    for(int i = 0; i < WINE_PROBE_COUNTER_SLOTS; ++i) {
        wine_probe_counter_t* c = &wine_probe_counters[i];
        if(!c->count) {
            if(empty < 0)
                empty = i;
            continue;
        }
        if(c->old_rip == old_rip && c->new_rip == new_rip && c->fault == fault &&
           c->sig == sig && c->code == code && c->err == err)
            return c;
        if(c->count < wine_probe_counters[replace].count)
            replace = i;
    }
    int slot = (empty >= 0) ? empty : replace;
    wine_probe_counters[slot] = (wine_probe_counter_t){
        .old_rip = old_rip,
        .new_rip = new_rip,
        .fault = fault,
        .sig = sig,
        .code = code,
        .err = err,
    };
    return &wine_probe_counters[slot];
}

static void wine_probe_counter_record(x64emu_t* emu, int sig, siginfo_t* info, x64_ucontext_t* old_ctx, x64_ucontext_t* new_ctx, uintptr_t fault_addr)
{
    if(!BOX64ENV(wine_probe_counter) || !old_ctx || !new_ctx)
        return;
    int code = info ? info->si_code : 0;
    int err = new_ctx->uc_mcontext.gregs[X64_ERR];
    uintptr_t old_rip = old_ctx->uc_mcontext.gregs[X64_RIP];
    uintptr_t new_rip = new_ctx->uc_mcontext.gregs[X64_RIP];
    wine_probe_counter_t* c = wine_probe_counter_get(old_rip, new_rip, fault_addr, sig, code, err);
    ++c->count;

    int is_hot = (old_rip == WINE_PROBE_HOT_OLD_RIP) || (box64_guest_trap_opcode_start == WINE_PROBE_HOT_OPCODE);
    if(is_hot && (++wine_probe_hot_snapshot_count == 1 || (wine_probe_hot_snapshot_count % WINE_PROBE_HOT_SAMPLE_EVERY) == 0)) {
        ++c->snapshot_count;
        int regs_match = wine_continue_trace_state.pending ? wine_continue_trace_regs_match(emu) : -1;
        printf_log(LOG_INFO, "%04d|PROBE_HOT_SNAPSHOT count=%llu sig=%d code=0x%x err=0x%x old_rip=%p new_rip=%p fault=%p opcode_start=%p next_ip=%p old_rsp=%p new_rsp=%p old_eflags=0x%llx new_eflags=0x%llx continue_pending=%d first_seen=%d regs_match_now=%d rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p\n",
            GetTID(), (unsigned long long)wine_probe_hot_snapshot_count, sig, code, err,
            (void*)old_rip, (void*)new_rip, (void*)fault_addr,
            (void*)box64_guest_trap_opcode_start, (void*)box64_guest_trap_next_ip,
            (void*)old_ctx->uc_mcontext.gregs[X64_RSP],
            (void*)new_ctx->uc_mcontext.gregs[X64_RSP],
            (unsigned long long)old_ctx->uc_mcontext.gregs[X64_EFL],
            (unsigned long long)new_ctx->uc_mcontext.gregs[X64_EFL],
            wine_continue_trace_state.pending, wine_continue_trace_state.printed_first, regs_match,
            (void*)new_ctx->uc_mcontext.gregs[X64_RAX],
            (void*)new_ctx->uc_mcontext.gregs[X64_RBX],
            (void*)new_ctx->uc_mcontext.gregs[X64_RCX],
            (void*)new_ctx->uc_mcontext.gregs[X64_RDX],
            (void*)new_ctx->uc_mcontext.gregs[X64_RSI],
            (void*)new_ctx->uc_mcontext.gregs[X64_RDI],
            (void*)new_ctx->uc_mcontext.gregs[X64_RBP],
            (void*)new_ctx->uc_mcontext.gregs[X64_R8],
            (void*)new_ctx->uc_mcontext.gregs[X64_R9],
            (void*)new_ctx->uc_mcontext.gregs[X64_R10],
            (void*)new_ctx->uc_mcontext.gregs[X64_R11],
            (void*)new_ctx->uc_mcontext.gregs[X64_R12],
            (void*)new_ctx->uc_mcontext.gregs[X64_R13],
            (void*)new_ctx->uc_mcontext.gregs[X64_R14],
            (void*)new_ctx->uc_mcontext.gregs[X64_R15]);
    }
    wine_probe_counter_maybe_dump();
}

static void wine_continue_trace_exception(x64emu_t* emu, int sig, siginfo_t* info, uintptr_t old_rip, uintptr_t fault_addr, const char* stage)
{
    if(!BOX64ENV(wine_continue_trace) || !wine_continue_trace_state.pending)
        return;
    wine_continue_trace_t* s = &wine_continue_trace_state;
    printf_log(LOG_INFO, "%04d|CONTINUE_NEXT_EXCEPTION stage=%s sig=%d errno=0x%x code=0x%x old_rip=%p fault=%p last_source=%s last_target_rip=%p last_target_rsp=%p first_seen=%d first_rip=%p first_rsp=%p first_mode=%s current_rip=%p current_rsp=%p regs_match_now=%d\n",
        GetTID(), stage?stage:"?", sig, info?info->si_errno:0, info?info->si_code:0,
        (void*)old_rip, (void*)fault_addr, s->source?s->source:"?",
        (void*)s->target_rip, (void*)s->target_rsp, s->printed_first,
        (void*)s->first_rip, (void*)s->first_rsp, s->first_mode?s->first_mode:"?",
        (void*)R_RIP, (void*)R_RSP, emu?wine_continue_trace_regs_match(emu):0);
}

static void wine_continue_trace_mark_apply(x64emu_t* emu, x64_ucontext_t* ctx, int sig, siginfo_t* info, int skip, int dynarec, void* db, const char* source)
{
    if((!BOX64ENV(wine_continue_trace) && !BOX64ENV(wine_probe_counter)) || !ctx || !emu)
        return;
    wine_continue_trace_t* s = &wine_continue_trace_state;
    memset(s, 0, sizeof(*s));
    s->pending = 1;
    s->sig = sig;
    s->code = info?info->si_code:0;
    s->trapno = ctx->uc_mcontext.gregs[X64_TRAPNO];
    s->err = ctx->uc_mcontext.gregs[X64_ERR];
    s->skip = skip;
    s->dynarec = dynarec;
    s->db = db;
    s->source = source;
    s->target_rip = ctx->uc_mcontext.gregs[X64_RIP];
    s->target_rsp = ctx->uc_mcontext.gregs[X64_RSP];
    s->target_eflags = ctx->uc_mcontext.gregs[X64_EFL];
    s->target_rax = ctx->uc_mcontext.gregs[X64_RAX];
    s->target_rbx = ctx->uc_mcontext.gregs[X64_RBX];
    s->target_rcx = ctx->uc_mcontext.gregs[X64_RCX];
    s->target_rdx = ctx->uc_mcontext.gregs[X64_RDX];
    s->target_rsi = ctx->uc_mcontext.gregs[X64_RSI];
    s->target_rdi = ctx->uc_mcontext.gregs[X64_RDI];
    s->target_rbp = ctx->uc_mcontext.gregs[X64_RBP];
    s->target_r8 = ctx->uc_mcontext.gregs[X64_R8];
    s->target_r9 = ctx->uc_mcontext.gregs[X64_R9];
    s->target_r10 = ctx->uc_mcontext.gregs[X64_R10];
    s->target_r11 = ctx->uc_mcontext.gregs[X64_R11];
    s->target_r12 = ctx->uc_mcontext.gregs[X64_R12];
    s->target_r13 = ctx->uc_mcontext.gregs[X64_R13];
    s->target_r14 = ctx->uc_mcontext.gregs[X64_R14];
    s->target_r15 = ctx->uc_mcontext.gregs[X64_R15];
    s->target_cs = ctx->uc_mcontext.gregs[X64_CSGSFS] & 0xffff;
    s->target_ss = (ctx->uc_mcontext.gregs[X64_CSGSFS] >> 48) & 0xffff;
    if(BOX64ENV(wine_continue_trace)) {
        printf_log(LOG_INFO, "%04d|CONTINUE_APPLY source=%s sig=%d errno=0x%x code=0x%x trapno=0x%x err=0x%x target_rip=%p target_rsp=%p target_eflags=0x%llx emu_rip_after=%p emu_rsp_after=%p emu_eflags_after=0x%llx regs_match=%d cs=0x%x ss=0x%x mxcsr=0x%x skip=%d dynarec=%d db=%p rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p\n",
            GetTID(), source?source:"?", sig, info?info->si_errno:0, s->code, s->trapno, s->err,
            (void*)s->target_rip, (void*)s->target_rsp, (unsigned long long)s->target_eflags,
            (void*)R_RIP, (void*)R_RSP, (unsigned long long)emu->eflags.x64,
            wine_continue_trace_regs_match(emu), s->target_cs, s->target_ss, emu->mxcsr.x32,
            skip, dynarec, db,
            (void*)s->target_rax, (void*)s->target_rbx, (void*)s->target_rcx, (void*)s->target_rdx,
            (void*)s->target_rsi, (void*)s->target_rdi, (void*)s->target_rbp,
            (void*)s->target_r8, (void*)s->target_r9, (void*)s->target_r10, (void*)s->target_r11,
            (void*)s->target_r12, (void*)s->target_r13, (void*)s->target_r14, (void*)s->target_r15);
    }
}

void wine_continue_trace_first_exec(x64emu_t* emu, const char* mode, void* db)
{
    wine_exception_tx_first_exec(emu, mode, db);
    if((!BOX64ENV(wine_continue_trace) && !BOX64ENV(wine_probe_counter)) || !emu || !wine_continue_trace_state.pending || wine_continue_trace_state.printed_first)
        return;
    wine_continue_trace_t* s = &wine_continue_trace_state;
    s->printed_first = 1;
    s->first_rip = R_RIP;
    s->first_rsp = R_RSP;
    s->first_eflags = emu->eflags.x64;
    s->first_mode = mode;
    int rip_match = (s->target_rip == R_RIP);
    int rsp_match = (s->target_rsp == R_RSP);
    int regs_match = wine_continue_trace_regs_match(emu);
    if(BOX64ENV(wine_continue_trace) || !rip_match || !rsp_match || !regs_match) {
        printf_log(LOG_INFO, "%04d|%s source=%s expected_rip=%p actual_rip=%p expected_rsp=%p actual_rsp=%p expected_eflags=0x%llx actual_eflags=0x%llx mode=%s db=%p rip_match=%d rsp_match=%d regs_match=%d mxcsr=0x%x rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p\n",
            GetTID(), BOX64ENV(wine_continue_trace) ? "CONTINUE_FIRST_EXEC" : "PROBE_CONTINUE_MISMATCH",
            s->source?s->source:"?", (void*)s->target_rip, (void*)R_RIP,
            (void*)s->target_rsp, (void*)R_RSP,
            (unsigned long long)s->target_eflags, (unsigned long long)emu->eflags.x64,
            mode?mode:"?", db, rip_match, rsp_match, regs_match, emu->mxcsr.x32,
            (void*)R_RAX, (void*)R_RBX, (void*)R_RCX, (void*)R_RDX,
            (void*)R_RSI, (void*)R_RDI, (void*)R_RBP,
            (void*)R_R8, (void*)R_R9, (void*)R_R10, (void*)R_R11,
            (void*)R_R12, (void*)R_R13, (void*)R_R14, (void*)R_R15);
    }
}

void wine_continue_trace_syscall(x64emu_t* emu, uint32_t nr, uintptr_t ret_addr)
{
    if(!BOX64ENV(wine_continue_trace) || !emu)
        return;
    printf_log(LOG_INFO, "%04d|CONTINUE_SYSCALL rip=%p nr=0x%x rax=%p r10_context=%p rcx=%p rdx=%p r8=%p r9=%p rsp=%p eflags=0x%llx sud=%d handler=%p\n",
        GetTID(), (void*)ret_addr, nr, (void*)R_RAX, (void*)R_R10, (void*)R_RCX,
        (void*)R_RDX, (void*)R_R8, (void*)R_R9, (void*)R_RSP,
        (unsigned long long)emu->eflags.x64, emu->sud_enabled,
        my_context?my_context->signals[X64_SIGSYS]:0);
}

static int bridge_fault_get_resume(x64emu_t* emu, uintptr_t rip, uintptr_t rsp, uintptr_t* out_rip, uintptr_t* out_rsp)
{
    if(!emu || !rip || !rsp || !out_rip || !out_rsp)
        return 0;
    const char* bridge_name = getBridgeName((void*)rip);
    if(!bridge_name)
        return 0;
    if(!(getProtection(rsp)&PROT_READ))
        return 0;
    uintptr_t ret = *(uintptr_t*)rsp;
    if(!ret || getBridgeName((void*)ret))
        return 0;
    if(!(getProtection(ret)&PROT_READ))
        return 0;
    *out_rip = ret;
    *out_rsp = rsp + sizeof(uintptr_t);
    if(BOX64ENV(wine_exception_trace))
        printf_log(LOG_INFO, "%04d|BRIDGE_FAULT_CONTEXT bridge_rip=%p bridge=%s guest_ret=%p rsp=%p->%p\n",
            GetTID(), (void*)rip, bridge_name, (void*)*out_rip, (void*)rsp, (void*)*out_rsp);
    return 1;
}

static __thread int wow_tmpmap_dump_count = 0;

static int wow_tmpmap_addr_in_line(const char* line, uintptr_t addr)
{
    unsigned long long start = 0, end = 0;
    if(sscanf(line, "%llx-%llx", &start, &end)!=2)
        return 0;
    return addr && addr>=start && addr<end;
}

static void wow_tmpmap_dump_page(FILE* meta, const char* dir, const char* tag, uintptr_t addr)
{
    if(!addr)
        return;
    uintptr_t page = addr & ~(uintptr_t)(box64_pagesize - 1);
    uint32_t page_prot = getProtection(page);
    if(!(page_prot&PROT_READ)) {
        fprintf(meta, "dump_page tag=%s addr=%p page=%p prot=0x%x skipped=not_readable\n",
            tag, (void*)addr, (void*)page, page_prot);
        return;
    }

    char path[512];
    snprintf(path, sizeof(path), "%s/%04d-%03d-%s-%p.bin", dir, GetTID(), wow_tmpmap_dump_count, tag, (void*)page);
    int fd = open(path, O_CREAT|O_WRONLY|O_TRUNC, 0600);
    if(fd==-1) {
        fprintf(meta, "dump_page tag=%s addr=%p page=%p open_failed errno=%d/%s\n",
            tag, (void*)addr, (void*)page, errno, strerror(errno));
        return;
    }

    ssize_t wr = write(fd, (void*)page, box64_pagesize);
    close(fd);
    fprintf(meta, "dump_page tag=%s addr=%p page=%p prot=0x%x written=%zd file=%s\n",
        tag, (void*)addr, (void*)page, page_prot, wr, path);
}

static int wow_tmpmap_parse_map_line(const char* line, uintptr_t* start, uintptr_t* end,
                                     char* perms, size_t perms_sz, unsigned long long* offset,
                                     unsigned long long* inode, char* path, size_t path_sz)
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

static void wow_tmpmap_dump_alias_page(FILE* meta, const char* dir, const char* tag, uintptr_t addr)
{
    if(!addr)
        return;

    FILE* maps = fopen("/proc/self/maps", "r");
    if(!maps)
        return;

    char line[1024];
    uintptr_t src_start = 0, src_end = 0;
    unsigned long long src_offset = 0, src_inode = 0;
    char src_perms[8] = {0};
    char src_path[512] = {0};
    int found = 0;
    while(fgets(line, sizeof(line), maps)) {
        uintptr_t start = 0, end = 0;
        unsigned long long offset = 0, inode = 0;
        char perms[8] = {0};
        char path[512] = {0};
        if(!wow_tmpmap_parse_map_line(line, &start, &end, perms, sizeof(perms), &offset, &inode, path, sizeof(path)))
            continue;
        if(addr >= start && addr < end && strstr(path, "tmpmap")) {
            src_start = start;
            src_end = end;
            src_offset = offset;
            src_inode = inode;
            strncpy(src_perms, perms, sizeof(src_perms) - 1);
            strncpy(src_path, path, sizeof(src_path) - 1);
            found = 1;
            break;
        }
    }
    rewind(maps);

    if(!found) {
        fclose(maps);
        return;
    }

    unsigned long long target_offset = src_offset + (addr - src_start);
    fprintf(meta, "alias_lookup tag=%s addr=%p src=%p-%p perms=%s offset=0x%llx inode=%llu target_offset=0x%llx path=%s\n",
        tag, (void*)addr, (void*)src_start, (void*)src_end, src_perms, src_offset, src_inode,
        target_offset, src_path);

    while(fgets(line, sizeof(line), maps)) {
        uintptr_t start = 0, end = 0;
        unsigned long long offset = 0, inode = 0;
        char perms[8] = {0};
        char path[512] = {0};
        if(!wow_tmpmap_parse_map_line(line, &start, &end, perms, sizeof(perms), &offset, &inode, path, sizeof(path)))
            continue;
        if(inode != src_inode || strcmp(path, src_path))
            continue;
        if(!strchr(perms, 'r'))
            continue;
        if(target_offset < offset || target_offset >= offset + (end - start))
            continue;

        uintptr_t alias = start + (target_offset - offset);
        fprintf(meta, "alias_match tag=%s addr=%p alias=%p map=%p-%p perms=%s offset=0x%llx inode=%llu\n",
            tag, (void*)addr, (void*)alias, (void*)start, (void*)end, perms, offset, inode);
        wow_tmpmap_dump_page(meta, dir, tag, alias);
        fclose(maps);
        return;
    }
    fprintf(meta, "alias_match tag=%s addr=%p none\n", tag, (void*)addr);
    fclose(maps);
}

static void wow_tmpmap_trace_signal(x64emu_t* emu, int sig, siginfo_t* info, void* pc, uintptr_t x64pc, uintptr_t rsp, uint32_t prot, void* cur_db, const char* stage)
{
    if(!BOX64ENV(wow_tmpmap_trace))
        return;
    if(wow_tmpmap_dump_count >= 256)
        return;

    const char* dir = BOX64ENV(wow_tmpmap_dir);
    if(!dir || !dir[0])
        dir = "/tmp/box64-wow-tmpmap";
    mkdir(dir, 0700);

    char meta_path[512];
    snprintf(meta_path, sizeof(meta_path), "%s/%04d-%03d-%s.meta", dir, GetTID(), wow_tmpmap_dump_count, stage);
    FILE* meta = fopen(meta_path, "w");
    if(!meta)
        return;

    uintptr_t addr = info ? (uintptr_t)info->si_addr : 0;
    fprintf(meta, "event=%d stage=%s sig=%d errno=0x%x code=0x%x pc=%p x64pc=%p addr=%p rsp=%p rip=%p emu_rsp=%p prot_addr=0x%x prot_x64pc=0x%x prot_pc=0x%x db=%p\n",
        wow_tmpmap_dump_count, stage, sig, info?info->si_errno:0, info?info->si_code:0,
        pc, (void*)x64pc, (void*)addr, (void*)rsp, (void*)R_RIP, (void*)R_RSP,
        prot, getProtection(x64pc), getProtection((uintptr_t)pc), cur_db);
    if(emu)
        fprintf(meta, "regs rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p flags=0x%lx\n",
            (void*)R_RAX, (void*)R_RBX, (void*)R_RCX, (void*)R_RDX, (void*)R_RSI, (void*)R_RDI,
            (void*)R_RBP, (void*)R_R8, (void*)R_R9, (void*)R_R10, (void*)R_R11, (void*)R_R12,
            (void*)R_R13, (void*)R_R14, (void*)R_R15, emu->eflags.x64);

    FILE* maps = fopen("/proc/self/maps", "r");
    if(maps) {
        char line[1024];
        fprintf(meta, "--- matching_maps ---\n");
        while(fgets(line, sizeof(line), maps)) {
            if(strstr(line, "tmpmap") || strstr(line, "ntdll") || strstr(line, "WowClassic") ||
               wow_tmpmap_addr_in_line(line, x64pc) || wow_tmpmap_addr_in_line(line, addr) ||
               wow_tmpmap_addr_in_line(line, (uintptr_t)pc))
                fputs(line, meta);
        }
        fclose(maps);
    }
    FILE* smaps = fopen("/proc/self/smaps", "r");
    if(smaps) {
        char line[1024];
        int keep = 0, extra = 0;
        fprintf(meta, "--- matching_smaps ---\n");
        while(fgets(line, sizeof(line), smaps)) {
            if(strchr(line, '-') && strstr(line, " ")) {
                keep = (strstr(line, "tmpmap") || wow_tmpmap_addr_in_line(line, x64pc) ||
                        wow_tmpmap_addr_in_line(line, addr) || wow_tmpmap_addr_in_line(line, (uintptr_t)pc));
                extra = keep ? 20 : 0;
            }
            if(keep || extra>0) {
                fputs(line, meta);
                if(extra>0) --extra;
            }
        }
        fclose(smaps);
    }

    wow_tmpmap_dump_page(meta, dir, "x64pc", x64pc);
    wow_tmpmap_dump_page(meta, dir, "addr", addr);
    wow_tmpmap_dump_page(meta, dir, "pc", (uintptr_t)pc);
    wow_tmpmap_dump_alias_page(meta, dir, "x64pc_alias", x64pc);
    wow_tmpmap_dump_alias_page(meta, dir, "addr_alias", addr);
    fclose(meta);

    printf_log(LOG_INFO, "%04d|WOW_TMPMAP_TRACE event=%d stage=%s sig=%d pc=%p x64pc=%p addr=%p prot_addr=0x%x meta=%s\n",
        GetTID(), wow_tmpmap_dump_count, stage, sig, pc, (void*)x64pc, (void*)addr, prot, meta_path);
    ++wow_tmpmap_dump_count;
}

static int guest_data_fault_uses_fault_ip(x64emu_t* emu, int32_t sig, siginfo_t* info, void* pc, void* db)
{
    if(!box64_guest_fault_ip || !info || info->si_errno || db)
        return 0;
    if((sig!=X64_SIGSEGV) && (sig!=X64_SIGBUS))
        return 0;
    if(emu && getBridgeName((void*)R_RIP))
        return 0;
    if(pc && (uintptr_t)info->si_addr == (uintptr_t)pc)
        return 0;
    return 1;
}

static void trace_guest_fault_ip(x64emu_t* emu, const char* stage, int32_t sig, siginfo_t* info, void* pc, uintptr_t x64pc, void* db)
{
    if(!BOX64ENV(wine_exception_trace))
        return;
    uintptr_t fault_addr = info ? (uintptr_t)info->si_addr : 0;
    if(!box64_guest_fault_ip)
        return;
    printf_log(LOG_INFO, "%04d|GUEST_FAULT_IP stage=%s sig=%d code=0x%x errno=0x%x pc=%p addr=%p R_RIP=%p fault_ip=%p x64pc=%p use=%d db=%p prot=0x%x\n",
        GetTID(), stage, sig, info?info->si_code:0, info?info->si_errno:0, pc,
        (void*)fault_addr, emu?(void*)R_RIP:NULL, (void*)box64_guest_fault_ip, (void*)x64pc,
        guest_data_fault_uses_fault_ip(emu, sig, info, pc, db), db, fault_addr?getProtection(fault_addr):0);
}

typedef struct ntdll_probe_map_s {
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
} ntdll_probe_map_t;

static int ntdll_probe_hot_addr(uintptr_t addr)
{
    return addr >= 0x140000000ULL && addr < 0x145900000ULL;
}

static int ntdll_probe_interesting_path(const char* path)
{
    if(!path)
        return 0;
    return strstr(path, "tmpmap") || strstr(path, "ntdll.dll") || strstr(path, "crypt32.dll")
        || strstr(path, "WowClassic.exe") || strstr(path, "wowclassic");
}

static int ntdll_probe_interesting_addr(uintptr_t addr)
{
    const char* filename = NULL;
    uintptr_t start = 0;
    if(ntdll_probe_hot_addr(addr))
        return 1;
    if(IsAddrFileMapped(addr, &filename, &start) && ntdll_probe_interesting_path(filename))
        return 1;
    return 0;
}

static const char* ntdll_probe_opcode_tag(const uint8_t* b, size_t n)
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

static int ntdll_probe_lookup_map(uintptr_t addr, ntdll_probe_map_t* out)
{
    if(!addr || !out)
        return 0;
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
        if(!wow_tmpmap_parse_map_line(line, &start, &end, perms, sizeof(perms), &offset, &inode, path, sizeof(path)))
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
            if(!wow_tmpmap_parse_map_line(line, &start, &end, perms, sizeof(perms), &offset, &inode, path, sizeof(path)))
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

static void ntdll_probe_trace_addr(const char* stage, uintptr_t addr)
{
    int copy_trace = BOX64ENV(wine_copy_thunk_trace);
    if(!(BOX64ENV(wine_ntdll_probe_trace) || copy_trace) || !addr)
        return;

    ntdll_probe_map_t map;
    int found = ntdll_probe_lookup_map(addr, &map);
    int is_tmpmap = found && strstr(map.path, "tmpmap");
    if(!BOX64ENV(wine_ntdll_probe_trace) && (!copy_trace || !is_tmpmap))
        return;
    if(BOX64ENV(wine_ntdll_probe_trace) && !ntdll_probe_interesting_addr(addr) && (!copy_trace || !is_tmpmap))
        return;

    uint32_t raw = getProtection(addr);
    uint32_t eff = raw & ~PROT_CUSTOM;
    const char* fn = getAddrFunctionName(addr);
    printf_log(LOG_INFO, "%04d|NTDLL_PROBE_MAP stage=%s addr=%p raw=0x%x effective=0x%x fn=%s map=%p-%p perms=%s off=0x%llx inode=%llu path=%s alias=%p alias_map=%p-%p alias_perms=%s alias_off=0x%llx alias_path=%s\n",
        GetTID(), stage, (void*)addr, raw, eff, fn?fn:"-",
        found?(void*)map.start:NULL, found?(void*)map.end:NULL, found?map.perms:"-",
        found?map.offset:0, found?map.inode:0, found?map.path:"-",
        (void*)map.alias_addr, (void*)map.alias_start, (void*)map.alias_end,
        map.alias_perms[0]?map.alias_perms:"-", map.alias_offset, map.alias_path[0]?map.alias_path:"-");

    uintptr_t read_addr = 0;
    if(raw & PROT_READ)
        read_addr = addr;
    else if(map.alias_addr && (getProtection(map.alias_addr) & PROT_READ))
        read_addr = map.alias_addr;
    if(!read_addr)
        return;

    uint8_t bytes[16] = {0};
    uintptr_t read_page_end = (read_addr + box64_pagesize) & ~(uintptr_t)(box64_pagesize - 1);
    size_t readable_len = (read_addr < read_page_end) ? (read_page_end - read_addr) : 0;
    if(readable_len > sizeof(bytes))
        readable_len = sizeof(bytes);
    if(readable_len)
        memcpy(bytes, (void*)read_addr, readable_len);
    const char* tag = ntdll_probe_opcode_tag(bytes, sizeof(bytes));
#ifdef DYNAREC
    dynablock_t* exec_db = getDBnoTest(addr);
    const char* db_state = exec_db ? (exec_db->done ? "done" : "not_done") : "none";
#else
    const char* db_state = "n/a";
#endif
    printf_log(LOG_INFO, "%04d|NTDLL_PROBE_BYTES stage=%s addr=%p read_addr=%p safe_len=%zu tag=%s bytes=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
        GetTID(), stage, (void*)addr, (void*)read_addr, readable_len, tag,
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    if(copy_trace && is_tmpmap) {
        unsigned long long file_off = found ? map.offset + (addr - map.start) : 0;
        int neverclean = !!(raw & PROT_NEVERCLEAN);
        printf_log(LOG_INFO, "%04d|TMPMAP_COPY_TRACE stage=%s addr=%p file_off=0x%llx raw=0x%x effective=0x%x neverclean=%d dynablock=%s tag=%s map=%p-%p perms=%s inode=%llu path=%s alias=%p alias_map=%p-%p alias_perms=%s alias_off=0x%llx alias_path=%s bytes=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
            GetTID(), stage, (void*)addr, file_off, raw, eff, neverclean, db_state, tag,
            (void*)map.start, (void*)map.end, map.perms, map.inode, map.path,
            (void*)map.alias_addr, (void*)map.alias_start, (void*)map.alias_end,
            map.alias_perms[0]?map.alias_perms:"-", map.alias_offset, map.alias_path[0]?map.alias_path:"-",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
        if(strcmp(tag, "other") && strcmp(tag, "unreadable"))
            printf_log(LOG_INFO, "%04d|TMPMAP_THUNK_PATTERN stage=%s addr=%p file_off=0x%llx tag=%s path=%s alias=%p alias_path=%s\n",
                GetTID(), stage, (void*)addr, file_off, tag, map.path, (void*)map.alias_addr, map.alias_path);
    }
    if(readable_len < sizeof(bytes)) {
        uintptr_t next_page = read_page_end;
        uint32_t next_raw = getProtection(next_page);
        printf_log(LOG_INFO, "%04d|NTDLL_PROBE_BYTES_TRUNCATED stage=%s addr=%p read_addr=%p safe_len=%zu next_page=%p next_raw=0x%x next_effective=0x%x\n",
            GetTID(), stage, (void*)addr, (void*)read_addr, readable_len,
            (void*)next_page, next_raw, next_raw & ~PROT_CUSTOM);
        if(map.alias_addr && read_addr == map.alias_addr) {
            uintptr_t alias_next = map.alias_addr + readable_len;
            if(alias_next >= map.alias_start && alias_next < map.alias_end && (getProtection(alias_next) & PROT_READ)) {
                uint8_t next_bytes[16] = {0};
                uintptr_t alias_page_end = (alias_next + box64_pagesize) & ~(uintptr_t)(box64_pagesize - 1);
                size_t next_len = alias_page_end > alias_next ? alias_page_end - alias_next : 0;
                if(next_len > sizeof(next_bytes))
                    next_len = sizeof(next_bytes);
                if(next_len)
                    memcpy(next_bytes, (void*)alias_next, next_len);
                printf_log(LOG_INFO, "%04d|NTDLL_PROBE_ALIAS_NEXT_BYTES stage=%s addr=%p alias_next=%p safe_len=%zu bytes=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                    GetTID(), stage, (void*)addr, (void*)alias_next, next_len,
                    next_bytes[0], next_bytes[1], next_bytes[2], next_bytes[3],
                    next_bytes[4], next_bytes[5], next_bytes[6], next_bytes[7],
                    next_bytes[8], next_bytes[9], next_bytes[10], next_bytes[11],
                    next_bytes[12], next_bytes[13], next_bytes[14], next_bytes[15]);
            }
        }
    }
    if(strstr(map.path, "tmpmap") && strcmp(tag, "other") && strcmp(tag, "unreadable"))
        printf_log(LOG_INFO, "%04d|NTDLL_PRIVATE_THUNK_PROBE stage=%s addr=%p tag=%s path=%s alias=%p alias_path=%s\n",
            GetTID(), stage, (void*)addr, tag, map.path, (void*)map.alias_addr, map.alias_path);
}

uint64_t RunFunctionHandler(x64emu_t* emu, int* exit, int dynarec, x64_ucontext_t* sigcontext, uintptr_t fnc, int nargs, ...)
{
    if(fnc==0 || fnc==1) {
        va_list va;
        va_start (va, nargs);
        int sig = va_arg(va, int);
        va_end (va);
        printf_log(LOG_NONE, "%04d|Warning, calling Signal %d function handler %s\n", GetTID(), sig, fnc?"SIG_IGN":"SIG_DFL");
        if(fnc==0) {
            printf_log(LOG_NONE, "Unhandled signal caught, aborting\n");
            abort();
        }
        return 0;
    }
#ifdef HAVE_TRACE
    uintptr_t old_start = trace_start, old_end = trace_end;
#if 0
    trace_start = 0; trace_end = 1; // disabling trace, globably for now...
#endif
#endif
    if(!emu)
        emu = thread_get_emu();
    #ifdef DYNAREC
    if (BOX64ENV(dynarec_test))
        emu->test.test = 0;
    #endif

    int align = nargs&1;

    if(nargs>6)
        R_RSP -= (nargs-6+align)*sizeof(void*);   // need to push in reverse order

    uint64_t *p = (uint64_t*)R_RSP;

    va_list va;
    va_start (va, nargs);
    for (int i=0; i<nargs; ++i) {
        if(i<6) {
            int nn[] = {_DI, _SI, _DX, _CX, _R8, _R9};
            emu->regs[nn[i]].q[0] = va_arg(va, uint64_t);
        } else {
            *p = va_arg(va, uint64_t);
            p++;
        }
    }
    va_end (va);

    printf_log(LOG_DEBUG, "%04d|signal #%d function handler %p called, RSP=%p\n", GetTID(), R_EDI, (void*)fnc, (void*)R_RSP);
    null_rip_trace_record(emu, "RunFunctionHandler-enter", R_RIP, R_RIP, R_RSP, 0, R_EDI, 0, 0, NULL, (void*)fnc);

    int oldquitonlongjmp = emu->flags.quitonlongjmp;
    emu->flags.quitonlongjmp = 2;
    int old_cs = R_CS;
    R_CS = 0x33;

    if(dynarec)
        DynaCall(emu, fnc, 0);
    else
        EmuCall(emu, fnc);
    null_rip_trace_record(emu, "RunFunctionHandler-after-call", R_RIP, R_RIP, R_RSP, 0, R_EDI, 0, 0, NULL, (void*)fnc);

    if(nargs>6 && !emu->flags.longjmp)
        R_RSP+=((nargs-6+align)*sizeof(void*));

    if(!emu->flags.longjmp && R_CS==0x33)
        R_CS = old_cs;

    emu->flags.quitonlongjmp = oldquitonlongjmp;

    #ifdef DYNAREC
    if (BOX64ENV(dynarec_test)) {
        emu->test.test = 0;
        emu->test.clean = 0;
    }
#endif

    if(emu->flags.longjmp) {
        // longjmp inside signal handler, lets grab all relevent value and do the actual longjmp in the signal handler
        emu->flags.longjmp = 0;
        if(sigcontext) {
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
            null_rip_trace_record(emu, "RunFunctionHandler-longjmp-sigcontext", R_RIP, R_RIP, R_RSP, 0, R_EDI, 0, 0, NULL, (void*)fnc);
            // flags
            sigcontext->uc_mcontext.gregs[X64_EFL] = emu->eflags.x64;
            // get segments
            sigcontext->uc_mcontext.gregs[X64_CSGSFS] = ((uint64_t)(R_CS)) | (((uint64_t)(R_GS))<<16) | (((uint64_t)(R_FS))<<32) | (((uint64_t)(R_SS))<<48) ;
        } else {
            printf_log(LOG_NONE, "Warning, longjmp in signal but no sigcontext to change\n");
        }
    }
    if(exit)
        *exit = emu->exit;

    uint64_t ret = R_RAX;

#ifdef HAVE_TRACE
    trace_start = old_start; trace_end = old_end;
#endif

    return ret;
}

EXPORT int my_sigaltstack(x64emu_t* emu, const x64_stack_t* ss, x64_stack_t* oss)
{
    if(!ss && !oss) {   // this is not true, ss can be NULL to retreive oss info only
        errno = EFAULT;
        return -1;
    }
    signal_jmpbuf_active = 1;
    if(sigsetjmp(SIG_JMPBUF, 1)) {
        // segfault while gathering function name...
        errno = EFAULT;
        return -1;
    }

    x64_stack_t *new_ss = (x64_stack_t*)pthread_getspecific(sigstack_key);
    if(oss) {
        if(!new_ss) {
            oss->ss_flags = SS_DISABLE;
            oss->ss_sp = emu->init_stack;
            oss->ss_size = emu->size_stack;
        } else {
            oss->ss_flags = new_ss->ss_flags;
            oss->ss_sp = new_ss->ss_sp;
            oss->ss_size = new_ss->ss_size;
        }
    }
    if(!ss) {
        signal_jmpbuf_active = 0;
        return 0;
    }
    printf_log(LOG_DEBUG, "%04d|sigaltstack called ss=%p[flags=0x%x, sp=%p, ss=0x%lx], oss=%p\n", GetTID(), ss, ss->ss_flags, ss->ss_sp, ss->ss_size, oss);
    if(ss->ss_flags && ss->ss_flags!=SS_DISABLE && ss->ss_flags!=SS_ONSTACK) {
        errno = EINVAL;
        signal_jmpbuf_active = 0;
        return -1;
    }

    if(ss->ss_flags==SS_DISABLE) {
        if(new_ss)
            box_free(new_ss);
        pthread_setspecific(sigstack_key, NULL);
        signal_jmpbuf_active = 0;
        return 0;
    }

    if(!new_ss)
        new_ss = (x64_stack_t*)box_calloc(1, sizeof(x64_stack_t));
    new_ss->ss_flags = 0;
    new_ss->ss_sp = ss->ss_sp;
    new_ss->ss_size = ss->ss_size;

    pthread_setspecific(sigstack_key, new_ss);
    signal_jmpbuf_active = 0;
    return 0;
}

#ifdef DYNAREC
x64emu_t* getEmuSignal(x64emu_t* emu, ucontext_t* p, dynablock_t* db)
{
    if(db && CONTEXT_REG(p, xEmu)>0x10000) {
        emu = (x64emu_t*)CONTEXT_REG(p, xEmu);
    }
    return emu;
}
#endif

void my_sigactionhandler_oldcode(x64emu_t* emu, int32_t sig, int simple, siginfo_t* info, void* ucntx, int* old_code, void* cur_db, uintptr_t x64pc);
#ifdef BOX32
int my_sigactionhandler_oldcode_32(x64emu_t* emu, int32_t sig, int simple, siginfo_t* info, void * ucntx, int* old_code, void* cur_db);
#endif

static int is_signal_deferrable(int sig)
{
    switch (sig) {
        case X64_SIGSEGV:
        case X64_SIGBUS:
        case X64_SIGILL:
        case X64_SIGABRT:
            return 0;
    }
    return 1;
}

int defer_signal(x64emu_t* emu, int signum, siginfo_t* info)
{
    if (!emu || signum < 0 || signum > MAX_SIGNAL || !is_signal_deferrable(signum) || emu->critical_section <= 0)
        return 0;

    if (info)
        emu->deferred_siginfo[signum] = *info;
    else
        memset(&emu->deferred_siginfo[signum], 0, sizeof(emu->deferred_siginfo[signum]));
    emu->deferred_siginfo[signum].si_signo = signum;
    if (!emu->deferred_signal_pending[signum])
        ++emu->deferred_signal_count;
    emu->deferred_signal_pending[signum] = 1;
    return 1;
}

void cancel_deferred_signal_processing(x64emu_t* emu)
{
    if (!emu) return;
    emu->critical_section = 0;
    emu->deferred_signal_processing = 0;
}

void enter_critical_section()
{
    x64emu_t* emu = thread_get_emu_no_create();
    if (emu) ++emu->critical_section;
}

void leave_critical_section()
{
    x64emu_t* emu = thread_get_emu_no_create();
    if (!emu || emu->critical_section <= 0)
        return;
    if (--emu->critical_section || !emu->deferred_signal_count || emu->deferred_signal_processing)
        return;

    emu->deferred_signal_processing = 1;
    while (emu->deferred_signal_count) {
        int handled = 0;
        for (int sig = 1; sig <= MAX_SIGNAL; ++sig) {
            if (!emu->deferred_signal_pending[sig])
                continue;
            siginfo_t info = emu->deferred_siginfo[sig];
            emu->deferred_signal_pending[sig] = 0;
            --emu->deferred_signal_count;
            handled = 1;
            my_sigactionhandler_oldcode(emu, sig, 0, &info, NULL, NULL, NULL, R_RIP);
        }
        if (!handled) {
            emu->deferred_signal_count = 0;
            break;
        }
    }
    emu->deferred_signal_processing = 0;
}

int my_sigactionhandler_oldcode_64(x64emu_t* emu, int32_t sig, int simple, siginfo_t* info, void * ucntx, int* old_code, void* cur_db)
{
    int Locks = unlockMutex();
    int log_minimum = (BOX64ENV(showsegv))?LOG_NONE:LOG_DEBUG;

    printf_log(LOG_DEBUG, "Sigactionhanlder for signal #%d called (jump to %p/%s)\n", sig, (void*)my_context->signals[sig], GetNativeName((void*)my_context->signals[sig], 1));

    uintptr_t restorer = my_context->restorer[sig];
    // get that actual ESP first!
    if(!emu)
        emu = thread_get_emu();
    uintptr_t frame = R_RSP;
#if defined(DYNAREC)
    dynablock_t* db = (dynablock_t*)cur_db;//FindDynablockFromNativeAddress(pc);
    ucontext_t *p = (ucontext_t *)ucntx;
    void* pc = NULL;
    if(p) {
        pc = (void*)CONTEXT_PC(p);
        if(db)
            frame = (uintptr_t)CONTEXT_REG(p, xRSP);    //this should not be needed, as emu has been "adjusted" to dynablock value already in the caller
    }
#else
    (void)ucntx; (void)cur_db;
    void* pc = NULL;
#endif

    // stack tracking
    x64_stack_t *new_ss = my_context->onstack[sig]?(x64_stack_t*)pthread_getspecific(sigstack_key):NULL;
    int used_stack = 0;
    if(new_ss && (new_ss->ss_flags!=SS_ONSTACK)) {  // alt stack and not already using it
        frame = (uintptr_t)(((uintptr_t)new_ss->ss_sp + new_ss->ss_size - 16ULL) & ~0x0fULL);
        used_stack = 1;
        new_ss->ss_flags = SS_ONSTACK;
    } else {
        frame = frame&~15ULL;
        frame -= 0x200ULL; // redzone
    }

    // TODO: do I need to really setup 2 stack frame? That doesn't seems right!
    // setup stack frame
    frame -= 512+64+16*16;
    void* xstate = (void*)frame;
    frame -= sizeof(siginfo_t);
    siginfo_t* info2 = (siginfo_t*)frame;
    memcpy(info2, info, sizeof(siginfo_t));
    // try to fill some sigcontext....
    frame -= sizeof(x64_ucontext_t);
    x64_ucontext_t   *sigcontext = (x64_ucontext_t*)frame;
    uintptr_t guest_fault_ip = guest_data_fault_uses_fault_ip(emu, sig, info, pc, cur_db)?box64_guest_fault_ip:0;
    trace_guest_fault_ip(emu, "oldcode_before_mctx", sig, info, pc, guest_fault_ip?guest_fault_ip:R_RIP, cur_db);
    // get general register
    emu2mctx(&sigcontext->uc_mcontext, emu);
    if(BOX64ENV(wine_ntdll_probe_trace)) {
        uintptr_t pre_override_rip = sigcontext->uc_mcontext.gregs[X64_RIP];
        printf_log(LOG_INFO, "%04d|FAULT_RIP_TRACE stage=before_override sig=%d errno=0x%x code=0x%x host_pc=%p cur_db=%p R_RIP=%p emu_rip=%p fault_ip=%p chosen_fault_ip=%p fault_addr=%p\n",
            GetTID(), sig, info?info->si_errno:0, info?info->si_code:0, pc, cur_db,
            (void*)R_RIP, (void*)pre_override_rip, (void*)box64_guest_fault_ip,
            (void*)guest_fault_ip, info?info->si_addr:NULL);
    }
    if(guest_fault_ip)
        sigcontext->uc_mcontext.gregs[X64_RIP] = guest_fault_ip;
    else {
        uintptr_t bridge_rip = 0;
        uintptr_t bridge_rsp = 0;
        if(bridge_fault_get_resume(emu, sigcontext->uc_mcontext.gregs[X64_RIP],
                sigcontext->uc_mcontext.gregs[X64_RSP], &bridge_rip, &bridge_rsp)) {
            sigcontext->uc_mcontext.gregs[X64_RIP] = bridge_rip;
            sigcontext->uc_mcontext.gregs[X64_RSP] = bridge_rsp;
        }
    }
    if(BOX64ENV(wine_ntdll_probe_trace)) {
        printf_log(LOG_INFO, "%04d|FAULT_RIP_TRACE stage=after_override sig=%d host_pc=%p cur_db=%p sig_rip=%p sig_rsp=%p fault_addr=%p\n",
            GetTID(), sig, pc, cur_db,
            (void*)sigcontext->uc_mcontext.gregs[X64_RIP],
            (void*)sigcontext->uc_mcontext.gregs[X64_RSP], info?info->si_addr:NULL);
    }
    uintptr_t guest_interrupt_ip = (info && info->si_errno==0xdead && info->si_code!=0x2d)?box64_guest_interrupt_ip:0;
    box64_guest_interrupt_ip = 0;
    if(guest_interrupt_ip) {
        sigcontext->uc_mcontext.gregs[X64_RIP] = guest_interrupt_ip;
        if(BOX64ENV(wine_exception_trace))
            printf_log(LOG_INFO, "%04d|WINE_INT context int=0x%x rip=%p current_rip=%p\n",
                GetTID(), info->si_code, (void*)guest_interrupt_ip, (void*)R_RIP);
    } else if(info && info->si_errno==0xdead && info->si_code==0x2d && BOX64ENV(wine_exception_trace)) {
        printf_log(LOG_INFO, "%04d|WINE_INT keep-adjusted-context int=0x2d rip=%p current_rip=%p\n",
            GetTID(), (void*)sigcontext->uc_mcontext.gregs[X64_RIP], (void*)R_RIP);
    }
    if(sig==X64_SIGTRAP && box64_guest_trap_context_ip) {
        sigcontext->uc_mcontext.gregs[X64_RIP] = box64_guest_trap_context_ip;
        if(BOX64ENV(wine_trap_rip_trace))
            printf_log(LOG_INFO, "%04d|TRAP_RIP_CONTEXT stage=override_context trap_source=%s opcode_start=%p next_ip=%p context_ip=%p\n",
                GetTID(), box64_guest_trap_source?box64_guest_trap_source:"host-or-unknown",
                (void*)box64_guest_trap_opcode_start, (void*)box64_guest_trap_next_ip,
                (void*)box64_guest_trap_context_ip);
    }
    trace_guest_fault_ip(emu, "oldcode_after_mctx", sig, info, pc, sigcontext->uc_mcontext.gregs[X64_RIP], cur_db);
    CLEAR_FLAG(F_TF);   // now clear TF flags inside the signal handler
    // get FloatPoint status
    sigcontext->uc_mcontext.fpregs = xstate;//(struct x64_libc_fpstate*)&sigcontext->xstate;
    fpu_xsave_mask(emu, xstate, 0, 0b111);
    memcpy(&sigcontext->xstate, xstate, sizeof(sigcontext->xstate));
    ((struct x64_fpstate*)xstate)->res[12] = 0x46505853;   // magic number to signal an XSTATE type of fpregs
    ((struct x64_fpstate*)xstate)->res[13] = 0; // offset to xstate after this?
    wine_semantic_trace_fp_before(emu, sigcontext, sig, info);
    // get signal mask

    if(new_ss) {
        sigcontext->uc_stack.ss_sp = new_ss->ss_sp;
        sigcontext->uc_stack.ss_size = new_ss->ss_size;
        sigcontext->uc_stack.ss_flags = new_ss->ss_flags;
    } else
        sigcontext->uc_stack.ss_flags = SS_DISABLE;
    // Try to guess some X64_TRAPNO
    /*
    TRAP_x86_DIVIDE     = 0,   // Division by zero exception
    TRAP_x86_TRCTRAP    = 1,   // Single-step exception
    TRAP_x86_NMI        = 2,   // NMI interrupt
    TRAP_x86_BPTFLT     = 3,   // Breakpoint exception
    TRAP_x86_OFLOW      = 4,   // Overflow exception
    TRAP_x86_BOUND      = 5,   // Bound range exception
    TRAP_x86_PRIVINFLT  = 6,   // Invalid opcode exception
    TRAP_x86_DNA        = 7,   // Device not available exception
    TRAP_x86_DOUBLEFLT  = 8,   // Double fault exception
    TRAP_x86_FPOPFLT    = 9,   // Coprocessor segment overrun
    TRAP_x86_TSSFLT     = 10,  // Invalid TSS exception
    TRAP_x86_SEGNPFLT   = 11,  // Segment not present exception
    TRAP_x86_STKFLT     = 12,  // Stack fault
    TRAP_x86_PROTFLT    = 13,  // General protection fault
    TRAP_x86_PAGEFLT    = 14,  // Page fault
    TRAP_x86_ARITHTRAP  = 16,  // Floating point exception
    TRAP_x86_ALIGNFLT   = 17,  // Alignment check exception
    TRAP_x86_MCHK       = 18,  // Machine check exception
    TRAP_x86_CACHEFLT   = 19   // SIMD exception (via SIGFPE) if CPU is SSE capable otherwise Cache flush exception (via SIGSEV)
    */
    uint32_t prot = getProtection((uintptr_t)info->si_addr);
    uint32_t effective_prot = prot & ~PROT_CUSTOM;
    uint32_t mmapped = memExist((uintptr_t)info->si_addr);
    uint32_t sysmapped = (info->si_addr<(void*)box64_pagesize)?1:mmapped;
    uint32_t real_prot = 0;
    int skip = 1;   // in case sigjump is used to restore exectuion, 1 will switch to interpreter, 3 will switch to dynarec
    if(effective_prot&PROT_READ) real_prot|=PROT_READ;
    if(effective_prot&PROT_WRITE) real_prot|=PROT_WRITE;
    if(effective_prot&PROT_EXEC) real_prot|=PROT_EXEC;
    if(prot&PROT_DYNAREC) real_prot|=PROT_WRITE;
    sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
    sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 0;
    if(sig==X64_SIGBUS)
        sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 17;
    else if(sig==X64_SIGSEGV) {
        if((uintptr_t)info->si_addr == sigcontext->uc_mcontext.gregs[X64_RIP]) {
            if(info->si_errno==0xbad0) {
                //bad opcode
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
                sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 13;
                info2->si_code = 128;
                info2->si_errno = 0;
                info2->si_addr = NULL;
            } else if (info->si_errno==0xecec) {
                /* Synthetic execute/protection fault from CheckExec(). Present it to Wine as an
                 * x86 execute page fault instead of a generic Linux SIGSEGV. */
                synth_exec_pagefault_64(sigcontext, info2, info, sigcontext->uc_mcontext.gregs[X64_RIP],
                    mmapped, sysmapped, real_prot);
            } else if (info->si_errno==0xb09d) {
                // bound exception
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
                sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 5;
                info2->si_errno = 0;
            }else {
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0x14|((sysmapped && !(real_prot&PROT_READ))?0:1);
                sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 14;
            }
        } else {
            sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 14;
            sigcontext->uc_mcontext.gregs[X64_ERR] = 4|((sysmapped && !(real_prot&PROT_READ))?0:1);
            if(write_opcode(sigcontext->uc_mcontext.gregs[X64_RIP], (uintptr_t)pc, (R_CS==0x23)))
                sigcontext->uc_mcontext.gregs[X64_ERR] |= 2;
        }
        if(info->si_code == SEGV_ACCERR && old_code)
            *old_code = -1;
        if(info->si_errno==0x1234) {
            sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 13;
            info2->si_errno = 0;
        } else if(info->si_errno==0xdead) {
            // INT x
            uint8_t int_n = info->si_code;
            info2->si_errno = 0;
            info2->si_code = 128;
            info2->si_addr = NULL;
            sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 13;
            skip = 3;   // can resume in dynarec
            // some special cases...
            if(int_n==3) {
                info2->si_signo = X64_SIGTRAP;
                sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 3;
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
            } else if(int_n==0x04) {
                sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 4;
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
            } else if (int_n==0x29 || int_n==0x2c || int_n==0x2d) {
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0x02|(int_n<<3);
                if(int_n==0x2d)
                    sigcontext->uc_mcontext.gregs[X64_RIP] += 3;
            } else {
                sigcontext->uc_mcontext.gregs[X64_ERR] = 0x0a|(int_n<<3);
                sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 13;
            }
        } else if(info->si_errno==0xcafe) { // divide by 0
            info2->si_errno = 0;
            sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
            sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 0;
            info2->si_signo = X64_SIGFPE;
            skip = 3; // can resume in dynarec
        }
    } else if(sig==X64_SIGFPE) {
        if (info->si_code == FPE_INTOVF)
            sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 4;
        else
            sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 19;
        skip = 3;
    } else if(sig==X64_SIGILL) {
        info2->si_code = 2;
        sigcontext->uc_mcontext.gregs[X64_TRAPNO] = 6;
        info2->si_addr = (void*)sigcontext->uc_mcontext.gregs[X64_RIP];
    } else if(sig==X64_SIGTRAP) {
        if(info->si_code==1) {  //single step
            info2->si_code = 2;
            info2->si_addr = (void*)sigcontext->uc_mcontext.gregs[X64_RIP];
        } else
            info2->si_code = 128;
        sigcontext->uc_mcontext.gregs[X64_TRAPNO] = info->si_code;
        sigcontext->uc_mcontext.gregs[X64_ERR] = 0;
    } else {
        skip = 3;   // other signal can resume in dynarec
    }
    if(sig==X64_SIGTRAP && BOX64ENV(wine_trap_rip_trace)) {
        printf_log(LOG_INFO, "%04d|TRAP_RIP_CONTEXT stage=before_wine trap_source=%s opcode_start=%p next_ip=%p sigcontext_rip_before_wine=%p info_code=0x%x trapno=0x%llx err=0x%llx si_addr=%p pc=%p db=%p\n",
            GetTID(), box64_guest_trap_source?box64_guest_trap_source:"host-or-unknown",
            (void*)box64_guest_trap_opcode_start, (void*)box64_guest_trap_next_ip,
            (void*)sigcontext->uc_mcontext.gregs[X64_RIP], info?info->si_code:0,
            (unsigned long long)sigcontext->uc_mcontext.gregs[X64_TRAPNO],
            (unsigned long long)sigcontext->uc_mcontext.gregs[X64_ERR],
            info2?info2->si_addr:NULL, pc, cur_db);
    }
    //TODO: SIGABRT generate what?
    printf_log((sig==10)?LOG_DEBUG:log_minimum, "Signal %d: si_addr=%p, TRAPNO=%d, ERR=%d, RIP=%p, prot=%x, mmapped:%d\n", sig, (void*)info2->si_addr, sigcontext->uc_mcontext.gregs[X64_TRAPNO], sigcontext->uc_mcontext.gregs[X64_ERR],sigcontext->uc_mcontext.gregs[X64_RIP], prot, mmapped);
    if(BOX64ENV(wine_ntdll_probe_trace)) {
        ntdll_probe_trace_addr("before_handler_rip", sigcontext->uc_mcontext.gregs[X64_RIP]);
        ntdll_probe_trace_addr("before_handler_fault", (uintptr_t)info2->si_addr);
    }
    wine_semantic_trace_eflags("before_handler", NULL, sigcontext, emu, sig, info2);
    wine_exception_tx_record_fault(emu, sig, info2, sigcontext, (uintptr_t)info2->si_addr);
    wine_continue_trace_exception(emu, sig, info2, sigcontext->uc_mcontext.gregs[X64_RIP], (uintptr_t)info2->si_addr, "before_handler");
    wow_tmpmap_trace_signal(emu, sig, info2, pc, sigcontext->uc_mcontext.gregs[X64_RIP], frame, prot, cur_db, "before_handler");
    #ifdef DYNAREC
    if(sig==3)
        SerializeAllMapping();  // Signal Interupt: it's a good time to serialize the mappings if needed
    #endif
    // call the signal handler
    x64_ucontext_t sigcontext_copy = *sigcontext;
    // save old value from emu
    #define GO(A) uint64_t old_##A = R_##A
    GO(RAX);
    GO(RDI);
    GO(RSI);
    GO(RDX);
    GO(RCX);
    GO(R8);
    GO(R9);
    GO(RBP);
    #undef GO
    // set stack pointer
    R_RSP = frame;
    // set frame pointer
    R_RBP = sigcontext->uc_mcontext.gregs[X64_RBP];

    int exits = 0;
    int ret;
    int dynarec = 0;
    #ifdef DYNAREC
    if(!(sig==X64_SIGSEGV || (Locks&is_dyndump_locked) || (Locks&is_memprot_locked)))
        dynarec = BOX64ENV(dynarec_interp_signal)?0:1;
    #endif
    ret = RunFunctionHandler(emu, &exits, dynarec, sigcontext, my_context->signals[info2->si_signo], 3, info2->si_signo, info2, sigcontext);
    if(used_stack)  // release stack
        new_ss->ss_flags = 0;
    // restore old value from emu
    #define GO(A) R_##A = old_##A
    GO(RAX);
    GO(RDI);
    GO(RSI);
    GO(RDX);
    GO(RCX);
    GO(R8);
    GO(R9);
    GO(RBP);
    #undef GO

    int context_changed = memcmp(sigcontext, &sigcontext_copy, sizeof(x64_ucontext_t));
    wine_semantic_trace_eflags("after_handler", &sigcontext_copy, sigcontext, emu, sig, info2);
    wine_semantic_trace_fp_after_handler(emu, &sigcontext_copy, sigcontext, context_changed, sig, info2);
    wine_exception_tx_record_after_handler(emu, &sigcontext_copy, sigcontext, context_changed, ret, exits, skip, dynarec, db);
    if(sig==X64_SIGTRAP && BOX64ENV(wine_trap_rip_trace)) {
        printf_log(LOG_INFO, "%04d|TRAP_RIP_CONTEXT stage=after_wine trap_source=%s opcode_start=%p next_ip=%p wine_old_rip=%p wine_new_rip=%p wine_old_rsp=%p wine_new_rsp=%p changed=%d ret=%d exits=%d skip=%d dynarec=%d db=%p\n",
            GetTID(), box64_guest_trap_source?box64_guest_trap_source:"host-or-unknown",
            (void*)box64_guest_trap_opcode_start, (void*)box64_guest_trap_next_ip,
            (void*)sigcontext_copy.uc_mcontext.gregs[X64_RIP],
            (void*)sigcontext->uc_mcontext.gregs[X64_RIP],
            (void*)sigcontext_copy.uc_mcontext.gregs[X64_RSP],
            (void*)sigcontext->uc_mcontext.gregs[X64_RSP],
            context_changed?1:0, ret, exits, skip, dynarec, db);
    }
    if((info->si_errno==0xdead) && BOX64ENV(wine_exception_trace)) {
        uint8_t int_n = info->si_code;
        printf_log(LOG_INFO, "%04d|WINE_INT after_handler int=0x%x changed=%d ret=%d exits=%d old_rip=%p new_rip=%p old_rsp=%p new_rsp=%p old_eflags=0x%lx new_eflags=0x%lx skip=%d dynarec=%d db=%p jmpbuf=%p\n",
            GetTID(), int_n, context_changed?1:0, ret, exits,
            (void*)sigcontext_copy.uc_mcontext.gregs[X64_RIP],
            (void*)sigcontext->uc_mcontext.gregs[X64_RIP],
            (void*)sigcontext_copy.uc_mcontext.gregs[X64_RSP],
            (void*)sigcontext->uc_mcontext.gregs[X64_RSP],
            sigcontext_copy.uc_mcontext.gregs[X64_EFL],
            sigcontext->uc_mcontext.gregs[X64_EFL],
            skip, dynarec, db, emu->jmpbuf);
    }

    if(context_changed) {
        uintptr_t fault_addr = info2 ? (uintptr_t)info2->si_addr : 0;
        int signal_err = sigcontext->uc_mcontext.gregs[X64_ERR];
        int signal_code = info ? info->si_code : 0;
        null_rip_trace_set_signal_context(sigcontext_copy.uc_mcontext.gregs[X64_RIP],
            sigcontext->uc_mcontext.gregs[X64_RIP], fault_addr, sig, signal_err,
            signal_code, cur_db, pc);
        null_rip_trace_record(emu, "signal-handler-changed",
            sigcontext_copy.uc_mcontext.gregs[X64_RIP],
            sigcontext->uc_mcontext.gregs[X64_RIP],
            sigcontext->uc_mcontext.gregs[X64_RSP],
            fault_addr, sig, signal_err, signal_code, cur_db, pc);
        wine_probe_counter_record(emu, sig, info, &sigcontext_copy, sigcontext, fault_addr);
        if(BOX64ENV(wine_ntdll_probe_trace)) {
            printf_log(LOG_INFO, "%04d|NTDLL_PROBE_CONTEXT changed=1 sig=%d errno=0x%x code=0x%x trapno=0x%llx err=0x%llx old_rip=%p new_rip=%p old_rsp=%p new_rsp=%p old_eflags=0x%llx new_eflags=0x%llx ret=%d exits=%d skip=%d dynarec=%d db=%p jmpbuf=%p fault=%p pc=%p\n",
                GetTID(), sig, info?info->si_errno:0, info?info->si_code:0,
                (unsigned long long)sigcontext->uc_mcontext.gregs[X64_TRAPNO],
                (unsigned long long)sigcontext->uc_mcontext.gregs[X64_ERR],
                (void*)sigcontext_copy.uc_mcontext.gregs[X64_RIP],
                (void*)sigcontext->uc_mcontext.gregs[X64_RIP],
                (void*)sigcontext_copy.uc_mcontext.gregs[X64_RSP],
                (void*)sigcontext->uc_mcontext.gregs[X64_RSP],
                (unsigned long long)sigcontext_copy.uc_mcontext.gregs[X64_EFL],
                (unsigned long long)sigcontext->uc_mcontext.gregs[X64_EFL],
                ret, exits, skip, dynarec, db, emu->jmpbuf, (void*)fault_addr, pc);
            ntdll_probe_trace_addr("after_handler_old_rip", sigcontext_copy.uc_mcontext.gregs[X64_RIP]);
            ntdll_probe_trace_addr("after_handler_new_rip", sigcontext->uc_mcontext.gregs[X64_RIP]);
            ntdll_probe_trace_addr("after_handler_fault", fault_addr);
        }
        if((sig==X64_SIGSEGV) && fault_addr && (info->si_code == SEGV_ACCERR) &&
           ((info->si_errno == 0xecec) || ((prot & ~PROT_CUSTOM) == 0 && (prot & PROT_NEVERCLEAN)))) {
            uint32_t before_raw = prot;
            uint32_t before_eff = before_raw & ~PROT_CUSTOM;
            int refreshed = refreshProtectionFromMap(fault_addr);
            uint32_t after_raw = getProtection(fault_addr);
            uint32_t after_eff = after_raw & ~PROT_CUSTOM;
            printf_log(LOG_INFO, "%04d|Signal consumed synthetic/prot fault: addr=%p old_rip=%p new_rip=%p old_rsp=%p new_rsp=%p raw=0x%x->0x%x effective=0x%x->0x%x refreshed=%d errno=0x%x code=0x%x\n",
                GetTID(), (void*)fault_addr, (void*)sigcontext_copy.uc_mcontext.gregs[X64_RIP],
                (void*)sigcontext->uc_mcontext.gregs[X64_RIP],
                (void*)sigcontext_copy.uc_mcontext.gregs[X64_RSP],
                (void*)sigcontext->uc_mcontext.gregs[X64_RSP],
                before_raw, after_raw, before_eff, after_eff, refreshed, info->si_errno, info->si_code);
            prot = after_raw;
        }
        wow_tmpmap_trace_signal(emu, sig, info2, pc, sigcontext->uc_mcontext.gregs[X64_RIP], sigcontext->uc_mcontext.gregs[X64_RSP], prot, cur_db, "after_handler_changed");
        #if defined(DYNAREC)
        if(db && !(box64_wine && emu->jmpbuf)) {
            // if signal was inside a dynablock, just mirror all the new regs in the right place to simple run native_next
            null_rip_trace_record(emu, "signal-db-before-mctx", R_RIP,
                sigcontext->uc_mcontext.gregs[X64_RIP],
                sigcontext->uc_mcontext.gregs[X64_RSP],
                fault_addr, sig, signal_err, signal_code, db, pc);
            wine_sanitize_restore_eflags(sigcontext, "signal-db");
            mctx2emu(emu, &sigcontext->uc_mcontext);
            wine_semantic_trace_eflags("after_mctx2emu_signal_db", &sigcontext_copy, sigcontext, emu, sig, info2);
            wine_semantic_trace_fp_after_apply(emu, "signal-db");
            wine_exception_tx_record_apply(emu, "signal-db");
            wine_continue_trace_mark_apply(emu, sigcontext, sig, info, skip, dynarec, db, "signal-db");
            null_rip_trace_record(emu, "signal-db-after-mctx",
                sigcontext_copy.uc_mcontext.gregs[X64_RIP], R_RIP, R_RSP,
                fault_addr, sig, signal_err, signal_code, db, pc);
            copyEmu2USignalCTXreg(p, emu, native_next);
            printf_log((sig==10)?LOG_DEBUG:log_minimum, "Context has been changed in Sigactionhanlder, jumping to native_next from DynaBlock at %p, RSP=%p\n", (void*)R_RIP, (void*)R_RSP);
            return 1;
        }
        #endif
        if(emu->jmpbuf) {
            if((skip==1) && (emu->ip.q[0]!=sigcontext->uc_mcontext.gregs[X64_RIP]))
                skip = 3;   // if it jumps elsewhere, it can resume with dynarec...
            null_rip_trace_record(emu, "signal-jmpbuf-before-mctx", R_RIP,
                sigcontext->uc_mcontext.gregs[X64_RIP],
                sigcontext->uc_mcontext.gregs[X64_RSP],
                fault_addr, sig, signal_err, signal_code, cur_db, pc);
            wine_sanitize_restore_eflags(sigcontext, "signal-jmpbuf");
            mctx2emu(emu, &sigcontext->uc_mcontext);
            wine_semantic_trace_eflags("after_mctx2emu_signal_jmpbuf", &sigcontext_copy, sigcontext, emu, sig, info2);
            wine_semantic_trace_fp_after_apply(emu, "signal-jmpbuf");
            wine_exception_tx_record_apply(emu, "signal-jmpbuf");
            wine_continue_trace_mark_apply(emu, sigcontext, sig, info, skip, dynarec, cur_db, "signal-jmpbuf");
            null_rip_trace_record(emu, "signal-jmpbuf-after-mctx",
                sigcontext_copy.uc_mcontext.gregs[X64_RIP], R_RIP, R_RSP,
                fault_addr, sig, signal_err, signal_code, cur_db, pc);
            if(BOX64ENV(wine_ntdll_probe_trace)) {
                printf_log(LOG_INFO, "%04d|NTDLL_PROBE_RESUME mode=siglongjmp skip=%d rip=%p rsp=%p eflags=0x%lx fault=%p db=%p\n",
                    GetTID(), skip, (void*)R_RIP, (void*)R_RSP, emu->eflags.x64, (void*)fault_addr, cur_db);
                ntdll_probe_trace_addr("resume_rip", R_RIP);
            }
            printf_log((sig==10)?LOG_DEBUG:log_minimum, "Context has been changed in Sigactionhanlder, doing siglongjmp to resume emu at %p, RSP=%p (resume with %s)\n", (void*)R_RIP, (void*)R_RSP, (skip==3)?"Dynarec":"Interp");
            if(old_code)
                *old_code = -1;    // re-init the value to allow another segfault at the same place
            //relockMutex(Locks);   // do not relock mutex, because of the siglongjmp, whatever was running is canceled
            #ifdef DYNAREC
            if(Locks & is_dyndump_locked)
                CancelBlock64(1);
            #endif
            #if defined(RV64) || defined(PPC64LE)
            emu->xSPSave = emu->old_savedsp;
            #endif
            #ifdef DYNAREC
            dynablock_leave_runtime((dynablock_t*)cur_db);
            #endif
            cancel_deferred_signal_processing(emu);
            #ifdef ANDROID
            siglongjmp(*emu->jmpbuf, skip);
            #else
            siglongjmp(emu->jmpbuf, skip);
            #endif
        }
        printf_log(LOG_INFO, "Warning, context has been changed in Sigactionhanlder%s\n", (sigcontext->uc_mcontext.gregs[X64_RIP]!=sigcontext_copy.uc_mcontext.gregs[X64_RIP])?" (EIP changed)":"");
    } else {
        if(BOX64ENV(wine_ntdll_probe_trace)) {
            printf_log(LOG_INFO, "%04d|NTDLL_PROBE_CONTEXT changed=0 sig=%d errno=0x%x code=0x%x trapno=0x%llx err=0x%llx rip=%p rsp=%p eflags=0x%llx ret=%d exits=%d skip=%d dynarec=%d db=%p fault=%p pc=%p\n",
                GetTID(), sig, info?info->si_errno:0, info?info->si_code:0,
                (unsigned long long)sigcontext->uc_mcontext.gregs[X64_TRAPNO],
                (unsigned long long)sigcontext->uc_mcontext.gregs[X64_ERR],
                (void*)sigcontext->uc_mcontext.gregs[X64_RIP],
                (void*)sigcontext->uc_mcontext.gregs[X64_RSP],
                (unsigned long long)sigcontext->uc_mcontext.gregs[X64_EFL],
                ret, exits, skip, dynarec, db, info2?info2->si_addr:NULL, pc);
            ntdll_probe_trace_addr("after_handler_unchanged_rip", sigcontext->uc_mcontext.gregs[X64_RIP]);
            ntdll_probe_trace_addr("after_handler_unchanged_fault", info2?(uintptr_t)info2->si_addr:0);
        }
        wow_tmpmap_trace_signal(emu, sig, info2, pc, sigcontext->uc_mcontext.gregs[X64_RIP], sigcontext->uc_mcontext.gregs[X64_RSP], prot, cur_db, "after_handler_unchanged");
    }
    // restore regs...
    #define GO(R)   R_##R=sigcontext->uc_mcontext.gregs[X64_##R]
    GO(RAX);
    GO(RCX);
    GO(RDX);
    GO(RDI);
    GO(RSI);
    GO(RBP);
    GO(RSP);
    GO(RBX);
    GO(R8);
    GO(R9);
    GO(R10);
    GO(R11);
    GO(R12);
    GO(R13);
    GO(R14);
    GO(R15);
    GO(RIP);
    #undef GO
    emu->eflags.x64=sigcontext->uc_mcontext.gregs[X64_EFL];
    uint16_t seg;
    seg = (sigcontext->uc_mcontext.gregs[X64_CSGSFS] >> 0)&0xffff;
    #define GO(S) emu->segs[_##S]=seg;
    GO(CS);
    seg = (sigcontext->uc_mcontext.gregs[X64_CSGSFS] >> 16)&0xffff;
    GO(GS);
    seg = (sigcontext->uc_mcontext.gregs[X64_CSGSFS] >> 32)&0xffff;
    GO(FS);
    seg = (sigcontext->uc_mcontext.gregs[X64_CSGSFS] >> 48)&0xffff;
    GO(SS);
    #undef GO

    printf_log(LOG_DEBUG, "Sigactionhanlder main function returned (exit=%d, restorer=%p)\n", exits, (void*)restorer);
    if(exits) {
        //relockMutex(Locks);   // the thread will exit, so no relock there
        #ifdef DYNAREC
        if(Locks & is_dyndump_locked)
            CancelBlock64(1);
        #endif
        exit(ret);
    }
    if(restorer)
        RunFunctionHandler(emu, &exits, 0, NULL, restorer, 0);
    relockMutex(Locks);
    return 0;
}

void my_sigactionhandler_oldcode(x64emu_t* emu, int32_t sig, int simple, siginfo_t* info, void * ucntx, int* old_code, void* cur_db, uintptr_t x64pc)
{
    #define GO(A) uintptr_t old_##A = R_##A;
    GO(RAX);
    GO(RBX);
    GO(RCX);
    GO(RDX);
    GO(RBP);
    GO(RSP);
    GO(RDI);
    GO(RSI);
    GO(R8);
    GO(R9);
    GO(R10);
    GO(R11);
    GO(R12);
    GO(R13);
    GO(R14);
    GO(R15);
    GO(RIP);
    #undef GO
    x64flags_t old_eflags;
    deferred_flags_t old_df;
    multiuint_t old_op1;
    multiuint_t old_op2;
    multiuint_t old_res;
    sse_regs_t old_xmm[16];
    sse_regs_t old_ymm[16];
    mmx87_regs_t old_mmx[8];
    mmx87_regs_t old_x87[8];
    uint32_t old_top = emu->top;
    uint16_t old_segs[6];
    uintptr_t old_segs_offs[6];
    memcpy(old_xmm, emu->xmm, sizeof(old_xmm));
    memcpy(old_ymm, emu->ymm, sizeof(old_ymm));
    memcpy(old_mmx, emu->mmx, sizeof(old_mmx));
    memcpy(old_x87, emu->x87, sizeof(old_x87));
    memcpy(old_segs, emu->segs, sizeof(old_segs));
    memcpy(old_segs_offs, emu->segs_offs, sizeof(old_segs_offs));
    #define GO(A) old_##A = emu->A
    GO(eflags);
    GO(df);
    GO(op1);
    GO(op2);
    GO(res);
    #undef GO
    #ifdef DYNAREC
    dynablock_t* db = cur_db;
    if(db && ucntx) {
        void * pc =(void*)CONTEXT_PC((ucontext_t*)ucntx);
        copyUCTXreg2Emu(emu, ucntx, x64pc);
        adjustregs(emu, pc);
        if(db && db->arch_size)
            ARCH_ADJUST(db, emu, ucntx, x64pc);
    }
    #endif
    int direct_ret = 0;
    #ifdef BOX32
    if(box64_is32bits) {
        direct_ret = my_sigactionhandler_oldcode_32(emu, sig, simple, info, ucntx, old_code, cur_db);
    } else
    #endif
    direct_ret = my_sigactionhandler_oldcode_64(emu, sig, simple, info, ucntx, old_code, cur_db);
    if(direct_ret)
        return;
    #define GO(A) R_##A = old_##A
    GO(RAX);
    GO(RBX);
    GO(RCX);
    GO(RDX);
    GO(RBP);
    GO(RSP);
    GO(RDI);
    GO(RSI);
    GO(R8);
    GO(R9);
    GO(R10);
    GO(R11);
    GO(R12);
    GO(R13);
    GO(R14);
    GO(R15);
    GO(RIP);
    #undef GO
    #define GO(A) emu->A = old_##A
    GO(eflags);
    GO(df);
    GO(op1);
    GO(op2);
    GO(res);
    #undef GO
    memcpy(emu->xmm, old_xmm, sizeof(old_xmm));
    memcpy(emu->ymm, old_ymm, sizeof(old_ymm));
    memcpy(emu->mmx, old_mmx, sizeof(old_mmx));
    memcpy(emu->x87, old_x87, sizeof(old_x87));
    memcpy(emu->segs, old_segs, sizeof(old_segs));
    memcpy(emu->segs_offs, old_segs_offs, sizeof(old_segs_offs));
    emu->top = old_top;
}

extern void* current_helper;
extern int fillblock_active;
#define USE_SIGNAL_MUTEX
#ifdef USE_SIGNAL_MUTEX
#ifdef USE_CUSTOM_MUTEX
static uint32_t mutex_dynarec_prot = 0;
#else
static pthread_mutex_t mutex_dynarec_prot = PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP;
#endif
#define lock_signal()     mutex_lock(&mutex_dynarec_prot)
#define unlock_signal()   mutex_unlock(&mutex_dynarec_prot)
#else   // USE_SIGNAL_MUTEX
#define lock_signal()
#define unlock_signal()
#endif

extern int box64_quit;
extern int box64_exit_code;

void my_box64signalhandler(int32_t sig, siginfo_t* info, void * ucntx)
{
    sig = signal_to_x64(sig);
    // sig==X64_SIGSEGV || sig==X64_SIGBUS || sig==X64_SIGILL || sig==X64_SIGABRT here!
    int log_minimum = (BOX64ENV(showsegv))?LOG_NONE:((((sig==X64_SIGSEGV) || (sig==X64_SIGILL)) && my_context->is_sigaction[sig])?LOG_DEBUG:LOG_INFO);
    if(signal_jmpbuf_active) {
        signal_jmpbuf_active = 0;
        longjmp(SIG_JMPBUF, 1);
    }
    ucontext_t *p = (ucontext_t *)ucntx;
    void* addr = (void*)info->si_addr;  // address that triggered the issue
    void* rsp = NULL;
    x64emu_t* emu = thread_get_emu();
    int tid = GetTID();
#ifdef __aarch64__
    void * pc = (void*)p->uc_mcontext.pc;
    struct fpsimd_context *fpsimd = NULL;
    // find fpsimd struct
    {
        struct _aarch64_ctx * ff = (struct _aarch64_ctx*)p->uc_mcontext.__reserved;
        while (ff->magic && !fpsimd) {
            if(ff->magic==FPSIMD_MAGIC)
                fpsimd = (struct fpsimd_context*)ff;
            else
                ff = (struct _aarch64_ctx*)((uintptr_t)ff + ff->size);
        }
    }
#elif defined __x86_64__
    void * pc = (void*)p->uc_mcontext.gregs[X64_RIP];
    void* fpsimd = NULL;
#elif defined __powerpc64__
    void * pc = (void*)p->uc_mcontext.gp_regs[PT_NIP];
    void* fpsimd = NULL;
#elif defined(LA64)
    void * pc = (void*)p->uc_mcontext.__pc;
    void* fpsimd = NULL;
#elif defined(SW64)
    void * pc = (void*)p->uc_mcontext.sc_pc;
    void* fpsimd = NULL;
#elif defined(RV64)
    void * pc = (void*)p->uc_mcontext.__gregs[REG_PC];
    void* fpsimd = NULL;
#else
    void * pc = NULL;    // unknow arch...
    void* fpsimd = NULL;
    #warning Unhandled architecture
#endif
    dynablock_t* db = NULL;
    int db_searched = 0;
    uintptr_t x64pc = (uintptr_t)-1;
    x64pc = R_RIP;
    if(((sig==X64_SIGBUS) && ((addr!=pc) || ((sig==X64_SIGSEGV) && emu->segs[_CS]==0x23 && ((uintptr_t)addr>>32)==0xffffffff)))
#ifdef RV64
    || ((sig==X64_SIGSEGV) && (addr==pc) && (info->si_code==2) && (!checkMutex(is_memprot_locked) && getProtection_fast((uintptr_t)addr)==(PROT_READ|PROT_WRITE|PROT_EXEC)))
#endif
    )
    {
        db = FindDynablockFromNativeAddress(pc);
        if(db)
            x64pc = getX64Address(db, (uintptr_t)pc);
        db_searched = 1;
        int fixed = 0;
        if((fixed=sigbus_specialcases(info, ucntx, pc, fpsimd, db, x64pc, emu->segs[_CS]==0x23))) {
            // special case fixed, restore everything and just continues
            if (BOX64ENV(log)>=LOG_DEBUG || BOX64ENV(showsegv)) {
                static void*  old_pc[2] = {0};
                static int old_pc_i = 0;
                if(old_pc[0]!=pc && old_pc[1]!=pc) {
                    old_pc[old_pc_i++] = pc;
                    if(old_pc_i==2)
                        old_pc_i = 0;
                    uint8_t* x64 = (uint8_t*)x64pc;
                    if(db)
                        printf_log(LOG_INFO, "Special unaligned case fixed @%p, opcode=%08x (addr=%p, db=%p, x64pc=%p[%02hhX %02hhX %02hhX %02hhX %02hhX])\n", pc, *(uint32_t*)pc, addr, db, x64pc, x64[0], x64[1], x64[2], x64[3], x64[4], x64[5]);
                    else
                        printf_log(LOG_INFO, "Special unaligned case fixed @%p, opcode=%08x (addr=%p)\n", pc, *(uint32_t*)pc, addr);
                }
            }
            return;
        }
    }
    #ifdef ARCH_NOP
    if(sig==X64_SIGILL) {
        if(!db_searched) {
            db = FindDynablockFromNativeAddress(pc);
            if(db)
                x64pc = getX64Address(db, (uintptr_t)pc);   // this will be incorect in the case of the callret!
            db_searched = 1;
        }
        if(db && db->callret_size) {
            int is_callrets = 0;
            int type_callret = 0;
            for(int i=0; i<db->callret_size && !is_callrets; ++i)
                if(pc==(db->block+db->callrets[i].offs)) {
                    is_callrets = 1;
                    type_callret = db->callrets[i].type;
                }
            if(is_callrets) {
                if(!type_callret) {
                    // adjust x64pc for "ret" type
                    x64pc = CONTEXT_REG(p, xRIP);
                }
                // check if block is still valid
                int is_hotpage = checkInHotPage(x64pc);
                uint32_t hash = (db->gone || is_hotpage)?0:X31_hash_code(db->x64_addr, db->x64_size);
                if(!db->gone && (!is_hotpage || db->autocrc) && hash==db->hash) {
                    dynarec_log(LOG_INFO, "Dynablock (%p, x64addr=%p, always_test=%d, autocrc=%d) is clean, %s continuing at %p (%p)!\n", db, db->x64_addr, db->always_test, db->autocrc, type_callret?"self-loop":"ret from callret", (void*)x64pc, (void*)addr);
                    // it's good! go next opcode
                    CONTEXT_PC(p)+=4;
                    if(db->always_test)
                        protectDB((uintptr_t)db->x64_addr, 1);
                    else {
                        if(db->callret_size) {
                            // mark all callrets to NOP
                            for(int i=0; i<db->callret_size; ++i)
                                *(uint32_t*)(db->block+db->callrets[i].offs) = ARCH_NOP;
                            ClearCache(db->block, db->size);
                        }
                        protectDBJumpTable((uintptr_t)db->x64_addr, db->x64_size, db->block, db->jmpnext);
                        for(int i=0; i<db->sep_size; ++i) {
                            uint32_t x64_offs = db->sep[i].x64_offs;
                            uint32_t nat_offs = db->sep[i].nat_offs;
                            if(addJumpTableIfDefault64(db->x64_addr+x64_offs, (db->always_test)?db->jmpnext:(db->block+nat_offs)))
                                db->sep[i].active = 1;
                            else
                                db->sep[i].active = 0;
                        }
                    }
                    return;
                } else {
                    // dynablock got dirty! need to get out of it!!!
                    if(emu->jmpbuf) {
                        copyUCTXreg2Emu(emu, p, x64pc);
                        // only copy as it's a return address, so there is just the "epilog" to mimic here on "ret" type. "loop" type need everything
                        if(type_callret) {
                            adjustregs(emu, pc);
                            if(db && db->arch_size)
                                ARCH_ADJUST(db, emu, p, x64pc);
                        }
                        dynarec_log(LOG_INFO, "Dynablock (%p, x64addr=%p) %s, getting out at %s %p (%p)!\n", db, db->x64_addr, is_hotpage?"in HotPage":"dirty", getAddrFunctionName(R_RIP), (void*)R_RIP, type_callret?"self-loop":"ret from callret", (void*)addr);
                        emu->test.clean = 0;
                        // use "3" to regen a dynablock at current pc (else it will first do an interp run)
                        dynablock_leave_runtime(db);
                        #if defined(RV64) || defined(PPC64LE)
                        emu->xSPSave = emu->old_savedsp;
                        #endif
                        cancel_deferred_signal_processing(emu);
                        #ifdef ANDROID
                        siglongjmp(*(JUMPBUFF*)emu->jmpbuf, 3);
                        #else
                        siglongjmp(emu->jmpbuf, 3);
                        #endif
                    }
                    dynarec_log(LOG_INFO, "Warning, Dirty %s (%p for db %p/%p) detected, but jmpbuffer not ready!\n", type_callret?"self-loop":"ret from callret", (void*)addr, db, (void*)db->x64_addr);
                }
            }
        }
    }
    #endif
    int Locks = unlockMutex();
    uint32_t prot = getProtection((uintptr_t)addr);
    #ifdef BAD_SIGNAL
    // try to see if the si_code makes sense
    // the RK3588 tend to need a special Kernel that seems to have a weird behaviour sometimes
    if((sig==X64_SIGSEGV) && (addr) && (info->si_code == 1) && getMmapped((uintptr_t)addr)) {
        printf_log(LOG_DEBUG, "Workaround for suspicious si_code for %p / prot=0x%hhx\n", addr, prot);
        info->si_code = 2;
    }
    #endif
#ifdef DYNAREC
    if((Locks & is_dyndump_locked) && ((sig==X64_SIGSEGV) || (sig==X64_SIGBUS)) && current_helper && fillblock_active) {
        printf_log(LOG_INFO, "FillBlock triggered a %s at %p from %p\n", (sig==X64_SIGSEGV)?"segfault":"bus error", addr, pc);
        relockMutex(Locks);
        cancelFillBlock();  // Segfault inside a Fillblock, cancel it's creation...
        // cancelFillBlock does not return
    }
    if ((sig==X64_SIGSEGV) && (addr) && (info->si_code == SEGV_ACCERR) && (prot&PROT_DYNAREC)) {
        lock_signal();
        // check if SMC inside block
        if(!db_searched) {
            db = FindDynablockFromNativeAddress(pc);
            if(db)
                x64pc = getX64Address(db, (uintptr_t)pc);
            db_searched = 1;
        }
        // access error, unprotect the block (and mark them dirty)
        unprotectDB((uintptr_t)addr, 1, 1);    // unprotect 1 byte... But then, the whole page will be unprotected
        CheckHotPage((uintptr_t)addr, prot);
        int db_need_test = (db && !BOX64ENV(dynarec_dirty))?getNeedTest((uintptr_t)db->x64_addr):0;
        if(db && ((addr>=db->x64_addr && addr<(db->x64_addr+db->x64_size)) || db_need_test)) {
            emu = getEmuSignal(emu, p, db);
            // dynablock got auto-dirty! need to get out of it!!!
            if(emu->jmpbuf) {
                uintptr_t x64pc = getX64Address(db, (uintptr_t)pc);
                copyUCTXreg2Emu(emu, p, x64pc);
                adjustregs(emu, pc);
                if(db && db->arch_size)
                    ARCH_ADJUST(db, emu, p, x64pc);
                int autosmc = (addr>=db->x64_addr && addr<(db->x64_addr+db->x64_size));
                if(autosmc && BOX64ENV(dynarec_dirty)) {
                    // check if current block should be cut there
                    int inst = getX64AddressInst(db, (uintptr_t)pc);
                    // is it the last instruction
                    uintptr_t next = getX64InstAddress(db, inst+1);
                    if(next!=(uintptr_t)-1LL) {
                        // there is a next, so lets mark the address and dirty the block
                        mark_db_autosmc(db, x64pc);
                    }

                }
                dynarec_log(LOG_INFO, "Dynablock (%p, x64addr=%p, need_test=%d/%d/%d) %s, getting out at %p (%p)!\n", db, db->x64_addr, db_need_test, db->dirty, db->always_test, autosmc?"Auto-SMC":"unprotected", (void*)R_RIP, (void*)addr);
                //relockMutex(Locks);
                unlock_signal();
                if(Locks & is_dyndump_locked)
                    CancelBlock64(1);
                emu->test.clean = 0;
                // will restore unblocked Signal flags too
                dynablock_leave_runtime(db);
                #if defined(RV64) || defined(PPC64LE)
                emu->xSPSave = emu->old_savedsp;
                #endif
                cancel_deferred_signal_processing(emu);
                #ifdef ANDROID
                siglongjmp(*(JUMPBUFF*)emu->jmpbuf, 2);
                #else
                siglongjmp(emu->jmpbuf, 2);
                #endif
            }
            dynarec_log(LOG_INFO, "Warning, Auto-SMC (%p for db %p/%p) detected, but jmpbuffer not ready!\n", (void*)addr, db, (void*)db->x64_addr);
        }
        // done
        if((prot&PROT_WRITE)/*|| (prot&PROT_DYNAREC)*/) {
            if(BOX64ENV(dynarec_log)) {
                char tmp[128] = {0};
                zydis_dec_t* dec = emu->segs[_CS] == 0x23 ? my_context->dec32 : my_context->dec;
                if (dec)
                snprintf(tmp, 127, " %sopcode=%s; native opcode=%08x", (emu->segs[_CS] == 0x23) ? "x86" : "x64", DecodeX64Trace(dec, x64pc, 1), *(uint32_t*)pc);
                else
                snprintf(tmp, 127, " %sopcode=%02X %02X %02X %02X %02X %02X %02X %02X (opcode=%08x)", (emu->segs[_CS] == 0x23) ? "x86" : "x64", ((uint8_t*)x64pc)[0], ((uint8_t*)x64pc)[1], ((uint8_t*)x64pc)[2], ((uint8_t*)x64pc)[3], ((uint8_t*)x64pc)[4], ((uint8_t*)x64pc)[5], ((uint8_t*)x64pc)[6], ((uint8_t*)x64pc)[7], *(uint32_t*)pc);
                dynarec_log(LOG_INFO, "Writting from %04d|%p(%s, native=%s) to %p using %s\n", GetTID(), (void*)x64pc, getAddrFunctionName(x64pc), db?"Dynablock":GetNativeName(pc, 1),(void*)addr, tmp);
            }
            // if there is no write permission, don't return and continue to program signal handling
            unlock_signal();
            relockMutex(Locks);
            return;
        }
        unlock_signal();
    } else if ((sig==X64_SIGSEGV) && (addr) && (info->si_code == SEGV_ACCERR) && ((prot&(PROT_READ|PROT_WRITE))==(PROT_READ|PROT_WRITE))) {
        lock_signal();
        if(!db_searched) {
            db = FindDynablockFromNativeAddress(pc);
            if(db)
                x64pc = getX64Address(db, (uintptr_t)pc);
            db_searched = 1;
        }
        if(db && db->x64_addr>= addr && (db->x64_addr+db->x64_size)<addr) {
            dynarec_log(LOG_INFO, "Warning, addr inside current dynablock!\n");
        }
        // mark stuff as unclean
        if(BOX64ENV(dynarec))
            cleanDBFromAddressRange(((uintptr_t)addr)&~(box64_pagesize-1), box64_pagesize, 0);
        static void* glitch_pc = NULL;
        static void* glitch_addr = NULL;
        static uint32_t glitch_prot = 0;
        if(addr && pc /*&& db*/) {
            if((glitch_pc!=pc || glitch_addr!=addr || glitch_prot!=prot)) {
                // probably a glitch due to intensive multitask...
                dynarec_log(/*LOG_DEBUG*/LOG_INFO, "%04d|SIGSEGV with Access error on %p for %p, db=%p, prot=0x%x, retrying\n", tid, pc, addr, db, prot);
                glitch_pc = pc;
                glitch_addr = addr;
                glitch_prot = prot;
                relockMutex(Locks);
                unlock_signal();
                return; // try again
            }
dynarec_log(/*LOG_DEBUG*/LOG_INFO, "%04d|Repeated SIGSEGV with Access error on %p for %p, db=%p, prot=0x%x\n", tid, pc, addr, db, prot);
            glitch_pc = NULL;
            glitch_addr = NULL;
            glitch_prot = 0;
            relockMutex(Locks);
            unlock_signal();
            return; // try again
    }
        if(addr && pc && ((prot&(PROT_READ|PROT_WRITE))==(PROT_READ|PROT_WRITE))) {
            static void* glitch2_pc = NULL;
            static void* glitch2_addr = NULL;
            static int glitch2_prot = 0;
            if((glitch2_pc!=pc || glitch2_addr!=addr || glitch2_prot!=prot)) {
                dynarec_log(LOG_INFO, "Is that a multi process glitch too?\n");
                //printf_log(LOG_INFO, "Is that a multi process glitch too?\n");
                glitch2_pc = pc;
                glitch2_addr = addr;
                glitch2_prot = prot;
                sched_yield();  // give time to the other process
                refreshProtection((uintptr_t)addr);
                relockMutex(Locks);
                sched_yield();  // give time to the other process
                unlock_signal();
                return; // try again
            }
            glitch2_pc = NULL;
            glitch2_addr = NULL;
            glitch2_prot = 0;
        }
        unlock_signal();
    } else if ((sig==X64_SIGSEGV) && (addr) && (info->si_code == SEGV_ACCERR) && (prot&PROT_DYNAREC_R)) {
        // unprotect and continue to signal handler, because Write is not there on purpose
        unprotectDB((uintptr_t)addr, 1, 1);    // unprotect 1 byte... But then, the whole page will be unprotected
    }
    if(!db_searched) {
        db = FindDynablockFromNativeAddress(pc);
        if(db)
            x64pc = getX64Address(db, (uintptr_t)pc);
        db_searched = 1;
    }
#endif
    if((sig==X64_SIGSEGV || sig==X64_SIGBUS) && box64_quit) {
        printf_log(LOG_INFO, "Sigfault/Segbus while quitting, exiting silently\n");
        _exit(box64_exit_code);    // Hack, segfault while quiting, exit silently
    }
    static int old_code = -1;
    static void* old_pc = 0;
    static void* old_addr = 0;
    static int old_tid = 0;
    static uint32_t old_prot = 0;
    int mapped = memExist((uintptr_t)addr);
    const char* signame = (sig==X64_SIGSEGV)?"SIGSEGV":((sig==X64_SIGBUS)?"SIGBUS":((sig==X64_SIGILL)?"SIGILL":"SIGABRT"));
    rsp = (void*)R_RSP;
#if defined(DYNAREC)
    if(db && CONTEXT_REG(p, xEmu)>0x10000) {
        emu = (x64emu_t*)CONTEXT_REG(p, xEmu);
    }
    if(db) {
        rsp = (void*)CONTEXT_REG(p, xRSP);
    }
#endif //DYNAREC
    if(!db && (sig==X64_SIGSEGV) && ((uintptr_t)addr==(x64pc-1)))
        x64pc--;
    trace_guest_fault_ip(emu, "box64_before_override", sig, info, pc, x64pc, db);
    if(!db && guest_data_fault_uses_fault_ip(emu, sig, info, pc, db))
        x64pc = box64_guest_fault_ip;
    else if(!db) {
        uintptr_t bridge_rip = 0;
        uintptr_t bridge_rsp = 0;
        if(bridge_fault_get_resume(emu, x64pc, (uintptr_t)rsp, &bridge_rip, &bridge_rsp)) {
            x64pc = bridge_rip;
            rsp = (void*)bridge_rsp;
        }
    }
    trace_guest_fault_ip(emu, "box64_after_override", sig, info, pc, x64pc, db);
    if((sig==X64_SIGSEGV) && (info->si_code == SEGV_ACCERR) && ((prot&~PROT_CUSTOM)==(PROT_READ|PROT_WRITE) || (prot&~PROT_CUSTOM)==(PROT_READ|PROT_WRITE|PROT_EXEC))) {
        static uintptr_t old_addr = 0;
        #ifdef DYNAREC
        if(prot==(PROT_READ|PROT_WRITE|PROT_EXEC))
            if(cleanDBFromAddressRange(((uintptr_t)addr)&~(box64_pagesize-1), box64_pagesize, 0)) {
                printf_log(/*LOG_DEBUG*/LOG_INFO, "%04d| Strange SIGSEGV with Access error on %p for %p with DynaBlock(s) in range, db=%p, Lock=0x%x)\n", tid, pc, addr, db, Locks);
                refreshProtection((uintptr_t)addr);
                relockMutex(Locks);
                return;
            }
        #endif
        printf_log(/*LOG_DEBUG*/LOG_INFO, "%04d| Strange SIGSEGV with Access error on %p for %p%s, db=%p, prot=0x%x (old_addr=%p, Lock=0x%x)\n", tid, pc, addr, mapped?" mapped":"", db, prot, (void*)old_addr, Locks);
        if(!(old_addr==(uintptr_t)addr && old_prot==prot) || mapped) {
            old_addr = (uintptr_t)addr;
            old_prot = prot;
            refreshProtection(old_addr);
            relockMutex(Locks);
            sched_yield();  // give time to the other process
            return; // that's probably just a multi-task glitch, like seen in terraria
        }
        old_addr = 0;
    }
    old_code = info->si_code;
    old_pc = pc;
    old_addr = addr;
    old_tid = tid;
    old_prot = prot;
    const char* name = NULL;
    const char* x64name = NULL;
    if (log_minimum<=BOX64ENV(log)) {
        signal_jmpbuf_active = 1;
        if(sigsetjmp(SIG_JMPBUF, 1)) {
            // segfault while gathering function name...
            name = "???";
        } else
            name = GetNativeName(pc, 1);
        signal_jmpbuf_active = 0;
    }
    // Adjust RIP for special case of NULL function run
    if(sig==X64_SIGSEGV && R_RIP==0x1 && (uintptr_t)info->si_addr==0x0)
        R_RIP = 0x0;
    if(log_minimum<=BOX64ENV(log)) {
        elfheader_t* elf = FindElfAddress(my_context, x64pc);
        {
            signal_jmpbuf_active = 1;
            if(sigsetjmp(SIG_JMPBUF, 1)) {
                // segfault while gathering function name...
                x64name = "?";
            } else
                x64name = getAddrFunctionName(x64pc);
            signal_jmpbuf_active = 0;
        }
    }
    if(BOX64ENV(jitgdb)) {
        pid_t pid = getpid();
        int v = vfork(); // is this ok in a signal handler???
        if(v<0) {
            printf("Error while forking, cannot launch gdb (errp%d/%s)\n", errno, strerror(errno));
        } else if(v) {
            // parent process, the one that have the segfault
            volatile int waiting = 1;
            printf("Waiting for %s (pid %d)...\n", (BOX64ENV(jitgdb)==2)?"gdbserver":"gdb", pid);
            while(waiting) {
                // using gdb, use "set waiting=0" to stop waiting...
                usleep(1000);
            }
        } else {
            char myarg[50] = {0};
            sprintf(myarg, "%d", pid);
            if(BOX64ENV(jitgdb)==2)
                execlp("gdbserver", "gdbserver", "127.0.0.1:1234", "--attach", myarg, (char*)NULL);
            else if(BOX64ENV(jitgdb)==3)
                execlp("lldb", "lldb", "-p", myarg, (char*)NULL);
            else
                execlp("gdb", "gdb", "-pid", myarg, (char*)NULL);
            exit(-1);
        }
    }
    print_rolling_log(log_minimum);

    if((BOX64ENV(showbt) || sig==X64_SIGABRT) && log_minimum<=BOX64ENV(log)) {
        // show native bt
        ShowNativeBT(log_minimum);

#define BT_BUF_SIZE 100
        int nptrs;
        void *buffer[BT_BUF_SIZE];
        char **strings;

        extern int my_backtrace_ip(x64emu_t* emu, void** buffer, int size);   // in wrappedlibc
        extern char** my_backtrace_symbols(x64emu_t* emu, uintptr_t* buffer, int size);
        // save and set real RIP/RSP
        #define GO(A) uintptr_t old_##A = R_##A;
        GO(RAX);
        GO(RBX);
        GO(RCX);
        GO(RDX);
        GO(RBP);
        GO(RSP);
        GO(RDI);
        GO(RSI);
        GO(R8);
        GO(R9);
        GO(R10);
        GO(R11);
        GO(R12);
        GO(R13);
        GO(R14);
        GO(R15);
        GO(RIP);
        #undef GO
        #ifdef DYNAREC
        if(db)
            copyUCTXreg2Emu(emu, p, x64pc);
        #endif
        nptrs = my_backtrace_ip(emu, buffer, BT_BUF_SIZE);
        strings = my_backtrace_symbols(emu, (uintptr_t*)buffer, nptrs);
        if(strings) {
            for (int j = 0; j < nptrs; j++)
                printf_log(log_minimum, "EmulatedBT: %s\n", strings[j]);
            free(strings);
        } else
            printf_log(log_minimum, "EmulatedBT: none\n");
        #define GO(A) R_##A = old_##A
        GO(RAX);
        GO(RBX);
        GO(RCX);
        GO(RDX);
        GO(RBP);
        GO(RSP);
        GO(RDI);
        GO(RSI);
        GO(R8);
        GO(R9);
        GO(R10);
        GO(R11);
        GO(R12);
        GO(R13);
        GO(R14);
        GO(R15);
        GO(RIP);
        #undef GO
    }
    if(log_minimum<=BOX64ENV(log)) {
        static const char* reg_name[] = {"RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", " R8", " R9","R10","R11", "R12","R13","R14","R15"};
        static const char* seg_name[] = {"ES", "CS", "SS", "DS", "FS", "GS"};
        int shown_regs = 0;
#ifdef DYNAREC
        #ifdef GDBJIT
        if(db && BOX64ENV(dynarec_gdbjit) == 3) GdbJITBlockReady(db->gdbjit_block);
        #endif
        uint32_t hash = 0;
        if(db)
            hash = X31_hash_code(db->x64_addr, db->x64_size);
        printf_log(log_minimum, "%04d|%s @%p (%s) (x64pc=%p/\"%s\", rsp=%p, stack=%p:%p own=%p fp=%p), for accessing %p (code=%d/prot=%x), db=%p(%p:%p/%p:%p/%s:%s, hash:%x/%x) handler=%p",
            GetTID(), signame, pc, name, (void*)x64pc, x64name?:"???", rsp,
            emu->init_stack, emu->init_stack+emu->size_stack, emu->stack2free, (void*)R_RBP,
            addr, info->si_code,
            prot, db, db?db->block:0, db?(db->block+db->size):0,
            db?db->x64_addr:0, db?(db->x64_addr+db->x64_size):0,
            getAddrFunctionName((uintptr_t)(db?db->x64_addr:0)),
            (db && (db->hash!=hash))?"dirty":((db?getNeedTest((uintptr_t)db->x64_addr):0)?"needs_test":"clean"), db?db->hash:0, hash,
            (void*)my_context->signals[sig]);
            if(db) {
                shown_regs = 1;
                for (int i=0; i<16; ++i) {
                    if(!(i%4)) printf_log_prefix(0, log_minimum, "\n");
                    printf_log_prefix(0, log_minimum, "%s:0x%016llx ", reg_name[i], CONTEXT_REG(p, TO_NAT(i)));
                }
                printf_log_prefix(0, log_minimum, "\n");
                for (int i=0; i<6; ++i)
                    printf_log_prefix(0, log_minimum, "%s:0x%04x ", seg_name[i], emu->segs[i]);
                printf_log_prefix(0, log_minimum, "FSBASE=%p ", emu->segs_offs[_FS]);
                printf_log_prefix(0, log_minimum, "GSBASE=%p", emu->segs_offs[_GS]);
            }
            if(rsp!=addr && getProtection((uintptr_t)rsp-4*8) && getProtection((uintptr_t)rsp+4*8))
                for (int i=-4; i<4; ++i) {
                    printf_log_prefix(0, log_minimum, "%sRSP%c0x%02x:0x%016lx", (i%4)?" ":"\n", i<0?'-':'+', abs(i)*8, *(uintptr_t*)(rsp+i*8));
                }
#else
        printf_log(log_minimum, "%04d|%s @%p (%s) (x64pc=%p/\"%s\", rsp=%p), for accessing %p (code=%d)", GetTID(), signame, pc, name, (void*)x64pc, x64name?:"???", rsp, addr, info->si_code);
#endif
        if(!shown_regs) {
            for (int i=0; i<16; ++i) {
                if(!(i%4)) printf_log_prefix(0, log_minimum, "\n");
                printf_log_prefix(0, log_minimum, "%s:0x%016llx ", reg_name[i], emu->regs[i].q[0]);
            }
            for (int i=0; i<6; ++i)
                printf_log_prefix(0, log_minimum, "%s:0x%04x ", seg_name[i], emu->segs[i]);
            printf_log_prefix(0, log_minimum, "FSBASE=%p ", emu->segs_offs[_FS]);
            printf_log_prefix(0, log_minimum, "GSBASE=%p", emu->segs_offs[_GS]);
            printf_log_prefix(0, log_minimum, "\n");
        }
        zydis_dec_t* dec = emu->segs[_CS] == 0x23 ? my_context->dec32 : my_context->dec;
        if(sig==X64_SIGILL) {
            if(!db) {
                const char* fnc = getAddrFunctionName((uintptr_t)pc);
                if(fnc) printf_log_prefix(0, log_minimum, "pc=%p: %s ", pc, fnc);
            }
            printf_log_prefix(0, log_minimum, " opcode=%02X %02X %02X %02X %02X %02X %02X %02X ", ((uint8_t*)pc)[0], ((uint8_t*)pc)[1], ((uint8_t*)pc)[2], ((uint8_t*)pc)[3], ((uint8_t*)pc)[4], ((uint8_t*)pc)[5], ((uint8_t*)pc)[6], ((uint8_t*)pc)[7]);
            if (dec)
                printf_log_prefix(0, log_minimum, "(%s)\n", DecodeX64Trace(dec, x64pc, 1));
            else
                printf_log_prefix(0, log_minimum, "(%02X %02X %02X %02X %02X)\n", ((uint8_t*)x64pc)[0], ((uint8_t*)x64pc)[1], ((uint8_t*)x64pc)[2], ((uint8_t*)x64pc)[3], ((uint8_t*)x64pc)[4]);
        } else if(sig==X64_SIGBUS || (sig==X64_SIGSEGV && (x64pc!=(uintptr_t)addr) && (pc!=addr) && (getProtection_fast_effective(x64pc)&PROT_READ) && (getProtection_fast_effective((uintptr_t)pc)&PROT_READ))) {
            uintptr_t fault_addr = (uintptr_t)addr;
            int guest_decode_crosses_fault = (sig==X64_SIGSEGV) && fault_addr && (fault_addr>x64pc) && (fault_addr<(x64pc+16)) && !(getProtection_fast_effective(fault_addr)&PROT_READ);
            if (dec && !guest_decode_crosses_fault)
                printf_log_prefix(0, log_minimum, " %sopcode=%s; native opcode=%08x\n", (emu->segs[_CS] == 0x23) ? "x86" : "x64", DecodeX64Trace(dec, x64pc, 1), *(uint32_t*)pc);
            else if (!guest_decode_crosses_fault)
                printf_log_prefix(0, log_minimum, " %sopcode=%02X %02X %02X %02X %02X %02X %02X %02X (opcode=%08x)\n", (emu->segs[_CS] == 0x23) ? "x86" : "x64", ((uint8_t*)x64pc)[0], ((uint8_t*)x64pc)[1], ((uint8_t*)x64pc)[2], ((uint8_t*)x64pc)[3], ((uint8_t*)x64pc)[4], ((uint8_t*)x64pc)[5], ((uint8_t*)x64pc)[6], ((uint8_t*)x64pc)[7], *(uint32_t*)pc);
            else
                printf_log_prefix(0, log_minimum, " %sopcode decode skipped: fault crosses unreadable page at %p; native opcode=%08x\n", (emu->segs[_CS] == 0x23) ? "x86" : "x64", (void*)fault_addr, *(uint32_t*)pc);
        } else {
            printf_log_prefix(0, log_minimum, "\n");
        }
    }
    relockMutex(Locks);
    if(my_context->signals[sig] && my_context->signals[sig]!=1) {
        my_sigactionhandler_oldcode(emu, sig, my_context->is_sigaction[sig]?0:1, info, ucntx, &old_code, db, x64pc);
        return;
    }
    // no handler
    // set default and that's it, instruction will restart and default segfault handler will be called...
    if(my_context->signals[sig]!=1 || sig==X64_SIGSEGV || sig==X64_SIGILL || sig==X64_SIGFPE || sig==X64_SIGABRT) {
        signal(signal_from_x64(sig), (void*)my_context->signals[sig]);
    }
}

void my_sigactionhandler(int32_t sig, siginfo_t* info, void * ucntx)
{
    sig = signal_to_x64(sig);
    x64emu_t* emu = thread_get_emu_no_create();
    if (defer_signal(emu, sig, info))
        return;
    void* pc = NULL;
    #ifdef DYNAREC
    ucontext_t *p = (ucontext_t *)ucntx;
    pc = (void*)CONTEXT_PC(p);
    #endif
    dynablock_t* db = FindDynablockFromNativeAddress(pc);
    if (!emu) emu = thread_get_emu();
    uintptr_t x64pc = R_RIP;
    if(db)
        x64pc = getX64Address(db, (uintptr_t)pc);
    if(!db && guest_data_fault_uses_fault_ip(emu, sig, info, pc, db))
        x64pc = box64_guest_fault_ip;
    else if(!db) {
        uintptr_t bridge_rip = 0;
        uintptr_t bridge_rsp = 0;
        if(bridge_fault_get_resume(emu, x64pc, R_RSP, &bridge_rip, &bridge_rsp))
            x64pc = bridge_rip;
    }
    #ifdef DYNAREC
    if(db && !x64pc) {
        printf_log(LOG_INFO, "Warning, ingnoring incoherent dynablock found for address %p (opcode=%x). db=%p(x64_addr=%p-%p, block:%p-%p)\n", pc, *(uint32_t*)pc, db, (void*)db->x64_addr, (void*)db->x64_addr+db->x64_size, db->actual_block, db->actual_block+db->size);
        db = NULL;
        x64pc = R_RIP;
    }
    #endif
    if(BOX64ENV(showsegv) && (sig!=10 || BOX64ENV(log)>LOG_INFO)) {
        printf_log(LOG_INFO, "%04d|sigaction handler for sig %d, pc=%p, x64pc=%p, db=%p%s", GetTID(), sig, pc, x64pc, db, db?"":"\n");
        #ifdef DYNAREC
        if(db)
            printf_log_prefix(0, LOG_INFO, "(x64_addr=%p-%p, block:%p-%p)\n", (void*)db->x64_addr, (void*)db->x64_addr+db->x64_size, db->actual_block, db->actual_block+db->size);
        #endif
    }
    my_sigactionhandler_oldcode(emu, sig, 0, info, ucntx, NULL, db, x64pc);
}
#define MY_SIGHANDLER ((signum==X64_SIGSEGV || signum==X64_SIGBUS || signum==X64_SIGILL || signum==X64_SIGABRT)?my_box64signalhandler:my_sigactionhandler)
EXPORT sighandler_t my_signal(x64emu_t* emu, int signum, sighandler_t handler)
{
    if(signum<0 || signum>MAX_SIGNAL)
        return SIG_ERR;

    if(signum==X64_SIGSEGV && emu->context->no_sigsegv)
        return 0;

    // create a new handler
    my_context->signals[signum] = (uintptr_t)handler;
    my_context->is_sigaction[signum] = 0;
    my_context->restorer[signum] = 0;
    my_context->onstack[signum] = 0;

    if(signum==X64_SIGSEGV || signum==X64_SIGBUS || signum==X64_SIGILL || signum==X64_SIGABRT)
        return 0;

    if(handler!=NULL && handler!=(sighandler_t)1) {
        struct sigaction newact = {0};
        struct sigaction oldact = {0};
        newact.sa_flags = 0x04;
        newact.sa_sigaction = MY_SIGHANDLER;
        if(sigaction(signal_from_x64(signum), &newact, &oldact)<0)
            return SIG_ERR;
        return oldact.sa_handler;
    } else
        return signal(signal_from_x64(signum), handler);
}
EXPORT sighandler_t my___sysv_signal(x64emu_t* emu, int signum, sighandler_t handler) __attribute__((alias("my_signal")));
EXPORT sighandler_t my_sysv_signal(x64emu_t* emu, int signum, sighandler_t handler) __attribute__((alias("my_signal")));    // not completely exact

int EXPORT my_sigaction(x64emu_t* emu, int signum, const x64_sigaction_t *act, x64_sigaction_t *oldact)
{
    printf_log(LOG_DEBUG, "Sigaction(signum=%d, act=%p(f=%p, flags=0x%x), old=%p)\n", signum, act, act?act->_u._sa_handler:NULL, act?act->sa_flags:0, oldact);
    if(signum<0 || signum>MAX_SIGNAL) {
        errno = EINVAL;
        return -1;
    }

    if(signum==X64_SIGSEGV && emu->context->no_sigsegv)
        return 0;

    if(signum==X64_SIGILL && emu->context->no_sigill)
        return 0;
    struct sigaction newact = {0};
    struct sigaction old = {0};
    uintptr_t old_handler = my_context->signals[signum];
    if(act) {
        newact.sa_mask = act->sa_mask;
        newact.sa_flags = act->sa_flags&~0x04000000;  // No sa_restorer...
        if(act->sa_flags&0x04) {
            my_context->signals[signum] = (uintptr_t)act->_u._sa_sigaction;
            my_context->is_sigaction[signum] = 1;
            if(act->_u._sa_handler!=NULL && act->_u._sa_handler!=(sighandler_t)1) {
                newact.sa_sigaction = MY_SIGHANDLER;
            } else
                newact.sa_sigaction = act->_u._sa_sigaction;
        } else {
            my_context->signals[signum] = (uintptr_t)act->_u._sa_handler;
            my_context->is_sigaction[signum] = 0;
            if(act->_u._sa_handler!=NULL && act->_u._sa_handler!=(sighandler_t)1) {
                newact.sa_flags|=0x04;
                newact.sa_sigaction = MY_SIGHANDLER;
            } else
                newact.sa_handler = act->_u._sa_handler;
        }
        my_context->restorer[signum] = (act->sa_flags&0x04000000)?(uintptr_t)act->sa_restorer:0;
        my_context->onstack[signum] = (act->sa_flags&SA_ONSTACK)?1:0;
    }
    int ret = 0;
    if(signum!=X64_SIGSEGV && signum!=X64_SIGBUS && signum!=X64_SIGILL && signum!=X64_SIGABRT)
        ret = sigaction(signal_from_x64(signum), act?&newact:NULL, oldact?&old:NULL);
    if(oldact) {
        oldact->sa_flags = old.sa_flags;
        oldact->sa_mask = old.sa_mask;
        if(old.sa_flags & 0x04)
            oldact->_u._sa_sigaction = old.sa_sigaction; //TODO should wrap...
        else
            oldact->_u._sa_handler = old.sa_handler;  //TODO should wrap...
        if((uintptr_t)oldact->_u._sa_sigaction == (uintptr_t)MY_SIGHANDLER && old_handler)
            oldact->_u._sa_sigaction = (void*)old_handler;
        oldact->sa_restorer = NULL; // no handling for now...
    }
    return ret;
}
int EXPORT my___sigaction(x64emu_t* emu, int signum, const x64_sigaction_t *act, x64_sigaction_t *oldact)
__attribute__((alias("my_sigaction")));

int EXPORT my_syscall_rt_sigaction(x64emu_t* emu, int signum, const x64_sigaction_restorer_t *act, x64_sigaction_restorer_t *oldact, int sigsetsize)
{
    printf_log(LOG_DEBUG, "Syscall/Sigaction(signum=%d, act=%p, old=%p, size=%d)\n", signum, act, oldact, sigsetsize);
    if(signum<0 || signum>MAX_SIGNAL) {
        errno = EINVAL;
        return -1;
    }

    if(signum==X64_SIGSEGV && emu->context->no_sigsegv)
        return 0;
    // TODO, how to handle sigsetsize>4?!
    if(signum==32 || signum==33) {
        // cannot use libc sigaction, need to use syscall!
        struct kernel_sigaction newact = {0};
        struct kernel_sigaction old = {0};
        if(act) {
            printf_log(LOG_DEBUG, " New (kernel) action flags=0x%x mask=0x%lx\n", act->sa_flags, *(uint64_t*)&act->sa_mask);
            memcpy(&newact.sa_mask, &act->sa_mask, (sigsetsize>16)?16:sigsetsize);
            newact.sa_flags = act->sa_flags&~0x04000000;  // No sa_restorer...
            if(act->sa_flags&0x04) {
                my_context->signals[signum] = (uintptr_t)act->_u._sa_sigaction;
                my_context->is_sigaction[signum] = 1;
                if(act->_u._sa_handler!=NULL && act->_u._sa_handler!=(sighandler_t)1) {
                    newact.k_sa_handler = (void*)MY_SIGHANDLER;
                } else {
                    newact.k_sa_handler = (void*)act->_u._sa_sigaction;
                }
            } else {
                my_context->signals[signum] = (uintptr_t)act->_u._sa_handler;
                my_context->is_sigaction[signum] = 0;
                if(act->_u._sa_handler!=NULL && act->_u._sa_handler!=(sighandler_t)1) {
                    newact.sa_flags|=0x4;
                    newact.k_sa_handler = (void*)MY_SIGHANDLER;
                } else {
                    newact.k_sa_handler = act->_u._sa_handler;
                }
            }
            my_context->restorer[signum] = (act->sa_flags&0x04000000)?(uintptr_t)act->sa_restorer:0;
        }

        if(oldact) {
            old.sa_flags = oldact->sa_flags;
            memcpy(&old.sa_mask, &oldact->sa_mask, (sigsetsize>16)?16:sigsetsize);
        }

        int ret = syscall(__NR_rt_sigaction, signum, act?&newact:NULL, oldact?&old:NULL, (sigsetsize>16)?16:sigsetsize);
        if(oldact && ret==0) {
            oldact->sa_flags = old.sa_flags;
            memcpy(&oldact->sa_mask, &old.sa_mask, (sigsetsize>16)?16:sigsetsize);
            if(old.sa_flags & 0x04)
                oldact->_u._sa_sigaction = (void*)old.k_sa_handler; //TODO should wrap...
            else
                oldact->_u._sa_handler = old.k_sa_handler;  //TODO should wrap...
        }
        return ret;
    } else {
        // using libc sigaction
        struct sigaction newact = {0};
        struct sigaction old = {0};
        if(act) {
            printf_log(LOG_DEBUG, " New action for signal #%d flags=0x%x mask=0x%lx\n", signum, act->sa_flags, *(uint64_t*)&act->sa_mask);
            newact.sa_mask = act->sa_mask;
            newact.sa_flags = act->sa_flags&~0x04000000;  // No sa_restorer...
            if(act->sa_flags&0x04) {
                if(act->_u._sa_handler!=NULL && act->_u._sa_handler!=(sighandler_t)1) {
                    my_context->signals[signum] = (uintptr_t)act->_u._sa_sigaction;
                    newact.sa_sigaction = MY_SIGHANDLER;
                } else {
                    newact.sa_sigaction = act->_u._sa_sigaction;
                }
            } else {
                if(act->_u._sa_handler!=NULL && act->_u._sa_handler!=(sighandler_t)1) {
                    my_context->signals[signum] = (uintptr_t)act->_u._sa_handler;
                    my_context->is_sigaction[signum] = 0;
                    newact.sa_sigaction = MY_SIGHANDLER;
                    newact.sa_flags|=0x4;
                } else {
                    newact.sa_handler = act->_u._sa_handler;
                }
            }
            my_context->restorer[signum] = (act->sa_flags&0x04000000)?(uintptr_t)act->sa_restorer:0;
        }

        if(oldact) {
            old.sa_flags = oldact->sa_flags;
            old.sa_mask = oldact->sa_mask;
        }
        int ret = 0;

        if(signum!=X64_SIGSEGV && signum!=X64_SIGBUS && signum!=X64_SIGILL && signum!=X64_SIGABRT)
            ret = sigaction(signal_from_x64(signum), act?&newact:NULL, oldact?&old:NULL);
        if(oldact && ret==0) {
            oldact->sa_flags = old.sa_flags;
            memcpy(&oldact->sa_mask, &old.sa_mask, (sigsetsize>8)?8:sigsetsize);
            if(old.sa_flags & 0x04)
                oldact->_u._sa_sigaction = old.sa_sigaction; //TODO should wrap...
            else
                oldact->_u._sa_handler = old.sa_handler;  //TODO should wrap...
        }
        return ret;
    }
}

EXPORT sighandler_t my_sigset(x64emu_t* emu, int signum, sighandler_t handler)
{
    signum = signal_from_x64(signum);
    // emulated SIG_HOLD
    if(handler == (sighandler_t)2) {
        x64_sigaction_t oact;
        sigset_t nset;
        sigset_t oset;
        if (sigemptyset (&nset) < 0)
            return (sighandler_t)-1;
        if (sigaddset (&nset, signum) < 0)
            return (sighandler_t)-1;
        if (sigprocmask (SIG_BLOCK, &nset, &oset) < 0)
            return (sighandler_t)-1;
        if (sigismember (&oset, signum))
            return (sighandler_t)2;
        if (my_sigaction (emu, signum, NULL, &oact) < 0)
            return (sighandler_t)-1;
        return oact._u._sa_handler;
    }
    return my_signal(emu, signum, handler);
}

EXPORT int my_getcontext(x64emu_t* emu, void* ucp)
{
//    printf_log(LOG_NONE, "Warning: call to partially implemented getcontext\n");
    x64_ucontext_t *u = (x64_ucontext_t*)ucp;
    // stack traking
    u->uc_stack.ss_sp = NULL;
    u->uc_stack.ss_size = 0;    // this need to filled
    // get general register
    u->uc_mcontext.gregs[X64_RAX] = R_RAX;
    u->uc_mcontext.gregs[X64_RCX] = R_RCX;
    u->uc_mcontext.gregs[X64_RDX] = R_RDX;
    u->uc_mcontext.gregs[X64_RDI] = R_RDI;
    u->uc_mcontext.gregs[X64_RSI] = R_RSI;
    u->uc_mcontext.gregs[X64_RBP] = R_RBP;
    u->uc_mcontext.gregs[X64_RIP] = *(uint64_t*)R_RSP;
    u->uc_mcontext.gregs[X64_RSP] = R_RSP+sizeof(uintptr_t);
    u->uc_mcontext.gregs[X64_RBX] = R_RBX;
    u->uc_mcontext.gregs[X64_R8] = R_R8;
    u->uc_mcontext.gregs[X64_R9] = R_R9;
    u->uc_mcontext.gregs[X64_R10] = R_R10;
    u->uc_mcontext.gregs[X64_R11] = R_R11;
    u->uc_mcontext.gregs[X64_R12] = R_R12;
    u->uc_mcontext.gregs[X64_R13] = R_R13;
    u->uc_mcontext.gregs[X64_R14] = R_R14;
    u->uc_mcontext.gregs[X64_R15] = R_R15;
    // get segments
    u->uc_mcontext.gregs[X64_CSGSFS] = ((uint64_t)(R_CS)) | (((uint64_t)(R_GS))<<16) | (((uint64_t)(R_FS))<<32) | (((uint64_t)(R_SS))<<48);
    // get FloatPoint status
    u->uc_mcontext.fpregs = ucp + 408;
    fpu_savenv(emu, (void*)u->uc_mcontext.fpregs, 1);
    *(uint32_t*)(ucp + 432) = emu->mxcsr.x32;

    // get signal mask
    sigprocmask(SIG_SETMASK, NULL, (sigset_t*)&u->uc_sigmask);

    return 0;
}

EXPORT int my_setcontext(x64emu_t* emu, void* ucp)
{
//    printf_log(LOG_NONE, "Warning: call to partially implemented setcontext\n");
    x64_ucontext_t *u = (x64_ucontext_t*)ucp;
    // stack tracking
    emu->init_stack = u->uc_stack.ss_sp;
    emu->size_stack = u->uc_stack.ss_size;
    // set general register
    R_RAX = u->uc_mcontext.gregs[X64_RAX];
    R_RCX = u->uc_mcontext.gregs[X64_RCX];
    R_RDX = u->uc_mcontext.gregs[X64_RDX];
    R_RDI = u->uc_mcontext.gregs[X64_RDI];
    R_RSI = u->uc_mcontext.gregs[X64_RSI];
    R_RBP = u->uc_mcontext.gregs[X64_RBP];
    R_RIP = u->uc_mcontext.gregs[X64_RIP];
    R_RSP = u->uc_mcontext.gregs[X64_RSP];
    R_RBX = u->uc_mcontext.gregs[X64_RBX];
    R_R8  = u->uc_mcontext.gregs[X64_R8];
    R_R9  = u->uc_mcontext.gregs[X64_R9];
    R_R10 = u->uc_mcontext.gregs[X64_R10];
    R_R11 = u->uc_mcontext.gregs[X64_R11];
    R_R12 = u->uc_mcontext.gregs[X64_R12];
    R_R13 = u->uc_mcontext.gregs[X64_R13];
    R_R14 = u->uc_mcontext.gregs[X64_R14];
    R_R15 = u->uc_mcontext.gregs[X64_R15];
    // get segments
    R_CS = (u->uc_mcontext.gregs[X64_CSGSFS]>> 0)&0xffff;
    R_GS = (u->uc_mcontext.gregs[X64_CSGSFS]>>16)&0xffff;
    R_FS = (u->uc_mcontext.gregs[X64_CSGSFS]>>32)&0xffff;
    R_SS = (u->uc_mcontext.gregs[X64_CSGSFS]>>48)&0xffff;
    // set FloatPoint status
    fpu_loadenv(emu, (void*)u->uc_mcontext.fpregs, 1);
    emu->mxcsr.x32 = *(uint32_t*)(ucp + 432);
    // set signal mask
    sigprocmask(SIG_SETMASK, (sigset_t*)&u->uc_sigmask, NULL);
    errno = 0;

    return R_EAX;
}
void vFEv(x64emu_t *emu, uintptr_t fnc);
EXPORT void my_start_context(x64emu_t* emu)
{
    // this is call indirectly by swapcontext from a makecontext, and will link context or just exit
    x64_ucontext_t *u = *(x64_ucontext_t**)R_RBX;
    if(u)
        my_setcontext(emu, u);
    else
        emu->quit = 1;
}

EXPORT void my_makecontext(x64emu_t* emu, void* ucp, void* fnc, int32_t argc, int64_t* argv)
{
//    printf_log(LOG_NONE, "Warning: call to unimplemented makecontext\n");
    x64_ucontext_t *u = (x64_ucontext_t*)ucp;
    // setup stack
    uintptr_t* rsp = (uintptr_t*)(u->uc_stack.ss_sp + u->uc_stack.ss_size - sizeof(uintptr_t));
    // setup the function
    u->uc_mcontext.gregs[X64_RIP] = (intptr_t)fnc;
    // setup return to private start_context uc_link
    *rsp = (uintptr_t)u->uc_link;
    u->uc_mcontext.gregs[X64_RBX] = (uintptr_t)rsp;
    --rsp;
    // setup args
    int n = 3;
    int j = 0;
    int regs_abi[] = {_DI, _SI, _DX, _CX, _R8, _R9};
    for (int i=0; i<argc; ++i) {
        // get value first
        uint32_t v;
        if(n<6)
            v = emu->regs[regs_abi[n++]].dword[0];
        else
            v = argv[j++];
        // push value
        switch(i) {
            case 0: u->uc_mcontext.gregs[X64_RDI] = v; break;
            case 1: u->uc_mcontext.gregs[X64_RSI] = v; break;
            case 2: u->uc_mcontext.gregs[X64_RDX] = v; break;
            case 3: u->uc_mcontext.gregs[X64_RCX] = v; break;
            case 4: u->uc_mcontext.gregs[X64_R8] = v; break;
            case 5: u->uc_mcontext.gregs[X64_R9] = v; break;
            default:
                --rsp;
                *rsp = argv[(argc-1)-i];
        }
    }
    // push the return value
    --rsp;
    *rsp = AddCheckBridge(my_context->system, vFEv, my_start_context, 0, "my_start_context");//my_context->exit_bridge;
    u->uc_mcontext.gregs[X64_RSP] = (uintptr_t)rsp;
}

void box64_abort() {
    if(BOX64ENV(showbt) && LOG_INFO<=BOX64ENV(log)) {
            // show native bt
            #define BT_BUF_SIZE 100
            int nptrs;
            void *buffer[BT_BUF_SIZE];
            char **strings;
            x64emu_t* emu = thread_get_emu();

#ifndef ANDROID
            nptrs = backtrace(buffer, BT_BUF_SIZE);
            strings = backtrace_symbols(buffer, nptrs);
            if(strings) {
                for (int j = 0; j < nptrs; j++)
                    printf_log(LOG_INFO, "NativeBT: %s\n", strings[j]);
                free(strings);
            } else
                printf_log(LOG_INFO, "NativeBT: none (%d/%s)\n", errno, strerror(errno));
#endif
            extern int my_backtrace_ip(x64emu_t* emu, void** buffer, int size);   // in wrappedlibc
            extern char** my_backtrace_symbols(x64emu_t* emu, uintptr_t* buffer, int size);
            nptrs = my_backtrace_ip(emu, buffer, BT_BUF_SIZE);
            strings = my_backtrace_symbols(emu, (uintptr_t*)buffer, nptrs);
            if(strings) {
                for (int j = 0; j < nptrs; j++)
                    printf_log(LOG_INFO, "EmulatedBT: %s\n", strings[j]);
                free(strings);
            } else
                printf_log(LOG_INFO, "EmulatedBT: none\n");
        }
    abort();
}


EXPORT int my_swapcontext(x64emu_t* emu, void* ucp1, void* ucp2)
{
//    printf_log(LOG_NONE, "Warning: call to unimplemented swapcontext\n");
    // grab current context in ucp1
    my_getcontext(emu, ucp1);
    // activate ucp2
    my_setcontext(emu, ucp2);
    return 0;
}

#ifdef USE_SIGNAL_MUTEX
static void atfork_child_dynarec_prot(void)
{
    #ifdef USE_CUSTOM_MUTEX
    native_lock_store(&mutex_dynarec_prot, 0);
    #else
    pthread_mutex_t tmp = PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP;
    memcpy(&mutex_dynarec_prot, &tmp, sizeof(mutex_dynarec_prot));
    #endif
}
#endif
void init_signal_helper(box64context_t* context)
{
    // setup signal handling
    for(int i=0; i<=MAX_SIGNAL; ++i) {
        context->signals[i] = 0;    // SIG_DFL
    }
    struct sigaction action = {0};
    action.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
    action.sa_sigaction = my_box64signalhandler;
    sigaction(SIGSEGV, &action, NULL);
    action.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
    action.sa_sigaction = my_box64signalhandler;
    sigaction(SIGBUS, &action, NULL);
    action.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
    action.sa_sigaction = my_box64signalhandler;
    sigaction(SIGILL, &action, NULL);
    action.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
    action.sa_sigaction = my_box64signalhandler;
    sigaction(SIGABRT, &action, NULL);

    pthread_once(&sigstack_key_once, sigstack_key_alloc);
#ifdef USE_SIGNAL_MUTEX
    atfork_child_dynarec_prot();
    pthread_atfork(NULL, NULL, atfork_child_dynarec_prot);
#endif
}

void fini_signal_helper()
{
    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    signal(SIGILL, SIG_DFL);
    signal(SIGABRT, SIG_DFL);
}

#ifdef NEED_SIG_CONV
int signal_to_x64(int sig)
{
    #define GO(A) case A: return X64_##A;
    switch(sig) {
        SUPER_SIGNAL
    }
    #undef GO
    return sig;
}
int signal_from_x64(int sig)
{
    #define GO(A) case X64_##A: return A;
    switch(sig) {
        SUPER_SIGNAL
    }
    #undef GO
    return sig;
}
#endif
