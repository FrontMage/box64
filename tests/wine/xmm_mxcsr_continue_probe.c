#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <xmmintrin.h>

static volatile LONG handler_count = 0;
static volatile LONG handler_modified = 0;
static DWORD64 continue_rip = 0;
static FILE* g_log;
static volatile LONG continuation_hits = 0;

static void probe_log(const char* fmt, ...)
{
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    if (g_log) {
        fputs(line, g_log);
        fflush(g_log);
    }
    fputs(line, stdout);
    fflush(stdout);
}

static const uint64_t expected_xmm0[2] __attribute__((aligned(16))) = {
    0x1122334455667788ULL,
    0x99aabbccddeeff00ULL,
};
static const unsigned expected_mxcsr = 0x1fc0;

__attribute__((noinline)) static int continuation_func(void)
{
    uint64_t observed_xmm0[2] __attribute__((aligned(16))) = {0, 0};
    unsigned observed_mxcsr;
    int xmm_ok;
    int mxcsr_ok;

    InterlockedIncrement(&continuation_hits);
    __asm__ __volatile__("movdqa %%xmm0, %0" : "=m"(observed_xmm0[0]) : : "memory");
    observed_mxcsr = _mm_getcsr();
    xmm_ok = observed_xmm0[0] == expected_xmm0[0] && observed_xmm0[1] == expected_xmm0[1];
    mxcsr_ok = observed_mxcsr == expected_mxcsr;

    probe_log("XMM_MXCSR_PROBE continuation count=%ld modified=%ld hits=%ld xmm0=%016llx:%016llx expected=%016llx:%016llx mxcsr=0x%08x expected_mxcsr=0x%08x xmm_ok=%d mxcsr_ok=%d\n",
        handler_count,
        handler_modified,
        continuation_hits,
        (unsigned long long)observed_xmm0[1],
        (unsigned long long)observed_xmm0[0],
        (unsigned long long)expected_xmm0[1],
        (unsigned long long)expected_xmm0[0],
        observed_mxcsr,
        expected_mxcsr,
        xmm_ok,
        mxcsr_ok);
    MessageBoxA(NULL,
        (handler_count == 1 && handler_modified && xmm_ok && mxcsr_ok) ? "XMM_MXCSR_PROBE OK" : "XMM_MXCSR_PROBE FAILED",
        "XMM MXCSR Probe",
        MB_OK | ((handler_count == 1 && handler_modified && xmm_ok && mxcsr_ok) ? MB_ICONINFORMATION : MB_ICONERROR));
    ExitProcess((handler_count == 1 && handler_modified && xmm_ok && mxcsr_ok) ? 0 : 1);
    return 0;
}

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    LONG count = InterlockedIncrement(&handler_count);
    CONTEXT* ctx = ep->ContextRecord;

    probe_log("XMM_MXCSR_PROBE handler count=%ld code=0x%08lx address=%p flags=0x%08lx rip=0x%016llx rsp=0x%016llx continue_rip=0x%016llx mxcsr=0x%08lx xmm0=%016llx:%016llx\n",
        count,
        (unsigned long)ep->ExceptionRecord->ExceptionCode,
        ep->ExceptionRecord->ExceptionAddress,
        (unsigned long)(ctx ? ctx->ContextFlags : 0),
        (unsigned long long)(ctx ? ctx->Rip : 0),
        (unsigned long long)(ctx ? ctx->Rsp : 0),
        (unsigned long long)continue_rip,
        (unsigned long)(ctx ? ctx->MxCsr : 0),
        (unsigned long long)(ctx ? ctx->Xmm0.High : 0),
        (unsigned long long)(ctx ? ctx->Xmm0.Low : 0));
    if (!ctx || count != 1 || !continue_rip)
        return EXCEPTION_CONTINUE_SEARCH;

    ctx->ContextFlags |= CONTEXT_FLOATING_POINT;
    ctx->MxCsr = expected_mxcsr;
    ctx->Xmm0.Low = expected_xmm0[0];
    ctx->Xmm0.High = expected_xmm0[1];
    probe_log("XMM_MXCSR_PROBE set_rip old=0x%016llx new=0x%016llx set_mxcsr=0x%08x set_xmm0=%016llx:%016llx\n",
        (unsigned long long)ctx->Rip,
        (unsigned long long)continue_rip,
        expected_mxcsr,
        (unsigned long long)expected_xmm0[1],
        (unsigned long long)expected_xmm0[0]);
    ctx->Rip = continue_rip;
    handler_modified = 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    (void)instance;
    (void)prev;
    (void)cmdline;
    (void)show;

    static const uint64_t initial_xmm0[2] __attribute__((aligned(16))) = {
        0x0102030405060708ULL,
        0x1112131415161718ULL,
    };
    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\xmm_mxcsr_continue_probe.log", "w");

    PVOID veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) {
        char msg[256];
        probe_log("XMM_MXCSR_PROBE failed to install VEH err=%lu\n", GetLastError());
        snprintf(msg, sizeof(msg), "XMM_MXCSR_PROBE failed to install VEH err=%lu", GetLastError());
        MessageBoxA(NULL, msg, "XMM MXCSR Probe", MB_OK | MB_ICONERROR);
        return 2;
    }

    __asm__ __volatile__("movdqa %0, %%xmm0" : : "m"(initial_xmm0[0]) : "xmm0");
    _mm_setcsr(0x1f80);

    continue_rip = (DWORD64)(uintptr_t)continuation_func;
    probe_log("XMM_MXCSR_PROBE pretrap continue_rip=0x%016llx initial_mxcsr=0x%08x initial_xmm0=%016llx:%016llx\n",
        (unsigned long long)continue_rip,
        _mm_getcsr(),
        (unsigned long long)initial_xmm0[1],
        (unsigned long long)initial_xmm0[0]);
    __asm__ __volatile__(".byte 0xcc");

    probe_log("XMM_MXCSR_PROBE unexpected fallthrough count=%ld\n", handler_count);
    MessageBoxA(NULL, "XMM_MXCSR_PROBE unexpected fallthrough", "XMM MXCSR Probe", MB_OK | MB_ICONERROR);
    return 3;
}
