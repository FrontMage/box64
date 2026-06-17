#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>

static volatile LONG handler_count = 0;
static volatile LONG ok = 1;
static volatile DWORD continue_eip = 0;
static volatile DWORD expected_addr = 0;
static FILE* g_log;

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

__attribute__((noinline)) static int continuation_func(void)
{
    probe_log("WOW64_SW_BP_PROBE continuation count=%ld ok=%ld\n", handler_count, ok);
    MessageBoxA(NULL, ok ? "WOW64_SW_BP_PROBE OK" : "WOW64_SW_BP_PROBE FAILED",
        "WOW64 SW Breakpoint Probe", MB_OK | (ok ? MB_ICONINFORMATION : MB_ICONERROR));
    ExitProcess(ok ? 0 : 1);
    return ok ? 0 : 1;
}

__attribute__((naked,noinline)) static void swbp_trap(void)
{
    __asm__ __volatile__(
        "int3\n\t"
        "ret\n\t");
}

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    CONTEXT* ctx = ep->ContextRecord;
    EXCEPTION_RECORD* rec = ep->ExceptionRecord;
    LONG count = InterlockedIncrement(&handler_count);

    probe_log("WOW64_SW_BP_PROBE handler count=%ld code=0x%08lx address=0x%08lx eip=0x%08lx expected=0x%08lx continue=0x%08lx\n",
        count,
        (unsigned long)rec->ExceptionCode,
        (unsigned long)(uintptr_t)rec->ExceptionAddress,
        (unsigned long)(ctx ? ctx->Eip : 0),
        (unsigned long)expected_addr,
        (unsigned long)continue_eip);

    if (!ctx || count != 1 || !continue_eip)
        return EXCEPTION_CONTINUE_SEARCH;

    if (rec->ExceptionCode != EXCEPTION_BREAKPOINT) ok = 0;
    if ((DWORD)(uintptr_t)rec->ExceptionAddress != expected_addr) ok = 0;
    if (ctx->Eip != expected_addr) ok = 0;
    ctx->Eip = continue_eip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    PVOID veh;
    (void)instance; (void)prev; (void)cmdline; (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\wow64_sw_breakpoint_probe.log", "w");
    veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) return 2;

    continue_eip = (DWORD)(uintptr_t)continuation_func;
    expected_addr = (DWORD)(uintptr_t)swbp_trap;
    __asm__ __volatile__("" ::: "memory");
    probe_log("WOW64_SW_BP_PROBE pretrap expected=0x%08lx continue=0x%08lx\n",
        (unsigned long)expected_addr,
        (unsigned long)continue_eip);
    swbp_trap();
    probe_log("WOW64_SW_BP_PROBE unexpected fallthrough\n");
    ok = 0;
    return continuation_func();
}
