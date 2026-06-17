#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>

static volatile LONG handler_count = 0;
static volatile LONG ok = 1;
static volatile DWORD continue_eip = 0;
static volatile DWORD probe_site = 0;
static volatile DWORD expected_param0 = 0x11223344;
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
    probe_log("INT2D_PROBE continuation count=%ld ok=%ld\n", handler_count, ok);
    MessageBoxA(NULL, ok ? "INT2D_PROBE OK" : "INT2D_PROBE FAILED",
        "INT2D Probe", MB_OK | (ok ? MB_ICONINFORMATION : MB_ICONERROR));
    ExitProcess(ok ? 0 : 1);
    return ok ? 0 : 1;
}

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    CONTEXT* ctx = ep->ContextRecord;
    EXCEPTION_RECORD* rec = ep->ExceptionRecord;
    LONG count = InterlockedIncrement(&handler_count);
    ULONG_PTR info0 = rec->NumberParameters > 0 ? rec->ExceptionInformation[0] : 0;

    probe_log("INT2D_PROBE handler count=%ld code=0x%08lx address=0x%08lx eip=0x%08lx num=%lu info0=0x%08lx expected_addr=0x%08lx continue=0x%08lx\n",
        count,
        (unsigned long)rec->ExceptionCode,
        (unsigned long)(uintptr_t)rec->ExceptionAddress,
        (unsigned long)(ctx ? ctx->Eip : 0),
        (unsigned long)rec->NumberParameters,
        (unsigned long)info0,
        (unsigned long)probe_site,
        (unsigned long)continue_eip);

    if (!ctx || count != 1 || !continue_eip)
        return EXCEPTION_CONTINUE_SEARCH;

    if (rec->ExceptionCode != EXCEPTION_BREAKPOINT) ok = 0;
    if (rec->NumberParameters < 1 || info0 != expected_param0) ok = 0;
    /* Proton/Wine int2d semantics do not continue at the next high-level label.
     * The exception record reports the adjusted breakpoint address, while the
     * 32-bit context presented to the handler is backed up by one byte for the
     * software-breakpoint dispatcher path. */
    if ((DWORD)(uintptr_t)rec->ExceptionAddress != ctx->Eip + 1) ok = 0;
    if (ctx->Eip <= probe_site) ok = 0;

    ctx->Eip = continue_eip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    PVOID veh;
    (void)instance; (void)prev; (void)cmdline; (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\int2d_probe.log", "w");

    veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) return 2;

    continue_eip = (DWORD)(uintptr_t)continuation_func;
    __asm__ __volatile__("" ::: "memory");
    probe_log("INT2D_PROBE pretrap continue=0x%08lx param0=0x%08lx\n",
        (unsigned long)continue_eip, (unsigned long)expected_param0);
int2d_label:
    probe_site = (DWORD)(uintptr_t)&&int2d_label;
    __asm__ __volatile__(
        "movl %0, %%eax\n\t"
        ".byte 0xcd, 0x2d\n\t"
        :
        : "r"(expected_param0)
        : "eax", "memory");
    probe_log("INT2D_PROBE unexpected fallthrough at label=0x%08lx\n", (unsigned long)(uintptr_t)&&int2d_label);
    ok = 0;
after_int2d:
    return continuation_func();
}
