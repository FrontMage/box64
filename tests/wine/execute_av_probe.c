#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>

static FILE* g_log;
static volatile LONG g_handler_count = 0;
static volatile LONG g_ok = 0;
static void* g_exec_page = NULL;
static void* g_continuation = NULL;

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
    probe_log("EXECUTE_AV_PROBE continuation count=%ld ok=%ld exec_page=%p continuation=%p\n",
        g_handler_count, g_ok, g_exec_page, g_continuation);
    MessageBoxA(NULL,
        g_ok ? "EXECUTE_AV_PROBE OK" : "EXECUTE_AV_PROBE FAILED",
        "Execute AV Probe",
        MB_OK | (g_ok ? MB_ICONINFORMATION : MB_ICONERROR));
    ExitProcess(g_ok ? 0 : 1);
    return g_ok ? 0 : 1;
}

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    LONG count = InterlockedIncrement(&g_handler_count);
    EXCEPTION_RECORD* rec = ep->ExceptionRecord;
    CONTEXT* ctx = ep->ContextRecord;
    ULONG_PTR info0 = rec->NumberParameters > 0 ? rec->ExceptionInformation[0] : (ULONG_PTR)-1;
    ULONG_PTR info1 = rec->NumberParameters > 1 ? rec->ExceptionInformation[1] : (ULONG_PTR)-1;

    probe_log("EXECUTE_AV_PROBE handler count=%ld code=0x%08lx address=%p rip=%p rsp=%p eflags=0x%08lx params=%lu info0=0x%lx info1=%p exec_page=%p continuation=%p\n",
        count,
        (unsigned long)rec->ExceptionCode,
        rec->ExceptionAddress,
        (void*)(uintptr_t)(ctx ? ctx->Rip : 0),
        (void*)(uintptr_t)(ctx ? ctx->Rsp : 0),
        (unsigned long)(ctx ? ctx->EFlags : 0),
        (unsigned long)rec->NumberParameters,
        (unsigned long)info0,
        (void*)info1,
        g_exec_page,
        g_continuation);

    if (!ctx || count != 1 || !g_exec_page || !g_continuation)
        return EXCEPTION_CONTINUE_SEARCH;

    g_ok = (rec->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) &&
           (rec->ExceptionAddress == g_exec_page) &&
           (ctx->Rip == (DWORD64)(uintptr_t)g_exec_page) &&
           (rec->NumberParameters >= 2) &&
           (info0 == 8) &&
           (info1 == (ULONG_PTR)g_exec_page);

    probe_log("EXECUTE_AV_PROBE set_rip old=%p new=%p ok=%ld\n",
        (void*)(uintptr_t)ctx->Rip, g_continuation, g_ok);
    ctx->Rip = (DWORD64)(uintptr_t)g_continuation;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    (void)instance;
    (void)prev;
    (void)cmdline;
    (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\execute_av_probe.log", "w");

    PVOID veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) {
        probe_log("EXECUTE_AV_PROBE failed to install VEH err=%lu\n", GetLastError());
        MessageBoxA(NULL, "EXECUTE_AV_PROBE failed to install VEH", "Execute AV Probe", MB_OK | MB_ICONERROR);
        return 2;
    }

    g_exec_page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_continuation = (void*)(uintptr_t)continuation_func;
    if (!g_exec_page) {
        probe_log("EXECUTE_AV_PROBE VirtualAlloc failed err=%lu\n", GetLastError());
        MessageBoxA(NULL, "EXECUTE_AV_PROBE VirtualAlloc failed", "Execute AV Probe", MB_OK | MB_ICONERROR);
        return 3;
    }

    probe_log("EXECUTE_AV_PROBE pretrap exec_page=%p continuation=%p\n", g_exec_page, g_continuation);
    ((void (*)(void))g_exec_page)();

    probe_log("EXECUTE_AV_PROBE unexpected fallthrough count=%ld\n", g_handler_count);
    MessageBoxA(NULL, "EXECUTE_AV_PROBE unexpected fallthrough", "Execute AV Probe", MB_OK | MB_ICONERROR);
    return 4;
}
