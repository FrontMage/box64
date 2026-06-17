#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>

static volatile LONG handler_count = 0;
static volatile LONG flags_ok = 0;
static volatile DWORD continue_eip = 0;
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

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    LONG count = InterlockedIncrement(&handler_count);
    CONTEXT* ctx = ep->ContextRecord;
    DWORD flags = ctx ? ctx->ContextFlags : 0;
    int has_control = (flags & CONTEXT_CONTROL) == CONTEXT_CONTROL;
    int has_integer = (flags & CONTEXT_INTEGER) == CONTEXT_INTEGER;

    probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE handler count=%ld code=0x%08lx address=%p ctx=%d continue_eip=0x%08lx flags=0x%08lx control=%d integer=%d eip=0x%08lx esp=0x%08lx eflags=0x%08lx\n",
        count,
        (unsigned long)ep->ExceptionRecord->ExceptionCode,
        ep->ExceptionRecord->ExceptionAddress,
        ctx != NULL,
        (unsigned long)continue_eip,
        (unsigned long)flags,
        has_control,
        has_integer,
        (unsigned long)(ctx ? ctx->Eip : 0),
        (unsigned long)(ctx ? ctx->Esp : 0),
        (unsigned long)(ctx ? ctx->EFlags : 0));
    if (!ctx) {
        probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE reject reason=null_ctx count=%ld continue_eip=0x%08lx\n",
            count, (unsigned long)continue_eip);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (count != 1) {
        probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE reject reason=count count=%ld continue_eip=0x%08lx current_eip=0x%08lx\n",
            count, (unsigned long)continue_eip, (unsigned long)ctx->Eip);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (!continue_eip) {
        probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE reject reason=continue_eip_zero count=%ld current_eip=0x%08lx\n",
            count, (unsigned long)ctx->Eip);
        return EXCEPTION_CONTINUE_SEARCH;
    }

    flags_ok = flags && has_control && has_integer;
    probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE set_eip old=0x%08lx new=0x%08lx return=CONTINUE_EXECUTION\n",
        (unsigned long)ctx->Eip,
        (unsigned long)continue_eip);
    ctx->Eip = continue_eip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    (void)instance;
    (void)prev;
    (void)cmdline;
    (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\contextflags_wow64_probe.log", "w");

    PVOID veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) {
        char msg[256];
        probe_log("CONTEXTFLAGS_PROBE failed to install VEH err=%lu\n", GetLastError());
        snprintf(msg, sizeof(msg), "CONTEXTFLAGS_PROBE failed to install VEH err=%lu", GetLastError());
        MessageBoxA(NULL, msg, "ContextFlags Probe", MB_OK | MB_ICONERROR);
        return 2;
    }

    continue_eip = (DWORD)(uintptr_t)&&continuation;
    __asm__ __volatile__("" ::: "memory");
    probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE pretrap continue_eip=0x%08lx\n",
        (unsigned long)continue_eip);
    __asm__ __volatile__(".byte 0xcc");

    probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE unexpected fallthrough count=%ld\n", handler_count);
    MessageBoxA(NULL, "CONTEXTFLAGS_PROBE unexpected fallthrough", "ContextFlags Probe", MB_OK | MB_ICONERROR);
    return 3;

continuation:
    probe_log("CONTEXTFLAGS_PROBE mode=LABEL_CONTINUE continuation count=%ld ok=%ld\n", handler_count, flags_ok);
    MessageBoxA(NULL,
        flags_ok ? "CONTEXTFLAGS_PROBE OK" : "CONTEXTFLAGS_PROBE FAILED",
        "ContextFlags Probe",
        MB_OK | (flags_ok ? MB_ICONINFORMATION : MB_ICONERROR));
    return flags_ok ? 0 : 1;
}
