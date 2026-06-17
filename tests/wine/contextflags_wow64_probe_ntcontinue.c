#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>

typedef LONG (__stdcall *NtContinueFn)(CONTEXT* context, BOOLEAN test_alert);

static volatile LONG handler_count = 0;
static volatile LONG flags_ok = 0;
static volatile DWORD continue_eip = 0;
static FILE* g_log;
static NtContinueFn pNtContinue = NULL;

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
    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE continuation count=%ld ok=%ld\n",
        handler_count, flags_ok);
    MessageBoxA(NULL,
        flags_ok ? "CONTEXTFLAGS_PROBE FUNC_NTCONTINUE OK" : "CONTEXTFLAGS_PROBE FUNC_NTCONTINUE FAILED",
        "ContextFlags Probe NtContinue",
        MB_OK | (flags_ok ? MB_ICONINFORMATION : MB_ICONERROR));
    ExitProcess(flags_ok ? 0 : 1);
    return flags_ok ? 0 : 1;
}

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    LONG count = InterlockedIncrement(&handler_count);
    CONTEXT* ctx = ep->ContextRecord;
    DWORD flags = ctx ? ctx->ContextFlags : 0;
    int has_control = (flags & CONTEXT_CONTROL) == CONTEXT_CONTROL;
    int has_integer = (flags & CONTEXT_INTEGER) == CONTEXT_INTEGER;

    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE handler count=%ld code=0x%08lx address=%p ctx=%d continue_eip=0x%08lx flags=0x%08lx control=%d integer=%d eip=0x%08lx esp=0x%08lx eflags=0x%08lx\n",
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
        probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE reject reason=null_ctx count=%ld continue_eip=0x%08lx\n",
            count, (unsigned long)continue_eip);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (count != 1) {
        probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE reject reason=count count=%ld continue_eip=0x%08lx current_eip=0x%08lx\n",
            count, (unsigned long)continue_eip, (unsigned long)ctx->Eip);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (!continue_eip) {
        probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE reject reason=continue_eip_zero count=%ld current_eip=0x%08lx\n",
            count, (unsigned long)ctx->Eip);
        return EXCEPTION_CONTINUE_SEARCH;
    }

    flags_ok = flags && has_control && has_integer;
    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE set_eip old=0x%08lx new=0x%08lx calling=NtContinue\n",
        (unsigned long)ctx->Eip,
        (unsigned long)continue_eip);
    ctx->Eip = continue_eip;
    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE before_NtContinue eip=0x%08lx esp=0x%08lx eflags=0x%08lx flags=0x%08lx\n",
        (unsigned long)ctx->Eip,
        (unsigned long)ctx->Esp,
        (unsigned long)ctx->EFlags,
        (unsigned long)ctx->ContextFlags);
    if (!pNtContinue) {
        probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE missing NtContinue export\n");
        return EXCEPTION_CONTINUE_SEARCH;
    }
    pNtContinue(ctx, FALSE);
    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE unexpected_NtContinue_return gle=%lu\n",
        GetLastError());
    return EXCEPTION_CONTINUE_SEARCH;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    (void)instance;
    (void)prev;
    (void)cmdline;
    (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\contextflags_wow64_probe_ntcontinue.log", "w");
    {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        pNtContinue = ntdll ? (NtContinueFn)GetProcAddress(ntdll, "NtContinue") : NULL;
        probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE ntdll=%p NtContinue=%p\n",
            ntdll, pNtContinue);
    }

    PVOID veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) {
        char msg[256];
        probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE failed to install VEH err=%lu\n",
            GetLastError());
        snprintf(msg, sizeof(msg), "CONTEXTFLAGS_PROBE FUNC_NTCONTINUE failed to install VEH err=%lu", GetLastError());
        MessageBoxA(NULL, msg, "ContextFlags Probe NtContinue", MB_OK | MB_ICONERROR);
        return 2;
    }

    continue_eip = (DWORD)(uintptr_t)continuation_func;
    __asm__ __volatile__("" ::: "memory");
    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE pretrap continue_eip=0x%08lx\n",
        (unsigned long)continue_eip);
    __asm__ __volatile__(".byte 0xcc");

    probe_log("CONTEXTFLAGS_PROBE mode=FUNC_NTCONTINUE unexpected fallthrough count=%ld\n",
        handler_count);
    MessageBoxA(NULL, "CONTEXTFLAGS_PROBE FUNC_NTCONTINUE unexpected fallthrough",
        "ContextFlags Probe NtContinue", MB_OK | MB_ICONERROR);
    return 3;
}
