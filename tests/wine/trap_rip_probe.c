#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>

enum trap_mode
{
    MODE_IDLE = 0,
    MODE_CC = 1,
    MODE_CD03 = 2,
};

static volatile LONG handler_count = 0;
static volatile LONG trap_ok = 1;
static volatile LONG current_mode = MODE_IDLE;
static volatile DWORD continue_eip = 0;
static volatile DWORD expected_addr = 0;
static volatile DWORD seen_exception_addr = 0;
static volatile DWORD seen_context_eip = 0;
static volatile DWORD seen_code = 0;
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

static void reset_observation(void)
{
    seen_exception_addr = 0;
    seen_context_eip = 0;
    seen_code = 0;
    handler_count = 0;
}

static LONG CALLBACK probe_handler(EXCEPTION_POINTERS* ep)
{
    LONG count = InterlockedIncrement(&handler_count);
    CONTEXT* ctx = ep->ContextRecord;
    DWORD mode = current_mode;
    DWORD actual_eip = ctx ? ctx->Eip : 0;
    DWORD actual_addr = (DWORD)(uintptr_t)ep->ExceptionRecord->ExceptionAddress;
    DWORD code = ep->ExceptionRecord->ExceptionCode;

    probe_log("TRAP_RIP_PROBE handler mode=%lu count=%ld code=0x%08lx address=0x%08lx eip=0x%08lx expected=0x%08lx continue=0x%08lx\n",
        (unsigned long)mode,
        count,
        (unsigned long)code,
        (unsigned long)actual_addr,
        (unsigned long)actual_eip,
        (unsigned long)expected_addr,
        (unsigned long)continue_eip);

    if (!ctx || count != 1 || !continue_eip || mode == MODE_IDLE)
        return EXCEPTION_CONTINUE_SEARCH;

    seen_exception_addr = actual_addr;
    seen_context_eip = actual_eip;
    seen_code = code;
    if (code != EXCEPTION_BREAKPOINT) trap_ok = 0;

    ctx->Eip = continue_eip;
    probe_log("TRAP_RIP_PROBE set_eip mode=%lu old=0x%08lx new=0x%08lx\n",
        (unsigned long)mode,
        (unsigned long)actual_eip,
        (unsigned long)continue_eip);
    return EXCEPTION_CONTINUE_EXECUTION;
}

__attribute__((noinline)) static void report_one(const char* name)
{
    int addr_matches = seen_exception_addr == expected_addr;
    int eip_matches = seen_context_eip == expected_addr;
    probe_log("TRAP_RIP_PROBE result=%s code=0x%08lx exception_addr=0x%08lx context_eip=0x%08lx expected=0x%08lx addr_match=%d eip_match=%d\n",
        name,
        (unsigned long)seen_code,
        (unsigned long)seen_exception_addr,
        (unsigned long)seen_context_eip,
        (unsigned long)expected_addr,
        addr_matches,
        eip_matches);
    if (!addr_matches || !eip_matches || seen_code != EXCEPTION_BREAKPOINT) trap_ok = 0;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    PVOID veh;

    (void)instance;
    (void)prev;
    (void)cmdline;
    (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\trap_rip_probe.log", "w");

    veh = AddVectoredExceptionHandler(1, probe_handler);
    if (!veh) {
        char msg[256];
        probe_log("TRAP_RIP_PROBE failed to install VEH err=%lu\n", GetLastError());
        snprintf(msg, sizeof(msg), "TRAP_RIP_PROBE failed to install VEH err=%lu", GetLastError());
        MessageBoxA(NULL, msg, "Trap RIP Probe", MB_OK | MB_ICONERROR);
        return 2;
    }

    reset_observation();
    current_mode = MODE_CC;
    continue_eip = (DWORD)(uintptr_t)&&after_cc;
    __asm__ __volatile__("" ::: "memory");
    expected_addr = (DWORD)(uintptr_t)&&cc_label;
    probe_log("TRAP_RIP_PROBE pretrap mode=CC expected=0x%08lx continue=0x%08lx\n",
        (unsigned long)expected_addr, (unsigned long)continue_eip);
cc_label:
    __asm__ __volatile__(".byte 0xcc");
    probe_log("TRAP_RIP_PROBE unexpected fallthrough mode=CC\n");
    trap_ok = 0;
after_cc:
    report_one("CC");

    reset_observation();
    current_mode = MODE_CD03;
    continue_eip = (DWORD)(uintptr_t)&&after_cd03;
    __asm__ __volatile__("" ::: "memory");
    expected_addr = (DWORD)(uintptr_t)&&cd03_label;
    probe_log("TRAP_RIP_PROBE pretrap mode=CD03 expected=0x%08lx continue=0x%08lx\n",
        (unsigned long)expected_addr, (unsigned long)continue_eip);
cd03_label:
    __asm__ __volatile__(".byte 0xcd, 0x03");
    probe_log("TRAP_RIP_PROBE unexpected fallthrough mode=CD03\n");
    trap_ok = 0;
after_cd03:
    report_one("CD03");

    current_mode = MODE_IDLE;
    MessageBoxA(NULL,
        trap_ok ? "TRAP_RIP_PROBE OK" : "TRAP_RIP_PROBE FAILED",
        "Trap RIP Probe",
        MB_OK | (trap_ok ? MB_ICONINFORMATION : MB_ICONERROR));
    ExitProcess(trap_ok ? 0 : 1);
    return trap_ok ? 0 : 1;
}
