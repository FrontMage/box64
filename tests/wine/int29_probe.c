#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static FILE* g_log;
static const DWORD expected_param0 = 0x55667788;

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

static int run_child(void)
{
    probe_log("INT29_PROBE child pretrap param0=0x%08lx\n", (unsigned long)expected_param0);
    __asm__ __volatile__(
        "movl %0, %%ecx\n\t"
        ".byte 0xcd, 0x29\n\t"
        :
        : "r"(expected_param0)
        : "ecx", "memory");
    probe_log("INT29_PROBE child unexpected_fallthrough\n");
    return 99;
}

static int run_parent(const char* self_path)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmdline[MAX_PATH * 2];
    DWORD wait_rc;
    DWORD exit_code = 0xffffffffu;
    int ok = 1;

    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    snprintf(cmdline, sizeof(cmdline), "\"%s\" --child", self_path);
    probe_log("INT29_PROBE parent spawn cmd=%s\n", cmdline);

    if (!CreateProcessA(self_path, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        probe_log("INT29_PROBE parent CreateProcess failed gle=%lu\n", GetLastError());
        MessageBoxA(NULL, "INT29_PROBE CreateProcess failed", "INT29 Probe", MB_OK | MB_ICONERROR);
        return 2;
    }

    wait_rc = WaitForSingleObject(pi.hProcess, 10000);
    if (wait_rc != WAIT_OBJECT_0) {
        probe_log("INT29_PROBE parent wait_rc=%lu gle=%lu\n", (unsigned long)wait_rc, GetLastError());
        TerminateProcess(pi.hProcess, 0xdead);
        ok = 0;
    } else if (!GetExitCodeProcess(pi.hProcess, &exit_code)) {
        probe_log("INT29_PROBE parent GetExitCodeProcess failed gle=%lu\n", GetLastError());
        ok = 0;
    }

    probe_log("INT29_PROBE parent child_exit=0x%08lx ok=%d\n",
        (unsigned long)exit_code, ok);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (ok)
        MessageBoxA(NULL, "INT29_PROBE child terminated after fastfail", "INT29 Probe", MB_OK | MB_ICONINFORMATION);
    else
        MessageBoxA(NULL, "INT29_PROBE FAILED", "INT29 Probe", MB_OK | MB_ICONERROR);
    return ok ? 0 : 1;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int show)
{
    char self_path[MAX_PATH];
    (void)instance;
    (void)prev;
    (void)show;

    CreateDirectoryA("probe-logs", NULL);
    g_log = fopen("probe-logs\\int29_probe.log", "w");

    if (!GetModuleFileNameA(NULL, self_path, sizeof(self_path))) {
        probe_log("INT29_PROBE GetModuleFileName failed gle=%lu\n", GetLastError());
        return 3;
    }

    if (cmdline && strstr(cmdline, "--child"))
        return run_child();

    return run_parent(self_path);
}
