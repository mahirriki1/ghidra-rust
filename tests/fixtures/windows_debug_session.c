/* Cooperative native x64 debugger fixture. No external inputs or network. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

__declspec(dllexport) __declspec(noinline) int inspect_here(int value) {
    return value + 1;
}

static DWORD WINAPI worker(void *unused) {
    (void)unused;
    volatile int value = inspect_here(40);
    return inspect_here(value);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "attach")) {
        puts("ready");
        fflush(stdout);
        return getchar() == 'q' && inspect_here(41) == 42 ? 0 : 1;
    }
    if (argc == 2 && !strcmp(argv[1], "wait")) {
        Sleep(30000);
        return 1;
    }
    if (argc == 2 && !strcmp(argv[1], "exception")) {
        __try {
            RaiseException(0xe0123456, 0, 0, NULL);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            return 17;
        }
    }
    if (!getenv("FIXTURE_VALUE")) return 2;
    OutputDebugStringW(L"fixture output");
    HMODULE dll = LoadLibraryW(L"version.dll");
    HANDLE thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    if (!thread) return 3;
    WaitForSingleObject(thread, INFINITE);
    DWORD value;
    GetExitCodeThread(thread, &value);
    CloseHandle(thread);
    if (dll) FreeLibrary(dll);
    return (int)value;
}
