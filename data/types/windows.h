/* SPDX-License-Identifier: Apache-2.0
 * Original Ghidra Rust analysis models for public Windows ABI layouts.
 * Names are the public type names. Opaque handles share pointer storage.
 * This is a selected set of layouts, independent of SDK headers and macros.
 */
typedef void VOID, *PVOID, *LPVOID;
typedef const void *LPCVOID;
typedef char CHAR, *PCHAR, *LPSTR;
typedef const CHAR *LPCSTR;
typedef wchar_t WCHAR, *PWCHAR, *PWSTR, *LPWSTR;
typedef const WCHAR *PCWSTR, *LPCWSTR;
typedef uint8_t BYTE, UCHAR, BOOLEAN, *PBYTE, *LPBYTE;
typedef uint16_t WORD, USHORT, ATOM, *PWORD;
typedef int16_t SHORT;
typedef int32_t BOOL, INT, LONG, HRESULT, NTSTATUS, *PLONG;
typedef uint32_t DWORD, UINT, ULONG, COLORREF, *PDWORD, *LPDWORD, *PULONG;
typedef uint64_t DWORD64, ULONG64, ULONGLONG;
typedef int64_t LONG64, LONGLONG;
typedef uintptr_t ULONG_PTR, UINT_PTR, DWORD_PTR, SIZE_T, WPARAM;
typedef intptr_t LONG_PTR, INT_PTR, SSIZE_T, LPARAM, LRESULT;
typedef PVOID HANDLE;
typedef HANDLE HINSTANCE, HMODULE, HWND, HICON, HCURSOR, HBRUSH, HDC, HKEY, *PHANDLE;

typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID;
typedef GUID IID, CLSID, *LPGUID;
typedef struct { DWORD LowPart; LONG HighPart; } LUID;
typedef union {
    LONGLONG QuadPart;
    struct { DWORD LowPart; LONG HighPart; };
} LARGE_INTEGER;
typedef union {
    ULONGLONG QuadPart;
    struct { DWORD LowPart, HighPart; };
} ULARGE_INTEGER;
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef FILETIME *PFILETIME, *LPFILETIME;
typedef struct {
    WORD wYear, wMonth, wDayOfWeek, wDay;
    WORD wHour, wMinute, wSecond, wMilliseconds;
} SYSTEMTIME;
typedef SYSTEMTIME *PSYSTEMTIME;

typedef struct LIST_ENTRY LIST_ENTRY;
struct LIST_ENTRY { LIST_ENTRY *Flink, *Blink; };
typedef LIST_ENTRY *PLIST_ENTRY;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING;
typedef struct { USHORT Length, MaximumLength; PCHAR Buffer; } ANSI_STRING;
typedef UNICODE_STRING *PUNICODE_STRING;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK;
typedef struct {
    DWORD nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES;
typedef SECURITY_ATTRIBUTES *LPSECURITY_ATTRIBUTES;
typedef struct {
    ULONG_PTR Internal, InternalHigh;
    union {
        PVOID Pointer;
        struct { DWORD Offset, OffsetHigh; };
    };
    HANDLE hEvent;
} OVERLAPPED;
typedef OVERLAPPED *LPOVERLAPPED;
typedef void (CALLBACK *LPOVERLAPPED_COMPLETION_ROUTINE)(DWORD error, DWORD bytes, LPOVERLAPPED operation);
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[260], cAlternateFileName[14];
} WIN32_FIND_DATAW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD dwProcessId, dwThreadId;
} PROCESS_INFORMATION;
typedef PROCESS_INFORMATION *LPPROCESS_INFORMATION;
typedef struct {
    DWORD cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2;
    LPBYTE lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;
typedef STARTUPINFOW *LPSTARTUPINFOW;
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID argument);

typedef struct { LONG x, y; } POINT;
typedef struct { LONG cx, cy; } SIZE;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef RECT *LPRECT;
typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;
typedef LRESULT (CALLBACK *WNDPROC)(HWND window, UINT message, WPARAM w, LPARAM l);
typedef BOOL (CALLBACK *WNDENUMPROC)(HWND window, LPARAM state);
typedef struct {
    UINT cbSize, style;
    WNDPROC lpfnWndProc;
    INT cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    LPCWSTR lpszMenuName, lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;
