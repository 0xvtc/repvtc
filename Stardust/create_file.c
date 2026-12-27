#include <windows.h>

typedef struct { char* original; char* buffer; int length; int size; } datap;

__declspec(dllimport) void  BeaconPrintf(int type, const char* fmt, ...);
__declspec(dllimport) void  BeaconDataParse(datap* parser, char* buffer, int size);
__declspec(dllimport) int   BeaconDataInt(datap* parser);
__declspec(dllimport) short BeaconDataShort(datap* parser);
__declspec(dllimport) char* BeaconDataExtract(datap* parser, int* size);

__declspec(dllimport) HANDLE __stdcall KERNEL32$CreateFileA(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
__declspec(dllimport) BOOL __stdcall KERNEL32$WriteFile(
    HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite,
    LPDWORD lpNumberOfBytesWritten, LPOVERLAPPED lpOverlapped);
__declspec(dllimport) BOOL __stdcall KERNEL32$CloseHandle(HANDLE hObject);
__declspec(dllimport) DWORD __stdcall KERNEL32$GetLastError(void);

void go(char* args, int length) {
    datap parser;
    BeaconDataParse(&parser, args, length);

    /* 1 */ int   path_len = 0;
            char* path     = BeaconDataExtract(&parser, &path_len);
    /* 2 */ int   content_len = 0;
            char* content     = BeaconDataExtract(&parser, &content_len);
    /* 3 */ int   disposition = BeaconDataInt(&parser);
    /* 4 */ short file_attr   = BeaconDataShort(&parser);
    /* 5 */ int   verbose     = BeaconDataInt(&parser);

    BeaconPrintf(0, "[+] path    = %s  (len=%d)\n", path, path_len);
    BeaconPrintf(0, "[+] content = %d bytes\n", content_len);
    BeaconPrintf(0, "[+] disp=%d attr=%d verbose=%d\n",
                 disposition, file_attr, verbose);

    if (verbose) {
        BeaconPrintf(0, "[*] hex: ");
        for (int i = 0; i < content_len; i++) {
            BeaconPrintf(0, "%02x", (unsigned char)content[i]);
        }
        BeaconPrintf(0, "\n");
    }

    DWORD d = (disposition == 0) ? CREATE_ALWAYS :
              (disposition == 1) ? CREATE_NEW    : OPEN_EXISTING;
    DWORD a = (file_attr == 0)   ? FILE_ATTRIBUTE_NORMAL :
              (file_attr == 1)   ? FILE_ATTRIBUTE_HIDDEN :
                                   FILE_ATTRIBUTE_SYSTEM;

    HANDLE h = KERNEL32$CreateFileA(path, GENERIC_WRITE, 0, NULL, d, a, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        BeaconPrintf(0, "[-] CreateFileA err=0x%x\n", (unsigned)KERNEL32$GetLastError());
        return;
    }

    DWORD written = 0;
    if (!KERNEL32$WriteFile(h, content, (DWORD)content_len, &written, NULL)) {
        BeaconPrintf(0, "[-] WriteFile err=0x%x\n", (unsigned)KERNEL32$GetLastError());
        KERNEL32$CloseHandle(h);
        return;
    }

    KERNEL32$CloseHandle(h);
    BeaconPrintf(0, "[+] wrote %u/%d bytes to %s\n",
                 (unsigned)written, content_len, path);
}