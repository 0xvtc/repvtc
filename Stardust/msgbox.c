// test/msgbox_bof.c
#include <windows.h>

typedef struct { char *original; char *buffer; int length; int size; } datap;

__declspec(dllimport) void  BeaconPrintf(int type, const char *fmt, ...);
__declspec(dllimport) void  BeaconDataParse(datap *parser, char *buffer, int size);
__declspec(dllimport) char *BeaconDataExtract(datap *parser, int *size);

// LIB$FUNC convention, direct call
__declspec(dllimport) int __stdcall USER32$MessageBoxA(
    HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType );

void go(char *args, int length) {
    
    datap parser;
    char *text    = NULL;
    char *caption = NULL;
    int   text_len, cap_len;

    BeaconDataParse(&parser, args, length);
    text    = BeaconDataExtract(&parser, &text_len);
    caption = BeaconDataExtract(&parser, &cap_len);
    BeaconPrintf(0, "caption=%s len=%d\n",
                 text, text_len);
    BeaconPrintf(0, "text=%s len=%d\n",
                 caption, cap_len);

    USER32$MessageBoxA(NULL, text, caption, MB_OK);
    BeaconPrintf(0, "BOF executed");
}

