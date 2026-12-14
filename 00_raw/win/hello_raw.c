#include <windows.h>

static const char msg[] = "Hello from Windows PE on Linux!\r\n";
static const char *p_msg = msg;

void mainCRTStartup(void) {
    DWORD written = 0;

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE && hOut != NULL) {
        WriteFile(hOut, p_msg, sizeof(msg) - 1, &written, NULL);
    }

    ExitProcess(0);
}
