/*
 * ARGUS narrow C capture & OS integration boundary.
 *
 * 1. Optional Npcap loader: dynamically loads %SystemRoot%\System32\Npcap\wpcap.dll
 *    at runtime so ARGUS compiles cleanly without the Npcap SDK.
 * 2. Built-in Windows live capture (zero license, zero external driver): drives
 *    %SystemRoot%\System32\pktmon.exe via CreateProcessA with strict argument
 *    validation and bounded pipe output capture.
 * 3. Native Win32 Open/Save file dialogs (comdlg32) for offline capture loading
 *    and deterministic JSON report export.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static size_t write_str_bounded(uint8_t *buf, size_t cap, const char *s) {
    if (!buf || cap == 0 || !s) {
        return 0;
    }
    size_t len = strlen(s);
    if (len > cap) {
        len = cap;
    }
    memcpy(buf, s, len);
    return len;
}

static int validate_safe_arg(const uint8_t *s, uint64_t len, size_t max_len) {
    if (!s || len == 0 || (size_t)len >= max_len) {
        return 0;
    }
    for (uint64_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c == 0 || c == '"' || c == '\r' || c == '\n') {
            return 0;
        }
    }
    return 1;
}

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

/* Minimal ABI-compatible subset of pcap_if_t from Npcap/libpcap headers. */
typedef struct argus_pcap_if {
    struct argus_pcap_if *next;
    char *name;
    char *description;
    void *addresses;
    uint32_t flags;
} argus_pcap_if_t;

typedef const char *(*pfn_pcap_lib_version)(void);
typedef int (*pfn_pcap_findalldevs)(argus_pcap_if_t **alldevs, char *errbuf);
typedef void (*pfn_pcap_freealldevs)(argus_pcap_if_t *alldevs);
typedef void *(*pfn_pcap_open_live)(const char *source, int snaplen, int promisc, int to_ms, char *errbuf);
typedef void (*pfn_pcap_close)(void *p);

static HMODULE load_wpcap(void) {
    char sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryA(sysdir, (UINT)sizeof(sysdir));
    if (n > 0 && n + 24 < sizeof(sysdir)) {
        char path[MAX_PATH];
        int w = snprintf(path, sizeof(path), "%s\\Npcap\\wpcap.dll", sysdir);
        if (w > 0 && (size_t)w < sizeof(path)) {
            HMODULE h = LoadLibraryA(path);
            if (h) {
                return h;
            }
        }
    }
    return LoadLibraryA("wpcap.dll");
}

static int resolve_pktmon_path(char *out, size_t cap) {
    if (!out || cap < 32) {
        return 0;
    }
    char sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryA(sysdir, (UINT)sizeof(sysdir));
    if (n == 0 || n + 16 >= sizeof(sysdir)) {
        return 0;
    }
    int w = snprintf(out, cap, "%s\\pktmon.exe", sysdir);
    if (w <= 0 || (size_t)w >= cap) {
        return 0;
    }
    DWORD attr = GetFileAttributesA(out);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return 0;
    }
    return 1;
}

static int32_t run_process_capture(
    const char *exe_path,
    char *cmdline,
    uint8_t *out_buf,
    uint64_t out_cap,
    uint64_t *out_written
) {
    if (out_written) {
        *out_written = 0;
    }
    HANDLE h_read = NULL;
    HANDLE h_write = NULL;
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    BOOL capture_out = (out_buf != NULL && out_cap > 0);
    if (capture_out) {
        if (!CreatePipe(&h_read, &h_write, &sa, 0)) {
            return -20;
        }
        SetHandleInformation(h_read, HANDLE_FLAG_INHERIT, 0);
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (capture_out) {
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.hStdOutput = h_write;
        si.hStdError = h_write;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    } else {
        si.dwFlags = STARTF_USESHOWWINDOW;
    }
    si.wShowWindow = SW_HIDE;

    BOOL ok = CreateProcessA(
        exe_path,
        cmdline,
        NULL,
        NULL,
        capture_out ? TRUE : FALSE,
        CREATE_NO_WINDOW,
        NULL,
        NULL,
        &si,
        &pi
    );

    if (h_write) {
        CloseHandle(h_write);
        h_write = NULL;
    }

    if (!ok) {
        if (h_read) {
            CloseHandle(h_read);
        }
        return -21;
    }

    size_t total = 0;
    if (capture_out && h_read) {
        uint8_t chunk[1024];
        DWORD got = 0;
        while (ReadFile(h_read, chunk, (DWORD)sizeof(chunk), &got, NULL) && got > 0) {
            if (total < (size_t)out_cap) {
                size_t space = (size_t)out_cap - total;
                size_t take = (size_t)got < space ? (size_t)got : space;
                memcpy(out_buf + total, chunk, take);
                total += take;
            }
        }
        CloseHandle(h_read);
    }

    WaitForSingleObject(pi.hProcess, 30000);
    DWORD exit_code = 0;
    if (!GetExitCodeProcess(pi.hProcess, &exit_code)) {
        exit_code = 255;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (out_written) {
        *out_written = (uint64_t)total;
    }
    return (int32_t)exit_code;
}

int32_t argus_pcap_available(void) {
    HMODULE h = load_wpcap();
    if (!h) {
        return 0;
    }
    pfn_pcap_findalldevs fn_find = (pfn_pcap_findalldevs)(void *)GetProcAddress(h, "pcap_findalldevs");
    pfn_pcap_freealldevs fn_free = (pfn_pcap_freealldevs)(void *)GetProcAddress(h, "pcap_freealldevs");
    int32_t ok = (fn_find && fn_free) ? 1 : 0;
    FreeLibrary(h);
    return ok;
}

uint64_t argus_pcap_lib_version(uint8_t *buf, uint64_t cap) {
    HMODULE h = load_wpcap();
    if (!h) {
        return (uint64_t)write_str_bounded(buf, (size_t)cap, "npcap-unavailable");
    }
    pfn_pcap_lib_version fn_ver = (pfn_pcap_lib_version)(void *)GetProcAddress(h, "pcap_lib_version");
    uint64_t written = 0;
    if (fn_ver) {
        const char *ver = fn_ver();
        written = (uint64_t)write_str_bounded(buf, (size_t)cap, ver ? ver : "unknown");
    } else {
        written = (uint64_t)write_str_bounded(buf, (size_t)cap, "npcap-missing-version");
    }
    FreeLibrary(h);
    return written;
}

int64_t argus_pcap_list_devices(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    HMODULE h = load_wpcap();
    if (!h) {
        return 0;
    }
    pfn_pcap_findalldevs fn_find = (pfn_pcap_findalldevs)(void *)GetProcAddress(h, "pcap_findalldevs");
    pfn_pcap_freealldevs fn_free = (pfn_pcap_freealldevs)(void *)GetProcAddress(h, "pcap_freealldevs");
    if (!fn_find || !fn_free) {
        FreeLibrary(h);
        return -2;
    }

    char errbuf[256];
    errbuf[0] = '\0';
    argus_pcap_if_t *alldevs = NULL;
    if (fn_find(&alldevs, errbuf) != 0) {
        FreeLibrary(h);
        return -3;
    }

    size_t pos = 0;
    for (argus_pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        const char *name = d->name ? d->name : "";
        const char *desc = d->description ? d->description : "";
        int n = snprintf((char *)buf + pos, (size_t)cap - pos, "%s\t%s\n", name, desc);
        if (n < 0) {
            break;
        }
        if ((size_t)n >= (size_t)cap - pos) {
            pos = (size_t)cap;
            break;
        }
        pos += (size_t)n;
    }

    fn_free(alldevs);
    FreeLibrary(h);
    return (int64_t)pos;
}

int32_t argus_pcap_open_live_smoke(const uint8_t *dev, uint64_t dev_len, int32_t snaplen, int32_t timeout_ms) {
    if (!validate_safe_arg(dev, dev_len, 512)) {
        return -1;
    }
    HMODULE h = load_wpcap();
    if (!h) {
        return -10;
    }
    pfn_pcap_open_live fn_open = (pfn_pcap_open_live)(void *)GetProcAddress(h, "pcap_open_live");
    pfn_pcap_close fn_close = (pfn_pcap_close)(void *)GetProcAddress(h, "pcap_close");
    if (!fn_open || !fn_close) {
        FreeLibrary(h);
        return -11;
    }
    char name[512];
    memcpy(name, dev, (size_t)dev_len);
    name[dev_len] = '\0';

    char errbuf[256];
    errbuf[0] = '\0';
    void *handle = fn_open(name, snaplen > 0 ? snaplen : 65535, 0, timeout_ms > 0 ? timeout_ms : 100, errbuf);
    if (!handle) {
        FreeLibrary(h);
        return -12;
    }
    fn_close(handle);
    FreeLibrary(h);
    return 0;
}

int32_t argus_is_elevated(void) {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return 0;
    }
    TOKEN_ELEVATION elev;
    ZeroMemory(&elev, sizeof(elev));
    DWORD ret_len = 0;
    int32_t is_admin = 0;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &ret_len)) {
        is_admin = elev.TokenIsElevated ? 1 : 0;
    }
    CloseHandle(token);
    return is_admin;
}

int32_t argus_pktmon_available(void) {
    char exe[MAX_PATH];
    return resolve_pktmon_path(exe, sizeof(exe)) ? 1 : 0;
}

int64_t argus_pktmon_status(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    char exe[MAX_PATH];
    if (!resolve_pktmon_path(exe, sizeof(exe))) {
        return (int64_t)write_str_bounded(buf, (size_t)cap, "pktmon.exe not found");
    }
    char cmdline[MAX_PATH + 32];
    snprintf(cmdline, sizeof(cmdline), "\"%s\" status", exe);
    uint64_t written = 0;
    int32_t rc = run_process_capture(exe, cmdline, buf, cap, &written);
    if (written == 0 && rc < 0) {
        return (int64_t)rc;
    }
    return (int64_t)written;
}

int32_t argus_pktmon_start(const uint8_t *etl_path, uint64_t etl_len, int32_t pkt_size) {
    if (!validate_safe_arg(etl_path, etl_len, 2048)) {
        return -1;
    }
    char exe[MAX_PATH];
    if (!resolve_pktmon_path(exe, sizeof(exe))) {
        return -10;
    }
    if (!argus_is_elevated()) {
        return -13;
    }
    char path[2048];
    memcpy(path, etl_path, (size_t)etl_len);
    path[etl_len] = '\0';

    int32_t sz = pkt_size >= 0 ? pkt_size : 0;
    char cmdline[2400];
    int w = snprintf(cmdline, sizeof(cmdline), "\"%s\" start --capture --pkt-size %d --file-name \"%s\"", exe, (int)sz, path);
    if (w <= 0 || (size_t)w >= sizeof(cmdline)) {
        return -2;
    }
    return run_process_capture(exe, cmdline, NULL, 0, NULL);
}

int32_t argus_pktmon_stop(void) {
    char exe[MAX_PATH];
    if (!resolve_pktmon_path(exe, sizeof(exe))) {
        return -10;
    }
    if (!argus_is_elevated()) {
        return -13;
    }
    char cmdline[MAX_PATH + 32];
    snprintf(cmdline, sizeof(cmdline), "\"%s\" stop", exe);
    return run_process_capture(exe, cmdline, NULL, 0, NULL);
}

int32_t argus_pktmon_etl2pcap(
    const uint8_t *etl_path,
    uint64_t etl_len,
    const uint8_t *out_path,
    uint64_t out_len
) {
    if (!validate_safe_arg(etl_path, etl_len, 2048) || !validate_safe_arg(out_path, out_len, 2048)) {
        return -1;
    }
    char exe[MAX_PATH];
    if (!resolve_pktmon_path(exe, sizeof(exe))) {
        return -10;
    }
    char etl[2048];
    char out[2048];
    memcpy(etl, etl_path, (size_t)etl_len);
    etl[etl_len] = '\0';
    memcpy(out, out_path, (size_t)out_len);
    out[out_len] = '\0';

    char cmdline[4600];
    int w = snprintf(cmdline, sizeof(cmdline), "\"%s\" etl2pcap \"%s\" --out \"%s\"", exe, etl, out);
    if (w <= 0 || (size_t)w >= sizeof(cmdline)) {
        return -2;
    }
    return run_process_capture(exe, cmdline, NULL, 0, NULL);
}

static int64_t wide_to_utf8_buf(const wchar_t *src, uint8_t *buf, uint64_t cap) {
    if (!src || !buf || cap == 0) {
        return -1;
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, src, -1, NULL, 0, NULL, NULL);
    if (needed <= 1) {
        return 0;
    }
    size_t text_len = (size_t)(needed - 1);
    if (text_len > (size_t)cap) {
        return -2;
    }
    int written = WideCharToMultiByte(CP_UTF8, 0, src, -1, (char *)buf, (int)cap, NULL, NULL);
    if (written <= 0) {
        return -3;
    }
    return (int64_t)text_len;
}

int64_t argus_open_file_dialog(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    wchar_t file_buf[4096];
    file_buf[0] = L'\0';

    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetForegroundWindow();
    ofn.lpstrFilter = L"Packet Captures (*.pcap;*.pcapng)\0*.pcap;*.pcapng\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = (DWORD)(sizeof(file_buf) / sizeof(file_buf[0]));
    ofn.lpstrTitle = L"Open Packet Capture";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (!GetOpenFileNameW(&ofn)) {
        return 0;
    }
    return wide_to_utf8_buf(file_buf, buf, cap);
}

int64_t argus_save_file_dialog(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    wchar_t file_buf[4096];
    wcscpy(file_buf, L"argus_report.json");

    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetForegroundWindow();
    ofn.lpstrFilter = L"JSON Reports (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrDefExt = L"json";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = (DWORD)(sizeof(file_buf) / sizeof(file_buf[0]));
    ofn.lpstrTitle = L"Export Deterministic Analysis Report";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (!GetSaveFileNameW(&ofn)) {
        return 0;
    }
    return wide_to_utf8_buf(file_buf, buf, cap);
}

int64_t argus_save_pcap_dialog(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    wchar_t file_buf[4096];
    wcscpy(file_buf, L"argus_filtered.pcap");

    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetForegroundWindow();
    ofn.lpstrFilter = L"PCAP Captures (*.pcap)\0*.pcap\0All Files (*.*)\0*.*\0";
    ofn.lpstrDefExt = L"pcap";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = (DWORD)(sizeof(file_buf) / sizeof(file_buf[0]));
    ofn.lpstrTitle = L"Export Filtered PCAP Capture";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (!GetSaveFileNameW(&ofn)) {
        return 0;
    }
    return wide_to_utf8_buf(file_buf, buf, cap);
}

int64_t argus_save_any_dialog(const uint8_t *default_name, uint64_t name_len, uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    wchar_t file_buf[4096];
    file_buf[0] = L'\0';
    if (default_name && name_len > 0 && name_len < 512) {
        MultiByteToWideChar(CP_UTF8, 0, (const char *)default_name, (int)name_len, file_buf, 511);
        file_buf[511] = L'\0';
    } else {
        wcscpy(file_buf, L"argus_export.txt");
    }

    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetForegroundWindow();
    ofn.lpstrFilter = L"All Supported (*.csv;*.md;*.html;*.txt)\0*.csv;*.md;*.html;*.txt\0CSV (*.csv)\0*.csv\0Markdown (*.md)\0*.md\0HTML (*.html)\0*.html\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = (DWORD)(sizeof(file_buf) / sizeof(file_buf[0]));
    ofn.lpstrTitle = L"Export ARGUS Output";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if (!GetSaveFileNameW(&ofn)) {
        return 0;
    }
    return wide_to_utf8_buf(file_buf, buf, cap);
}

int32_t argus_copy_clipboard(const uint8_t *text, uint64_t len) {
    if (!text) {
        return -1;
    }
    int wlen = (len == 0) ? 1 : (MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)len, NULL, 0) + 1);
    if (wlen <= 0) {
        return -2;
    }
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, (SIZE_T)wlen * sizeof(wchar_t));
    if (!hmem) {
        return -3;
    }
    wchar_t *dst = (wchar_t *)GlobalLock(hmem);
    if (!dst) {
        GlobalFree(hmem);
        return -4;
    }
    if (len > 0) {
        MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)len, dst, wlen - 1);
    }
    dst[wlen - 1] = L'\0';
    GlobalUnlock(hmem);

    if (!OpenClipboard(GetForegroundWindow())) {
        GlobalFree(hmem);
        return -5;
    }
    EmptyClipboard();
    if (!SetClipboardData(CF_UNICODETEXT, hmem)) {
        CloseClipboard();
        GlobalFree(hmem);
        return -6;
    }
    CloseClipboard();
    return 0;
}

int32_t argus_relaunch_elevated(void) {
    wchar_t exe_path[4096];
    DWORD n = GetModuleFileNameW(NULL, exe_path, (DWORD)(sizeof(exe_path) / sizeof(exe_path[0])));
    if (n == 0 || n >= (DWORD)(sizeof(exe_path) / sizeof(exe_path[0]))) {
        return -1;
    }
    HINSTANCE res = ShellExecuteW(GetForegroundWindow(), L"runas", exe_path, NULL, NULL, SW_SHOWNORMAL);
    if ((INT_PTR)res <= 32) {
        return -2;
    }
    return 0;
}

typedef struct argus_icon_ctx {
    DWORD pid;
    HICON h_big;
    HICON h_small;
    int applied;
} argus_icon_ctx_t;

static BOOL CALLBACK apply_icon_enum_cb(HWND hwnd, LPARAM lparam) {
    argus_icon_ctx_t *ctx = (argus_icon_ctx_t *)lparam;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid == ctx->pid && IsWindowVisible(hwnd) && GetWindow(hwnd, GW_OWNER) == NULL) {
        if (ctx->h_big) SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)ctx->h_big);
        if (ctx->h_small) SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)ctx->h_small);
        ctx->applied = 1;
    }
    return TRUE;
}

static DWORD WINAPI apply_icon_worker(LPVOID unused) {
    (void)unused;
    HMODULE hmod = GetModuleHandleW(NULL);
    int cx_big = GetSystemMetrics(SM_CXICON);
    int cy_big = GetSystemMetrics(SM_CYICON);
    int cx_sm = GetSystemMetrics(SM_CXSMICON);
    int cy_sm = GetSystemMetrics(SM_CYSMICON);
    HICON h_big = (HICON)LoadImageW(hmod, MAKEINTRESOURCEW(1), IMAGE_ICON, cx_big, cy_big, LR_DEFAULTCOLOR);
    HICON h_small = (HICON)LoadImageW(hmod, MAKEINTRESOURCEW(1), IMAGE_ICON, cx_sm, cy_sm, LR_DEFAULTCOLOR);
    if (!h_big && !h_small) {
        wchar_t path[4096];
        DWORD n = GetModuleFileNameW(NULL, path, 4096);
        if (n > 0 && n < 4096) {
            wchar_t *slash = wcsrchr(path, L'\\');
            if (slash) {
                wcscpy(slash + 1, L"assets\\argus.ico");
                h_big = (HICON)LoadImageW(NULL, path, IMAGE_ICON, cx_big, cy_big, LR_LOADFROMFILE);
                h_small = (HICON)LoadImageW(NULL, path, IMAGE_ICON, cx_sm, cy_sm, LR_LOADFROMFILE);
            }
        }
    }
    if (!h_big && !h_small) {
        return 0;
    }
    argus_icon_ctx_t ctx;
    ctx.pid = GetCurrentProcessId();
    ctx.h_big = h_big;
    ctx.h_small = h_small;
    ctx.applied = 0;
    for (int i = 0; i < 100 && !ctx.applied; i++) {
        Sleep(100);
        EnumWindows(apply_icon_enum_cb, (LPARAM)&ctx);
    }
    return 0;
}

int32_t argus_install_window_icon(void) {
    HANDLE th = CreateThread(NULL, 0, apply_icon_worker, NULL, 0, NULL);
    if (!th) {
        return -1;
    }
    CloseHandle(th);
    return 0;
}

int32_t argus_system_dpi(void) {
    typedef UINT (WINAPI *pfn_GetDpiForSystem)(void);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        pfn_GetDpiForSystem fn = (pfn_GetDpiForSystem)(void *)GetProcAddress(u32, "GetDpiForSystem");
        if (fn) {
            UINT d = fn();
            if (d > 96) {
                return (int32_t)d;
            }
        }
    }
    DWORD val = 96;
    DWORD sz = sizeof(val);
    if (RegGetValueA(HKEY_CURRENT_USER, "Control Panel\\Desktop\\WindowMetrics", "AppliedDPI", RRF_RT_REG_DWORD, NULL, &val, &sz) == ERROR_SUCCESS) {
        if (val >= 96 && val <= 384) {
            return (int32_t)val;
        }
    }
    return 96;
}

#else
/* POSIX / Linux / macOS backend: dynamic libpcap via dlopen (zero link-time dependency). */
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

typedef struct argus_pcap_if {
    struct argus_pcap_if *next;
    char *name;
    char *description;
    void *addresses;
    uint32_t flags;
} argus_pcap_if_t;

typedef const char *(*pfn_pcap_lib_version)(void);
typedef int (*pfn_pcap_findalldevs)(argus_pcap_if_t **alldevs, char *errbuf);
typedef void (*pfn_pcap_freealldevs)(argus_pcap_if_t *alldevs);
typedef void *(*pfn_pcap_open_live)(const char *source, int snaplen, int promisc, int to_ms, char *errbuf);
typedef void (*pfn_pcap_close)(void *p);

static void *load_libpcap(void) {
#ifdef __APPLE__
    void *h = dlopen("libpcap.dylib", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("/usr/lib/libpcap.dylib", RTLD_LAZY | RTLD_LOCAL);
    return h;
#else
    void *h = dlopen("libpcap.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libpcap.so.0.8", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libpcap.so", RTLD_LAZY | RTLD_LOCAL);
    return h;
#endif
}

int32_t argus_pcap_available(void) {
    void *h = load_libpcap();
    if (!h) return 0;
    pfn_pcap_findalldevs fn_find = (pfn_pcap_findalldevs)dlsym(h, "pcap_findalldevs");
    pfn_pcap_freealldevs fn_free = (pfn_pcap_freealldevs)dlsym(h, "pcap_freealldevs");
    int32_t ok = (fn_find && fn_free) ? 1 : 0;
    dlclose(h);
    return ok;
}

uint64_t argus_pcap_lib_version(uint8_t *buf, uint64_t cap) {
    void *h = load_libpcap();
    if (!h) return (uint64_t)write_str_bounded(buf, (size_t)cap, "libpcap-unavailable");
    pfn_pcap_lib_version fn_ver = (pfn_pcap_lib_version)dlsym(h, "pcap_lib_version");
    uint64_t written = 0;
    if (fn_ver) {
        const char *ver = fn_ver();
        written = (uint64_t)write_str_bounded(buf, (size_t)cap, ver ? ver : "unknown");
    } else {
        written = (uint64_t)write_str_bounded(buf, (size_t)cap, "libpcap-missing-version");
    }
    dlclose(h);
    return written;
}

int64_t argus_pcap_list_devices(uint8_t *buf, uint64_t cap) {
    if (!buf || cap == 0) return -1;
    void *h = load_libpcap();
    if (!h) return 0;
    pfn_pcap_findalldevs fn_find = (pfn_pcap_findalldevs)dlsym(h, "pcap_findalldevs");
    pfn_pcap_freealldevs fn_free = (pfn_pcap_freealldevs)dlsym(h, "pcap_freealldevs");
    if (!fn_find || !fn_free) {
        dlclose(h);
        return -2;
    }
    char errbuf[256];
    errbuf[0] = '\0';
    argus_pcap_if_t *alldevs = NULL;
    if (fn_find(&alldevs, errbuf) != 0) {
        dlclose(h);
        return -3;
    }
    size_t pos = 0;
    for (argus_pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        const char *name = d->name ? d->name : "";
        const char *desc = d->description ? d->description : "";
        int n = snprintf((char *)buf + pos, (size_t)cap - pos, "%s\t%s\n", name, desc);
        if (n < 0) break;
        if ((size_t)n >= (size_t)cap - pos) {
            pos = (size_t)cap;
            break;
        }
        pos += (size_t)n;
    }
    fn_free(alldevs);
    dlclose(h);
    return (int64_t)pos;
}

int32_t argus_pcap_open_live_smoke(const uint8_t *dev, uint64_t dev_len, int32_t snaplen, int32_t timeout_ms) {
    if (!validate_safe_arg(dev, dev_len, 512)) return -1;
    void *h = load_libpcap();
    if (!h) return -10;
    pfn_pcap_open_live fn_open = (pfn_pcap_open_live)dlsym(h, "pcap_open_live");
    pfn_pcap_close fn_close = (pfn_pcap_close)dlsym(h, "pcap_close");
    if (!fn_open || !fn_close) {
        dlclose(h);
        return -11;
    }
    char name[512];
    memcpy(name, dev, (size_t)dev_len);
    name[dev_len] = '\0';
    char errbuf[256];
    errbuf[0] = '\0';
    void *handle = fn_open(name, snaplen > 0 ? snaplen : 65535, 0, timeout_ms > 0 ? timeout_ms : 100, errbuf);
    if (!handle) {
        dlclose(h);
        return -12;
    }
    fn_close(handle);
    dlclose(h);
    return 0;
}

int32_t argus_is_elevated(void) { return geteuid() == 0 ? 1 : 0; }
int32_t argus_pktmon_available(void) { return 0; }
int64_t argus_pktmon_status(uint8_t *buf, uint64_t cap) { return (int64_t)write_str_bounded(buf, (size_t)cap, "pktmon-windows-only"); }
int32_t argus_pktmon_start(const uint8_t *etl_path, uint64_t etl_len, int32_t pkt_size) { (void)etl_path; (void)etl_len; (void)pkt_size; return -10; }
int32_t argus_pktmon_stop(void) { return -10; }
int32_t argus_pktmon_etl2pcap(const uint8_t *etl_path, uint64_t etl_len, const uint8_t *out_path, uint64_t out_len) { (void)etl_path; (void)etl_len; (void)out_path; (void)out_len; return -10; }

/* Safe fork+execvp clipboard helper (no shell). Tries pbcopy (macOS), wl-copy, xclip. */
static int32_t pipe_to_cmd(char *const argv[], const uint8_t *text, uint64_t len) {
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(fds[0], STDIN_FILENO);
        close(fds[0]);
        close(fds[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(fds[0]);
    uint64_t off = 0;
    while (off < len) {
        ssize_t w = write(fds[1], text + off, (size_t)(len - off));
        if (w <= 0) break;
        off += (uint64_t)w;
    }
    close(fds[1]);
    int status = 0;
    waitpid(pid, &status, 0);
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -10;
}

int32_t argus_copy_clipboard(const uint8_t *text, uint64_t len) {
    if (!text) return -1;
#ifdef __APPLE__
    char *pb[] = { "pbcopy", NULL };
    return pipe_to_cmd(pb, text, len);
#else
    char *wl[] = { "wl-copy", NULL };
    if (pipe_to_cmd(wl, text, len) == 0) return 0;
    char *xc[] = { "xclip", "-selection", "clipboard", NULL };
    return pipe_to_cmd(xc, text, len);
#endif
}

int64_t argus_open_file_dialog(uint8_t *buf, uint64_t cap) { (void)buf; (void)cap; return 0; }
int64_t argus_save_file_dialog(uint8_t *buf, uint64_t cap) { (void)buf; (void)cap; return 0; }
int64_t argus_save_pcap_dialog(uint8_t *buf, uint64_t cap) { (void)buf; (void)cap; return 0; }
int64_t argus_save_any_dialog(const uint8_t *default_name, uint64_t name_len, uint8_t *buf, uint64_t cap) { (void)default_name; (void)name_len; (void)buf; (void)cap; return 0; }
int32_t argus_relaunch_elevated(void) { return -10; }
int32_t argus_install_window_icon(void) { return 0; }
int32_t argus_system_dpi(void) { return 96; }

#endif
