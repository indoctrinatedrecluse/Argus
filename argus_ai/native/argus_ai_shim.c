/*
 * ARGUS AI OS boundary:
 *   1. WinHTTP HTTPS/HTTP POST client using OS Schannel TLS + system root CAs
 *      (never uses unaudited Blood TLS for API keys or cloud traffic).
 *   2. Windows DPAPI (CryptProtectData / CryptUnprotectData) scoped to the
 *      current Windows user so stored BYOK API keys are never plaintext on disk.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <shellapi.h>

static int utf8_to_wide_alloc(const uint8_t *src, uint64_t len, wchar_t **out) {
    *out = NULL;
    if (!src || len == 0) {
        wchar_t *empty = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(wchar_t));
        *out = empty;
        return empty != NULL;
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, NULL, 0);
    if (needed <= 0) {
        return 0;
    }
    wchar_t *buf = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (size_t)(needed + 1) * sizeof(wchar_t));
    if (!buf) {
        return 0;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, buf, needed) <= 0) {
        HeapFree(GetProcessHeap(), 0, buf);
        return 0;
    }
    buf[needed] = L'\0';
    *out = buf;
    return 1;
}

static void zero_and_free_wide(wchar_t *p) {
    if (!p) {
        return;
    }
    size_t len = wcslen(p);
    if (len > 0) {
        SecureZeroMemory(p, len * sizeof(wchar_t));
    }
    HeapFree(GetProcessHeap(), 0, p);
}

/*
 * Perform an HTTP/HTTPS POST with JSON body and optional Bearer / extra header.
 * Returns HTTP status code (> 0) on response received, or negative code on transport error.
 * Response body bytes written to `out_buf` (bounded by `out_cap`) and length stored in `*out_len`.
 */
typedef struct ArgusAsyncJob ArgusAsyncJob;
static void append_stream_chunk(ArgusAsyncJob *job, const uint8_t *chunk, size_t len);

static int32_t http_post_json_impl(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    uint8_t *out_buf, uint64_t out_cap,
    uint64_t *out_len,
    ArgusAsyncJob *stream_job,
    int32_t stream_sse,
    int32_t is_get
) {
    if (out_len) {
        *out_len = 0;
    }
    if (!url_ptr || url_len == 0 || !out_buf || out_cap == 0) {
        return -1;
    }
    wchar_t *url_w = NULL;
    if (!utf8_to_wide_alloc(url_ptr, url_len, &url_w)) {
        return -2;
    }

    URL_COMPONENTS uc;
    ZeroMemory(&uc, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    wchar_t host[512];
    wchar_t path[2048];
    ZeroMemory(host, sizeof(host));
    ZeroMemory(path, sizeof(path));
    uc.lpszHostName = host;
    uc.dwHostNameLength = (DWORD)(sizeof(host) / sizeof(host[0]));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = (DWORD)(sizeof(path) / sizeof(path[0]));

    if (!WinHttpCrackUrl(url_w, (DWORD)wcslen(url_w), 0, &uc)) {
        HeapFree(GetProcessHeap(), 0, url_w);
        return -3;
    }
    HeapFree(GetProcessHeap(), 0, url_w);

    if (uc.dwHostNameLength == 0 || (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS)) {
        return -4;
    }
    if (is_get && uc.nScheme != INTERNET_SCHEME_HTTPS) {
        return -4;
    }

    int32_t tmo = timeout_ms > 1000 ? timeout_ms : 30000;
    HINTERNET h_session = WinHttpOpen(
        L"ARGUS-Network-Forensics/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!h_session) {
        return -10;
    }
    WinHttpSetTimeouts(h_session, 10000, 10000, tmo, tmo);

    HINTERNET h_connect = WinHttpConnect(h_session, host, uc.nPort, 0);
    if (!h_connect) {
        WinHttpCloseHandle(h_session);
        return -11;
    }

    DWORD req_flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    const wchar_t *req_path = (path[0] != L'\0') ? path : L"/";
    HINTERNET h_request = WinHttpOpenRequest(
        h_connect,
        is_get ? L"GET" : L"POST",
        req_path,
        NULL,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        req_flags
    );
    if (!h_request) {
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        return -12;
    }

    wchar_t *auth_w = NULL;
    if (auth_header_ptr && auth_header_len > 0) {
        if (utf8_to_wide_alloc(auth_header_ptr, auth_header_len, &auth_w)) {
            WinHttpAddRequestHeaders(
                h_request,
                auth_w,
                (DWORD)wcslen(auth_w),
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE
            );
            zero_and_free_wide(auth_w);
            auth_w = NULL;
        }
    }
    const wchar_t *ct_hdr = is_get
        ? L"Accept: application/json, text/plain\r\n"
        : (stream_sse
            ? L"Content-Type: application/json\r\nAccept: text/event-stream, application/json\r\n"
            : L"Content-Type: application/json\r\nAccept: application/json\r\n");
    WinHttpAddRequestHeaders(
        h_request,
        ct_hdr,
        (DWORD)wcslen(ct_hdr),
        WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE
    );

    LPVOID bptr = (!is_get && body_ptr && body_len > 0) ? (LPVOID)body_ptr : WINHTTP_NO_REQUEST_DATA;
    DWORD blen = is_get ? 0 : (DWORD)body_len;
    if (!WinHttpSendRequest(h_request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, bptr, blen, blen, 0)) {
        WinHttpCloseHandle(h_request);
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        return -13;
    }

    if (!WinHttpReceiveResponse(h_request, NULL)) {
        WinHttpCloseHandle(h_request);
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        return -14;
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    WinHttpQueryHeaders(
        h_request,
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX,
        &status_code,
        &status_size,
        WINHTTP_NO_HEADER_INDEX
    );

    size_t total = 0;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(h_request, &avail)) {
            break;
        }
        if (avail == 0) {
            break;
        }
        uint8_t chunk[4096];
        DWORD to_read = avail < (DWORD)sizeof(chunk) ? avail : (DWORD)sizeof(chunk);
        DWORD read_bytes = 0;
        if (!WinHttpReadData(h_request, chunk, to_read, &read_bytes) || read_bytes == 0) {
            break;
        }
        if (stream_job && stream_sse) {
            append_stream_chunk(stream_job, chunk, (size_t)read_bytes);
            total = (total + (size_t)read_bytes) <= (size_t)out_cap ? (total + (size_t)read_bytes) : (size_t)out_cap;
        } else if (total < (size_t)out_cap) {
            size_t space = (size_t)out_cap - total;
            size_t take = (size_t)read_bytes < space ? (size_t)read_bytes : space;
            memcpy(out_buf + total, chunk, take);
            total += take;
        }
    }

    WinHttpCloseHandle(h_request);
    WinHttpCloseHandle(h_connect);
    WinHttpCloseHandle(h_session);

    if (out_len) {
        *out_len = (uint64_t)total;
    }
    return (int32_t)status_code;
}

int32_t argus_http_post_json(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    uint8_t *out_buf, uint64_t out_cap,
    uint64_t *out_len
) {
    return http_post_json_impl(
        url_ptr, url_len, auth_header_ptr, auth_header_len,
        body_ptr, body_len, timeout_ms, out_buf, out_cap, out_len, NULL, 0, 0
    );
}

/*
 * Encrypt arbitrary secret bytes using Windows DPAPI scoped to the current user.
 * Returns number of ciphertext bytes written, or negative on failure.
 */
int64_t argus_dpapi_protect(
    const uint8_t *in_ptr, uint64_t in_len,
    uint8_t *out_buf, uint64_t out_cap
) {
    if (!in_ptr || in_len == 0 || !out_buf || out_cap == 0) {
        return -1;
    }
    DATA_BLOB in_blob;
    DATA_BLOB out_blob;
    in_blob.cbData = (DWORD)in_len;
    in_blob.pbData = (BYTE *)in_ptr;
    ZeroMemory(&out_blob, sizeof(out_blob));

    if (!CryptProtectData(&in_blob, L"ARGUS BYOK Secrets", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return -2;
    }
    if ((uint64_t)out_blob.cbData > out_cap) {
        LocalFree(out_blob.pbData);
        return -3;
    }
    memcpy(out_buf, out_blob.pbData, (size_t)out_blob.cbData);
    int64_t written = (int64_t)out_blob.cbData;
    LocalFree(out_blob.pbData);
    return written;
}

/*
 * Decrypt Windows DPAPI-protected bytes back to plaintext for the current user.
 * Returns number of plaintext bytes written, or negative on failure.
 */
int64_t argus_dpapi_unprotect(
    const uint8_t *in_ptr, uint64_t in_len,
    uint8_t *out_buf, uint64_t out_cap
) {
    if (!in_ptr || in_len == 0 || !out_buf || out_cap == 0) {
        return -1;
    }
    DATA_BLOB in_blob;
    DATA_BLOB out_blob;
    in_blob.cbData = (DWORD)in_len;
    in_blob.pbData = (BYTE *)in_ptr;
    ZeroMemory(&out_blob, sizeof(out_blob));

    if (!CryptUnprotectData(&in_blob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return -2;
    }
    if ((uint64_t)out_blob.cbData > out_cap) {
        SecureZeroMemory(out_blob.pbData, (size_t)out_blob.cbData);
        LocalFree(out_blob.pbData);
        return -3;
    }
    memcpy(out_buf, out_blob.pbData, (size_t)out_blob.cbData);
    int64_t written = (int64_t)out_blob.cbData;
    SecureZeroMemory(out_blob.pbData, (size_t)out_blob.cbData);
    LocalFree(out_blob.pbData);
    return written;
}

/*
 * Background WinHTTP POST worker (keeps the native UI thread responsive).
 * Call start -> optional wait (returns 0 running, 1 done, -1 unknown) ->
 * poll (returns 0 pending, 1 done, -1 invalid) -> optional cancel.
 */
#define ARGUS_MAX_ASYNC_JOBS 16

typedef struct ArgusAsyncJob {
    uint64_t id;
    uint8_t *url;
    uint64_t url_len;
    uint8_t *auth;
    uint64_t auth_len;
    uint8_t *body;
    uint64_t body_len;
    int32_t timeout_ms;
    int32_t stream_sse;
    int32_t is_get;
    uint8_t *resp_buf;
    uint64_t resp_cap;
    uint64_t resp_len;
    int32_t status_code;
    volatile LONG done;
    volatile LONG discarded;
    HANDLE thread;
    HANDLE done_ev;
    struct ArgusAsyncJob *next;
} ArgusAsyncJob;

static INIT_ONCE g_job_init = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_job_lock;
static uint64_t g_next_job_id = 1;
static ArgusAsyncJob *g_jobs = NULL;

static BOOL CALLBACK init_job_lock_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    InitializeCriticalSection(&g_job_lock);
    return TRUE;
}

static void free_async_job(ArgusAsyncJob *job) {
    if (!job) {
        return;
    }
    if (job->auth && job->auth_len > 0) {
        SecureZeroMemory(job->auth, (size_t)job->auth_len);
    }
    if (job->url) { HeapFree(GetProcessHeap(), 0, job->url); }
    if (job->auth) { HeapFree(GetProcessHeap(), 0, job->auth); }
    if (job->body) { HeapFree(GetProcessHeap(), 0, job->body); }
    if (job->resp_buf) { HeapFree(GetProcessHeap(), 0, job->resp_buf); }
    if (job->thread) { CloseHandle(job->thread); }
    if (job->done_ev) { CloseHandle(job->done_ev); }
    HeapFree(GetProcessHeap(), 0, job);
}

static uint8_t *dup_bytes(const uint8_t *src, uint64_t len) {
    if (!src || len == 0) {
        return NULL;
    }
    uint8_t *p = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)len);
    if (p) {
        memcpy(p, src, (size_t)len);
    }
    return p;
}

static void append_stream_chunk(ArgusAsyncJob *job, const uint8_t *chunk, size_t len) {
    if (!job || !chunk || len == 0) {
        return;
    }
    EnterCriticalSection(&g_job_lock);
    if (!job->discarded && job->resp_buf && job->resp_len < job->resp_cap) {
        size_t space = (size_t)(job->resp_cap - job->resp_len);
        size_t take = len < space ? len : space;
        memcpy(job->resp_buf + job->resp_len, chunk, take);
        job->resp_len += (uint64_t)take;
    }
    LeaveCriticalSection(&g_job_lock);
}

static DWORD WINAPI async_post_thread(LPVOID param) {
    ArgusAsyncJob *job = (ArgusAsyncJob *)param;
    uint64_t out_len = 0;
    int32_t status = http_post_json_impl(
        job->url, job->url_len,
        job->auth, job->auth_len,
        job->body, job->body_len,
        job->timeout_ms,
        job->resp_buf, job->resp_cap,
        &out_len,
        job->stream_sse ? job : NULL,
        job->stream_sse,
        job->is_get
    );
    /* Wipe auth header as soon as the request completes. */
    if (job->auth && job->auth_len > 0) {
        SecureZeroMemory(job->auth, (size_t)job->auth_len);
        HeapFree(GetProcessHeap(), 0, job->auth);
        job->auth = NULL;
        job->auth_len = 0;
    }
    EnterCriticalSection(&g_job_lock);
    job->status_code = status;
    if (!job->stream_sse) {
        job->resp_len = out_len;
    }
    LONG drop = job->discarded;
    if (!drop) {
        InterlockedExchange(&job->done, 1);
        if (job->done_ev) {
            SetEvent(job->done_ev);
        }
    }
    LeaveCriticalSection(&g_job_lock);

    if (drop) {
        free_async_job(job);
    }
    return 0;
}

static uint64_t start_async_job_internal(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    int32_t stream_sse,
    int32_t is_get
) {
    if (!url_ptr || url_len == 0) {
        return 0;
    }
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);

    ArgusAsyncJob *job = (ArgusAsyncJob *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ArgusAsyncJob));
    if (!job) {
        return 0;
    }
    job->url = dup_bytes(url_ptr, url_len);
    job->url_len = url_len;
    if (auth_header_ptr && auth_header_len > 0) {
        job->auth = dup_bytes(auth_header_ptr, auth_header_len);
        job->auth_len = auth_header_len;
        if (!job->auth) {
            free_async_job(job);
            return 0;
        }
    }
    if (!is_get && body_ptr && body_len > 0) {
        job->body = dup_bytes(body_ptr, body_len);
        job->body_len = body_len;
        if (!job->body) {
            free_async_job(job);
            return 0;
        }
    }
    job->timeout_ms = timeout_ms;
    job->stream_sse = stream_sse ? 1 : 0;
    job->is_get = is_get ? 1 : 0;
    job->resp_cap = 262144;
    job->resp_buf = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)job->resp_cap);
    if (!job->url || !job->resp_buf) {
        free_async_job(job);
        return 0;
    }

    /* Manual-reset completion signal, created before the job is published so a waiter never sees it unset. */
    job->done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    EnterCriticalSection(&g_job_lock);
    uint64_t id = g_next_job_id++;
    if (g_next_job_id == 0) { g_next_job_id = 1; }
    job->id = id;
    job->next = g_jobs;
    g_jobs = job;
    LeaveCriticalSection(&g_job_lock);

    HANDLE th = CreateThread(NULL, 0, async_post_thread, job, 0, NULL);
    if (!th) {
        EnterCriticalSection(&g_job_lock);
        ArgusAsyncJob **cur = &g_jobs;
        while (*cur) {
            if (*cur == job) {
                *cur = job->next;
                break;
            }
            cur = &(*cur)->next;
        }
        LeaveCriticalSection(&g_job_lock);
        free_async_job(job);
        return 0;
    }
    EnterCriticalSection(&g_job_lock);
    job->thread = th;
    LeaveCriticalSection(&g_job_lock);
    return id;
}

uint64_t argus_http_post_async_start_ex(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    int32_t stream_sse
) {
    return start_async_job_internal(
        url_ptr, url_len, auth_header_ptr, auth_header_len,
        body_ptr, body_len, timeout_ms, stream_sse, 0
    );
}

uint64_t argus_http_get_async_start(
    const uint8_t *url_ptr, uint64_t url_len,
    int32_t timeout_ms
) {
    return start_async_job_internal(url_ptr, url_len, NULL, 0, NULL, 0, timeout_ms, 0, 1);
}

static int32_t win_http_download_impl(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *dest_ptr, uint64_t dest_len,
    int32_t timeout_ms,
    volatile LONG64 *out_downloaded,
    volatile LONG64 *out_total,
    volatile LONG *cancel_flag
) {
    if (!url_ptr || url_len == 0 || !dest_ptr || dest_len == 0) {
        return -1;
    }
    wchar_t *url_w = NULL;
    wchar_t *dest_w = NULL;
    if (!utf8_to_wide_alloc(url_ptr, url_len, &url_w)) {
        return -2;
    }
    if (!utf8_to_wide_alloc(dest_ptr, dest_len, &dest_w)) {
        HeapFree(GetProcessHeap(), 0, url_w);
        return -2;
    }

    URL_COMPONENTS uc;
    ZeroMemory(&uc, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    wchar_t host[512];
    wchar_t path[2048];
    ZeroMemory(host, sizeof(host));
    ZeroMemory(path, sizeof(path));
    uc.lpszHostName = host;
    uc.dwHostNameLength = (DWORD)(sizeof(host) / sizeof(host[0]));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = (DWORD)(sizeof(path) / sizeof(path[0]));

    if (!WinHttpCrackUrl(url_w, (DWORD)wcslen(url_w), 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS || uc.dwHostNameLength == 0) {
        HeapFree(GetProcessHeap(), 0, url_w);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return -4;
    }
    HeapFree(GetProcessHeap(), 0, url_w);

    int32_t tmo = timeout_ms > 1000 ? timeout_ms : 60000;
    HINTERNET h_session = WinHttpOpen(L"ARGUS-Network-Forensics/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h_session) {
        HeapFree(GetProcessHeap(), 0, dest_w);
        return -10;
    }
    WinHttpSetTimeouts(h_session, 15000, 15000, tmo, tmo);

    HINTERNET h_connect = WinHttpConnect(h_session, host, uc.nPort, 0);
    if (!h_connect) {
        WinHttpCloseHandle(h_session);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return -11;
    }
    const wchar_t *req_path = (path[0] != L'\0') ? path : L"/";
    HINTERNET h_request = WinHttpOpenRequest(h_connect, L"GET", req_path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!h_request) {
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return -12;
    }

    if (!WinHttpSendRequest(h_request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(h_request, NULL)) {
        WinHttpCloseHandle(h_request);
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return -13;
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    WinHttpQueryHeaders(h_request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size, WINHTTP_NO_HEADER_INDEX);
    if (status_code != 200) {
        WinHttpCloseHandle(h_request);
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return (int32_t)status_code;
    }

    DWORD clen = 0;
    DWORD clen_sz = sizeof(clen);
    if (WinHttpQueryHeaders(h_request, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &clen, &clen_sz, WINHTTP_NO_HEADER_INDEX)) {
        if (out_total) InterlockedExchange64(out_total, (LONG64)clen);
    }

    HANDLE hf = CreateFileW(dest_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        WinHttpCloseHandle(h_request);
        WinHttpCloseHandle(h_connect);
        WinHttpCloseHandle(h_session);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return -20;
    }

    const uint64_t max_bytes = 256ULL * 1024ULL * 1024ULL;
    uint64_t written_total = 0;
    int write_ok = 1;
    int cancelled = 0;
    for (;;) {
        if (cancel_flag && InterlockedCompareExchange(cancel_flag, 0, 0) != 0) {
            cancelled = 1;
            write_ok = 0;
            break;
        }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(h_request, &avail) || avail == 0) break;
        uint8_t chunk[8192];
        DWORD to_read = avail < (DWORD)sizeof(chunk) ? avail : (DWORD)sizeof(chunk);
        DWORD read_bytes = 0;
        if (!WinHttpReadData(h_request, chunk, to_read, &read_bytes) || read_bytes == 0) break;
        if (written_total + (uint64_t)read_bytes > max_bytes) { write_ok = 0; break; }
        DWORD wbytes = 0;
        if (!WriteFile(hf, chunk, read_bytes, &wbytes, NULL) || wbytes != read_bytes) { write_ok = 0; break; }
        written_total += (uint64_t)read_bytes;
        if (out_downloaded) InterlockedExchange64(out_downloaded, (LONG64)written_total);
    }

    CloseHandle(hf);
    WinHttpCloseHandle(h_request);
    WinHttpCloseHandle(h_connect);
    WinHttpCloseHandle(h_session);
    if (!write_ok || written_total == 0) {
        DeleteFileW(dest_w);
        HeapFree(GetProcessHeap(), 0, dest_w);
        return cancelled ? -30 : -21;
    }
    HeapFree(GetProcessHeap(), 0, dest_w);
    return 200;
}

int32_t argus_http_download_file(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *dest_ptr, uint64_t dest_len,
    int32_t timeout_ms
) {
    return win_http_download_impl(url_ptr, url_len, dest_ptr, dest_len, timeout_ms, NULL, NULL, NULL);
}

typedef struct ArgusDlJob {
    uint64_t id;
    uint8_t *url;
    uint64_t url_len;
    uint8_t *dest;
    uint64_t dest_len;
    int32_t timeout_ms;
    int32_t status_code;
    volatile LONG64 downloaded;
    volatile LONG64 total;
    volatile LONG done;
    volatile LONG cancel;
    HANDLE thread;
    struct ArgusDlJob *next;
} ArgusDlJob;

static ArgusDlJob *g_dl_jobs = NULL;

static void free_dl_job(ArgusDlJob *j) {
    if (!j) return;
    if (j->url) HeapFree(GetProcessHeap(), 0, j->url);
    if (j->dest) HeapFree(GetProcessHeap(), 0, j->dest);
    if (j->thread) CloseHandle(j->thread);
    HeapFree(GetProcessHeap(), 0, j);
}

static DWORD WINAPI async_dl_thread(LPVOID param) {
    ArgusDlJob *j = (ArgusDlJob *)param;
    int32_t rc = win_http_download_impl(
        j->url, j->url_len, j->dest, j->dest_len, j->timeout_ms,
        &j->downloaded, &j->total, &j->cancel
    );
    EnterCriticalSection(&g_job_lock);
    j->status_code = rc;
    LONG drop = j->cancel;
    InterlockedExchange(&j->done, 1);
    LeaveCriticalSection(&g_job_lock);
    if (drop) {
        free_dl_job(j);
    }
    return 0;
}

uint64_t argus_http_download_async_start(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *dest_ptr, uint64_t dest_len,
    int32_t timeout_ms
) {
    if (!url_ptr || url_len == 0 || !dest_ptr || dest_len == 0) return 0;
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);
    ArgusDlJob *j = (ArgusDlJob *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ArgusDlJob));
    if (!j) return 0;
    j->url = dup_bytes(url_ptr, url_len);
    j->url_len = url_len;
    j->dest = dup_bytes(dest_ptr, dest_len);
    j->dest_len = dest_len;
    j->timeout_ms = timeout_ms;
    if (!j->url || !j->dest) { free_dl_job(j); return 0; }
    EnterCriticalSection(&g_job_lock);
    uint64_t id = g_next_job_id++;
    if (g_next_job_id == 0) g_next_job_id = 1;
    j->id = id;
    j->next = g_dl_jobs;
    g_dl_jobs = j;
    LeaveCriticalSection(&g_job_lock);
    HANDLE th = CreateThread(NULL, 0, async_dl_thread, j, 0, NULL);
    if (!th) {
        EnterCriticalSection(&g_job_lock);
        ArgusDlJob **pp = &g_dl_jobs;
        while (*pp) { if (*pp == j) { *pp = j->next; break; } pp = &(*pp)->next; }
        LeaveCriticalSection(&g_job_lock);
        free_dl_job(j);
        return 0;
    }
    EnterCriticalSection(&g_job_lock);
    j->thread = th;
    LeaveCriticalSection(&g_job_lock);
    return id;
}

int32_t argus_http_download_async_poll(
    uint64_t job_id,
    int32_t *out_status,
    uint64_t *out_downloaded,
    uint64_t *out_total
) {
    if (out_status) *out_status = 0;
    if (out_downloaded) *out_downloaded = 0;
    if (out_total) *out_total = 0;
    if (job_id == 0) return -1;
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);
    ArgusDlJob *finished = NULL;
    int32_t state = -1;
    EnterCriticalSection(&g_job_lock);
    ArgusDlJob **pp = &g_dl_jobs;
    while (*pp) {
        if ((*pp)->id == job_id) {
            ArgusDlJob *j = *pp;
            if (out_downloaded) {
                LONG64 d = InterlockedCompareExchange64(&j->downloaded, 0, 0);
                *out_downloaded = d > 0 ? (uint64_t)d : 0;
            }
            if (out_total) {
                LONG64 t = InterlockedCompareExchange64(&j->total, 0, 0);
                *out_total = t > 0 ? (uint64_t)t : 0;
            }
            if (j->done) {
                finished = j;
                *pp = j->next;
                state = 1;
            } else {
                state = 0;
            }
            break;
        }
        pp = &(*pp)->next;
    }
    LeaveCriticalSection(&g_job_lock);
    if (finished) {
        if (out_status) *out_status = finished->status_code;
        if (finished->thread) WaitForSingleObject(finished->thread, 1000);
        free_dl_job(finished);
    }
    return state;
}

void argus_http_download_async_cancel(uint64_t job_id) {
    if (job_id == 0) return;
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);
    ArgusDlJob *finished = NULL;
    EnterCriticalSection(&g_job_lock);
    ArgusDlJob **pp = &g_dl_jobs;
    while (*pp) {
        if ((*pp)->id == job_id) {
            ArgusDlJob *j = *pp;
            *pp = j->next;
            j->next = NULL;
            InterlockedExchange(&j->cancel, 1);
            if (j->done) finished = j;
            break;
        }
        pp = &(*pp)->next;
    }
    LeaveCriticalSection(&g_job_lock);
    if (finished) {
        if (finished->thread) WaitForSingleObject(finished->thread, 1000);
        free_dl_job(finished);
    }
}

int32_t argus_launch_installer(const uint8_t *path_ptr, uint64_t path_len) {
    if (!path_ptr || path_len < 5 || path_len >= 2048) {
        return -1;
    }
    for (uint64_t i = 0; i < path_len; i++) {
        uint8_t c = path_ptr[i];
        if (c == 0 || c == '"' || c == '\r' || c == '\n') {
            return -1;
        }
    }
    wchar_t *path_w = NULL;
    if (!utf8_to_wide_alloc(path_ptr, path_len, &path_w)) {
        return -2;
    }
    size_t wl = wcslen(path_w);
    if (wl < 4 || _wcsicmp(path_w + wl - 4, L".exe") != 0) {
        HeapFree(GetProcessHeap(), 0, path_w);
        return -3;
    }
    /* Auto-detect current install directory and pass /DIR= so Inno updates in place. */
    wchar_t params[2200];
    ZeroMemory(params, sizeof(params));
    wchar_t self_path[2048];
    DWORD sn = GetModuleFileNameW(NULL, self_path, 2048);
    if (sn > 0 && sn < 2048) {
        wchar_t *slash = wcsrchr(self_path, L'\\');
        if (slash) {
            *slash = L'\0';
            _snwprintf(params, 2199, L"/CLOSEAPPLICATIONS /DIR=\"%s\"", self_path);
        } else {
            wcscpy(params, L"/CLOSEAPPLICATIONS");
        }
    } else {
        wcscpy(params, L"/CLOSEAPPLICATIONS");
    }
    HINSTANCE res = ShellExecuteW(NULL, L"open", path_w, params, NULL, SW_SHOWNORMAL);
    HeapFree(GetProcessHeap(), 0, path_w);
    return ((INT_PTR)res > 32) ? 0 : -4;
}

uint64_t argus_http_post_async_start(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms
) {
    return argus_http_post_async_start_ex(
        url_ptr, url_len, auth_header_ptr, auth_header_len,
        body_ptr, body_len, timeout_ms, 0
    );
}

int32_t argus_http_post_async_poll(
    uint64_t job_id,
    int32_t *out_status,
    uint8_t *out_buf, uint64_t out_cap,
    uint64_t *out_len
) {
    if (out_status) { *out_status = 0; }
    if (out_len) { *out_len = 0; }
    if (job_id == 0) {
        return -1;
    }
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);

    ArgusAsyncJob *finished = NULL;
    int32_t state = -1;
    uint64_t partial_take = 0;
    EnterCriticalSection(&g_job_lock);
    ArgusAsyncJob **cur = &g_jobs;
    while (*cur) {
        if ((*cur)->id == job_id) {
            if ((*cur)->done) {
                finished = *cur;
                *cur = finished->next;
                state = 1;
            } else {
                state = 0;
                if ((*cur)->stream_sse && (*cur)->resp_len > 0 && out_buf && out_cap > 0 && (*cur)->resp_buf) {
                    partial_take = (*cur)->resp_len < out_cap ? (*cur)->resp_len : out_cap;
                    memcpy(out_buf, (*cur)->resp_buf, (size_t)partial_take);
                }
            }
            break;
        }
        cur = &(*cur)->next;
    }
    LeaveCriticalSection(&g_job_lock);

    if (state == 0 && out_len) {
        *out_len = partial_take;
    }
    if (finished) {
        if (out_status) { *out_status = finished->status_code; }
        uint64_t take = finished->resp_len < out_cap ? finished->resp_len : out_cap;
        if (out_buf && take > 0 && finished->resp_buf) {
            memcpy(out_buf, finished->resp_buf, (size_t)take);
        }
        if (out_len) { *out_len = take; }
        if (finished->thread) {
            WaitForSingleObject(finished->thread, 1000);
        }
        free_async_job(finished);
    }
    return state;
}

void argus_http_post_async_cancel(uint64_t job_id) {
    if (job_id == 0) {
        return;
    }
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);
    ArgusAsyncJob *finished = NULL;
    EnterCriticalSection(&g_job_lock);
    ArgusAsyncJob **cur = &g_jobs;
    while (*cur) {
        if ((*cur)->id == job_id) {
            ArgusAsyncJob *target = *cur;
            *cur = target->next;
            target->next = NULL;
            if (target->done) {
                finished = target;
            } else {
                target->discarded = 1;
                /* Wake anyone blocked in argus_http_post_async_wait: the job is gone. */
                if (target->done_ev) {
                    SetEvent(target->done_ev);
                }
            }
            break;
        }
        cur = &(*cur)->next;
    }
    LeaveCriticalSection(&g_job_lock);
    if (finished) {
        if (finished->thread) {
            WaitForSingleObject(finished->thread, 1000);
        }
        free_async_job(finished);
    }
}

/*
 * Block until a job completes or timeout_ms elapses.
 * Returns 1 done, 0 still running, -1 unknown job.
 * The event handle is duplicated under the list lock so a concurrent poll or
 * cancel cannot close the owner's handle while this thread is waiting.
 */
int32_t argus_http_post_async_wait(uint64_t job_id, int32_t timeout_ms) {
    if (job_id == 0 || timeout_ms < 0) {
        return -1;
    }
    InitOnceExecuteOnce(&g_job_init, init_job_lock_cb, NULL, NULL);

    HANDLE ev = NULL;
    int32_t known = 0;
    EnterCriticalSection(&g_job_lock);
    ArgusAsyncJob *cur = g_jobs;
    while (cur) {
        if (cur->id == job_id) {
            known = 1;
            if (cur->done) {
                LeaveCriticalSection(&g_job_lock);
                return 1;
            }
            if (cur->done_ev) {
                DuplicateHandle(GetCurrentProcess(), cur->done_ev, GetCurrentProcess(),
                                &ev, 0, FALSE, DUPLICATE_SAME_ACCESS);
            }
            break;
        }
        cur = cur->next;
    }
    LeaveCriticalSection(&g_job_lock);

    if (!known) {
        return -1;
    }
    if (!ev) {
        /* Handle duplication failed or the job was cancelled: nothing to block on. */
        return 0;
    }
    DWORD wr = WaitForSingleObject(ev, (DWORD)timeout_ms);
    CloseHandle(ev);
    if (wr != WAIT_OBJECT_0) {
        return 0;
    }
    int32_t state = -1;
    EnterCriticalSection(&g_job_lock);
    ArgusAsyncJob *cur2 = g_jobs;
    while (cur2) {
        if (cur2->id == job_id) {
            state = cur2->done ? 1 : 0;
            break;
        }
        cur2 = cur2->next;
    }
    LeaveCriticalSection(&g_job_lock);
    return state;
}

#else
/*
 * POSIX / Linux / macOS AI backend:
 *   - Dynamic libcurl loader via dlopen (uses OS TLS trust store, zero link-time dependency).
 *   - Real pthread background worker + pthread_cond_t completion event.
 *   - Auth headers zeroed immediately after dispatch/cancel/free.
 *   - DPAPI remains Windows-only (-10) rather than silently storing plaintext secrets.
 */
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

static void secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n-- > 0) {
        *vp++ = 0;
    }
}

typedef void ArgusCurl;
typedef struct argus_curl_slist {
    char *data;
    struct argus_curl_slist *next;
} argus_curl_slist_t;

typedef size_t (*pfn_curl_write_cb)(char *ptr, size_t size, size_t nmemb, void *userdata);
typedef ArgusCurl *(*pfn_curl_easy_init)(void);
typedef int (*pfn_curl_easy_setopt)(ArgusCurl *handle, int option, ...);
typedef int (*pfn_curl_easy_perform)(ArgusCurl *handle);
typedef int (*pfn_curl_easy_getinfo)(ArgusCurl *handle, int info, ...);
typedef void (*pfn_curl_easy_cleanup)(ArgusCurl *handle);
typedef argus_curl_slist_t *(*pfn_curl_slist_append)(argus_curl_slist_t *list, const char *str);
typedef void (*pfn_curl_slist_free_all)(argus_curl_slist_t *list);

/* Standard stable libcurl option/info constants. */
#define ARGUS_CURLOPT_URL              10002
#define ARGUS_CURLOPT_HTTPHEADER       10023
#define ARGUS_CURLOPT_POSTFIELDS       10015
#define ARGUS_CURLOPT_POSTFIELDSIZE    60
#define ARGUS_CURLOPT_POST             47
#define ARGUS_CURLOPT_WRITEFUNCTION    20011
#define ARGUS_CURLOPT_WRITEDATA        10001
#define ARGUS_CURLOPT_TIMEOUT_MS       155
#define ARGUS_CURLOPT_CONNECTTIMEOUT_MS 156
#define ARGUS_CURLOPT_SSL_VERIFYPEER   64
#define ARGUS_CURLOPT_SSL_VERIFYHOST   81
#define ARGUS_CURLOPT_USERAGENT        10018
#define ARGUS_CURLOPT_HTTPGET          80
#define ARGUS_CURLOPT_FOLLOWLOCATION   52
#define ARGUS_CURLOPT_MAXREDIRS        68
#define ARGUS_CURLINFO_RESPONSE_CODE   0x200002

typedef struct ArgusPosixJob ArgusPosixJob;
typedef struct {
    uint8_t *buf;
    uint64_t cap;
    uint64_t len;
    ArgusPosixJob *stream_job;
} ArgusCurlWriteCtx;

static void posix_append_stream_chunk(ArgusPosixJob *job, const uint8_t *chunk, size_t len);

static size_t argus_curl_write(char *ptr, size_t size, size_t nmemb, void *userdata) {
    ArgusCurlWriteCtx *ctx = (ArgusCurlWriteCtx *)userdata;
    size_t n = size * nmemb;
    if (!ctx || n == 0) return n;
    if (ctx->stream_job) {
        posix_append_stream_chunk(ctx->stream_job, (const uint8_t *)ptr, n);
        ctx->len = (ctx->len + (uint64_t)n <= ctx->cap) ? (ctx->len + (uint64_t)n) : ctx->cap;
        return n;
    }
    if (ctx->buf && ctx->len < ctx->cap) {
        size_t space = (size_t)(ctx->cap - ctx->len);
        size_t take = n < space ? n : space;
        memcpy(ctx->buf + ctx->len, ptr, take);
        ctx->len += (uint64_t)take;
    }
    return n;
}

static void *load_libcurl(void) {
#ifdef __APPLE__
    void *h = dlopen("libcurl.4.dylib", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcurl.dylib", RTLD_LAZY | RTLD_LOCAL);
    return h;
#else
    void *h = dlopen("libcurl.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcurl.so", RTLD_LAZY | RTLD_LOCAL);
    return h;
#endif
}

static int32_t posix_http_post_impl(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    uint8_t *out_buf, uint64_t out_cap,
    uint64_t *out_len,
    ArgusPosixJob *stream_job,
    int32_t stream_sse,
    int32_t is_get
) {
    if (out_len) *out_len = 0;
    if (!url_ptr || url_len == 0 || !out_buf || out_cap == 0) return -1;
    void *lib = load_libcurl();
    if (!lib) return -10;

    pfn_curl_easy_init fn_init = (pfn_curl_easy_init)dlsym(lib, "curl_easy_init");
    pfn_curl_easy_setopt fn_setopt = (pfn_curl_easy_setopt)dlsym(lib, "curl_easy_setopt");
    pfn_curl_easy_perform fn_perform = (pfn_curl_easy_perform)dlsym(lib, "curl_easy_perform");
    pfn_curl_easy_getinfo fn_getinfo = (pfn_curl_easy_getinfo)dlsym(lib, "curl_easy_getinfo");
    pfn_curl_easy_cleanup fn_cleanup = (pfn_curl_easy_cleanup)dlsym(lib, "curl_easy_cleanup");
    pfn_curl_slist_append fn_slist_add = (pfn_curl_slist_append)dlsym(lib, "curl_slist_append");
    pfn_curl_slist_free_all fn_slist_free = (pfn_curl_slist_free_all)dlsym(lib, "curl_slist_free_all");
    if (!fn_init || !fn_setopt || !fn_perform || !fn_getinfo || !fn_cleanup || !fn_slist_add || !fn_slist_free) {
        dlclose(lib);
        return -10;
    }

    char *url_c = (char *)malloc((size_t)url_len + 1);
    if (!url_c) { dlclose(lib); return -2; }
    memcpy(url_c, url_ptr, (size_t)url_len);
    url_c[url_len] = '\0';
    if (is_get && strncmp(url_c, "https://", 8) != 0) {
        free(url_c);
        dlclose(lib);
        return -4;
    }

    ArgusCurl *curl = fn_init();
    if (!curl) { free(url_c); dlclose(lib); return -11; }

    argus_curl_slist_t *hdrs = NULL;
    if (is_get) {
        hdrs = fn_slist_add(hdrs, "Accept: application/json, text/plain");
    } else {
        hdrs = fn_slist_add(hdrs, "Content-Type: application/json");
        hdrs = fn_slist_add(hdrs, stream_sse ? "Accept: text/event-stream, application/json" : "Accept: application/json");
    }

    char *auth_c = NULL;
    if (auth_header_ptr && auth_header_len > 0) {
        auth_c = (char *)malloc((size_t)auth_header_len + 1);
        if (auth_c) {
            memcpy(auth_c, auth_header_ptr, (size_t)auth_header_len);
            auth_c[auth_header_len] = '\0';
            hdrs = fn_slist_add(hdrs, auth_c);
            secure_zero(auth_c, (size_t)auth_header_len);
            free(auth_c);
        }
    }

    ArgusCurlWriteCtx wctx;
    wctx.buf = out_buf;
    wctx.cap = out_cap;
    wctx.len = 0;
    wctx.stream_job = stream_sse ? stream_job : NULL;

    long tmo = (long)(timeout_ms > 1000 ? timeout_ms : 30000);
    fn_setopt(curl, ARGUS_CURLOPT_URL, url_c);
    fn_setopt(curl, ARGUS_CURLOPT_USERAGENT, "ARGUS-Network-Forensics/1.0");
    fn_setopt(curl, ARGUS_CURLOPT_HTTPHEADER, hdrs);
    if (is_get) {
        fn_setopt(curl, ARGUS_CURLOPT_HTTPGET, 1L);
        fn_setopt(curl, ARGUS_CURLOPT_FOLLOWLOCATION, 1L);
        fn_setopt(curl, ARGUS_CURLOPT_MAXREDIRS, 5L);
    } else {
        fn_setopt(curl, ARGUS_CURLOPT_POST, 1L);
        fn_setopt(curl, ARGUS_CURLOPT_POSTFIELDS, (body_ptr && body_len > 0) ? (const char *)body_ptr : "");
        fn_setopt(curl, ARGUS_CURLOPT_POSTFIELDSIZE, (long)body_len);
    }
    fn_setopt(curl, ARGUS_CURLOPT_TIMEOUT_MS, tmo);
    fn_setopt(curl, ARGUS_CURLOPT_CONNECTTIMEOUT_MS, 10000L);
    fn_setopt(curl, ARGUS_CURLOPT_SSL_VERIFYPEER, 1L);
    fn_setopt(curl, ARGUS_CURLOPT_SSL_VERIFYHOST, 2L);
    fn_setopt(curl, ARGUS_CURLOPT_WRITEFUNCTION, argus_curl_write);
    fn_setopt(curl, ARGUS_CURLOPT_WRITEDATA, &wctx);

    int rc = fn_perform(curl);
    long status_code = 0;
    if (rc == 0) {
        fn_getinfo(curl, ARGUS_CURLINFO_RESPONSE_CODE, &status_code);
    }

    fn_slist_free(hdrs);
    fn_cleanup(curl);
    free(url_c);
    dlclose(lib);

    if (out_len) *out_len = wctx.len;
    return (rc == 0) ? (int32_t)status_code : -13;
}

int32_t argus_http_post_json(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    uint8_t *out_buf, uint64_t out_cap,
    uint64_t *out_len
) {
    return posix_http_post_impl(
        url_ptr, url_len, auth_header_ptr, auth_header_len,
        body_ptr, body_len, timeout_ms, out_buf, out_cap, out_len, NULL, 0, 0
    );
}

int64_t argus_dpapi_protect(const uint8_t *in_ptr, uint64_t in_len, uint8_t *out_buf, uint64_t out_cap) {
    (void)in_ptr; (void)in_len; (void)out_buf; (void)out_cap;
    return -10;
}

int64_t argus_dpapi_unprotect(const uint8_t *in_ptr, uint64_t in_len, uint8_t *out_buf, uint64_t out_cap) {
    (void)in_ptr; (void)in_len; (void)out_buf; (void)out_cap;
    return -10;
}

#define ARGUS_MAX_ASYNC_JOBS 16

struct ArgusPosixJob {
    uint64_t id;
    uint8_t *url;
    uint64_t url_len;
    uint8_t *auth;
    uint64_t auth_len;
    uint8_t *body;
    uint64_t body_len;
    int32_t timeout_ms;
    int32_t stream_sse;
    int32_t is_get;
    uint8_t *resp_buf;
    uint64_t resp_cap;
    uint64_t resp_len;
    int32_t status_code;
    int done;
    int discarded;
    pthread_t thread;
    struct ArgusPosixJob *next;
};

static pthread_mutex_t g_pjob_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_pjob_cond = PTHREAD_COND_INITIALIZER;
static uint64_t g_next_pjob_id = 1;
static ArgusPosixJob *g_pjobs = NULL;

static uint8_t *pdup_bytes(const uint8_t *src, uint64_t len) {
    if (!src || len == 0) return NULL;
    uint8_t *p = (uint8_t *)malloc((size_t)len);
    if (p) memcpy(p, src, (size_t)len);
    return p;
}

static void free_posix_job(ArgusPosixJob *job) {
    if (!job) return;
    if (job->auth && job->auth_len > 0) secure_zero(job->auth, (size_t)job->auth_len);
    free(job->url);
    free(job->auth);
    free(job->body);
    free(job->resp_buf);
    free(job);
}

static void posix_append_stream_chunk(ArgusPosixJob *job, const uint8_t *chunk, size_t len) {
    if (!job || !chunk || len == 0) return;
    pthread_mutex_lock(&g_pjob_lock);
    if (!job->discarded && job->resp_buf && job->resp_len < job->resp_cap) {
        size_t space = (size_t)(job->resp_cap - job->resp_len);
        size_t take = len < space ? len : space;
        memcpy(job->resp_buf + job->resp_len, chunk, take);
        job->resp_len += (uint64_t)take;
    }
    pthread_mutex_unlock(&g_pjob_lock);
}

static void *posix_async_thread(void *param) {
    ArgusPosixJob *job = (ArgusPosixJob *)param;
    uint64_t out_len = 0;
    int32_t status = posix_http_post_impl(
        job->url, job->url_len, job->auth, job->auth_len, job->body, job->body_len,
        job->timeout_ms, job->resp_buf, job->resp_cap, &out_len,
        job->stream_sse ? job : NULL, job->stream_sse, job->is_get
    );
    if (job->auth && job->auth_len > 0) {
        secure_zero(job->auth, (size_t)job->auth_len);
        free(job->auth);
        job->auth = NULL;
        job->auth_len = 0;
    }
    pthread_mutex_lock(&g_pjob_lock);
    if (!job->stream_sse) job->resp_len = out_len;
    job->status_code = status;
    job->done = 1;
    int drop = job->discarded;
    pthread_cond_broadcast(&g_pjob_cond);
    pthread_mutex_unlock(&g_pjob_lock);
    if (drop) {
        free_posix_job(job);
    }
    return NULL;
}

static uint64_t posix_start_job_internal(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    int32_t stream_sse,
    int32_t is_get
) {
    if (!url_ptr || url_len == 0) return 0;
    ArgusPosixJob *job = (ArgusPosixJob *)calloc(1, sizeof(ArgusPosixJob));
    if (!job) return 0;
    job->url = pdup_bytes(url_ptr, url_len);
    job->url_len = url_len;
    job->auth = pdup_bytes(auth_header_ptr, auth_header_len);
    job->auth_len = auth_header_len;
    job->body = is_get ? NULL : pdup_bytes(body_ptr, body_len);
    job->body_len = is_get ? 0 : body_len;
    job->timeout_ms = timeout_ms;
    job->stream_sse = stream_sse ? 1 : 0;
    job->is_get = is_get ? 1 : 0;
    job->resp_cap = 131072;
    job->resp_buf = (uint8_t *)malloc((size_t)job->resp_cap);
    if (!job->url || !job->resp_buf) {
        free_posix_job(job);
        return 0;
    }
    pthread_mutex_lock(&g_pjob_lock);
    int cnt = 0;
    for (ArgusPosixJob *c = g_pjobs; c; c = c->next) cnt++;
    if (cnt >= ARGUS_MAX_ASYNC_JOBS) {
        pthread_mutex_unlock(&g_pjob_lock);
        free_posix_job(job);
        return 0;
    }
    job->id = g_next_pjob_id++;
    job->next = g_pjobs;
    g_pjobs = job;
    pthread_mutex_unlock(&g_pjob_lock);

    if (pthread_create(&job->thread, NULL, posix_async_thread, job) != 0) {
        pthread_mutex_lock(&g_pjob_lock);
        ArgusPosixJob **pp = &g_pjobs;
        while (*pp) {
            if (*pp == job) { *pp = job->next; break; }
            pp = &(*pp)->next;
        }
        pthread_mutex_unlock(&g_pjob_lock);
        free_posix_job(job);
        return 0;
    }
    pthread_detach(job->thread);
    return job->id;
}

uint64_t argus_http_post_async_start_ex(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms,
    int32_t stream_sse
) {
    return posix_start_job_internal(
        url_ptr, url_len, auth_header_ptr, auth_header_len,
        body_ptr, body_len, timeout_ms, stream_sse, 0
    );
}

uint64_t argus_http_get_async_start(
    const uint8_t *url_ptr, uint64_t url_len,
    int32_t timeout_ms
) {
    return posix_start_job_internal(url_ptr, url_len, NULL, 0, NULL, 0, timeout_ms, 0, 1);
}

static size_t argus_curl_write_file(char *ptr, size_t size, size_t nmemb, void *userdata) {
    FILE *fp = (FILE *)userdata;
    return fp ? fwrite(ptr, size, nmemb, fp) : 0;
}

int32_t argus_http_download_file(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *dest_ptr, uint64_t dest_len,
    int32_t timeout_ms
) {
    if (!url_ptr || url_len == 0 || !dest_ptr || dest_len == 0) return -1;
    void *lib = load_libcurl();
    if (!lib) return -10;
    pfn_curl_easy_init fn_init = (pfn_curl_easy_init)dlsym(lib, "curl_easy_init");
    pfn_curl_easy_setopt fn_setopt = (pfn_curl_easy_setopt)dlsym(lib, "curl_easy_setopt");
    pfn_curl_easy_perform fn_perform = (pfn_curl_easy_perform)dlsym(lib, "curl_easy_perform");
    pfn_curl_easy_getinfo fn_getinfo = (pfn_curl_easy_getinfo)dlsym(lib, "curl_easy_getinfo");
    pfn_curl_easy_cleanup fn_cleanup = (pfn_curl_easy_cleanup)dlsym(lib, "curl_easy_cleanup");
    if (!fn_init || !fn_setopt || !fn_perform || !fn_getinfo || !fn_cleanup) { dlclose(lib); return -10; }
    char *url_c = (char *)malloc((size_t)url_len + 1);
    char *dest_c = (char *)malloc((size_t)dest_len + 1);
    if (!url_c || !dest_c) { free(url_c); free(dest_c); dlclose(lib); return -2; }
    memcpy(url_c, url_ptr, (size_t)url_len); url_c[url_len] = '\0';
    memcpy(dest_c, dest_ptr, (size_t)dest_len); dest_c[dest_len] = '\0';
    if (strncmp(url_c, "https://", 8) != 0) { free(url_c); free(dest_c); dlclose(lib); return -4; }
    FILE *fp = fopen(dest_c, "wb");
    if (!fp) { free(url_c); free(dest_c); dlclose(lib); return -20; }
    ArgusCurl *curl = fn_init();
    if (!curl) { fclose(fp); remove(dest_c); free(url_c); free(dest_c); dlclose(lib); return -11; }
    long tmo = (long)(timeout_ms > 1000 ? timeout_ms : 60000);
    fn_setopt(curl, ARGUS_CURLOPT_URL, url_c);
    fn_setopt(curl, ARGUS_CURLOPT_USERAGENT, "ARGUS-Network-Forensics/1.0");
    fn_setopt(curl, ARGUS_CURLOPT_HTTPGET, 1L);
    fn_setopt(curl, ARGUS_CURLOPT_FOLLOWLOCATION, 1L);
    fn_setopt(curl, ARGUS_CURLOPT_MAXREDIRS, 5L);
    fn_setopt(curl, ARGUS_CURLOPT_TIMEOUT_MS, tmo);
    fn_setopt(curl, ARGUS_CURLOPT_CONNECTTIMEOUT_MS, 15000L);
    fn_setopt(curl, ARGUS_CURLOPT_SSL_VERIFYPEER, 1L);
    fn_setopt(curl, ARGUS_CURLOPT_SSL_VERIFYHOST, 2L);
    fn_setopt(curl, ARGUS_CURLOPT_WRITEFUNCTION, argus_curl_write_file);
    fn_setopt(curl, ARGUS_CURLOPT_WRITEDATA, fp);
    int rc = fn_perform(curl);
    long status_code = 0;
    if (rc == 0) fn_getinfo(curl, ARGUS_CURLINFO_RESPONSE_CODE, &status_code);
    fclose(fp);
    fn_cleanup(curl);
    if (rc != 0 || status_code != 200) remove(dest_c);
    free(url_c); free(dest_c); dlclose(lib);
    return (rc == 0) ? (int32_t)status_code : -13;
}

int32_t argus_launch_installer(const uint8_t *path_ptr, uint64_t path_len) {
    (void)path_ptr; (void)path_len;
    return -10;
}

uint64_t argus_http_download_async_start(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *dest_ptr, uint64_t dest_len,
    int32_t timeout_ms
) {
    (void)url_ptr; (void)url_len; (void)dest_ptr; (void)dest_len; (void)timeout_ms;
    return 0;
}

int32_t argus_http_download_async_poll(
    uint64_t job_id,
    int32_t *out_status,
    uint64_t *out_downloaded,
    uint64_t *out_total
) {
    (void)job_id;
    if (out_status) *out_status = -10;
    if (out_downloaded) *out_downloaded = 0;
    if (out_total) *out_total = 0;
    return -1;
}

void argus_http_download_async_cancel(uint64_t job_id) {
    (void)job_id;
}

uint64_t argus_http_post_async_start(
    const uint8_t *url_ptr, uint64_t url_len,
    const uint8_t *auth_header_ptr, uint64_t auth_header_len,
    const uint8_t *body_ptr, uint64_t body_len,
    int32_t timeout_ms
) {
    return argus_http_post_async_start_ex(
        url_ptr, url_len, auth_header_ptr, auth_header_len, body_ptr, body_len, timeout_ms, 0
    );
}

int32_t argus_http_post_async_poll(
    uint64_t job_id,
    int32_t *out_status,
    uint8_t *out_buf, uint64_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (out_status) *out_status = 0;
    if (job_id == 0) return -1;
    pthread_mutex_lock(&g_pjob_lock);
    ArgusPosixJob **pp = &g_pjobs;
    while (*pp) {
        if ((*pp)->id == job_id) {
            ArgusPosixJob *job = *pp;
            if (!job->done) {
                if (job->stream_sse && job->resp_len > 0 && out_buf && out_cap > 0) {
                    uint64_t take = job->resp_len < out_cap ? job->resp_len : out_cap;
                    memcpy(out_buf, job->resp_buf, (size_t)take);
                    if (out_len) *out_len = take;
                    if (out_status) *out_status = 102;
                }
                pthread_mutex_unlock(&g_pjob_lock);
                return 0;
            }
            if (out_status) *out_status = job->status_code;
            uint64_t take = (out_buf && out_cap > 0) ? (job->resp_len < out_cap ? job->resp_len : out_cap) : 0;
            if (take > 0) memcpy(out_buf, job->resp_buf, (size_t)take);
            if (out_len) *out_len = take;
            *pp = job->next;
            pthread_mutex_unlock(&g_pjob_lock);
            free_posix_job(job);
            return 1;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_pjob_lock);
    return -1;
}

void argus_http_post_async_cancel(uint64_t job_id) {
    if (job_id == 0) return;
    pthread_mutex_lock(&g_pjob_lock);
    ArgusPosixJob **pp = &g_pjobs;
    while (*pp) {
        if ((*pp)->id == job_id) {
            ArgusPosixJob *job = *pp;
            *pp = job->next;
            job->discarded = 1;
            int done = job->done;
            pthread_cond_broadcast(&g_pjob_cond);
            pthread_mutex_unlock(&g_pjob_lock);
            if (done) free_posix_job(job);
            return;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_pjob_lock);
}

int32_t argus_http_post_async_wait(uint64_t job_id, int32_t timeout_ms) {
    if (job_id == 0 || timeout_ms < 0) return -1;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&g_pjob_lock);
    for (;;) {
        ArgusPosixJob *cur = g_pjobs;
        while (cur && cur->id != job_id) cur = cur->next;
        if (!cur) {
            pthread_mutex_unlock(&g_pjob_lock);
            return -1;
        }
        if (cur->done) {
            pthread_mutex_unlock(&g_pjob_lock);
            return 1;
        }
        if (pthread_cond_timedwait(&g_pjob_cond, &g_pjob_lock, &ts) != 0) {
            pthread_mutex_unlock(&g_pjob_lock);
            return 0;
        }
    }
}

#endif
