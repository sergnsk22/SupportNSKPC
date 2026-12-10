#include "app.h"
#include "machine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <wincrypt.h>

/* ---------------------------------------------------------------- SB */
void sb_init(SB *s) { s->p = NULL; s->len = s->cap = 0; }
void sb_free(SB *s) { free(s->p); sb_init(s); }

static int sb_reserve(SB *s, size_t extra) {
    if (s->len + extra + 1 <= s->cap) return 1;
    size_t nc = s->cap ? s->cap : 256;
    while (nc < s->len + extra + 1) nc *= 2;
    char *np = (char *)realloc(s->p, nc);
    if (!np) return 0;
    s->p = np; s->cap = nc;
    return 1;
}
int sb_addn(SB *s, const char *str, size_t n) {
    if (!sb_reserve(s, n)) return 0;
    memcpy(s->p + s->len, str, n);
    s->len += n; s->p[s->len] = 0;
    return 1;
}
int sb_add(SB *s, const char *str) { return sb_addn(s, str, strlen(str)); }
int sb_addf(SB *s, const char *fmt, ...) {
    char tmp[512];
    va_list ap; va_start(ap, fmt);
    int n = _vsnprintf(tmp, sizeof tmp - 1, fmt, ap);
    va_end(ap);
    if (n < 0) n = (int)sizeof tmp - 1;
    tmp[n] = 0;
    return sb_addn(s, tmp, (size_t)n);
}
/* длина корректной UTF-8 последовательности в начале строки (1..4) или 0, если байты некорректны */
static int utf8_seq(const unsigned char *c) {
    if (c[0] < 0x80) return 1;
    if (c[0] >= 0xC2 && c[0] <= 0xDF) return (c[1] & 0xC0) == 0x80 ? 2 : 0;
    if (c[0] >= 0xE0 && c[0] <= 0xEF) {
        if ((c[1] & 0xC0) != 0x80 || (c[2] & 0xC0) != 0x80) return 0;
        if (c[0] == 0xE0 && c[1] < 0xA0) return 0;          /* переполненная форма */
        if (c[0] == 0xED && c[1] >= 0xA0) return 0;         /* суррогаты */
        return 3;
    }
    if (c[0] >= 0xF0 && c[0] <= 0xF4) {
        if ((c[1] & 0xC0) != 0x80 || (c[2] & 0xC0) != 0x80 || (c[3] & 0xC0) != 0x80) return 0;
        if (c[0] == 0xF0 && c[1] < 0x90) return 0;
        if (c[0] == 0xF4 && c[1] >= 0x90) return 0;
        return 4;
    }
    return 0;
}
int utf8_valid(const char *s) {
    const unsigned char *c = (const unsigned char *)(s ? s : "");
    while (*c) { int n = utf8_seq(c); if (!n) return 0; c += n; }
    return 1;
}
/* Некорректный UTF-8 в JSON ломает json_decode/json_encode на сервере (PHP): заявка может создаться, а сообщение в чат уже нет.
 * Поэтому любые «битые» байты (ANSI/OEM-текст от системных вызовов, особенно на XP) заменяем на '?'. */
int sb_json_str(SB *s, const char *u) {
    if (!sb_add(s, "\"")) return 0;
    for (const unsigned char *c = (const unsigned char *)(u ? u : ""); *c; ) {
        if (*c >= 0x80) {
            int n = utf8_seq(c);
            if (n) { sb_addn(s, (const char *)c, (size_t)n); c += n; }
            else { sb_add(s, "?"); c++; }
            continue;
        }
        switch (*c) {
        case '"':  sb_add(s, "\\\""); break;
        case '\\': sb_add(s, "\\\\"); break;
        case '\n': sb_add(s, "\\n");  break;
        case '\r': sb_add(s, "\\r");  break;
        case '\t': sb_add(s, "\\t");  break;
        default:
            if (*c < 0x20 || *c == 0x7F) sb_addf(s, "\\u%04x", *c);
            else sb_addn(s, (const char *)c, 1);
        }
        c++;
    }
    return sb_add(s, "\"");
}

/* ---------------------------------------------------------------- строки / юникод */
char *w2u(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return _strdup("");
    char *o = (char *)malloc((size_t)n);
    if (!o) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, o, n, NULL, NULL);
    return o;
}
wchar_t *u2w(const char *u) {
    int n = MultiByteToWideChar(CP_UTF8, 0, u, -1, NULL, 0);
    if (n <= 0) { wchar_t *e = (wchar_t *)malloc(sizeof(wchar_t)); if (e) e[0] = 0; return e; }
    wchar_t *o = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!o) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, u, -1, o, n);
    return o;
}
void w2u_buf(const wchar_t *w, char *out, size_t outsz) {
    if (!outsz) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)outsz, NULL, NULL);
    if (n <= 0) { out[0] = 0; return; }
    out[outsz - 1] = 0;
}
void u2w_buf(const char *u, wchar_t *out, size_t outsz) {
    if (!outsz) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, u, -1, out, (int)outsz);
    if (n <= 0) { out[0] = 0; return; }
    out[outsz - 1] = 0;
}
void str_copy(char *dst, size_t n, const char *src) {
    if (!n) return;
    size_t l = src ? strlen(src) : 0;
    if (l >= n) {
        l = n - 1;
        while (l > 0 && ((unsigned char)src[l] & 0xC0) == 0x80) l--;   /* не рвём UTF-8 посередине символа */
    }
    if (l) memcpy(dst, src, l);
    dst[l] = 0;
}
void trim_inplace(char *s) {
    size_t n = strlen(s), i = 0;
    while (n && (unsigned char)s[n - 1] <= ' ') s[--n] = 0;
    while (s[i] && (unsigned char)s[i] <= ' ') i++;
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

/* ---------------------------------------------------------------- файлы и папки */
int file_read(const wchar_t *path, char **out, size_t *len, size_t maxlen) {
    *out = NULL; if (len) *len = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD sz = GetFileSize(h, NULL);
    if (sz == INVALID_FILE_SIZE || sz > maxlen) { CloseHandle(h); return 0; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { CloseHandle(h); return 0; }
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sz, &got, NULL);
    CloseHandle(h);
    if (!ok) { free(buf); return 0; }
    buf[got] = 0;
    *out = buf; if (len) *len = got;
    return 1;
}

int file_write_atomic(const wchar_t *path, const void *data, size_t len) {
    wchar_t tmp[MAX_PATH + 8];
    if (wcslen(path) + 5 >= MAX_PATH + 8) return 0;
    wcscpy(tmp, path); wcscat(tmp, L".tmp");
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    const unsigned char *p = (const unsigned char *)data;
    size_t left = len; BOOL ok = TRUE;
    while (left && ok) {
        DWORD chunk = left > 1048576 ? 1048576 : (DWORD)left, w = 0;
        ok = WriteFile(h, p, chunk, &w, NULL) && w == chunk;
        p += chunk; left -= chunk;
    }
    if (ok) FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || !MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING)) { DeleteFileW(tmp); return 0; }
    return 1;
}

void exe_path(wchar_t *out, size_t n) {
    DWORD l = GetModuleFileNameW(NULL, out, (DWORD)n);
    if (l == 0 || l >= n) out[0] = 0;
}
int special_folder(int csidl, wchar_t *out);
void upd_user_root(wchar_t *out, size_t n) {
    wchar_t base[MAX_PATH];
    out[0] = 0;
    if (!special_folder(0x001c /* CSIDL_LOCAL_APPDATA */, base)) return;
    _snwprintf(out, n - 1, L"%ls\\NSKPC\\app\\", base); out[n - 1] = 0;
}
int upd_in_user_copy(void) {
    wchar_t root[MAX_PATH + 32], exe[MAX_PATH];
    upd_user_root(root, MAX_PATH + 32); exe_path(exe, MAX_PATH);
    return root[0] && _wcsnicmp(exe, root, wcslen(root)) == 0;
}
void app_dir(wchar_t *out, size_t n) {
    /* копия из профиля берёт support.ini, cacert.pem и computer_info.json из папки исходной программы */
    if (upd_in_user_copy()) {
        DWORD l = GetEnvironmentVariableW(L"NSKPC_HOME", out, (DWORD)n);
        if (l && l < n) return;
    }
    exe_path(out, n);
    wchar_t *s = wcsrchr(out, L'\\');
    if (s) s[1] = 0; else out[0] = 0;
}

typedef HRESULT (WINAPI *PFN_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
int special_folder(int csidl, wchar_t *out) {
    static PFN_SHGetFolderPathW fn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE m = LoadLibraryW(L"shell32.dll");
        if (m) fn = (PFN_SHGetFolderPathW)GetProcAddress(m, "SHGetFolderPathW");
        if (!fn) { m = LoadLibraryW(L"shfolder.dll"); if (m) fn = (PFN_SHGetFolderPathW)GetProcAddress(m, "SHGetFolderPathW"); }
    }
    out[0] = 0;
    if (!fn) return 0;
    return fn(NULL, csidl, NULL, 0, out) == S_OK;
}

void data_dir(wchar_t *out, size_t n) {
    static wchar_t cache[MAX_PATH];
    if (!cache[0]) {
        wchar_t base[MAX_PATH];
        if (!special_folder(0x001a /* CSIDL_APPDATA */, base)) GetTempPathW(MAX_PATH, base);
        size_t l = wcslen(base);
        if (l && base[l - 1] == L'\\') base[--l] = 0;
        wchar_t p1[MAX_PATH + 16], p2[MAX_PATH + 32];
        swprintf(p1, MAX_PATH + 16, L"%ls\\NSKPC", base);
        swprintf(p2, MAX_PATH + 32, L"%ls\\Support\\", p1);
        CreateDirectoryW(p1, NULL);
        wchar_t p2n[MAX_PATH + 32]; wcscpy(p2n, p2); p2n[wcslen(p2n) - 1] = 0;
        CreateDirectoryW(p2n, NULL);
        wcsncpy(cache, p2, MAX_PATH - 1);
    }
    wcsncpy(out, cache, n - 1); out[n - 1] = 0;
}

/* ---------------------------------------------------------------- JSON (минимальный разбор строк) */
static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t put_utf8(unsigned long cp, char *o) {
    if (cp < 0x80)  { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | (cp >> 6)); o[1] = (char)(0x80 | (cp & 63)); return 2; }
    if (cp < 0x10000) { o[0] = (char)(0xE0 | (cp >> 12)); o[1] = (char)(0x80 | ((cp >> 6) & 63)); o[2] = (char)(0x80 | (cp & 63)); return 3; }
    o[0] = (char)(0xF0 | (cp >> 18)); o[1] = (char)(0x80 | ((cp >> 12) & 63)); o[2] = (char)(0x80 | ((cp >> 6) & 63)); o[3] = (char)(0x80 | (cp & 63));
    return 4;
}
/* возвращает указатель на значение после "key": (пробелы пропущены) или NULL */
static const char *json_find_value(const char *json, const char *key) {
    size_t kl = strlen(key);
    const char *p = json;
    while ((p = strchr(p, '"')) != NULL) {
        if (strncmp(p + 1, key, kl) == 0 && p[1 + kl] == '"') {
            const char *q = p + 2 + kl;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
            if (*q == ':') {
                q++;
                while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
                return q;
            }
        }
        /* пропустить всю строку-литерал, чтобы не цепляться за кавычки внутри значений */
        p++;
        while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
        if (!*p) break;
        p++;
    }
    return NULL;
}
int json_get_str(const char *json, const char *key, char *out, size_t outsz) {
    if (outsz) out[0] = 0;
    const char *v = json_find_value(json, key);
    if (!v || *v != '"' || !outsz) return 0;
    v++;
    size_t o = 0;
    while (*v && *v != '"') {
        char buf[4]; size_t bl;
        if (*v == '\\') {
            v++;
            switch (*v) {
            case 'n': buf[0] = '\n'; bl = 1; break;
            case 'r': buf[0] = '\r'; bl = 1; break;
            case 't': buf[0] = '\t'; bl = 1; break;
            case 'b': buf[0] = '\b'; bl = 1; break;
            case 'f': buf[0] = '\f'; bl = 1; break;
            case 'u': {
                unsigned long cp = 0; int i;
                for (i = 1; i <= 4 && hexv(v[i]) >= 0; i++) cp = cp * 16 + (unsigned long)hexv(v[i]);
                v += 4;
                if (cp >= 0xD800 && cp < 0xDC00 && v[1] == '\\' && v[2] == 'u') {
                    unsigned long lo = 0;
                    for (i = 3; i <= 6 && hexv(v[i]) >= 0; i++) lo = lo * 16 + (unsigned long)hexv(v[i]);
                    if (lo >= 0xDC00 && lo < 0xE000) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); v += 6; }
                }
                char tmp[4]; bl = put_utf8(cp, tmp); memcpy(buf, tmp, bl);
                break; }
            case 0: goto done;
            default: buf[0] = *v; bl = 1;
            }
            v++;
        } else { buf[0] = *v++; bl = 1; }
        if (o + bl >= outsz) break;
        memcpy(out + o, buf, bl); o += bl;
    }
done:
    out[o] = 0;
    return 1;
}
int json_get_int(const char *json, const char *key, long long *out) {
    const char *v = json_find_value(json, key);
    if (!v) return 0;
    if (*v == '"') v++;
    if ((*v < '0' || *v > '9') && *v != '-') return 0;
    *out = _atoi64(v);
    return 1;
}

/* ---------------------------------------------------------------- прочее */
int ver_cmp(const char *a, const char *b) {
    while (*a || *b) {
        long x = 0, y = 0;
        while (*a >= '0' && *a <= '9') x = x * 10 + (*a++ - '0');
        while (*b >= '0' && *b <= '9') y = y * 10 + (*b++ - '0');
        if (x != y) return x < y ? -1 : 1;
        while (*a && (*a < '0' || *a > '9')) a++;
        while (*b && (*b < '0' || *b > '9')) b++;
    }
    return 0;
}
void hex_encode(const unsigned char *in, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = d[in[i] >> 4]; out[2 * i + 1] = d[in[i] & 15]; }
    out[2 * n] = 0;
}
void make_req_id(char out[40]) {
    unsigned char r[16];
    HCRYPTPROV prov = 0;
    int ok = 0;
    if (CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        ok = CryptGenRandom(prov, sizeof r, r);
        CryptReleaseContext(prov, 0);
    }
    if (!ok) {
        LARGE_INTEGER q; QueryPerformanceCounter(&q);
        DWORD t = GetTickCount(), pid = GetCurrentProcessId();
        memcpy(r, &q, 8); memcpy(r + 8, &t, 4); memcpy(r + 12, &pid, 4);
    }
    hex_encode(r, sizeof r, out);
}

/* ---------------------------------------------------------------- журналы
 * Обычный режим: файлы в %APPDATA%\NSKPC\Support. В службе (log_set_machine_mode(1)) все журналы идут в
 * %ProgramData%\NSKPC\Logs — они доступны для диагностики, даже если никто не вошёл в Windows.
 * Файл, дошедший до предела, переименовывается в *.1 (один предыдущий журнал сохраняется). */
static volatile LONG g_log_machine;
static CRITICAL_SECTION g_log_cs; static volatile LONG g_log_cs_state;
void log_set_machine_mode(int on) { g_log_machine = on ? 1 : 0; }
int  log_machine_mode(void) { return g_log_machine != 0; }

static void log_dir_for(wchar_t *out, size_t n) {
    if (g_log_machine && machine_log_dir(out, n)) return;
    data_dir(out, n);
}
static void log_write(const wchar_t *path, const char *line, int n, DWORD maxsz) {
    HANDLE h;
    if (g_log_cs_state != 2) {
        if (InterlockedCompareExchange(&g_log_cs_state, 1, 0) == 0) { InitializeCriticalSection(&g_log_cs); g_log_cs_state = 2; }
        else while (g_log_cs_state != 2) Sleep(1);
    }
    EnterCriticalSection(&g_log_cs);
    h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        if (GetFileSize(h, NULL) > maxsz) {                 /* ротация: текущий журнал -> .1, начинаем новый */
            wchar_t old[MAX_PATH + 16];
            CloseHandle(h);
            _snwprintf(old, MAX_PATH + 15, L"%ls.1", path); old[MAX_PATH + 15] = 0;
            MoveFileExW(path, old, MOVEFILE_REPLACE_EXISTING);
            h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w;
            SetFilePointer(h, 0, NULL, FILE_END);
            WriteFile(h, line, (DWORD)n, &w, NULL);
            CloseHandle(h);
        }
    }
    LeaveCriticalSection(&g_log_cs);
}
static int log_format(char *line, size_t cap, int with_ver, int with_pid, const char *fmt, va_list ap) {
    SYSTEMTIME st; int n, m; GetLocalTime(&st);
    n = _snprintf(line, 100, "%04d-%02d-%02d %02d:%02d:%02d ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (with_pid) n += _snprintf(line + n, 24, "[%lu] ", (unsigned long)GetCurrentProcessId());
    if (with_ver) n += _snprintf(line + n, 24, "[%s] ", APP_VERSION);
    m = _vsnprintf(line + n, cap - (size_t)n - 3, fmt, ap);
    if (m < 0) m = (int)cap - n - 3;
    n += m; line[n++] = '\r'; line[n++] = '\n';
    return n;
}
void dlog(const char *fmt, ...) {
    wchar_t path[MAX_PATH + 16]; char line[700]; int n; va_list ap;
    if (!log_enabled()) return;
    log_dir_for(path, MAX_PATH); wcscat(path, L"support.log");
    va_start(ap, fmt); n = log_format(line, sizeof line, 0, 0, fmt, ap); va_end(ap);
    log_write(path, line, n, 256 * 1024);
}
/* Журнал обновлений: пишется всегда (не зависит от debug=1), чтобы по нему можно было разобрать сбой на конкретном ПК. */
void ulog(const char *fmt, ...) {
    wchar_t path[MAX_PATH + 16]; char line[700]; int n; va_list ap;
    log_dir_for(path, MAX_PATH); wcscat(path, L"update.log");
    va_start(ap, fmt); n = log_format(line, sizeof line, 1, 0, fmt, ap); va_end(ap);
    log_write(path, line, n, 64 * 1024);
}
/* Журнал диагностики сети (в т.ч. отключения прокси) — пишется всегда. */
void nlog(const char *fmt, ...) {
    wchar_t path[MAX_PATH + 16]; char line[700]; int n; va_list ap;
    log_dir_for(path, MAX_PATH); wcscat(path, L"netdiag.log");
    va_start(ap, fmt); n = log_format(line, sizeof line, 0, 0, fmt, ap); va_end(ap);
    log_write(path, line, n, 64 * 1024);
}
/* Журнал отчётов о рабочем месте (workplace.log): пишется всегда, с PID. Служба и GUI от администратора пишут в %ProgramData%\NSKPC\Logs,
 * обычный пользователь (там только чтение) — в свою папку %APPDATA%\NSKPC\Support. Секреты и содержимое отчёта сюда не попадают. */
void wlog(const char *fmt, ...) {
    wchar_t path[MAX_PATH + 32], mdir[MAX_PATH]; char line[900]; int n; va_list ap; HANDLE t;
    va_start(ap, fmt); n = log_format(line, sizeof line, 0, 1, fmt, ap); va_end(ap);
    if (machine_log_dir(mdir, MAX_PATH)) {
        _snwprintf(path, MAX_PATH + 31, L"%lsworkplace.log", mdir); path[MAX_PATH + 31] = 0;
        t = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (t != INVALID_HANDLE_VALUE) { CloseHandle(t); log_write(path, line, n, 512 * 1024); return; }
    }
    data_dir(path, MAX_PATH); wcscat(path, L"workplace.log");
    log_write(path, line, n, 256 * 1024);
}
