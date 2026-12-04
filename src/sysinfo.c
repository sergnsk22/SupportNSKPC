#include "app.h"
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

/* ---- computer_info.json: C:\NSKPC\, рядом с exe, ProgramData\NSKPC ---- */
void sysinfo_company(CompanyInfo *ci) {
    memset(ci, 0, sizeof *ci);
    wchar_t cand[3][MAX_PATH + 40];
    wcscpy(cand[0], L"C:\\NSKPC\\computer_info.json");
    app_dir(cand[1], MAX_PATH); wcscat(cand[1], L"computer_info.json");
    wchar_t pd[MAX_PATH];
    if (special_folder(0x0023, pd)) { swprintf(cand[2], MAX_PATH + 40, L"%ls\\NSKPC\\computer_info.json", pd); } else cand[2][0] = 0;
    for (int i = 0; i < 3; i++) {
        char *buf; size_t len;
        if (!cand[i][0] || !file_read(cand[i], &buf, &len, 64 * 1024)) continue;
        const char *j = buf;
        if (len >= 3 && (unsigned char)j[0] == 0xEF && (unsigned char)j[1] == 0xBB) j += 3;
        json_get_str(j, "company_name", ci->company, sizeof ci->company);
        json_get_str(j, "full_company_name", ci->company_full, sizeof ci->company_full);
        json_get_str(j, "computer_name", ci->computer, sizeof ci->computer);
        free(buf);
        if (ci->company[0]) { ci->from_file = 1; return; }
    }
}

/* ---- запуск процесса с перехватом stdout ---- */
static int run_capture(const wchar_t *exe, const wchar_t *args, char *out, size_t outsz, DWORD timeout_ms) {
    out[0] = 0;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si; memset(&si, 0, sizeof si);
    si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = NULL;
    wchar_t cmd[MAX_PATH * 2 + 16];
    swprintf(cmd, MAX_PATH * 2 + 16, L"\"%ls\" %ls", exe, args);
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return 0; }
    DWORD t0 = GetTickCount(); size_t n = 0;
    for (;;) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail) {
            DWORD got; char tmp[256];
            if (ReadFile(rd, tmp, sizeof tmp, &got, NULL) && got) { for (DWORD i = 0; i < got && n + 1 < outsz; i++) out[n++] = tmp[i]; }
            continue;
        }
        if (WaitForSingleObject(pi.hProcess, 50) == WAIT_OBJECT_0) {
            while (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail) {
                DWORD got; char tmp[256];
                if (!ReadFile(rd, tmp, sizeof tmp, &got, NULL) || !got) break;
                for (DWORD i = 0; i < got && n + 1 < outsz; i++) out[n++] = tmp[i];
            }
            break;
        }
        if (GetTickCount() - t0 > timeout_ms) { TerminateProcess(pi.hProcess, 1); break; }
    }
    out[n] = 0;
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(rd);
    return 1;
}

static int exists(const wchar_t *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }

/* ---- пути к программам удалённой помощи ---- */
/* Наш exe 32-битный. В 64-битной Windows он видит «Program Files» как «Program Files (x86)», поэтому 64-битный RustDesk из
 * C:\Program Files\RustDesk раньше не находился ни для «Запустить RustDesk», ни для определения ID. Настоящая папка — в ProgramW6432. */
#define TOOL_MAX 10

static int env_dir(const wchar_t *name, wchar_t *out) {
    DWORD n = GetEnvironmentVariableW(name, out, MAX_PATH);
    return n > 0 && n < MAX_PATH;
}
static int tool_add(wchar_t (*out)[MAX_PATH], int *n, const wchar_t *p) {
    if (*n >= TOOL_MAX || !p || !p[0] || !exists(p)) return 0;
    for (int i = 0; i < *n; i++) if (_wcsicmp(out[i], p) == 0) return 0;
    wcsncpy(out[*n], p, MAX_PATH - 1); out[*n][MAX_PATH - 1] = 0; (*n)++;
    return 1;
}
static void tool_glob(wchar_t (*out)[MAX_PATH], int *n, const wchar_t *dir, const wchar_t *pattern) {
    wchar_t pat[MAX_PATH + 80];
    swprintf(pat, MAX_PATH + 80, L"%ls\\%ls", dir, pattern);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        wchar_t p[MAX_PATH + 80];
        swprintf(p, MAX_PATH + 80, L"%ls\\%ls", dir, fd.cFileName);
        tool_add(out, n, p);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
/* путь к exe из записи службы (ImagePath) — находит программу, где бы она ни стояла */
static void tool_from_service(wchar_t (*out)[MAX_PATH], int *n, const wchar_t *svc) {
    wchar_t key[160];
    swprintf(key, 160, L"SYSTEM\\CurrentControlSet\\Services\\%ls", svc);
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    wchar_t raw[MAX_PATH * 2], ex[MAX_PATH * 2];
    DWORD sz = sizeof raw - sizeof(wchar_t), ty = 0;
    if (RegQueryValueExW(k, L"ImagePath", NULL, &ty, (LPBYTE)raw, &sz) == ERROR_SUCCESS && (ty == REG_SZ || ty == REG_EXPAND_SZ)) {
        raw[sz / sizeof(wchar_t)] = 0;
        if (!ExpandEnvironmentStringsW(raw, ex, MAX_PATH * 2)) wcscpy(ex, raw);
        wchar_t path[MAX_PATH]; wchar_t *p = ex;
        if (*p == L'"') { p++; wchar_t *e = wcschr(p, L'"'); if (e) *e = 0; }
        else for (wchar_t *q = p; *q; q++) if (_wcsnicmp(q, L".exe", 4) == 0) { q[4] = 0; break; }
        wcsncpy(path, p, MAX_PATH - 1); path[MAX_PATH - 1] = 0;
        tool_add(out, n, path);
    }
    RegCloseKey(k);
}

/* Список найденных exe в порядке предпочтения: support.ini → установленные (64- и 32-битная Program Files, службы) → портативные */
static int tool_list(int which, wchar_t (*out)[MAX_PATH]) {
    int n = 0;
    const char *ini = cfg_admin(which == 0 ? "rustdesk_exe" : "anydesk_exe", "");
    if (ini[0]) { wchar_t w[MAX_PATH]; u2w_buf(ini, w, MAX_PATH); tool_add(out, &n, w); }

    wchar_t dirs[4][MAX_PATH]; int nd = 0;
    if (env_dir(L"ProgramW6432", dirs[nd])) nd++;
    if (special_folder(0x0026, dirs[nd])) nd++;
    if (special_folder(0x002a, dirs[nd])) nd++;
    wcscpy(dirs[nd++], L"C:\\Program Files");

    char names[160]; str_copy(names, sizeof names, which == 0 ? cfg_admin("rustdesk_names", "RustDesk") : "AnyDesk");
    wchar_t wnames[6][64]; int nn = 0;
    for (char *tok = strtok(names, ","); tok && nn < 6; tok = strtok(NULL, ",")) { trim_inplace(tok); if (tok[0]) u2w_buf(tok, wnames[nn++], 64); }
    if (which == 0 && nn == 0) wcscpy(wnames[nn++], L"RustDesk");

    for (int i = 0; i < nd; i++)
        for (int j = 0; j < nn; j++) {
            wchar_t p[MAX_PATH + 160];
            swprintf(p, MAX_PATH + 160, L"%ls\\%ls\\%ls.exe", dirs[i], wnames[j], wnames[j]);
            tool_add(out, &n, p);
            if (which == 0) { swprintf(p, MAX_PATH + 160, L"%ls\\%ls\\rustdesk.exe", dirs[i], wnames[j]); tool_add(out, &n, p); }
        }
    wchar_t lad[MAX_PATH];
    if (special_folder(0x001c, lad))       /* установка «только для пользователя» */
        for (int j = 0; j < nn; j++) {
            wchar_t p[MAX_PATH + 160];
            swprintf(p, MAX_PATH + 160, L"%ls\\%ls\\%ls.exe", lad, wnames[j], which == 0 ? L"rustdesk" : wnames[j]);
            tool_add(out, &n, p);
        }
    for (int j = 0; j < nn; j++) tool_from_service(out, &n, wnames[j]);

    /* портативные копии: папка NSKPC и рядом с нашим exe (имя файла может содержать версию: rustdesk-1.2.7-x86_64.exe) */
    wchar_t ad[MAX_PATH]; app_dir(ad, MAX_PATH);
    size_t al = wcslen(ad); if (al && ad[al - 1] == L'\\') ad[al - 1] = 0;
    const wchar_t *pdirs[2] = { L"C:\\NSKPC\\Удаленная помощь", ad };
    for (int d = 0; d < 2; d++) {
        if (!pdirs[d][0]) continue;
        if (which == 0) {
            tool_glob(out, &n, pdirs[d], L"rustdesk*.exe");
            for (int j = 0; j < nn; j++) { wchar_t pat[96]; swprintf(pat, 96, L"%ls*.exe", wnames[j]); tool_glob(out, &n, pdirs[d], pat); }
        } else tool_glob(out, &n, pdirs[d], L"AnyDesk*.exe");
    }
    return n;
}
static int find_tool(int which, wchar_t *out) {
    wchar_t l[TOOL_MAX][MAX_PATH];
    if (tool_list(which, l) <= 0) return 0;
    wcscpy(out, l[0]);
    return 1;
}

int launch_remote_tool(int which) {
    wchar_t p[MAX_PATH + 8];
    if (!find_tool(which, p)) return 0;
    return (INT_PTR)ShellExecuteW(NULL, L"open", p, NULL, NULL, SW_SHOWNORMAL) > 32;
}

/* ---- разбор ID ---- */
/* ID — одна «слово-строка» 6..24 символа (цифры у RustDesk/AnyDesk, у AnyDesk бывает alias@ad). Всё остальное (текст ошибок, лог) не принимаем:
 * иначе мусор из вывода программы попадёт в заявку. */
static int id_ok(const char *s) {
    size_t l = strlen(s);
    if (l < 6 || l > 24) return 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '@' || c == '.' || c == '-' || c == '_')) return 0;
    }
    return 1;
}
/* из вывода программы берём последнюю строку, похожую на ID (в начале могут быть служебные строки лога) */
static int pick_id(char *o, char *out, size_t n) {
    char best[64] = "";
    for (char *l = o; l && *l;) {
        char *nl = strchr(l, '\n'); if (nl) *nl = 0;
        trim_inplace(l);
        if (id_ok(l)) str_copy(best, sizeof best, l);
        l = nl ? nl + 1 : NULL;
    }
    if (!best[0]) return 0;
    str_copy(out, n, best);
    return 1;
}

static int grep_line(const wchar_t *path, const char *prefix, char *out, size_t n) {
    char *buf; size_t len;
    if (!file_read(path, &buf, &len, 256 * 1024)) return 0;
    int found = 0; size_t pl = strlen(prefix);
    for (char *l = buf; l && *l && !found;) {
        char *nl = strchr(l, '\n');
        if (nl) *nl = 0;
        if (strncmp(l, prefix, pl) == 0) {
            char *v = l + pl;
            trim_inplace(v);
            size_t vl = strlen(v);
            if (vl && (v[0] == '\'' || v[0] == '"')) { v++; vl--; }
            while (vl && (v[vl - 1] == '\'' || v[vl - 1] == '"' || v[vl - 1] == '\r')) v[--vl] = 0;
            if (id_ok(v)) { str_copy(out, n, v); found = 1; }
        }
        l = nl ? nl + 1 : NULL;
    }
    free(buf);
    return found;
}

/* Что пробовали при поиске RustDesk ID — для --diag и support.log: на чужом ПК сразу видно, почему не нашёлся */
static char g_rd_trace[3000];
static void rd_trace(const char *fmt, ...) {
    size_t l = strlen(g_rd_trace);
    if (l + 8 >= sizeof g_rd_trace) return;
    va_list ap; va_start(ap, fmt);
    int m = _vsnprintf(g_rd_trace + l, sizeof g_rd_trace - l - 3, fmt, ap);
    va_end(ap);
    if (m < 0) m = (int)(sizeof g_rd_trace - l - 3);
    l += (size_t)m; g_rd_trace[l++] = '\r'; g_rd_trace[l++] = '\n'; g_rd_trace[l] = 0;
}
void sysinfo_rustdesk_trace(char *out, size_t n) { str_copy(out, n, g_rd_trace); }
static void printable(const char *in, char *out, size_t n) {      /* безопасно для журнала: только видимый ASCII */
    size_t o = 0;
    for (; *in && o + 1 < n; in++) { unsigned char c = (unsigned char)*in; out[o++] = (c >= 0x20 && c < 0x7F) ? (char)c : (c == '\n' || c == '\r' ? ' ' : '?'); }
    out[o] = 0;
}
static const char *probe_file(const wchar_t *p) {
    if (exists(p)) return NULL;
    return GetLastError() == ERROR_ACCESS_DENIED ? "нет доступа (нужны права администратора)" : "нет файла";
}

/* RustDesk.toml: строка вида  id = '123456789'  (пробелы вокруг «=» могут отсутствовать). 1 = найден */
static int toml_id(const wchar_t *path, char *out, size_t n) {
    char *buf; size_t len;
    if (!file_read(path, &buf, &len, 256 * 1024)) return 0;
    int found = 0;
    for (char *l = buf; l && *l && !found;) {
        char *nl = strchr(l, '\n'); if (nl) *nl = 0;
        char *s = l;
        while (*s == ' ' || *s == '\t' || *s == '\r' || (unsigned char)*s == 0xEF || (unsigned char)*s == 0xBB || (unsigned char)*s == 0xBF) s++;
        if (s[0] == 'i' && s[1] == 'd') {
            char *q = s + 2;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '=') {
                q++; trim_inplace(q);
                size_t vl = strlen(q);
                if (vl && (q[0] == '\'' || q[0] == '"')) { q++; vl--; }
                while (vl && (q[vl - 1] == '\'' || q[vl - 1] == '"' || q[vl - 1] == '\r')) q[--vl] = 0;
                if (id_ok(q)) { str_copy(out, n, q); found = 1; }
            }
        }
        l = nl ? nl + 1 : NULL;
    }
    free(buf);
    return found;
}
static int rd_try_toml(const wchar_t *base, const wchar_t *name, char *out, size_t n) {
    wchar_t p[MAX_PATH + 160];
    for (int v = 0; v < 2; v++) {
        if (v == 0) swprintf(p, MAX_PATH + 160, L"%ls\\%ls\\config\\%ls.toml", base, name, name);
        else        swprintf(p, MAX_PATH + 160, L"%ls\\%ls\\config\\RustDesk.toml", base, name);
        if (v == 1 && _wcsicmp(name, L"RustDesk") == 0) break;    /* тот же файл */
        char pu[MAX_PATH * 2]; w2u_buf(p, pu, sizeof pu);
        const char *why = probe_file(p);
        if (why) { rd_trace("%s: %s", pu, why); continue; }
        if (toml_id(p, out, n)) { rd_trace("%s: ID найден", pu); return 1; }
        rd_trace("%s: файл есть, строки id нет", pu);
    }
    return 0;
}

void sysinfo_anydesk_id(char *out, size_t n) {
    out[0] = 0;
    wchar_t base[MAX_PATH], p[MAX_PATH + 40];
    if (special_folder(0x0023, base)) { swprintf(p, MAX_PATH + 40, L"%ls\\AnyDesk\\system.conf", base); if (grep_line(p, "ad.anynet.id=", out, n)) return; }
    if (special_folder(0x001a, base)) { swprintf(p, MAX_PATH + 40, L"%ls\\AnyDesk\\system.conf", base); if (grep_line(p, "ad.anynet.id=", out, n)) return; }
    wchar_t cand[TOOL_MAX][MAX_PATH];
    int nc = tool_list(1, cand);
    for (int i = 0; i < nc && i < 2; i++) {
        char o[256];
        if (run_capture(cand[i], L"--get-id", o, sizeof o, 5000) && pick_id(o, out, n)) return;
    }
    if (!out[0]) str_copy(out, n, "не найден");
}

/* RustDesk ID. Порядок: 1) конфиг службы (если хватает прав) 2) «rustdesk --get-id» (спрашивает работающую службу, права не нужны)
 * 3) конфиг пользователя. Служба RustDesk хранит ID в профиле LocalService/SYSTEM, обычному пользователю он недоступен. */
void sysinfo_rustdesk_id(char *out, size_t n) {
    out[0] = 0; g_rd_trace[0] = 0;
    char list[160]; str_copy(list, sizeof list, cfg_admin("rustdesk_names", "RustDesk"));
    wchar_t names[6][64]; int nn = 0;
    for (char *tok = strtok(list, ","); tok && nn < 6; tok = strtok(NULL, ",")) { trim_inplace(tok); if (tok[0]) u2w_buf(tok, names[nn++], 64); }
    if (!nn) wcscpy(names[nn++], L"RustDesk");

    wchar_t win[MAX_PATH]; if (!GetWindowsDirectoryW(win, MAX_PATH)) wcscpy(win, L"C:\\Windows");
    wchar_t sbase[6][MAX_PATH]; int ns = 0;
    swprintf(sbase[ns++], MAX_PATH, L"%ls\\ServiceProfiles\\LocalService\\AppData\\Roaming", win);
    swprintf(sbase[ns++], MAX_PATH, L"%ls\\System32\\config\\systemprofile\\AppData\\Roaming", win);
    swprintf(sbase[ns++], MAX_PATH, L"%ls\\Sysnative\\config\\systemprofile\\AppData\\Roaming", win);
    wchar_t prof[MAX_PATH];
    if (special_folder(0x0028, prof)) {                       /* Windows XP: C:\Documents and Settings\<польз.> → ...\LocalService\Application Data */
        wchar_t *sl = wcsrchr(prof, L'\\');
        if (sl) { *sl = 0; swprintf(sbase[ns++], MAX_PATH, L"%ls\\LocalService\\Application Data", prof); }
    }
    swprintf(sbase[ns++], MAX_PATH, L"%ls\\System32\\config\\systemprofile\\Application Data", win);

    for (int i = 0; i < ns; i++)
        for (int j = 0; j < nn; j++) if (rd_try_toml(sbase[i], names[j], out, n)) return;

    wchar_t cand[TOOL_MAX][MAX_PATH];
    int nc = tool_list(0, cand);
    if (!nc) rd_trace("rustdesk.exe не найден (Program Files 64/32 бит, служба, C:\\NSKPC\\Удаленная помощь, папка программы)");
    for (int i = 0; i < nc && i < 3; i++) {
        char o[512], pu[MAX_PATH * 2], pr[90];
        w2u_buf(cand[i], pu, sizeof pu);
        int ran = run_capture(cand[i], L"--get-id", o, sizeof o, 6000);
        printable(o, pr, sizeof pr);
        if (ran && pick_id(o, out, n)) { rd_trace("%s --get-id: ID получен", pu); return; }
        rd_trace("%s --get-id: %s, вывод: \"%s\"", pu, ran ? "ID в выводе нет" : "не удалось запустить", pr);
    }

    wchar_t ub[MAX_PATH];
    if (special_folder(0x001a, ub))
        for (int j = 0; j < nn; j++) if (rd_try_toml(ub, names[j], out, n)) return;
    str_copy(out, n, "не найден");
}

void sysinfo_hostname(char *out, size_t n) {
    wchar_t w[MAX_COMPUTERNAME_LENGTH + 2]; DWORD l = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(w, &l)) w2u_buf(w, out, n); else str_copy(out, n, "не найден");
}

void sysinfo_local_ips(char *out, size_t n) {
    out[0] = 0;
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    char h[256];
    if (gethostname(h, sizeof h) == 0) {
        struct hostent *he = gethostbyname(h);
        for (int i = 0; he && he->h_addr_list[i]; i++) {
            struct in_addr a; memcpy(&a, he->h_addr_list[i], 4);
            const char *s = inet_ntoa(a);
            if (strncmp(s, "127.", 4) == 0) continue;
            if (out[0]) str_copy(out + strlen(out), n - strlen(out), ", ");
            str_copy(out + strlen(out), n - strlen(out), s);
        }
    }
    if (!out[0]) str_copy(out, n, "не найден");
}

void sysinfo_specs_brief(char *out, size_t n) {
    char cpu[128] = "не определён"; MEMORYSTATUSEX ms; ULARGE_INTEGER free_b, total_b; HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t w[128]; DWORD sz = sizeof w;
        if (RegQueryValueExW(k, L"ProcessorNameString", NULL, NULL, (BYTE *)w, &sz) == ERROR_SUCCESS) w2u_buf(w, cpu, sizeof cpu);
        RegCloseKey(k);
    }
    ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms);
    double ram_gb = (double)ms.ullTotalPhys / (1024.0 * 1024.0 * 1024.0);
    double disk_total_gb = 0, disk_free_gb = 0;
    if (GetDiskFreeSpaceExW(L"C:\\", NULL, &total_b, &free_b)) {
        disk_total_gb = (double)total_b.QuadPart / (1024.0 * 1024.0 * 1024.0);
        disk_free_gb = (double)free_b.QuadPart / (1024.0 * 1024.0 * 1024.0);
    }
    _snprintf(out, n, "CPU: %s; ОЗУ: %.1f ГБ; диск C: %.0f из %.0f ГБ свободно", cpu, ram_gb, disk_free_gb, disk_total_gb);
    out[n - 1] = 0;
}

typedef BOOL (WINAPI *PFN_IsWow64)(HANDLE, PBOOL);
void sysinfo_os(char *out, size_t n) {
    char prod[96] = "Windows", csd[48] = "", build[24] = "";
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t w[128]; DWORD sz;
        sz = sizeof w; if (RegQueryValueExW(k, L"ProductName", NULL, NULL, (LPBYTE)w, &sz) == ERROR_SUCCESS) w2u_buf(w, prod, sizeof prod);
        sz = sizeof w; if (RegQueryValueExW(k, L"CSDVersion", NULL, NULL, (LPBYTE)w, &sz) == ERROR_SUCCESS) w2u_buf(w, csd, sizeof csd);
        sz = sizeof w; if (RegQueryValueExW(k, L"CurrentBuild", NULL, NULL, (LPBYTE)w, &sz) == ERROR_SUCCESS) w2u_buf(w, build, sizeof build);
        RegCloseKey(k);
    }
    BOOL wow = FALSE;
    PFN_IsWow64 f = (PFN_IsWow64)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    if (f) f(GetCurrentProcess(), &wow);
    _snprintf(out, n - 1, "%s%s%s%s%s%s, %s", prod, csd[0] ? " " : "", csd, build[0] ? " (build " : "", build, build[0] ? ")" : "", wow ? "64-bit" : "32-bit");
    out[n - 1] = 0;
}
