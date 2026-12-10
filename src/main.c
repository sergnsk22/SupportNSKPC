/*
 * Точка входа: значок в трее, единственный экземпляр, автообновление.
 * Пока окно заявки закрыто, процесс держит только значок трея и таймеры (около 1–2 МБ).
 */
#include "app.h"
#include "workplace.h"
#include <shellapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

#define WM_TRAY       (WM_APP + 1)
#define WM_SHOWME     (WM_APP + 2)
#define TRAY_CLASS    L"NSKPCSupportTray"
#define MUTEX_NAME    L"Local\\NSKPCSupportSingleton"
#define ID_TRAY       1
#define IDM_OPEN      1001
#define IDM_AUTOSTART 1002
#define IDM_UPDATE    1003
#define IDM_EXIT      1004
#define TM_FIRST      10
#define TM_PERIODIC   11
#define TM_APPLY      12
#define TM_LEGACY     13
#define TM_WORK_FIRST 14
#define TM_WORK_PERIODIC 15
#define TM_WORK_30MIN 16

static HINSTANCE g_hi;
static HWND g_tray;
static UINT g_taskbar_created;
static volatile LONG g_upd_busy;
static int g_manual_check;
static int g_start_hidden;

void app_trim_memory(void) { SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1); }

/* ------------------------------------------------------------ автозапуск (HKCU\...\Run) */
#define RUN_KEY  L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_NAME L"NSKPCSupport"

/* Места, где может лежать автозапуск: HKCU (для пользователя), HKLM (для всех), а на 64-разрядной Windows ещё и HKLM\Wow6432Node.
 * Старые версии писали в несколько мест сразу — отсюда двойной запуск и лишнее окно. */
typedef struct { HKEY root; REGSAM sam; const char *name; } RunLoc;
static RunLoc g_loc[3];
static int g_nloc;
typedef BOOL (WINAPI *FnIsWow64)(HANDLE, PBOOL);
static void runloc_init(void) {
    static int done;
    if (done) return;
    done = 1;
    BOOL wow = FALSE;
    FnIsWow64 f = (FnIsWow64)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    if (f) f(GetCurrentProcess(), &wow);
    g_loc[0].root = HKEY_CURRENT_USER;  g_loc[0].sam = 0;                      g_loc[0].name = "HKCU";
    g_loc[1].root = HKEY_LOCAL_MACHINE; g_loc[1].sam = wow ? 0x0100 /* KEY_WOW64_64KEY */ : 0; g_loc[1].name = wow ? "HKLM(64)" : "HKLM";
    g_nloc = 2;
    if (wow) { g_loc[2].root = HKEY_LOCAL_MACHINE; g_loc[2].sam = 0x0200 /* KEY_WOW64_32KEY */; g_loc[2].name = "HKLM(32)"; g_nloc = 3; }
}
static int denied_by_test(int i) { return i >= 1 && strcmp(cfg_admin("autostart_assume_noadmin", "0"), "1") == 0; }   /* проверка режима «без прав»: support.ini */
static int loc_read(int i, wchar_t *out, DWORD nch) {
    HKEY k; DWORD type = 0, sz = nch * sizeof(wchar_t); int ok = 0;
    out[0] = 0;
    if (RegOpenKeyExW(g_loc[i].root, RUN_KEY, 0, KEY_READ | g_loc[i].sam, &k) == ERROR_SUCCESS) {
        ok = RegQueryValueExW(k, RUN_NAME, NULL, &type, (LPBYTE)out, &sz) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ);
        RegCloseKey(k);
    }
    if (ok) out[nch - 1] = 0; else out[0] = 0;
    return ok;
}
static int loc_write(int i, const wchar_t *val) {
    HKEY k; int ok = 0;
    if (denied_by_test(i)) return 0;
    if (RegOpenKeyExW(g_loc[i].root, RUN_KEY, 0, KEY_SET_VALUE | g_loc[i].sam, &k) == ERROR_SUCCESS) {
        ok = RegSetValueExW(k, RUN_NAME, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
        RegCloseKey(k);
    }
    return ok;
}
static int loc_delete(int i) {
    HKEY k; int ok = 0;
    if (denied_by_test(i)) return 0;
    if (RegOpenKeyExW(g_loc[i].root, RUN_KEY, 0, KEY_SET_VALUE | g_loc[i].sam, &k) == ERROR_SUCCESS) { ok = RegDeleteValueW(k, RUN_NAME) == ERROR_SUCCESS; RegCloseKey(k); }
    return ok;
}
/* Значение Run: "C:\\путь\\SupportNSKPC.exe" --tray | C:\\NSKPC\\SupportNSKPC.exe (так пишет инструмент развёртывания: без кавычек и без --tray) */
static void run_parse(const wchar_t *v, wchar_t *path, size_t pn, int *has_tray) {
    path[0] = 0; *has_tray = 0;
    while (*v == L' ') v++;
    const wchar_t *rest;
    if (*v == L'"') {
        const wchar_t *e = wcschr(v + 1, L'"');
        size_t l = e ? (size_t)(e - v - 1) : wcslen(v + 1);
        if (l >= pn) l = pn - 1;
        memcpy(path, v + 1, l * sizeof(wchar_t)); path[l] = 0;
        rest = e ? e + 1 : v + wcslen(v);
    } else {
        const wchar_t *e = v; size_t l;
        for (; *e; e++) if ((e[0] == L'.' && (e[1] | 0x20) == L'e' && (e[2] | 0x20) == L'x' && (e[3] | 0x20) == L'e')) { e += 4; break; }
        l = (size_t)(e - v); if (l >= pn) l = pn - 1;
        memcpy(path, v, l * sizeof(wchar_t)); path[l] = 0;
        while (l && path[l - 1] == L' ') path[--l] = 0;
        rest = e;
    }
    *has_tray = wcsstr(rest, L"--tray") != NULL;
}
static int autostart_get(void) {
    wchar_t v[MAX_PATH * 2];
    runloc_init();
    for (int i = 0; i < g_nloc; i++) if (loc_read(i, v, MAX_PATH * 2)) return 1;
    return 0;
}
/* Включить: «для всех пользователей» (HKLM), если хватает прав, иначе только для текущего (HKCU). Дубли убираются.
 * Выключить: удалить везде, где возможно. Возвращает 1, если осталась запись для всех пользователей, которую без прав администратора не удалить. */
static int autostart_set(int on) {
    wchar_t exe[MAX_PATH + 16], want[MAX_PATH + 32], v[MAX_PATH * 2];
    runloc_init();
    if (on) {
        exe_path(exe, MAX_PATH);
        swprintf(want, MAX_PATH + 32, L"\"%ls\" --tray", exe);
        if (loc_write(1, want)) { for (int i = 0; i < g_nloc; i++) if (i != 1) loc_delete(i); }
        else loc_write(0, want);
        return 0;
    }
    for (int i = 0; i < g_nloc; i++) loc_delete(i);
    for (int i = 1; i < g_nloc; i++) if (loc_read(i, v, MAX_PATH * 2)) return 1;
    return 0;
}
static int run_entry_is_me(void) {
    wchar_t exe[MAX_PATH + 16], v[MAX_PATH * 2], path[MAX_PATH + 16]; int tray;
    runloc_init(); exe_path(exe, MAX_PATH);
    for (int i = 0; i < g_nloc; i++) if (loc_read(i, v, MAX_PATH * 2)) { run_parse(v, path, MAX_PATH + 16, &tray); if (!_wcsicmp(path, exe)) return 1; }
    return 0;
}
/* Приводит автозапуск к одному правильному виду "<этот exe>" --tray: для всех пользователей, если есть права, иначе для пользователя.
 * Дубли (HKCU, 32-битная ветка) убираются. Записи на другие рабочие копии не трогаются. Вызывается при каждом старте. */
static void autostart_normalize(void) {
    if (upd_in_user_copy()) return;                  /* автозапуск всегда указывает на исходную программу, не на копию из профиля */
    wchar_t exe[MAX_PATH + 16], want[MAX_PATH + 32], val[3][MAX_PATH * 2], path[MAX_PATH + 16];
    int has[3] = { 0, 0, 0 }, rep[3] = { 0, 0, 0 }, canon[3] = { 0, 0, 0 }, tray;
    runloc_init(); exe_path(exe, MAX_PATH);
    swprintf(want, MAX_PATH + 32, L"\"%ls\" --tray", exe);
    int any = 0;
    for (int i = 0; i < g_nloc; i++) {
        has[i] = loc_read(i, val[i], MAX_PATH * 2);
        if (!has[i]) continue;
        run_parse(val[i], path, MAX_PATH + 16, &tray);
        int me = !_wcsicmp(path, exe), gone = GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES;
        rep[i] = me || gone;                       /* «наша» или указывающая на несуществующий файл — можно править */
        canon[i] = me && !_wcsicmp(val[i], want);
        any |= rep[i];
    }
    if (!any) return;
    int hk_ok = has[1] && canon[1];
    if (!hk_ok && !(has[1] && !rep[1])) {                      /* пробуем записать «для всех пользователей» (нужны права администратора) */
        if (loc_write(1, want)) { hk_ok = 1; ulog("autostart: %s -> %ls (для всех пользователей)", g_loc[1].name, want); }
    }
    if (hk_ok) {
        for (int i = 0; i < g_nloc; i++) if (i != 1 && has[i] && rep[i]) ulog("autostart: дубль %s '%ls' %s", g_loc[i].name, val[i], loc_delete(i) ? "удалён" : "не удалось удалить");
    } else {                                                     /* прав на HKLM нет — автозапуск только для пользователя */
        if (has[0] && rep[0] && !canon[0]) ulog("autostart: %s '%ls' -> исправлено (только для этого пользователя, нет прав администратора)", g_loc[0].name, val[0]), loc_write(0, want);
    }
}
/* Есть ли хотя бы одна запись автозапуска, указывающая на существующий файл. Запись на удалённый файл (старая папка, переустановка) не рабочая. */
static int autostart_alive(void) {
    wchar_t v[MAX_PATH * 2], path[MAX_PATH + 16]; int tray;
    runloc_init();
    for (int i = 0; i < g_nloc; i++) {
        if (!loc_read(i, v, MAX_PATH * 2)) continue;
        run_parse(v, path, MAX_PATH + 16, &tray);
        if (path[0] && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) return 1;
    }
    return 0;
}
/* Значок в трее — основной способ подать заявку, поэтому он должен появляться после каждого входа в Windows, а не только пока программа
 * запущена вручную. Если записи автозапуска нет совсем (программу запускали вручную, развёртывание её не создало) или она указывает на
 * отсутствующий файл, пишем "<этот exe>" --tray: для всех пользователей (HKLM), если хватает прав (служба SYSTEM, администратор),
 * иначе для текущего пользователя (HKCU). Рабочую запись, в том числе на другую копию программы, не трогаем. Не пишем, если exe лежит
 * на сетевом ресурсе (UNC): без сети значок бы не появился. Вызывается при каждом запуске окна/трея и из службы. */
int app_autostart_ensure(void) {
    wchar_t exe[MAX_PATH + 16];
    if (upd_in_user_copy()) return 1;
    if (autostart_alive()) return 1;
    exe_path(exe, MAX_PATH);
    if (exe[0] == L'\\' && exe[1] == L'\\') return 0;
    autostart_set(1);
    return autostart_alive() ? 2 : 0;
}
int app_autostart_machine_path(int i, wchar_t *out, size_t n) {
    wchar_t v[MAX_PATH * 2]; int tray;
    runloc_init(); out[0] = 0;
    if (i + 1 >= g_nloc) return -1;                              /* g_loc[0] — HKCU: её меняет пользователь, службе ей доверять нельзя */
    if (!loc_read(i + 1, v, MAX_PATH * 2)) return 0;
    run_parse(v, out, n, &tray);
    return out[0] != 0;
}
/* возраст самого «старого» explorer.exe текущей сессии, с — признак только что выполненного входа в Windows */
static double shell_age_sec(void) {
    DWORD sess = 0, es = 0; double best = -1;
    ProcessIdToSessionId(GetCurrentProcessId(), &sess);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
    FILETIME nowft; GetSystemTimeAsFileTime(&nowft);
    ULONGLONG now = ((ULONGLONG)nowft.dwHighDateTime << 32) | nowft.dwLowDateTime;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (_wcsicmp(pe.szExeFile, L"explorer.exe") != 0) continue;
        if (!ProcessIdToSessionId(pe.th32ProcessID, &es) || es != sess) continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
        if (!h) continue;
        FILETIME c, e, k, u;
        if (GetProcessTimes(h, &c, &e, &k, &u)) { ULONGLONG cr = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime; double age = (double)(now - cr) / 10000000.0; if (age > best) best = age; }
        CloseHandle(h);
    }
    CloseHandle(snap);
    return best;
}
static int cmdline_has_no_args(const wchar_t *cl) {
    const wchar_t *p = cl;
    if (*p == L'"') { p = wcschr(p + 1, L'"'); if (!p) return 1; p++; } else while (*p && *p != L' ') p++;
    while (*p == L' ') p++;
    return *p == 0;
}

/* ------------------------------------------------------------ запуск после обновления старой версией (Python 1.1.0.0) */
/* имя родительского процесса; 1 = найден */
static int parent_name(wchar_t *out, size_t n) {
    DWORD me = GetCurrentProcessId(), ppid = 0; int found = 0;
    out[0] = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) if (pe.th32ProcessID == me) { ppid = pe.th32ParentProcessID; break; }
    if (ppid) for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (pe.th32ProcessID == ppid) { wcsncpy(out, pe.szExeFile, n - 1); out[n - 1] = 0; found = 1; break; }
    CloseHandle(snap);
    return found;
}
/* файл программы создан не более sec секунд назад (его только что скопировал xcopy обновления или установщик) */
static int exe_created_within(int sec) {
    wchar_t exe[MAX_PATH + 16]; exe_path(exe, MAX_PATH);
    HANDLE h = CreateFileW(exe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    FILETIME c, a, w; int ok = 0;
    if (GetFileTime(h, &c, &a, &w)) {
        FILETIME nf; GetSystemTimeAsFileTime(&nf);
        ULONGLONG now = ((ULONGLONG)nf.dwHighDateTime << 32) | nf.dwLowDateTime, cr = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime;
        ULONGLONG wr = ((ULONGLONG)w.dwHighDateTime << 32) | w.dwLowDateTime, t = cr > wr ? cr : wr;
        ok = now >= t && (now - t) / 10000000ULL <= (ULONGLONG)sec;
    }
    CloseHandle(h);
    return ok;
}
/* Старый апдейтер: bat-файл копирует новый exe и запускает его командой start. updater.bat к этому моменту уже может быть удалён,
 * поэтому по файлам судить нельзя. Признаки: запуск без параметров, файл только что создан, родитель — не проводник
 * (двойной клик пользователя — родитель explorer.exe — окно показываем как обычно). Так же стартует программа после инструмент развёртывания. */
static int has_arg(const wchar_t *cl, const wchar_t *a);

static int started_by_installer_or_legacy_updater(const wchar_t *cl) {
    if ((!cmdline_has_no_args(cl) && !has_arg(cl, L"--after-update")) || !exe_created_within(120)) return 0;
    wchar_t pn[64];
    if (parent_name(pn, 64) && !_wcsicmp(pn, L"explorer.exe")) return 0;
    return 1;
}

/* В Python-обновляторе 1.1.0.0 новый exe мог запускаться из текущего каталога
 * cmd.exe (часто C:\Windows\SysWOW64), а не из C:\NSKPC. В таком случае
 * переносим только что установленный exe в штатный каталог и запускаем его там.
 * Это выполняется до создания mutex/окна, поэтому не затрагивает обычные запуски. */
static int relocate_legacy_syswow64(const wchar_t *cl) {
    if (!started_by_installer_or_legacy_updater(cl)) return 0;
    wchar_t self[MAX_PATH], win[MAX_PATH], syswow[MAX_PATH], target[MAX_PATH], cmdline[MAX_PATH + 64];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!n || n >= MAX_PATH || !GetWindowsDirectoryW(win, MAX_PATH)) return 0;
    swprintf(syswow, MAX_PATH, L"%ls\\SysWOW64\\", win);
    if (_wcsnicmp(self, syswow, wcslen(syswow)) != 0) return 0;
    wcscpy(target, L"C:\\NSKPC\\SupportNSKPC.exe");
    if (GetFileAttributesW(L"C:\\NSKPC") == INVALID_FILE_ATTRIBUTES) {
        ulog("legacy: найден запуск из SysWOW64, но C:\\NSKPC отсутствует — перенос пропущен");
        return 0;
    }
    if (!CopyFileW(self, target, FALSE)) {
        ulog("legacy: не удалось перенести %ls в %ls (ошибка %lu)", self, target, GetLastError());
        return 0;
    }
    swprintf(cmdline, MAX_PATH + 64, L"\"%ls\" --after-update --tray", target);
    STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(target, cmdline, NULL, NULL, FALSE, 0, NULL, L"C:\\NSKPC", &si, &pi)) {
        ulog("legacy: файл перенесён, но запуск из C:\\NSKPC не удался (ошибка %lu)", GetLastError());
        return 0;
    }
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    ulog("legacy: новая версия перенесена из SysWOW64 в C:\\NSKPC и запущена штатно");
    /* Исходный exe занят текущим процессом — Windows удалит его после перезагрузки. */
    MoveFileExW(self, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    ExitProcess(0);
    return 1;
}

/* ------------------------------------------------------------ трей */
static void tray_add(void) {
    NOTIFYICONDATAW n; memset(&n, 0, sizeof n);
    n.cbSize = sizeof n; n.hWnd = g_tray; n.uID = ID_TRAY;
    n.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP; n.uCallbackMessage = WM_TRAY;
    n.hIcon = (HICON)LoadImageW(g_hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    wcscpy(n.szTip, L"Поддержка NSKPC — нажмите, чтобы оставить заявку");
    Shell_NotifyIconW(NIM_ADD, &n);
}
static void tray_remove(void) {
    NOTIFYICONDATAW n; memset(&n, 0, sizeof n);
    n.cbSize = sizeof n; n.hWnd = g_tray; n.uID = ID_TRAY;
    Shell_NotifyIconW(NIM_DELETE, &n);
}
static void tray_balloon(const wchar_t *title, const wchar_t *text) {
    NOTIFYICONDATAW n; memset(&n, 0, sizeof n);
    n.cbSize = sizeof n; n.hWnd = g_tray; n.uID = ID_TRAY; n.uFlags = NIF_INFO;
    wcsncpy(n.szInfoTitle, title, 63); wcsncpy(n.szInfo, text, 255); n.dwInfoFlags = NIIF_INFO;
    Shell_NotifyIconW(NIM_MODIFY, &n);
}
static void tray_menu(void) {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, IDM_OPEN, L"Оставить заявку");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, IDM_UPDATE, L"Проверить обновления");
    wchar_t ver[64]; swprintf(ver, 64, L"Версия %hs", APP_VERSION);
    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, ver);
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, IDM_EXIT, L"Выход");
    SetMenuDefaultItem(m, IDM_OPEN, FALSE);
    POINT p; GetCursorPos(&p);
    SetForegroundWindow(g_tray);
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, p.x, p.y, 0, g_tray, NULL);
    PostMessageW(g_tray, WM_NULL, 0, 0);
    DestroyMenu(m);
}

/* ------------------------------------------------------------ обновления */
static DWORD WINAPI upd_thread(LPVOID p) {
    UpdInfo u; int res = 0;
    int rc = upd_check(&u);
    if (rc > 0) {
        if (!g_manual_check && upd_recent_failure(u.version)) { ulog("check: версию %s недавно не удалось установить — автоматически не повторяю", u.version); res = 4; }
        else { upd_fail_clear(); res = upd_stage(&u) ? 1 : 2; }      /* 1 = загружено и проверено */
    }
    else if (rc == 0) res = 3;                      /* актуальная версия */
    else res = 0;                                   /* сервер недоступен */
    PostMessageW(g_tray, WM_APP_UPD, (WPARAM)res, 0);
    InterlockedExchange(&g_upd_busy, 0);
    (void)p;
    return 0;
}
void app_post_update_check(void) {
    if (InterlockedCompareExchange(&g_upd_busy, 1, 0) != 0) return;
    HANDLE t = CreateThread(NULL, 256 * 1024, upd_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (t) CloseHandle(t); else InterlockedExchange(&g_upd_busy, 0);
}
static int g_apply_fails;
/* Ставит скачанное обновление, если окно закрыто. manual=1 — пользователь сам нажал «Проверить обновления»: о неудаче сообщаем. */
static void try_apply(int manual) {
    if (!upd_staged_ready() || ui_hwnd()) return;
    if (g_apply_fails >= 2 && !manual) return;            /* не мигаем значком каждые 5 минут, если установка не получается */
    char why[160];
    tray_remove();
    if (upd_apply_and_restart(1, manual, why, sizeof why)) ExitProcess(0);
    tray_add();
    g_apply_fails++;
    if (manual) {                       /* при автоматическом обновлении всплывающих сообщений нет: причина записана в update.log */
        wchar_t w[256], ww[160]; u2w_buf(why, ww, 160);
        swprintf(w, 256, L"Не удалось установить обновление (%ls). Подробности — в update.log (папка %%APPDATA%%\\NSKPC\\Support).", ww);
        tray_balloon(L"Поддержка NSKPC", w);
    }
}
void app_window_closed(void) {
    app_trim_memory();
    if (g_tray) PostMessageW(g_tray, WM_APP_UPD, 99, 0);   /* применить обновление, если оно уже загружено */
}

/* ------------------------------------------------------------ окно-невидимка */
static LRESULT CALLBACK TrayProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m == g_taskbar_created && g_taskbar_created) { tray_add(); return 0; }
    switch (m) {
    case WM_TRAY:
        if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) ui_show();
        else if (lp == WM_RBUTTONUP) tray_menu();
        return 0;
    case WM_SHOWME: ui_show(); return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDM_OPEN: ui_show(); break;
        case IDM_UPDATE: g_manual_check = 1; app_post_update_check(); break;
        case IDM_EXIT: ui_close(); tray_remove(); PostQuitMessage(0); break;
        }
        return 0;
    case WM_TIMER:
        if (wp == TM_FIRST) { KillTimer(w, TM_FIRST); if (workplace_autoupdate_enabled()) app_post_update_check(); }
        else if (wp == TM_PERIODIC) { if (workplace_autoupdate_enabled()) app_post_update_check(); }
        else if (wp == TM_APPLY) {
            if (!ui_hwnd()) {                              /* служба или другая копия уже заменила наш файл — перезапускаемся из него */
                tray_remove();
                if (upd_restart_if_replaced()) ExitProcess(0);
                tray_add();
            }
            try_apply(0);
        }
        else if (wp == TM_LEGACY) { KillTimer(w, TM_LEGACY); upd_cleanup_legacy(); }
        else if (wp == TM_WORK_FIRST) {
            KillTimer(w, TM_WORK_FIRST);
            if (workplace_mode_enabled(WP_MODE_STARTUP)) workplace_maybe_send_kind(WPK_STARTUP);
            SetTimer(w, TM_WORK_PERIODIC, 12 * 3600 * 1000, NULL);
            SetTimer(w, TM_WORK_30MIN, 30 * 60 * 1000, NULL);
        }
        else if (wp == TM_WORK_PERIODIC) { if (workplace_mode_enabled(WP_MODE_DAILY)) workplace_maybe_send_kind(WPK_DAILY); }   /* резервный режим без службы: раз в 12 часов, пока включён режим «Ежедневно» */
        else if (wp == TM_WORK_30MIN) { if (workplace_mode_enabled(WP_MODE_30MIN)) workplace_maybe_send_kind(WPK_30MIN); }
        return 0;
    case WM_APP_UPD:
        if (wp == 99) { try_apply(0); return 0; }
        if (wp == 1) {
            ui_set_update_state(L"обновление загружено");
            if (ui_hwnd()) { if (g_manual_check) tray_balloon(L"Поддержка NSKPC", L"Новая версия загружена и будет установлена, когда вы закроете окно."); }
            else try_apply(g_manual_check);               /* окно закрыто — ставим сразу */
        }
        else if (g_manual_check) {
            if (wp == 3) tray_balloon(L"Поддержка NSKPC", L"У вас последняя версия.");
            else if (wp == 2) tray_balloon(L"Поддержка NSKPC", L"Новая версия найдена, но загрузить её не удалось. Попробуйте позже.");
            else tray_balloon(L"Поддержка NSKPC", L"Не удалось связаться с сервером обновлений.");
        }
        g_manual_check = 0;
        return 0;
    case WM_ENDSESSION: if (wp) tray_remove(); return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static int has_arg(const wchar_t *cl, const wchar_t *a) { return wcsstr(cl, a) != NULL; }

int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cmd, int show) {
    (void)hp; (void)cmd; (void)show;
    g_hi = hi;
    const wchar_t *cl = GetCommandLineW();

    cfg_load();
    relocate_legacy_syswow64(cl);
    if (has_arg(cl, L"--wpreport")) return workplace_task_main();        /* устаревшая задача планировщика: отчёт больше не отправляет (это делает служба), снимает старые задачи */
    if (has_arg(cl, L"--setup")) return workplace_setup_main();          /* вызывается развёртыванием (уже elevated): ставит и запускает службу, если есть computer_info.json. 0=ок,1=нет прав,2=машина не учтена,3=ошибка SCM */
    if (has_arg(cl, L"--service")) return workplace_service_run();       /* вызывается самим SCM при старте службы NSKPCWorkplaceAgent */
    if (has_arg(cl, L"--teardown")) return workplace_teardown_main();    /* снимает задачи планировщика (кнопка «Удалить службы»), тоже только если уже elevated */
    if (has_arg(cl, L"--finish-update")) return upd_helper_main(cl);     /* запущены из скачанного файла как установщик */
    if (has_arg(cl, L"--netdiag")) { netdiag_cli(has_arg(cl, L"--quiet")); return 0; }
    if (has_arg(cl, L"--diag")) { diag_run(has_arg(cl, L"--quiet")); return 0; }
    if (has_arg(cl, L"--autostart")) {
        autostart_set(has_arg(cl, L"--autostart on") || has_arg(cl, L"--autostart=on"));
        return 0;
    }

    /* без прав на папку программы обновление лежит в профиле пользователя: передаём ему управление */
    if (!has_arg(cl, L"--update-failed") && !upd_in_user_copy()) {
        const wchar_t *args = cl;
        if (*args == L'"') { args = wcschr(args + 1, L'"'); args = args ? args + 1 : L""; } else while (*args && *args != L' ') args++;
        while (*args == L' ') args++;
        int hidden = 0;
        if (cmdline_has_no_args(cl) && run_entry_is_me()) { double age = shell_age_sec(); hidden = age >= 0 && age < 90; }
        app_autostart_ensure();
        if (upd_user_handoff(args, hidden)) return 0;
    }

    /* единственный экземпляр (после автообновления ждём, пока старая копия закроется) */
    HANDLE mtx = NULL;
    int wait_ms = has_arg(cl, L"--after-update") ? 10000 : 0;
    for (;;) {
        mtx = CreateMutexW(NULL, FALSE, MUTEX_NAME);
        if (mtx && GetLastError() != ERROR_ALREADY_EXISTS) break;
        if (mtx) CloseHandle(mtx);
        mtx = NULL;
        if (wait_ms <= 0) break;
        Sleep(250); wait_ms -= 250;
    }
    if (!mtx) {
        HWND other = FindWindowW(TRAY_CLASS, NULL);
        int at_logon = 0;                                           /* дубль автозапуска сразу после входа в Windows — окно не открываем */
        if (cmdline_has_no_args(cl) && run_entry_is_me()) { double age = shell_age_sec(); at_logon = (age >= 0 && age < 90); }
        if (other && !has_arg(cl, L"--tray") && !at_logon) PostMessageW(other, WM_SHOWME, 0, 0);
        return 0;
    }

    int legacy = upd_cleanup_old() || started_by_installer_or_legacy_updater(cl);
    if (legacy) ulog("start: запуск после обновления/установки (старый апдейтер или инструмент развёртывания) — стартую в трее");
    g_start_hidden = has_arg(cl, L"--tray") || legacy;
    autostart_normalize();
    { int as = app_autostart_ensure();
      if (as == 2) ulog("autostart: записи автозапуска не было (или она указывала на отсутствующий файл) — создана, значок в трее будет появляться после входа в Windows");
      else if (as == 0) ulog("autostart: не удалось создать запись автозапуска значка в трее"); }
    if (!g_start_hidden && cmdline_has_no_args(cl) && run_entry_is_me()) {                 /* запись автозапуска без --tray, которую не удалось исправить (нет прав на HKLM) */
        double age = shell_age_sec();
        if (age >= 0 && age < 90) { g_start_hidden = 1; ulog("autostart: запуск сразу после входа в Windows (explorer %.0f с) — стартую в трее", age); }
    }
    if (!has_arg(cl, L"--after-update") && upd_startup_should_apply(has_arg(cl, L"--update-failed"))) {
        char why[160];
        if (upd_apply_and_restart(g_start_hidden, 0, why, sizeof why)) { CloseHandle(mtx); ExitProcess(0); }
    }

    workplace_first_run_setup(!g_start_hidden);   /* тихо ставим если уже admin; иначе спросим, только если запуск не фоновый */

    ui_init(hi);
    WNDCLASSEXW wc; memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc; wc.lpfnWndProc = TrayProc; wc.hInstance = hi; wc.lpszClassName = TRAY_CLASS;
    RegisterClassExW(&wc);
    g_tray = CreateWindowExW(WS_EX_TOOLWINDOW, TRAY_CLASS, L"NSKPC Support", WS_POPUP, 0, 0, 0, 0, NULL, NULL, hi, NULL);
    g_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    tray_add();

    SetTimer(g_tray, TM_FIRST, 15 * 1000, NULL);
    SetTimer(g_tray, TM_PERIODIC, 6 * 3600 * 1000, NULL);
    SetTimer(g_tray, TM_APPLY, 5 * 60 * 1000, NULL);
    SetTimer(g_tray, TM_LEGACY, 60 * 1000, NULL);          /* уборка хвостов старого апдейтера — не сразу, bat-файл может ещё дочитываться */
    SetTimer(g_tray, TM_WORK_FIRST, 30 * 1000, NULL);       /* тихий сбор рабочего места; без уведомлений */

    if (has_arg(cl, L"--update-failed") && has_arg(cl, L"--manual-update")) {     /* сообщение — только если пользователь сам запускал обновление */
        wchar_t w[300];
        swprintf(w, 300, L"Не удалось установить обновление (ошибка Windows %lu: нет доступа к файлу программы). Обратитесь к администратору. Подробности — в update.log.", upd_last_failure_code());
        tray_balloon(L"Поддержка NSKPC", w);
    }
    if (has_arg(cl, L"--after-update")) {
        upd_fail_clear();
        if (has_arg(cl, L"--manual-update")) {                                        /* после автоматического обновления — без сообщений */
            wchar_t w[120]; swprintf(w, 120, L"Программа обновлена до версии %hs.", APP_VERSION);
            tray_balloon(L"Поддержка NSKPC", w);
        }
        ulog("start: запущена обновлённая версия %s", APP_VERSION);
    }
    if (has_arg(cl, L"--netcheck")) ui_show_netcheck();
    else if (!g_start_hidden) ui_show();
    else app_trim_memory();

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    tray_remove();
    CloseHandle(mtx);
    return 0;
}
