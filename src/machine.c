/*
 * Машинное хранилище NSKPC (см. machine.h): каталоги в %ProgramData%\NSKPC\ с защищёнными ACL,
 * общие настройки мониторинга (config.dat) для службы SYSTEM и GUI всех пользователей,
 * миграция настроек из settings.dat версии 2.0.17.
 */
#include "app.h"
#include "machine.h"
#include <sddl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* SYSTEM и Администраторы — всё; Users — чтение и запуск. Защищённый DACL (P): родительские права не наследуются. */
#define MC_SDDL_ROOT     L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;BU)"
/* Каталог настроек: Users дополнительно могут создавать, менять и удалять файлы (0x1301BF = чтение+запись+запуск+DELETE). */
#define MC_SDDL_SETTINGS L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301BF;;;BU)"

/* ------------------------------------------------------------------ блокировка */
static CRITICAL_SECTION g_cs;
static volatile LONG g_cs_state;                 /* 0 — нет, 1 — инициализируется, 2 — готова */
static void lock(void) {
    if (g_cs_state != 2) {
        if (InterlockedCompareExchange(&g_cs_state, 1, 0) == 0) { InitializeCriticalSection(&g_cs); g_cs_state = 2; }
        else while (g_cs_state != 2) Sleep(1);
    }
    EnterCriticalSection(&g_cs);
}
static void unlock(void) { LeaveCriticalSection(&g_cs); }

/* ------------------------------------------------------------------ key=value-файл */
static void kvs_trim_copy(char *dst, size_t n, const char *src) { str_copy(dst, n, src); trim_inplace(dst); }

void kvs_set(KvSet *s, const char *k, const char *v) {
    int i;
    if (!k || !k[0]) return;
    for (i = 0; i < s->n; i++) if (_stricmp(s->p[i].k, k) == 0) break;
    if (i == s->n) {
        if (s->n >= KVS_MAX) return;
        s->n++;
        str_copy(s->p[i].k, sizeof s->p[i].k, k);
    }
    str_copy(s->p[i].v, sizeof s->p[i].v, v ? v : "");
    for (char *c = s->p[i].v; *c; c++) if (*c == '\r' || *c == '\n') *c = ' ';
}
void kvs_set_ll(KvSet *s, const char *k, long long v) { char b[32]; _snprintf(b, sizeof b, "%I64d", v); b[sizeof b - 1] = 0; kvs_set(s, k, b); }
void kvs_del(KvSet *s, const char *k) {
    for (int i = 0; i < s->n; i++) if (_stricmp(s->p[i].k, k) == 0) { for (int j = i; j + 1 < s->n; j++) s->p[j] = s->p[j + 1]; s->n--; return; }
}
const char *kvs_get(const KvSet *s, const char *k, const char *def) {
    for (int i = 0; i < s->n; i++) if (_stricmp(s->p[i].k, k) == 0) return s->p[i].v;
    return def;
}
long long kvs_get_ll(const KvSet *s, const char *k, long long def) {
    const char *v = kvs_get(s, k, NULL);
    if (!v || !v[0]) return def;
    return _atoi64(v);
}

int kvs_load(const wchar_t *path, KvSet *s) {
    char *buf = NULL, *line; size_t len = 0;
    memset(s, 0, sizeof *s);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return KVS_ABSENT;
    if (!file_read(path, &buf, &len, 64 * 1024)) return KVS_CORRUPT;       /* есть, но не читается или слишком большой */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20 && c != '\r' && c != '\n' && c != '\t') { free(buf); return KVS_CORRUPT; }   /* бинарный мусор */
    }
    line = buf;
    if ((unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF) line += 3;
    while (line && *line) {
        char *nl = strpbrk(line, "\r\n"), *next = NULL;
        if (nl) { next = nl + 1; if (*nl == '\r' && *next == '\n') next++; *nl = 0; }
        trim_inplace(line);
        if (line[0] && line[0] != '#' && line[0] != ';') {
            char *eq = strchr(line, '=');
            if (eq && eq != line) {
                char k[32], v[96];
                *eq = 0;
                kvs_trim_copy(k, sizeof k, line); kvs_trim_copy(v, sizeof v, eq + 1);
                kvs_set(s, k, v);
            }
        }
        line = next;
    }
    free(buf);
    return KVS_OK;
}

int kvs_save(const wchar_t *path, const KvSet *s, const char *header) {
    SB sb; int ok;
    sb_init(&sb);
    if (header && header[0]) { sb_add(&sb, header); sb_add(&sb, "\r\n"); }
    for (int i = 0; i < s->n; i++) { sb_add(&sb, s->p[i].k); sb_add(&sb, "="); sb_add(&sb, s->p[i].v); sb_add(&sb, "\r\n"); }
    ok = sb.p && file_write_atomic(path, sb.p, sb.len);
    sb_free(&sb);
    return ok;
}

/* ------------------------------------------------------------------ пути */
int machine_root(wchar_t *out, size_t n) {
    wchar_t pd[MAX_PATH];
    if (!special_folder(0x0023 /* CSIDL_COMMON_APPDATA */, pd) || !pd[0]) return 0;
    size_t l = wcslen(pd);
    if (l && pd[l - 1] == L'\\') pd[--l] = 0;
    if (l + 8 >= n) return 0;
    _snwprintf(out, n - 1, L"%ls\\NSKPC\\", pd); out[n - 1] = 0;
    return 1;
}
int machine_subdir(const wchar_t *name, wchar_t *out, size_t n) {
    wchar_t r[MAX_PATH];
    if (!machine_root(r, MAX_PATH)) return 0;
    if (wcslen(r) + wcslen(name) + 2 >= n) return 0;
    _snwprintf(out, n - 1, L"%ls%ls\\", r, name); out[n - 1] = 0;
    return 1;
}
static int dir_exists(const wchar_t *p) { DWORD a = GetFileAttributesW(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
int machine_log_dir(wchar_t *out, size_t n)   { return machine_subdir(L"Logs", out, n) && dir_exists(out); }
int machine_state_dir(wchar_t *out, size_t n) { return machine_subdir(L"State", out, n) && dir_exists(out); }

static int cfg_path(wchar_t *out, size_t n, const wchar_t *suffix) {
    wchar_t d[MAX_PATH];
    if (!machine_subdir(L"Settings", d, MAX_PATH)) return 0;
    if (wcslen(d) + wcslen(suffix) + 1 >= n) return 0;
    _snwprintf(out, n - 1, L"%ls%ls", d, suffix); out[n - 1] = 0;
    return 1;
}

/* ------------------------------------------------------------------ защита каталогов */
static int sid_is(PSID sid, const wchar_t *sidstr) {
    PSID ref = NULL; int eq = 0;
    if (!sid || !ConvertStringSidToSidW(sidstr, &ref)) return 0;
    eq = EqualSid(sid, ref) ? 1 : 0;
    LocalFree(ref);
    return eq;
}
/* Владелец каталога должен быть SYSTEM, Администраторы или TrustedInstaller. Иначе каталог мог создать обычный пользователь
 * заранее (подмена папки) — такому каталогу SYSTEM не доверяет. */
static int owner_trusted(const wchar_t *path) {
    PSID owner = NULL; PSECURITY_DESCRIPTOR sd = NULL; int ok;
    if (GetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd) != ERROR_SUCCESS) return 0;
    ok = sid_is(owner, L"S-1-5-18") || sid_is(owner, L"S-1-5-32-544")
      || sid_is(owner, L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    LocalFree(sd);
    return ok;
}
static int apply_sddl(const wchar_t *path, const wchar_t *sddl, int create) {
    PSECURITY_DESCRIPTOR sd = NULL; ULONG sdlen = 0; int ok = 0;
    BOOL present = FALSE, defaulted = FALSE; PACL dacl = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, &sdlen)) return 0;
    if (create) {
        SECURITY_ATTRIBUTES sa; sa.nLength = sizeof sa; sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
        if (!CreateDirectoryW(path, &sa) && GetLastError() != ERROR_ALREADY_EXISTS) { LocalFree(sd); return 0; }
    }
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl)
        ok = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   NULL, NULL, dacl, NULL) == ERROR_SUCCESS;
    LocalFree(sd);
    return ok;
}
static int ensure_secure_dir(const wchar_t *path_in, const wchar_t *sddl) {
    wchar_t path[MAX_PATH]; size_t l;
    DWORD a;
    wcsncpy(path, path_in, MAX_PATH - 1); path[MAX_PATH - 1] = 0;
    l = wcslen(path);
    while (l > 3 && path[l - 1] == L'\\') path[--l] = 0;                       /* без хвостового \ (но не "C:\") */
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) {
        if (!apply_sddl(path, sddl, 1)) { wlog("machine: не удалось создать каталог %ls (ошибка %lu)", path, (unsigned long)GetLastError()); return 0; }
        return 1;
    }
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) { wlog("machine: %ls существует, но это не каталог", path); return 0; }
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) { wlog("machine: %ls — точка повторной обработки (junction/symlink), каталог не используется", path); return 0; }
    if (!owner_trusted(path)) { wlog("machine: владелец каталога %ls не SYSTEM/Администраторы — каталог не используется (удалите его от имени администратора)", path); return 0; }
    if (!apply_sddl(path, sddl, 0)) { wlog("machine: не удалось задать права на %ls (ошибка %lu)", path, (unsigned long)GetLastError()); return 0; }
    return 1;
}
int machine_secure_dir(const wchar_t *path) { return ensure_secure_dir(path, MC_SDDL_ROOT); }

/* ------------------------------------------------------------------ машинные настройки */
typedef struct { const char *key; char v[4]; int set; } MKey;
static MKey g_mk[] = { { "wp_monitor", "", 0 }, { "wp_mode_startup", "", 0 }, { "wp_mode_daily", "", 0 }, { "wp_mode_30min", "", 0 }, { "autoupdate", "", 0 } };
#define MK_N ((int)(sizeof g_mk / sizeof g_mk[0]))
static int g_active, g_have_file, g_prof_scan;
static FILETIME g_ft; static DWORD g_fsize, g_last_check;

static MKey *mk_find(const char *key) {
    if (!key) return NULL;
    for (int i = 0; i < MK_N; i++) if (_stricmp(g_mk[i].key, key) == 0) return &g_mk[i];
    return NULL;
}
int mcfg_is_key(const char *key) { return mk_find(key) != NULL; }
static int norm_flag(const char *v, char out[4]) {         /* допускаются только "0" и "1" */
    if (!v) return 0;
    while (*v == ' ') v++;
    if ((v[0] == '0' || v[0] == '1') && (v[1] == 0 || v[1] == ' ')) { out[0] = v[0]; out[1] = 0; return 1; }
    return 0;
}

static void stamp_locked(void) {
    wchar_t p[MAX_PATH]; WIN32_FILE_ATTRIBUTE_DATA a;
    g_have_file = 0;
    if (cfg_path(p, MAX_PATH, L"config.dat") && GetFileAttributesExW(p, GetFileExInfoStandard, &a)) {
        g_ft = a.ftLastWriteTime; g_fsize = a.nFileSizeLow; g_have_file = 1;
    }
}
static void reload_locked(void) {
    wchar_t p[MAX_PATH], b[MAX_PATH]; KvSet s; int rc;
    for (int i = 0; i < MK_N; i++) { g_mk[i].set = 0; g_mk[i].v[0] = 0; }
    g_prof_scan = 0;
    if (!cfg_path(p, MAX_PATH, L"config.dat") || !cfg_path(b, MAX_PATH, L"config.dat.bak")) return;
    rc = kvs_load(p, &s);
    if (rc == KVS_CORRUPT) {
        wlog("machine: config.dat повреждён — пробую резервную копию config.dat.bak");
        rc = kvs_load(b, &s);
        if (rc != KVS_OK) { wlog("machine: резервная копия недоступна — действуют значения по умолчанию"); memset(&s, 0, sizeof s); }
        else wlog("machine: настройки восстановлены из config.dat.bak");
    } else if (rc == KVS_ABSENT) memset(&s, 0, sizeof s);
    for (int i = 0; i < MK_N; i++) {
        const char *v = kvs_get(&s, g_mk[i].key, NULL);
        if (v && norm_flag(v, g_mk[i].v)) g_mk[i].set = 1; else g_mk[i].v[0] = 0;
    }
    g_prof_scan = (int)kvs_get_ll(&s, "profile_scan", 0) != 0;
    stamp_locked();
}
static void refresh_locked(int force) {
    wchar_t d[MAX_PATH], p[MAX_PATH]; WIN32_FILE_ATTRIBUTE_DATA a; DWORD now = GetTickCount();
    if (!force && g_last_check && now - g_last_check < 2000) return;
    g_last_check = now ? now : 1;
    if (!machine_subdir(L"Settings", d, MAX_PATH) || !dir_exists(d)) {
        if (g_active) for (int i = 0; i < MK_N; i++) { g_mk[i].set = 0; g_mk[i].v[0] = 0; }
        g_active = 0; g_have_file = 0;
        return;
    }
    g_active = 1;
    if (!cfg_path(p, MAX_PATH, L"config.dat")) return;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &a)) {
        if (g_have_file) reload_locked();                   /* файл удалили — вернуться к значениям по умолчанию */
        g_have_file = 0;
        return;
    }
    if (g_have_file && CompareFileTime(&a.ftLastWriteTime, &g_ft) == 0 && a.nFileSizeLow == g_fsize) return;
    reload_locked();
}
static int save_locked(void) {
    wchar_t p[MAX_PATH], bak[MAX_PATH], bad[MAX_PATH]; KvSet s, cur; int rc, ok;
    if (!cfg_path(p, MAX_PATH, L"config.dat") || !cfg_path(bak, MAX_PATH, L"config.dat.bak") || !cfg_path(bad, MAX_PATH, L"config.dat.corrupt")) return 0;
    memset(&s, 0, sizeof s);
    kvs_set(&s, "schema", "1");
    for (int i = 0; i < MK_N; i++) if (g_mk[i].set) kvs_set(&s, g_mk[i].key, g_mk[i].v);
    kvs_set_ll(&s, "profile_scan", g_prof_scan ? 1 : 0);
    rc = kvs_load(p, &cur);
    if (rc == KVS_OK) CopyFileW(p, bak, FALSE);                                    /* последняя исправная версия */
    else if (rc == KVS_CORRUPT) MoveFileExW(p, bad, MOVEFILE_REPLACE_EXISTING);     /* повреждённый файл не затираем молча */
    ok = kvs_save(p, &s, "# NSKPC Support: машинные настройки (общие для службы и всех пользователей)");
    stamp_locked();
    return ok;
}

int mcfg_active(void) { int a; lock(); refresh_locked(0); a = g_active; unlock(); return a; }
const char *mcfg_get(const char *key, const char *def) {
    MKey *k = mk_find(key); int set;
    if (!k) return def;
    lock(); refresh_locked(0); set = g_active && k->set; unlock();
    return set ? k->v : def;
}
int mcfg_set(const char *key, const char *value) {
    MKey *k = mk_find(key); char nv[4]; int ok;
    if (!k) return 0;
    if (!norm_flag(value, nv)) { nv[0] = (value && atoi(value) != 0) ? '1' : '0'; nv[1] = 0; }
    lock();
    refresh_locked(1);
    if (!g_active) { unlock(); return 0; }
    reload_locked();                                        /* другой пользователь/служба могли изменить другие ключи — не затираем их */
    memcpy(k->v, nv, 2); k->set = 1;
    ok = save_locked();
    unlock();
    if (!ok) wlog("machine: не удалось записать config.dat (ошибка %lu)", (unsigned long)GetLastError());
    return ok;
}
void mcfg_import_missing(const char *key, const char *value) {
    MKey *k = mk_find(key); char nv[4];
    if (!k || !norm_flag(value, nv)) return;
    lock();
    refresh_locked(1);
    if (!g_active || k->set) { unlock(); return; }
    reload_locked();
    if (!k->set) {
        memcpy(k->v, nv, 2); k->set = 1;
        if (save_locked()) wlog("machine: настройка %s=%s перенесена из settings.dat пользователя", key, nv);
    }
    unlock();
}
void mcfg_summary(char *out, size_t n) {
    const char *nm[] = { "monitor", "startup", "daily", "30min", "autoupdate" };
    SB sb; sb_init(&sb);
    lock(); refresh_locked(0);
    for (int i = 0; i < MK_N; i++) sb_addf(&sb, "%s%s=%s", i ? " " : "", nm[i], (g_active && g_mk[i].set) ? g_mk[i].v : "по умолчанию");
    unlock();
    str_copy(out, n, sb.p ? sb.p : "");
    sb_free(&sb);
}

static int has_any_mkey(const KvSet *s) { for (int i = 0; i < MK_N; i++) if (kvs_get(s, g_mk[i].key, NULL)) return 1; return 0; }

/* Перенос настроек версии 2.0.17: в 2.0.17 мониторинг читал settings.dat вошедшего пользователя. Служба просматривает профили,
 * берёт самый свежий settings.dat, где есть настройки мониторинга, и переносит только те ключи, которых в машинном файле ещё нет. */
int mcfg_migrate_profiles(void) {
    HKEY hk; LONG r; FILETIME best; KvSet bestset; wchar_t bestpath[MAX_PATH]; int have = 0, scanned = 0, imported = 0, need;
    lock(); refresh_locked(1); need = g_active && !g_prof_scan; unlock();
    if (!need) return 0;
    memset(&best, 0, sizeof best); memset(&bestset, 0, sizeof bestset); bestpath[0] = 0;
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0, KEY_READ | 0x0100 /* KEY_WOW64_64KEY */, &hk);
    if (r != ERROR_SUCCESS) r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0, KEY_READ, &hk);
    if (r == ERROR_SUCCESS) {
        for (DWORD i = 0; ; i++) {
            wchar_t sub[128]; DWORD sl = 128; HKEY hs;
            if (RegEnumKeyExW(hk, i, sub, &sl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            if (RegOpenKeyExW(hk, sub, 0, KEY_READ, &hs) != ERROR_SUCCESS) continue;
            {
                wchar_t raw[MAX_PATH], prof[MAX_PATH]; DWORD sz = sizeof raw - sizeof(wchar_t), type = 0;
                memset(raw, 0, sizeof raw);
                if (RegQueryValueExW(hs, L"ProfileImagePath", NULL, &type, (LPBYTE)raw, &sz) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    static const wchar_t *tail[2] = { L"\\AppData\\Roaming\\NSKPC\\Support\\settings.dat", L"\\Application Data\\NSKPC\\Support\\settings.dat" };
                    raw[MAX_PATH - 1] = 0;
                    if (!ExpandEnvironmentStringsW(raw, prof, MAX_PATH)) wcscpy(prof, raw);
                    for (int t = 0; t < 2; t++) {
                        wchar_t path[MAX_PATH + 64]; WIN32_FILE_ATTRIBUTE_DATA a;
                        if (wcslen(prof) + wcslen(tail[t]) + 1 >= MAX_PATH + 64) continue;
                        _snwprintf(path, MAX_PATH + 63, L"%ls%ls", prof, tail[t]); path[MAX_PATH + 63] = 0;
                        if (!GetFileAttributesExW(path, GetFileExInfoStandard, &a)) continue;
                        scanned++;
                        {
                            KvSet us;
                            if (kvs_load(path, &us) == KVS_OK && has_any_mkey(&us) && (!have || CompareFileTime(&a.ftLastWriteTime, &best) > 0)) {
                                best = a.ftLastWriteTime; bestset = us; have = 1; 
                                wcsncpy(bestpath, path, MAX_PATH - 1); bestpath[MAX_PATH - 1] = 0;
                            }
                        }
                    }
                }
            }
            RegCloseKey(hs);
        }
        RegCloseKey(hk);
    }
    lock();
    reload_locked();
    if (have) {
        for (int i = 0; i < MK_N; i++) {
            const char *v = kvs_get(&bestset, g_mk[i].key, NULL); char nv[4];
            if (!g_mk[i].set && v && norm_flag(v, nv)) { memcpy(g_mk[i].v, nv, 2); g_mk[i].set = 1; imported++; }
        }
    }
    g_prof_scan = 1;
    save_locked();
    unlock();
    wlog("machine: миграция настроек из профилей: найдено файлов settings.dat=%d, источник=%ls, перенесено ключей=%d", scanned, have ? bestpath : L"нет", imported);
    return imported;
}

/* ------------------------------------------------------------------ создание хранилища */
int machine_init(void) {
    wchar_t root[MAX_PATH], sub[MAX_PATH]; int ok;
    static const wchar_t *names[3] = { L"Settings", L"State", L"Logs" };
    if (!machine_root(root, MAX_PATH)) { wlog("machine: не удалось определить %%ProgramData%%"); return 0; }
    if (!ensure_secure_dir(root, MC_SDDL_ROOT)) return 0;
    for (int i = 0; i < 3; i++) {
        if (!machine_subdir(names[i], sub, MAX_PATH)) return 0;
        if (!ensure_secure_dir(sub, i == 0 ? MC_SDDL_SETTINGS : MC_SDDL_ROOT)) return 0;
    }
    lock();
    refresh_locked(1);
    ok = g_active;
    if (ok && !g_have_file) { reload_locked(); save_locked(); }       /* пустой config.dat с меткой версии: все значения по умолчанию */
    unlock();
    return ok;
}
