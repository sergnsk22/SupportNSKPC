/*
 * Два небольших key=value-файла (UTF-8):
 *   support.ini  — рядом с exe, правится администратором (адрес сервера, пути к RustDesk/AnyDesk, debug=1);
 *   settings.dat — %APPDATA%\NSKPC\Support\, данные клиента (имя, телефон, организация).
 */
#include "app.h"
#include "machine.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAXKV 32
typedef struct { char k[40]; char *v; } KV;
static KV g_admin[MAXKV], g_user[MAXKV];
static int g_nadmin, g_nuser;

static void parse_kv(char *text, KV *arr, int *count) {
    char *line = text;
    while (line && *line) {
        char *nl = strpbrk(line, "\r\n");
        char *next = NULL;
        if (nl) { next = nl + 1; if (*nl == '\r' && *next == '\n') next++; *nl = 0; }
        if (line[0] == '\xEF' && line[1] == '\xBB' && line[2] == '\xBF') line += 3;
        trim_inplace(line);
        if (line[0] && line[0] != '#' && line[0] != ';' && line[0] != '[') {
            char *eq = strchr(line, '=');
            if (eq && eq != line && *count < MAXKV) {
                *eq = 0;
                char *k = line, *v = eq + 1;
                trim_inplace(k); trim_inplace(v);
                str_copy(arr[*count].k, sizeof arr[*count].k, k);
                arr[*count].v = _strdup(v);
                (*count)++;
            }
        }
        line = next;
    }
}

static volatile LONG g_log_on;

/* Старые значения при перечитывании НЕ освобождаем (только обнуляем счётчик): другой поток мог в этот момент читать
 * cfg_get(). Утечка — несколько десятков байт на перечитывание. Раньше cfg_load() дописывал в конец массива дубликаты,
 * а поиск возвращал первое (старое) значение, поэтому служба не видела изменений настроек и массив быстро заполнялся. */
void cfg_load(void) {
    tk_store_init();
    g_nadmin = 0; g_nuser = 0;
    wchar_t p[MAX_PATH + 32];
    char *buf; size_t len;
    app_dir(p, MAX_PATH); wcscat(p, L"support.ini");
    if (file_read(p, &buf, &len, 64 * 1024)) { parse_kv(buf, g_admin, &g_nadmin); free(buf); }
    data_dir(p, MAX_PATH); wcscat(p, L"settings.dat");
    if (file_read(p, &buf, &len, 64 * 1024)) { parse_kv(buf, g_user, &g_nuser); free(buf); }
    /* Настройки мониторинга живут в машинном хранилище (%ProgramData%\NSKPC\Settings\config.dat). Если там ключа ещё нет,
     * переносим значение из settings.dat этого пользователя (миграция с 2.0.17); уже заданные ключи не трогаем. */
    if (mcfg_active()) for (int i = 0; i < g_nuser; i++) if (mcfg_is_key(g_user[i].k)) mcfg_import_missing(g_user[i].k, g_user[i].v);
    g_log_on = (strcmp(cfg_get("debug_log", "0"), "1") == 0) ? 1 : 0;
}

static const char *lookup(KV *arr, int n, const char *key, const char *def) {
    for (int i = 0; i < n; i++) if (_stricmp(arr[i].k, key) == 0) return arr[i].v;
    return def;
}
const char *cfg_admin(const char *key, const char *def) { return lookup(g_admin, g_nadmin, key, def); }
/* Ключи мониторинга (wp_monitor, wp_mode_*, autoupdate) — единый источник: машинный config.dat. Пока хранилища нет (служба не ставилась)
 * или ключ там ещё не задан, действует значение из settings.dat пользователя, как в 2.0.17. */
const char *cfg_get(const char *key, const char *def) {
    if (mcfg_is_key(key)) {
        const char *m = mcfg_get(key, NULL), *u;
        if (m) return m;
        u = lookup(g_user, g_nuser, key, NULL);
        return u ? u : def;
    }
    return lookup(g_user, g_nuser, key, def);
}

int log_forced(void) { return strcmp(cfg_admin("debug", "0"), "1") == 0; }
int log_enabled(void) { return g_log_on != 0 || log_forced() || log_machine_mode(); }
void log_set_enabled(int on) {
    if (on) { g_log_on = 1; cfg_set("debug_log", "1"); dlog("журнал включён пользователем, версия %s", APP_VERSION); }
    else    { dlog("журнал выключен пользователем"); g_log_on = 0; cfg_set("debug_log", "0"); }
}

const char *cfg_server(void) {
#ifdef ALLOW_SERVER_OVERRIDE      /* только для отладочных сборок: в релизе адрес сервера из support.ini не принимается (иначе туда уйдёт ключ клиента) */
    const char *s = cfg_admin("server", APP_SERVER);
    return (s && *s) ? s : APP_SERVER;
#else
    return APP_SERVER;
#endif
}

void cfg_set(const char *key, const char *value) {
    int i;
    if (mcfg_is_key(key) && mcfg_set(key, value)) return;      /* записано в машинное хранилище; иначе — в settings.dat пользователя ниже */
    for (i = 0; i < g_nuser; i++) if (_stricmp(g_user[i].k, key) == 0) break;
    if (i == g_nuser) {
        if (g_nuser >= MAXKV) return;
        str_copy(g_user[i].k, sizeof g_user[i].k, key);
        g_user[i].v = NULL; g_nuser++;
    }
    free(g_user[i].v);
    g_user[i].v = _strdup(value ? value : "");
    /* значения — в одну строку */
    for (char *c = g_user[i].v; *c; c++) if (*c == '\r' || *c == '\n') *c = ' ';

    SB sb; sb_init(&sb);
    sb_add(&sb, "# NSKPC Support — данные клиента (можно удалить файл, он создастся заново)\r\n");
    for (int j = 0; j < g_nuser; j++) { sb_add(&sb, g_user[j].k); sb_add(&sb, "="); sb_add(&sb, g_user[j].v); sb_add(&sb, "\r\n"); }
    wchar_t p[MAX_PATH + 32];
    data_dir(p, MAX_PATH); wcscat(p, L"settings.dat");
    if (sb.p) file_write_atomic(p, sb.p, sb.len);
    sb_free(&sb);
}

/* ------------------------------------------------------------ локальный список заявок */
static CRITICAL_SECTION g_tk_cs;
static int g_tk_cs_ok;
void tk_store_init(void) { if (!g_tk_cs_ok) { InitializeCriticalSection(&g_tk_cs); g_tk_cs_ok = 1; } }
static void tk_path(wchar_t *p) { data_dir(p, MAX_PATH); wcscat(p, L"tickets.local"); }
static void flat(char *s) { for (; *s; s++) if (*s == '\t' || *s == '\r' || *s == '\n') *s = ' '; }

static int load_nolock(LocalTk *a, int max) {
    wchar_t p[MAX_PATH + 32]; char *b; size_t l; int n = 0;
    tk_path(p);
    if (!file_read(p, &b, &l, 128 * 1024)) return 0;
    for (char *line = b; line && *line && n < max;) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        size_t ll = strlen(line); if (ll && line[ll - 1] == '\r') line[ll - 1] = 0;
        char *f[5]; int k = 0; char *c = line;
        f[k++] = c;
        while (k < 5 && (c = strchr(c, '\t')) != NULL) { *c++ = 0; f[k++] = c; }
        if (k == 5 && f[0][0]) {
            LocalTk *t = &a[n++]; memset(t, 0, sizeof *t);
            str_copy(t->id, sizeof t->id, f[0]); t->created = _atoi64(f[1]); t->state = atoi(f[2]);
            str_copy(t->status, sizeof t->status, f[3]); str_copy(t->title, sizeof t->title, f[4]);
        }
        line = nl ? nl + 1 : NULL;
    }
    free(b);
    return n;
}
static void save_nolock(const LocalTk *a, int n) {
    wchar_t p[MAX_PATH + 32];
    tk_path(p);
    if (n <= 0) { DeleteFileW(p); return; }               /* заявок нет — файла нет */
    SB sb; sb_init(&sb);
    for (int i = 0; i < n; i++) {
        char st[48], ti[200]; str_copy(st, sizeof st, a[i].status); str_copy(ti, sizeof ti, a[i].title); flat(st); flat(ti);
        sb_addf(&sb, "%s\t%lld\t%d\t%s\t%s\r\n", a[i].id, a[i].created, a[i].state, st, ti);
    }
    if (sb.p) file_write_atomic(p, sb.p, sb.len);
    sb_free(&sb);
}
int tk_local_load(LocalTk *a, int max) {
    tk_store_init(); EnterCriticalSection(&g_tk_cs);
    int n = load_nolock(a, max);
    LeaveCriticalSection(&g_tk_cs);
    return n;
}
void tk_local_save(const LocalTk *a, int n) {
    tk_store_init(); EnterCriticalSection(&g_tk_cs);
    save_nolock(a, n);
    LeaveCriticalSection(&g_tk_cs);
}
void tk_local_add(const char *id, const char *title) {
    if (!id || !id[0]) return;
    tk_store_init(); EnterCriticalSection(&g_tk_cs);
    LocalTk a[TK_LOCAL_MAX + 1];
    int n = load_nolock(a, TK_LOCAL_MAX), dup = 0;
    for (int i = 0; i < n; i++) if (!strcmp(a[i].id, id)) dup = 1;
    if (!dup) {
        if (n >= TK_LOCAL_MAX) n = TK_LOCAL_MAX - 1;                 /* самую старую вытесняем */
        memmove(a + 1, a, (size_t)n * sizeof a[0]);
        memset(&a[0], 0, sizeof a[0]);
        str_copy(a[0].id, sizeof a[0].id, id); a[0].created = (long long)time(NULL); a[0].state = 0;
        str_copy(a[0].status, sizeof a[0].status, "Новая");
        str_copy(a[0].title, sizeof a[0].title, title ? title : "");
        save_nolock(a, n + 1);
    }
    LeaveCriticalSection(&g_tk_cs);
}
