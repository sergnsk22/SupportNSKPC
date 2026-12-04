/*
 * Автообновление: update.json на сервере -> скачать -> проверить SHA-256 -> подменить exe -> перезапуститься.
 *
 * Способ 1 (быстрый): запущенный exe нельзя перезаписать, но можно переименовать: exe -> exe.old, exe.new -> exe.
 *   Попытки повторяются (антивирус может на секунды удерживать только что скачанный файл).
 * Способ 2 (запасной): запускается скачанный файл с ключом --finish-update; когда основная программа закрылась,
 *   он копирует себя поверх основного exe (с повторами) и запускает его. Не требует переименования запущенного файла.
 * Скачанное обновление хранится рядом с exe (exe.new + exe.new.ver с версией и SHA-256) и ставится при следующем
 * запуске, если по какой-то причине не поставилось сразу. Каждый шаг пишется в update.log.
 */
#include "app.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "mbedtls/sha256.h"
#include "mbedtls/pk.h"
#include "mbedtls/base64.h"
#include "update_pubkey.h"          /* UPDATE_PUBKEY_PEM: открытый ключ подписи манифеста ("" = проверка выключена) */

#define MAX_EXE (12 * 1024 * 1024)

static void spath(wchar_t *p, const wchar_t *suffix) { exe_path(p, MAX_PATH); wcscat(p, suffix); }

/* ------------------------------------------------------------ сведения о скачанной версии */
static int side_read(char *ver, size_t vn, char *sha, size_t sn) {
    wchar_t p[MAX_PATH + 16]; char *b; size_t l;
    ver[0] = sha[0] = 0;
    spath(p, L".new.ver");
    if (!file_read(p, &b, &l, 512)) return 0;
    char *nl = strchr(b, '\n');
    if (nl) { *nl = 0; str_copy(sha, sn, nl + 1); }
    str_copy(ver, vn, b);
    trim_inplace(ver); trim_inplace(sha);
    free(b);
    return ver[0] && strlen(sha) == 64;
}
static void side_write(const char *ver, const char *sha) {
    wchar_t p[MAX_PATH + 16]; char buf[200];
    spath(p, L".new.ver");
    _snprintf(buf, sizeof buf, "%s\n%s\n", ver, sha);
    file_write_atomic(p, buf, strlen(buf));
}
static void staged_delete(void) {
    wchar_t p[MAX_PATH + 16];
    spath(p, L".new"); DeleteFileW(p);
    spath(p, L".new.ver"); DeleteFileW(p);
}
static int file_exists_w(const wchar_t *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }

/* скачанный файл на месте, версия новее текущей, и хеш совпадает */
static int staged_verify(char *ver, size_t vn) {
    char sha[80], hex[65];
    wchar_t p[MAX_PATH + 16]; char *b; size_t l;
    if (!side_read(ver, vn, sha, sizeof sha)) return 0;
    spath(p, L".new");
    if (!file_read(p, &b, &l, MAX_EXE)) return 0;
    unsigned char dig[32];
    mbedtls_sha256_ret((const unsigned char *)b, l, dig, 0);
    free(b);
    hex_encode(dig, 32, hex);
    return _stricmp(hex, sha) == 0;
}

/* ------------------------------------------------------------ подпись манифеста
 * update.json содержит поле "sig" = base64(RSA-подпись SHA-256 от строки
 *   "NSKPC-UPD1\n<version>\n<size>\n<sha256>\n<url как в json>\n"). Закрытый ключ хранится только у разработчика и не лежит на сервере,
 * поэтому подмена update.json и exe на сервере больше не приводит к исполнению чужого кода. Работает и на Windows XP (свой mbedTLS). */
#ifdef NO_MANIFEST_SIG   /* бисекция антивирусных детектов: полностью убрать RSA-проверку подписи манифеста из сборки
                          * (при -Wl,--gc-sections неиспользуемый код mbedtls_pk/rsa не попадёт в exe вообще) */
static int manifest_sig_ok(const char *ver, long long size, const char *sha, const char *rel, const char *sigb64) {
    (void)ver; (void)size; (void)sha; (void)rel; (void)sigb64; return 1;
}
#else
static int manifest_sig_ok(const char *ver, long long size, const char *sha, const char *rel, const char *sigb64) {
    const char *pem = UPDATE_PUBKEY_PEM;
    unsigned char sig[512], hash[32]; size_t siglen = 0; char msg[1100]; int n, ok = 0;
    mbedtls_pk_context pk;
    if (!pem[0]) { ulog("check: подпись манифеста НЕ проверяется (в сборке нет открытого ключа)"); return 1; }
    if (!sigb64 || !sigb64[0]) return 0;
    if (mbedtls_base64_decode(sig, sizeof sig, &siglen, (const unsigned char *)sigb64, strlen(sigb64)) != 0) return 0;
    n = _snprintf(msg, sizeof msg, "NSKPC-UPD1\n%s\n%I64d\n%s\n%s\n", ver, (long long)size, sha, rel);
    if (n < 0 || n >= (int)sizeof msg) return 0;
    mbedtls_sha256_ret((const unsigned char *)msg, (size_t)n, hash, 0);
    mbedtls_pk_init(&pk);
    if (mbedtls_pk_parse_public_key(&pk, (const unsigned char *)pem, strlen(pem) + 1) == 0)
        ok = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof hash, sig, siglen) == 0;
    mbedtls_pk_free(&pk);
    return ok;
}
#endif

/* ------------------------------------------------------------ проверка и загрузка */
int upd_check(UpdInfo *u) {
    memset(u, 0, sizeof *u);
    char url[300]; _snprintf(url, sizeof url, "%s%s", cfg_server(), UPDATE_PATH);
    NetResp r;
    int rc = net_request("GET", url, "Cache-Control: no-cache\r\n", NULL, 0, &r, 64 * 1024, 15000);
    if (rc != NET_OK || r.status != 200 || !r.body) { ulog("check: %s (HTTP %d)", rc ? r.err : "bad response", r.status); net_free(&r); return -1; }
    char rel[512] = "", sig[700] = "";
    json_get_str(r.body, "version", u->version, sizeof u->version);
    json_get_str(r.body, "url", rel, sizeof rel);
    json_get_str(r.body, "sha256", u->sha256, sizeof u->sha256);
    json_get_str(r.body, "notes", u->notes, sizeof u->notes);
    json_get_int(r.body, "size", &u->size);
    json_get_str(r.body, "sig", sig, sizeof sig);
    net_free(&r);
    if (!u->version[0] || !rel[0] || strlen(u->sha256) != 64) { ulog("check: update.json неполный"); return -2; }
    if (!manifest_sig_ok(u->version, u->size, u->sha256, rel, sig)) { ulog("check: подпись update.json неверна или отсутствует — обновление отвергнуто"); return -3; }
    if (_strnicmp(rel, "http", 4) == 0) str_copy(u->url, sizeof u->url, rel);
    else _snprintf(u->url, sizeof u->url, "%s%s%s", cfg_server(), rel[0] == '/' ? "" : "/support/", rel);
    int newer = ver_cmp(u->version, APP_VERSION) > 0;
    ulog("check: на сервере %s, у нас %s -> %s", u->version, APP_VERSION, newer ? "есть обновление" : "актуально");
    return newer ? 1 : 0;
}

int upd_staged_ready(void) {
    wchar_t p[MAX_PATH + 16]; char ver[32], sha[80];
    spath(p, L".new");
    if (!file_exists_w(p)) return 0;
    if (!side_read(ver, sizeof ver, sha, sizeof sha)) return 0;
    return ver_cmp(ver, APP_VERSION) > 0;
}

int upd_stage(const UpdInfo *u) {
    char ver[32];
    if (upd_staged_ready() && staged_verify(ver, sizeof ver) && ver_cmp(ver, u->version) == 0) { ulog("stage: версия %s уже скачана", ver); return 1; }
    NetResp r;
    int rc = net_request("GET", u->url, "", NULL, 0, &r, MAX_EXE, 90000);
    if (rc != NET_OK || r.status != 200 || r.len < 64 * 1024 || r.body[0] != 'M' || r.body[1] != 'Z') { ulog("stage: загрузка не удалась (%s, HTTP %d, %u байт)", rc ? r.err : "ok", r.status, (unsigned)r.len); net_free(&r); return 0; }
    if (u->size > 0 && (long long)r.len != u->size) { ulog("stage: размер %u != %lld", (unsigned)r.len, u->size); net_free(&r); return 0; }
    unsigned char dig[32]; char hex[65];
    mbedtls_sha256_ret((const unsigned char *)r.body, r.len, dig, 0);
    hex_encode(dig, 32, hex);
    if (_stricmp(hex, u->sha256) != 0) { ulog("stage: SHA-256 не совпал"); net_free(&r); return 0; }
    wchar_t p[MAX_PATH + 16]; spath(p, L".new");
    size_t got = r.len;
    int ok = file_write_atomic(p, r.body, r.len);
    net_free(&r);
    if (!ok) { ulog("stage: не удалось записать .new (ошибка %lu) — нет прав на запись в папку программы?", GetLastError()); return 0; }
    side_write(u->version, hex);
    ulog("stage: версия %s скачана и проверена (%u байт)", u->version, (unsigned)got);
    return 1;
}

/* ------------------------------------------------------------ память о неудачной установке */
static void fail_path(wchar_t *p) { data_dir(p, MAX_PATH); wcscat(p, L"update.fail"); }
static void fail_mark(const char *ver, DWORD err) {
    wchar_t p[MAX_PATH + 32]; char b[120];
    fail_path(p);
    _snprintf(b, sizeof b, "%s\n%lu\n%lu\n", ver, (unsigned long)time(NULL), (unsigned long)err);
    file_write_atomic(p, b, strlen(b));
}
void upd_fail_clear(void) { wchar_t p[MAX_PATH + 32]; fail_path(p); DeleteFileW(p); }
/* 1, если установку именно этой версии уже пробовали и не вышло менее 24 часов назад */
int upd_recent_failure(const char *ver) {
    wchar_t p[MAX_PATH + 32]; char *b; size_t l;
    fail_path(p);
    if (!file_read(p, &b, &l, 200)) return 0;
    char fv[40] = ""; unsigned long t = 0, e = 0;
    char *n1 = strchr(b, '\n');
    if (n1) { *n1 = 0; str_copy(fv, sizeof fv, b); sscanf(n1 + 1, "%lu\n%lu", &t, &e); }
    free(b);
    return fv[0] && ver_cmp(fv, ver) == 0 && (unsigned long)time(NULL) - t < 24UL * 3600UL;
}
unsigned long upd_last_failure_code(void) {
    wchar_t p[MAX_PATH + 32]; char *b; size_t l; unsigned long t = 0, e = 0;
    fail_path(p);
    if (file_read(p, &b, &l, 200)) { char *n1 = strchr(b, '\n'); if (n1) sscanf(n1 + 1, "%lu\n%lu", &t, &e); free(b); }
    return e;
}

/* ------------------------------------------------------------ подмена */
static int launch(const wchar_t *exe, const wchar_t *args, DWORD *err) {
    wchar_t cmd[MAX_PATH * 2 + 120];
    swprintf(cmd, MAX_PATH * 2 + 120, L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { *err = GetLastError(); return 0; }
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return 1;
}

static int apply_swap(int hidden, int manual, DWORD *err) {
    wchar_t cur[MAX_PATH + 16], nw[MAX_PATH + 16], old[MAX_PATH + 16];
    exe_path(cur, MAX_PATH); spath(nw, L".new"); spath(old, L".old");
    SetFileAttributesW(old, FILE_ATTRIBUTE_NORMAL); DeleteFileW(old);
    int ok = 0;
    for (int i = 0; i < 8 && !ok; i++) {
        if (MoveFileExW(cur, old, MOVEFILE_REPLACE_EXISTING)) ok = 1;
        else { *err = GetLastError(); ulog("swap: переименование exe -> .old не удалось, ошибка %lu (попытка %d)", *err, i + 1); Sleep(300); }
    }
    if (!ok) return 0;
    ok = 0;
    for (int i = 0; i < 8 && !ok; i++) {
        if (MoveFileExW(nw, cur, MOVEFILE_REPLACE_EXISTING)) ok = 1;
        else { *err = GetLastError(); ulog("swap: переименование .new -> exe не удалось, ошибка %lu (попытка %d)", *err, i + 1); Sleep(300); }
    }
    if (!ok) { MoveFileExW(old, cur, MOVEFILE_REPLACE_EXISTING); return 0; }
    wchar_t args[80]; wcscpy(args, L"--after-update"); if (hidden) wcscat(args, L" --tray"); if (manual) wcscat(args, L" --manual-update");
    if (!launch(cur, args, err)) {
        ulog("swap: новая копия не запустилась, ошибка %lu — откат", *err);
        MoveFileExW(cur, nw, MOVEFILE_REPLACE_EXISTING);
        MoveFileExW(old, cur, MOVEFILE_REPLACE_EXISTING);
        return 0;
    }
    ulog("swap: готово, запущена новая версия");
    return 1;
}

/* Только подмена файлов (exe -> .old, .new -> exe) без запуска новой копии: для службы, которую перезапустит SCM. */
static int swap_files_only(DWORD *err) {
    wchar_t cur[MAX_PATH + 16], nw[MAX_PATH + 16], old[MAX_PATH + 16];
    exe_path(cur, MAX_PATH); spath(nw, L".new"); spath(old, L".old");
    SetFileAttributesW(old, FILE_ATTRIBUTE_NORMAL); DeleteFileW(old);
    int ok = 0;
    for (int i = 0; i < 8 && !ok; i++) { if (MoveFileExW(cur, old, MOVEFILE_REPLACE_EXISTING)) ok = 1; else { *err = GetLastError(); Sleep(300); } }
    if (!ok) return 0;
    ok = 0;
    for (int i = 0; i < 8 && !ok; i++) { if (MoveFileExW(nw, cur, MOVEFILE_REPLACE_EXISTING)) ok = 1; else { *err = GetLastError(); Sleep(300); } }
    if (!ok) { MoveFileExW(old, cur, MOVEFILE_REPLACE_EXISTING); return 0; }
    return 1;
}
/* Самообновление службы: 1 = файл заменён, процессу нужно завершиться (SCM перезапустит его из нового файла). */
int upd_service_update(void) {
    UpdInfo u; char ver[32]; DWORD err = 0;
    if (upd_check(&u) <= 0) return 0;
    if (upd_recent_failure(u.version)) return 0;
    if (!upd_stage(&u)) return 0;
    if (!staged_verify(ver, sizeof ver)) { staged_delete(); return 0; }
    ulog("service: ставлю версию %s", ver);
    if (!swap_files_only(&err)) { ulog("service: подмена файла не удалась, ошибка %lu", (unsigned long)err); fail_mark(ver, err); return 0; }
    ulog("service: файл службы заменён на версию %s", ver);
    return 1;
}

static int apply_helper(int hidden, int manual, DWORD *err) {
    wchar_t cur[MAX_PATH + 16], nw[MAX_PATH + 16], args[MAX_PATH + 40];
    exe_path(cur, MAX_PATH); spath(nw, L".new");
    swprintf(args, MAX_PATH + 40, L"--finish-update \"%ls\"%ls%ls", cur, hidden ? L" --tray" : L"", manual ? L" --manual-update" : L"");
    if (!launch(nw, args, err)) { ulog("helper: не удалось запустить %ls, ошибка %lu", nw, *err); return 0; }
    ulog("helper: запущен, основная программа завершается");
    return 1;
}

int upd_apply_and_restart(int hidden, int manual, char *why, size_t whysz) {
    char ver[32]; DWORD err = 0;
    why[0] = 0;
    if (!staged_verify(ver, sizeof ver)) {
        ulog("apply: скачанный файл отсутствует или повреждён — удаляю");
        staged_delete();
        _snprintf(why, whysz, "файл обновления повреждён");
        return 0;
    }
    ulog("apply: ставлю версию %s", ver);
    int helper_only = _stricmp(cfg_admin("update_mode", "auto"), "helper") == 0;
    if (!helper_only && apply_swap(hidden, manual, &err)) return 1;
    if (apply_helper(hidden, manual, &err)) return 1;
    _snprintf(why, whysz, "ошибка Windows %lu", err);
    ulog("apply: не удалось (%s)", why);
    fail_mark(ver, err);
    return 0;
}

int upd_startup_should_apply(int failed_flag) {
    wchar_t p[MAX_PATH + 16]; char ver[32], sha[80];
    spath(p, L".new");
    int have = file_exists_w(p);
    if (!have) { spath(p, L".new.ver"); DeleteFileW(p); return 0; }
    if (failed_flag) { ulog("start: предыдущая установка обновления не удалась — скачанный файл удалён"); staged_delete(); return 0; }
    if (!side_read(ver, sizeof ver, sha, sizeof sha) || ver_cmp(ver, APP_VERSION) <= 0) { staged_delete(); return 0; }
    ulog("start: найдена скачанная версия %s — устанавливаю", ver);
    return 1;
}

/* Режим --finish-update "<путь к основному exe>" [--tray]: запущен из скачанного файла */
int upd_helper_main(const wchar_t *cl) {
    wchar_t target[MAX_PATH + 16] = L"", self[MAX_PATH + 16];
    int hidden = wcsstr(cl, L"--tray") != NULL, manual = wcsstr(cl, L"--manual-update") != NULL;
    const wchar_t *a = wcsstr(cl, L"--finish-update");
    if (a) {
        a += 15; while (*a == L' ') a++;
        if (*a == L'"') { a++; const wchar_t *e = wcschr(a, L'"'); if (e && (size_t)(e - a) < MAX_PATH) { memcpy(target, a, (size_t)(e - a) * sizeof(wchar_t)); target[e - a] = 0; } }
    }
    if (!target[0]) { ulog("helper: не указан целевой файл"); return 1; }
    exe_path(self, MAX_PATH);
    ulog("helper: копирую %ls -> %ls", self, target);
    DWORD err = 0; int ok = 0;
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL);
    for (int i = 0; i < 40 && !ok; i++) {                 /* до ~16 с: пока основная программа не закроется, файл занят */
        if (CopyFileW(self, target, FALSE)) ok = 1;
        else { err = GetLastError(); if (i == 0 || i % 10 == 9) ulog("helper: копирование не удалось, ошибка %lu (попытка %d)", err, i + 1); Sleep(400); }
    }
    DWORD lerr = 0;
    wchar_t okargs[80], failargs[80];
    wcscpy(okargs, L"--after-update"); if (hidden) wcscat(okargs, L" --tray"); if (manual) wcscat(okargs, L" --manual-update");
    wcscpy(failargs, L"--update-failed --tray"); if (manual) wcscat(failargs, L" --manual-update");
    if (ok) { ulog("helper: готово, запускаю новую версию"); launch(target, okargs, &lerr); }
    else { ulog("helper: НЕ УДАЛОСЬ заменить файл (ошибка %lu). Запускаю прежнюю версию.", err); fail_mark(APP_VERSION, err); launch(target, failargs, &lerr); }
    return 0;
}

/* Старый апдейтер (Python 1.1.0.0) запускает updater.bat, который ещё дочитывается cmd'ом после старта нового exe
 * (строка «del "%~f0"»). Поэтому при старте эти файлы НЕ удаляем (иначе «The batch file cannot be found»);
 * признак «меня запустил старый апдейтер» определяется отдельно (main.c), а хвосты убираются позже — upd_cleanup_legacy(). */
int upd_cleanup_old(void) {
    wchar_t p[MAX_PATH + 16]; char ver[32], sha[80];
    spath(p, L".old"); SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p);
    /* остатки прошлой установки: скачанный файл не новее текущей версии (после запасного способа он остаётся рядом) */
    spath(p, L".new");
    if (file_exists_w(p) && (!side_read(ver, sizeof ver, sha, sizeof sha) || ver_cmp(ver, APP_VERSION) <= 0)) staged_delete();
    else if (!file_exists_w(p)) { spath(p, L".new.ver"); DeleteFileW(p); }   /* метка без файла */
    wchar_t d[MAX_PATH + 40], q[MAX_PATH + 60]; app_dir(d, MAX_PATH);
    swprintf(q, MAX_PATH + 60, L"%lsupdater.bat", d); if (GetFileAttributesW(q) != INVALID_FILE_ATTRIBUTES) return 1;
    swprintf(q, MAX_PATH + 60, L"%lsupdate_temp", d); return GetFileAttributesW(q) != INVALID_FILE_ATTRIBUTES;
}

/* Через минуту после старта: хвосты старого апдейтера (рабочая папка и папка программы), если они всё ещё лежат */
void upd_cleanup_legacy(void) {
    wchar_t app[MAX_PATH + 40], win[MAX_PATH], bases[2][MAX_PATH + 40], p[MAX_PATH + 80];
    app_dir(app, MAX_PATH);
    win[0] = 0;
    GetWindowsDirectoryW(win, MAX_PATH);
    swprintf(bases[0], MAX_PATH + 40, L"%ls", app);
    if (win[0]) swprintf(bases[1], MAX_PATH + 40, L"%ls\\SysWOW64\\", win);
    else bases[1][0] = 0;

    /* Удаляем BAT только после задержки (TM_LEGACY = 60 сек): cmd.exe уже
     * должен закончить чтение. Если файл ещё занят, DeleteFileW просто
     * откажет, и следующая версия попробует убрать его при следующем запуске.
     * Нельзя удалять BAT из самого BAT или ставить его на удаление до выхода cmd:
     * это и порождает "The batch file cannot be found". */
    for (int i = 0; i < 2; i++) {
        if (!bases[i][0]) continue;
        swprintf(p, MAX_PATH + 80, L"%lsupdater.bat", bases[i]);
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) {
            SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(p)) ulog("legacy: удалён завершившийся updater.bat: %ls", p);
            else ulog("legacy: updater.bat пока занят/не удалён: %ls (ошибка %lu)", p, GetLastError());
        }
        if (i == 1) { /* временная копия нового exe, ошибочно созданная в SysWOW64 старым BAT */
            swprintf(p, MAX_PATH + 80, L"%lsSupportNSKPC.exe", bases[i]);
            SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p);
        }
        swprintf(p, MAX_PATH + 80, L"%lsupdate_temp\\SupportNSKPC.exe", bases[i]); DeleteFileW(p);
        swprintf(p, MAX_PATH + 80, L"%lsupdate_temp", bases[i]); RemoveDirectoryW(p);
    }
}
