/*
 * Движок отчёта: общий для службы (SYSTEM) и GUI (ADMIN/USER). См. wpreport.h.
 * Здесь же — отправка на сервер с классификацией ошибок и состояние (метки времени, отложенный отчёт).
 */
#include "app.h"
#include "wpreport.h"
#include "workplace.h"
#include "machine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WP_MAX_JSON 900000

const char *wpr_kind_name(wp_kind_t k) { return k == WPK_STARTUP ? "startup" : k == WPK_DAILY ? "daily" : k == WPK_30MIN ? "30min" : "manual"; }
const char *wpr_ctx_name(wp_ctx_t c)   { return c == WPC_SYSTEM ? "SYSTEM" : c == WPC_ADMIN ? "ADMIN" : "USER"; }
static const char *kind_ru(wp_kind_t k) { return k == WPK_STARTUP ? "при включении" : k == WPK_DAILY ? "ежедневно" : k == WPK_30MIN ? "каждые 30 минут" : "вручную"; }

/* ------------------------------------------------------------------ метаданные режима сбора */
/* Дописывает в конец JSON-объекта collect_mode / collect_note. Значения collect_mode ("admin"/"user") — те же, что и в прежних версиях.
 * Новых полей JSON не добавляется: способ запуска и контекст записываются в collect_note (текст) и в журнал. */
static int wp_tag(char **json, size_t *len, const char *mode, const char *note) {
    char extra[700], safe[560]; size_t i, k = 0, pos, n; char *nj, *end;
    for (i = 0; note[i] && k + 7 < sizeof safe; i++) { unsigned char c = (unsigned char)note[i]; if (c == '"' || c == '\\' || c < 0x20) safe[k++] = ' '; else safe[k++] = (char)c; }
    safe[k] = 0;
    /* не оставляем оборванную UTF-8-последовательность в конце */
    if (note[i]) {
        while (k && ((unsigned char)safe[k - 1] & 0xC0) == 0x80) k--;
        if (k && ((unsigned char)safe[k - 1] & 0xC0) == 0xC0) k--;
        safe[k] = 0;
    }
    _snprintf(extra, sizeof extra, ",\"collect_mode\":\"%s\",\"collect_note\":\"%s\"", mode, safe); extra[sizeof extra - 1] = 0; n = strlen(extra);
    nj = (char *)realloc(*json, *len + n + 2); if (!nj) return 0; *json = nj; nj[*len] = 0;
    end = strrchr(nj, '}'); if (!end) return 0;
    pos = (size_t)(end - nj);
    memmove(nj + pos + n, nj + pos, *len - pos + 1);
    memcpy(nj + pos, extra, n); *len += n; nj[*len] = 0;
    return 1;
}

/* ------------------------------------------------------------------ отправка */
static int json_ok_true(const char *b) {                    /* "ok" : true — допускаем пробелы вокруг двоеточия */
    const char *p = b;
    while (p && (p = strstr(p, "\"ok\"")) != NULL) {
        p += 4;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p != ':') continue;
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (strncmp(p, "true", 4) == 0) return 1;
    }
    return 0;
}
static void snippet(const char *body, char *out, size_t n) {         /* начало ответа сервера для журнала; без управляющих символов и без ключа клиента */
    size_t i = 0;
    out[0] = 0;
    if (!body) return;
    for (; body[i] && i + 1 < n && i < 100; i++) { unsigned char c = (unsigned char)body[i]; out[i] = (c < 0x20) ? ' ' : (char)c; }
    out[i] = 0;
    if (APP_KEY[0] && strstr(out, APP_KEY)) str_copy(out, n, "[скрыто]");
}
static int wait_cancel(HANDLE cancel, DWORD ms) {                   /* 1 = отмена */
    if (!cancel) { Sleep(ms); return 0; }
    return WaitForSingleObject(cancel, ms) == WAIT_OBJECT_0;
}

/* Попытки внутри одного вызова: 0 / 5 / 15 / 45 с. Дальше повторы планирует вызывающий (служба — с нарастающей паузой, см. workplace.c).
 * Временные ошибки: нет сети/TLS, HTTP 5xx, 408, 429. Остальные 4xx и ответ 200 без "ok":true — постоянные, без повторов. */
static void wpr_send(const char *json, size_t len, HANDLE cancel, WpRunResult *r) {
    static const DWORD delays[] = { 0, 5000, 15000, 45000 };
    const int N = (int)(sizeof delays / sizeof delays[0]);
    char hdr[600], url[320];
    _snprintf(hdr, sizeof hdr, "Content-Type: application/json; charset=utf-8\r\nX-NSKPC-Key: %s\r\n", APP_KEY); hdr[sizeof hdr - 1] = 0;
    _snprintf(url, sizeof url, "%s%s?action=workplace_report", cfg_server(), API_PATH); url[sizeof url - 1] = 0;
    for (int a = 0; a < N; a++) {
        NetResp resp; int rc, transient = 0, ok = 0; char sn[128];
        if (delays[a]) {
            wlog("report: пауза %lu с перед попыткой %d", (unsigned long)(delays[a] / 1000), a + 1);
            if (wait_cancel(cancel, delays[a])) { r->result = WPR_CANCELLED; str_copy(r->reason, sizeof r->reason, "cancelled"); return; }
        }
        memset(&resp, 0, sizeof resp);
        wlog("report: HTTP POST, попытка %d из %d, %lu байт", a + 1, N, (unsigned long)len);
        rc = net_request("POST", url, hdr, json, len, &resp, 8192, 30000);
        r->attempts = a + 1;
        r->http = (rc == NET_OK) ? resp.status : 0;
        snippet(resp.body, sn, sizeof sn);
        if (rc == NET_OK && resp.status == 200 && resp.body && json_ok_true(resp.body)) {
            ok = 1;
            wlog("report: сервер подтвердил приём (HTTP 200, ok:true)");
        } else if (rc != NET_OK) {
            transient = 1;
            str_copy(r->reason, sizeof r->reason, strncmp(resp.err, "TLS:", 4) == 0 ? "tls" : "no_network");
            str_copy(r->detail, sizeof r->detail, resp.err);
            wlog("report: попытка %d не удалась: %s (%s)", a + 1, r->reason, resp.err);
        } else if (resp.status >= 500 || resp.status == 408 || resp.status == 429) {
            transient = 1;
            if (resp.status >= 500) str_copy(r->reason, sizeof r->reason, "http_5xx"); else _snprintf(r->reason, sizeof r->reason, "http_%d", resp.status);
            _snprintf(r->detail, sizeof r->detail, "HTTP %d", resp.status);
            wlog("report: попытка %d: сервер вернул HTTP %d, ответ: %s", a + 1, resp.status, sn);
        } else if (resp.status == 200) {
            str_copy(r->reason, sizeof r->reason, "rejected");
            str_copy(r->detail, sizeof r->detail, "HTTP 200, но в ответе нет ok:true");
            wlog("report: сервер ответил 200, но приём не подтверждён, ответ: %s", sn);
        } else {
            _snprintf(r->reason, sizeof r->reason, "http_%d", resp.status);
            _snprintf(r->detail, sizeof r->detail, "HTTP %d", resp.status);
            wlog("report: сервер отклонил отчёт (HTTP %d), ответ: %s — повторов не будет", resp.status, sn);
        }
        r->reason[sizeof r->reason - 1] = 0; r->detail[sizeof r->detail - 1] = 0;
        net_free(&resp);
        if (ok) { r->result = WPR_OK; str_copy(r->reason, sizeof r->reason, "ok"); r->detail[0] = 0; return; }
        if (!transient) { r->result = WPR_PERMANENT; return; }
    }
    r->result = WPR_TRANSIENT;
}

/* ------------------------------------------------------------------ запуск отчёта */
static volatile LONG g_run_busy;

void wpr_run(const WpRunOpts *o, WpRunResult *r) {
    char *json = NULL; size_t len = 0; const char *kn = wpr_kind_name(o->kind), *cn = wpr_ctx_name(o->ctx);
    memset(r, 0, sizeof *r);
    r->result = WPR_SKIPPED; str_copy(r->reason, sizeof r->reason, "skipped");
    wlog("report[%s/%s]: запуск, версия %s, pid %lu", kn, cn, APP_VERSION, (unsigned long)GetCurrentProcessId());

    if (!workplace_identified()) {
        r->result = WPR_NOT_IDENTIFIED; str_copy(r->reason, sizeof r->reason, "no_info");
        wlog("report[%s]: не отправлен — нет заполненного computer_info.json", kn);
        return;
    }
    if (o->kind != WPK_MANUAL) {
        if (!workplace_monitor_enabled()) { str_copy(r->reason, sizeof r->reason, "monitor_off"); wlog("report[%s]: не отправлен — мониторинг системы выключен", kn); return; }
        if (!workplace_mode_enabled((wp_mode_t)o->kind)) { str_copy(r->reason, sizeof r->reason, "mode_off"); wlog("report[%s]: не отправлен — режим '%s' выключен в настройках", kn, kn); return; }
    }
    if (InterlockedExchange(&g_run_busy, 1)) {
        r->result = WPR_BUSY; str_copy(r->reason, sizeof r->reason, "busy");
        wlog("report[%s]: в этом процессе уже идёт сбор/отправка отчёта", kn);
        return;
    }

    if (o->progress) o->progress(o->ud, WPP_COLLECTING);
    {
        DWORD t0 = GetTickCount();
        int ok;
        wlog("report[%s]: начало сбора (режим %s)", kn, cn);
        ok = wp_collect_json_ex(&json, &len, &r->st);
        r->collect_ms = GetTickCount() - t0; r->json_len = (unsigned long)len;
        if (!ok || !json) {
            r->result = WPR_COLLECT_FAIL; str_copy(r->reason, sizeof r->reason, "collect");
            wlog("report[%s]: ошибка сбора/формирования JSON (за %u мс)", kn, r->collect_ms);
            goto done;
        }
        wlog("report[%s]: сбор завершён за %u мс, JSON %lu байт; WMI-запросов успешно=%d с ошибкой=%d, таймаутов=%d; дисков=%d, SMART получен=%d, NVMe=%d, без SMART=%d",
             kn, r->collect_ms, r->json_len, r->st.wmi_ok, r->st.wmi_fail, r->st.wmi_timeouts, r->st.disks, r->st.smart_ok, r->st.nvme_ok, r->st.smart_missing);
        if (!r->st.cim_ok && !o->allow_partial) {
            r->result = WPR_COLLECT_FAIL; str_copy(r->reason, sizeof r->reason, "wmi_unavailable");
            wlog("report[%s]: WMI ещё недоступен (служба Windows не готова) — отчёт будет собран позже", kn);
            goto done;
        }
        if (!r->st.cim_ok) wlog("report[%s]: WMI недоступен — отправляется неполный отчёт", kn);
    }
    if (len > WP_MAX_JSON) {
        r->result = WPR_PERMANENT; str_copy(r->reason, sizeof r->reason, "too_large");
        wlog("report[%s]: JSON слишком большой (%lu байт) — не отправляется", kn, (unsigned long)len);
        goto done;
    }
    {
        char note[420]; const char *mode = (o->ctx == WPC_USER) ? "user" : "admin";
        if (o->ctx == WPC_SYSTEM) _snprintf(note, sizeof note, "сбор выполнен службой NSKPC (SYSTEM); запуск: %s", kind_ru(o->kind));
        else if (o->ctx == WPC_ADMIN) _snprintf(note, sizeof note, "сбор выполнен программой с правами администратора, служба не использовалась; запуск: %s", kind_ru(o->kind));
        else if (r->st.smart_missing > 0)
            _snprintf(note, sizeof note, "сбор выполнен без административных привилегий, часть информации может отсутствовать (SMART/NVMe недоступны для дисков: %d); запуск: %s", r->st.smart_missing, kind_ru(o->kind));
        else _snprintf(note, sizeof note, "сбор выполнен без административных привилегий, часть информации может отсутствовать; запуск: %s", kind_ru(o->kind));
        note[sizeof note - 1] = 0;
        if (!wp_tag(&json, &len, mode, note)) { r->result = WPR_COLLECT_FAIL; str_copy(r->reason, sizeof r->reason, "collect"); wlog("report[%s]: не удалось добавить метаданные режима", kn); goto done; }
        r->json_len = (unsigned long)len;
    }
    if (o->progress) o->progress(o->ud, WPP_SENDING);
    wpr_send(json, len, o->cancel, r);
    wlog("report[%s/%s]: итог=%s причина=%s http=%d попыток=%d%s%s", kn, cn,
         r->result == WPR_OK ? "отправлен" : r->result == WPR_TRANSIENT ? "временная ошибка" : r->result == WPR_PERMANENT ? "постоянная ошибка" : r->result == WPR_CANCELLED ? "отменён" : "не отправлен",
         r->reason, r->http, r->attempts, r->detail[0] ? ", " : "", r->detail);
done:
    free(json);
    if (o->progress) o->progress(o->ud, WPP_DONE);
    InterlockedExchange(&g_run_busy, 0);
}

/* ------------------------------------------------------------------ состояние */
static CRITICAL_SECTION g_st_cs; static volatile LONG g_st_state;
static void st_lock(void) {
    if (g_st_state != 2) {
        if (InterlockedCompareExchange(&g_st_state, 1, 0) == 0) { InitializeCriticalSection(&g_st_cs); g_st_state = 2; }
        else while (g_st_state != 2) Sleep(1);
    }
    EnterCriticalSection(&g_st_cs);
}
static int st_path(wp_ctx_t ctx, wchar_t *p) {
    if (ctx == WPC_SYSTEM && machine_state_dir(p, MAX_PATH)) { wcscat(p, L"state.dat"); return 1; }
    data_dir(p, MAX_PATH); wcscat(p, L"workplace_state.dat");
    return 1;
}
void wpst_load(wp_ctx_t ctx, WpState *s) {
    wchar_t p[MAX_PATH + 32]; KvSet k; int rc;
    memset(s, 0, sizeof *s);
    st_lock();
    st_path(ctx, p);
    rc = kvs_load(p, &k);
    LeaveCriticalSection(&g_st_cs);
    if (rc == KVS_CORRUPT) wlog("state: файл состояния повреждён — начинаю с чистого состояния");
    if (rc != KVS_OK) return;
    s->ok_auto = kvs_get_ll(&k, "ok_auto", 0); s->ok_startup = kvs_get_ll(&k, "ok_startup", 0); s->ok_manual = kvs_get_ll(&k, "ok_manual", 0);
    s->auto_next = kvs_get_ll(&k, "auto_next", 0); s->auto_tries = (int)kvs_get_ll(&k, "auto_tries", 0);
    str_copy(s->pend_kind, sizeof s->pend_kind, kvs_get(&k, "pend_kind", ""));
    if (strcmp(s->pend_kind, "startup") != 0 && strcmp(s->pend_kind, "manual") != 0) s->pend_kind[0] = 0;
    s->pend_created = kvs_get_ll(&k, "pend_created", 0); s->pend_next = kvs_get_ll(&k, "pend_next", 0); s->pend_tries = (int)kvs_get_ll(&k, "pend_tries", 0);
}
void wpst_save(wp_ctx_t ctx, const WpState *s) {
    wchar_t p[MAX_PATH + 32]; KvSet k;
    memset(&k, 0, sizeof k);
    kvs_set_ll(&k, "ok_auto", s->ok_auto); kvs_set_ll(&k, "ok_startup", s->ok_startup); kvs_set_ll(&k, "ok_manual", s->ok_manual);
    kvs_set_ll(&k, "auto_next", s->auto_next); kvs_set_ll(&k, "auto_tries", s->auto_tries);
    kvs_set(&k, "pend_kind", s->pend_kind); kvs_set_ll(&k, "pend_created", s->pend_created); kvs_set_ll(&k, "pend_next", s->pend_next); kvs_set_ll(&k, "pend_tries", s->pend_tries);
    st_lock();
    st_path(ctx, p);
    if (!kvs_save(p, &k, "# NSKPC Support: состояние отправки отчётов (служба)")) wlog("state: не удалось записать состояние (ошибка %lu)", (unsigned long)GetLastError());
    LeaveCriticalSection(&g_st_cs);
}
