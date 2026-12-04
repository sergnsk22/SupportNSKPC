/* Сбор сведений о компьютере и отправка заявки на сервер (там токены YouGile/Telegram — в exe их нет). */
#include "app.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* процентное кодирование UTF-8 для значений в HTTP-заголовках */
static void urlenc(const char *s, char *out, size_t n) {
    static const char hx[] = "0123456789ABCDEF"; size_t o = 0;
    for (; *s && o + 4 < n; s++) {
        unsigned char c = (unsigned char)*s;
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_' || c == '.') out[o++] = (char)c;
        else { out[o++] = '%'; out[o++] = hx[c >> 4]; out[o++] = hx[c & 15]; }
    }
    out[o] = 0;
}

/* POST с тихими повторами: до 3 попыток (паузы ~2,5 с и ~5 с). Повторяем только при сбое сети/TLS или ответе сервера 5xx;
 * ошибки 4xx (неверные данные, лимиты, доступ) — сразу, повтор их не исправит. Сообщение пользователю — только после последней неудачи. */
static int post_retry(const char *url, const char *hdr, const char *body, size_t blen, NetResp *r, size_t maxbody, int timeout_ms) {
    int rc = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        rc = net_request("POST", url, hdr, body, blen, r, maxbody, timeout_ms);
        int transient = (rc != NET_OK) || r->status >= 500;
        dlog("POST попытка %d: rc=%d http=%d %s", attempt + 1, rc, r->status, rc ? r->err : "");
        if (!transient || attempt == 2) break;
        net_free(r);
        Sleep(attempt == 0 ? 2500 : 5000);
    }
    return rc;
}

/* Загрузка скриншота в заявку: тело запроса — сама картинка (без base64), метаданные — в заголовках. */
int request_attach(const char *task_id, const Shot *s, char *err, size_t errsz) {
    err[0] = 0;
    if (!s || !s->data || !s->len) { _snprintf(err, errsz, "пустое изображение"); return 0; }
    CompanyInfo ci; sysinfo_company(&ci);
    char host[64]; sysinfo_hostname(host, sizeof host);
    char c1[300], c2[300], c3[200];
    urlenc(ci.from_file ? ci.company : cfg_get("company", ""), c1, sizeof c1); urlenc(ci.computer, c2, sizeof c2); urlenc(host, c3, sizeof c3);
    char url[320], hdr[1200];
    _snprintf(url, sizeof url, "%s%s?action=attach", cfg_server(), API_PATH);
    char shot_id[40]; make_req_id(shot_id);                     /* один и тот же на все повторы: сервер не создаст дубль, если ответ потерялся */
    _snprintf(hdr, sizeof hdr, "Content-Type: %s\r\nX-NSKPC-Key: %s\r\nX-NSKPC-Action: attach\r\nX-Shot-Id: %s\r\nX-Task-Id: %s\r\nX-NSKPC-Company: %s\r\nX-NSKPC-Computer: %s\r\nX-NSKPC-Host: %s\r\n", s->mime, APP_KEY, shot_id, task_id, c1, c2, c3);
    NetResp r;
    int rc = post_retry(url, hdr, (const char *)s->data, s->len, &r, 8192, 60000);
    int ok = 0;
    if (rc != NET_OK) _snprintf(err, errsz, "%s", r.err[0] ? r.err : "нет связи с сервером");
    else if (r.status == 200 && r.body && strstr(r.body, "\"ok\":true")) ok = 1;
    else {
        char e[200];
        if (r.status == 400 && r.body && json_get_str(r.body, "error", e, sizeof e) && !strcmp(e, "Некорректные данные"))
            _snprintf(err, errsz, "сервер заявок не поддерживает загрузку скриншотов (на сервере старая версия api_client.php и inc/client_api.php)");
        else if (r.body && json_get_str(r.body, "error", e, sizeof e) && e[0]) _snprintf(err, errsz, "%s", e);
        else _snprintf(err, errsz, "ответ сервера: HTTP %d", r.status);
    }
    net_free(&r);
    err[errsz - 1] = 0;
    return ok;
}

/* Что ушло на сервер и что он ответил — %APPDATA%\\NSKPC\\Support\\last_send.txt (перезаписывается при каждой отправке).
 * Если в YouGile создалась задача, а сообщение с ID/IP/ОС не пришло — здесь видно, какие данные отправлены и ответ сервера. */
static void save_last_send(const char *payload, size_t plen, int rc, const NetResp *r) {
    SB o; sb_init(&o);
    SYSTEMTIME st; GetLocalTime(&st);
    sb_addf(&o, "%04d-%02d-%02d %02d:%02d:%02d, версия %s\r\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, APP_VERSION);
    sb_addf(&o, "результат: rc=%d, HTTP %d%s%s\r\n\r\n--- ответ сервера ---\r\n", rc, r->status, rc ? ", " : "", rc ? r->err : "");
    if (r->body) sb_addn(&o, r->body, r->len > 3000 ? 3000 : r->len);
    sb_add(&o, "\r\n\r\n--- отправлено ---\r\n");
    sb_addn(&o, payload, plen);
    sb_add(&o, "\r\n");
    wchar_t p[MAX_PATH + 32]; data_dir(p, MAX_PATH); wcscat(p, L"last_send.txt");
    if (o.p) file_write_atomic(p, o.p, o.len);
    sb_free(&o);
}

void request_send(const Ticket *t, const char *req_id, SendResult *res) {
    memset(res, 0, sizeof *res);
    CompanyInfo ci; sysinfo_company(&ci);
    char anydesk[64], rustdesk[64], host[64], ips[160], os[200];
    sysinfo_anydesk_id(anydesk, sizeof anydesk);
    sysinfo_rustdesk_id(rustdesk, sizeof rustdesk);
    sysinfo_hostname(host, sizeof host);
    sysinfo_local_ips(ips, sizeof ips);
    sysinfo_os(os, sizeof os);

    SB b; sb_init(&b);
    sb_add(&b, "{");
    #define F(key, val, last) do { sb_json_str(&b, key); sb_add(&b, ":"); sb_json_str(&b, val); if (!(last)) sb_add(&b, ","); } while (0)
    F("v", APP_VERSION, 0);
    F("req_id", req_id, 0);
    F("company", ci.from_file ? ci.company : t->company, 0);
    F("company_full", ci.company_full, 0);
    F("computer", ci.computer, 0);
    F("name", t->name, 0);
    F("phone", t->phone, 0);
    F("issue", t->issue, 0);
    F("anydesk", anydesk, 0);
    F("rustdesk", rustdesk, 0);
    F("hostname", host, 0);
    F("local_ip", ips, 0);
    char nd[1500]; netdiag_last_report(nd, sizeof nd);     /* результат «Проверить интернет», если делали недавно */
    F("os", os, 0);
    if (t->attach_specs) { char specs[200]; sysinfo_specs_brief(specs, sizeof specs); F("specs", specs, 0); }
    F("netdiag", nd, 1);
    sb_add(&b, "}");

    char url[300], hdr[200];
    _snprintf(url, sizeof url, "%s%s", cfg_server(), API_PATH);
    _snprintf(hdr, sizeof hdr, "Content-Type: application/json; charset=utf-8\r\nX-NSKPC-Key: %s\r\n", APP_KEY);

    NetResp r;
    int rc = post_retry(url, hdr, b.p, b.len, &r, 64 * 1024, 20000);
    save_last_send(b.p, b.len, rc, &r);
    sb_free(&b);
    if (rc != NET_OK) {
        _snprintf(res->message, sizeof res->message, "%s", r.err[0] ? r.err : "Нет связи с сервером");
    } else {
        char err[200];
        if (r.status == 200 && r.body && strstr(r.body, "\"ok\":true")) {
            res->ok = 1;
            json_get_str(r.body, "task_id", res->task_id, sizeof res->task_id);
            if (res->task_id[0]) { char ti[110]; str_copy(ti, sizeof ti, t->issue); tk_local_add(res->task_id, ti); }   /* запоминаем заявку у клиента */
            if (res->task_id[0] && t->nshots > 0) {                           /* скриншоты — следующим шагом, уже в созданную заявку */
                char ae[256] = "";
                res->shots_total = t->nshots;
                for (int i = 0; i < t->nshots; i++) {
                    char e1[256];
                    if (request_attach(res->task_id, &t->shots[i], e1, sizeof e1)) res->shots_ok++; else str_copy(ae, sizeof ae, e1);
                }
                if (res->shots_ok < res->shots_total) str_copy(res->message, sizeof res->message, ae);
            }
        }
        else if (r.body && json_get_str(r.body, "error", err, sizeof err) && err[0]) _snprintf(res->message, sizeof res->message, "%s", err);
        else _snprintf(res->message, sizeof res->message, "Сервер вернул ошибку (HTTP %d)", r.status);
    }
    net_free(&r);
}

int request_tickets(char **body, char *err, size_t errsz) {
    *body = NULL;
    LocalTk loc[TK_LOCAL_MAX];
    int nloc = tk_local_load(loc, TK_LOCAL_MAX);
    if (nloc == 0) { *body = _strdup("{\"ok\":true,\"items\":[],\"open\":0}"); return *body != NULL; }   /* заявок нет — сервер не беспокоим */
    CompanyInfo ci; sysinfo_company(&ci);
    char host[64]; sysinfo_hostname(host, sizeof host);
    SB b; sb_init(&b);
    sb_add(&b, "{\"action\":\"tickets\",");
    sb_json_str(&b, "v"); sb_add(&b, ":"); sb_json_str(&b, APP_VERSION); sb_add(&b, ",");
    sb_json_str(&b, "company"); sb_add(&b, ":"); sb_json_str(&b, ci.from_file ? ci.company : cfg_get("company", "")); sb_add(&b, ",");
    sb_json_str(&b, "computer"); sb_add(&b, ":"); sb_json_str(&b, ci.computer); sb_add(&b, ",");
    sb_json_str(&b, "hostname"); sb_add(&b, ":"); sb_json_str(&b, host); sb_add(&b, ",\"ids\":[");
    for (int i = 0; i < nloc; i++) { if (i) sb_add(&b, ","); sb_json_str(&b, loc[i].id); }
    sb_add(&b, "]}");
    char url[300], hdr[200];
    _snprintf(url, sizeof url, "%s%s", cfg_server(), API_PATH);
    _snprintf(hdr, sizeof hdr, "Content-Type: application/json; charset=utf-8\r\nX-NSKPC-Key: %s\r\n", APP_KEY);
    NetResp r;
    int rc = net_request("POST", url, hdr, b.p, b.len, &r, 128 * 1024, 15000);
    sb_free(&b);
    int ok = 0;
    if (rc != NET_OK) _snprintf(err, errsz, "%s", r.err[0] ? r.err : "нет связи с сервером");
    else if (r.status == 200 && r.body && strstr(r.body, "\"ok\":true")) { *body = r.body; r.body = NULL; ok = 1; }
    else if (r.status == 429) _snprintf(err, errsz, "слишком частые обновления");
    else _snprintf(err, errsz, "ответ сервера: HTTP %d", r.status);
    net_free(&r);
    err[errsz - 1] = 0;
    return ok;
}


/* Отмена своей заявки из вкладки «Мои заявки». Сервер сверяет компанию/ПК с регистрацией заявки. */
int request_cancel_ticket(const char *task_id, char *err, size_t errsz) {
    err[0] = 0;
    CompanyInfo ci; sysinfo_company(&ci);
    char host[64]; sysinfo_hostname(host, sizeof host);
    SB b; sb_init(&b);
    sb_add(&b, "{\"action\":\"cancel_ticket\",");
    sb_json_str(&b, "task_id"); sb_add(&b, ":"); sb_json_str(&b, task_id); sb_add(&b, ",");
    sb_json_str(&b, "company"); sb_add(&b, ":"); sb_json_str(&b, ci.from_file ? ci.company : cfg_get("company", "")); sb_add(&b, ",");
    sb_json_str(&b, "computer"); sb_add(&b, ":"); sb_json_str(&b, ci.computer); sb_add(&b, ",");
    sb_json_str(&b, "hostname"); sb_add(&b, ":"); sb_json_str(&b, host); sb_add(&b, "}");
    char url[300], hdr[200];
    _snprintf(url, sizeof url, "%s%s", cfg_server(), API_PATH);
    _snprintf(hdr, sizeof hdr, "Content-Type: application/json; charset=utf-8\r\nX-NSKPC-Key: %s\r\n", APP_KEY);
    NetResp r;
    int rc = post_retry(url, hdr, b.p, b.len, &r, 8192, 20000);
    sb_free(&b);
    int ok = 0;
    if (rc != NET_OK) _snprintf(err, errsz, "%s", r.err[0] ? r.err : "нет связи с сервером");
    else if (r.status == 200 && r.body && strstr(r.body, "\"ok\":true")) ok = 1;
    else {
        char e[220] = "";
        if (r.body) json_get_str(r.body, "error", e, sizeof e);
        if (e[0]) _snprintf(err, errsz, "%s", e);
        else _snprintf(err, errsz, "ответ сервера: HTTP %d", r.status);
    }
    net_free(&r);
    err[errsz - 1] = 0;
    return ok;
}

/* ------------------------------------------------------------ самодиагностика (--diag) */
void diag_run(int quiet) {
    SB o; sb_init(&o);
    char url[300], hdr[200];
    sb_addf(&o, "NSKPC Support %s\r\nСервер: %s\r\n\r\n", APP_VERSION, cfg_server());

    CompanyInfo ci; sysinfo_company(&ci);
    sb_addf(&o, "computer_info.json: %s (company=%s, computer=%s)\r\n", ci.from_file ? "найден" : "НЕ найден", ci.company, ci.computer);
    char v[200];
    sysinfo_os(v, sizeof v);          sb_addf(&o, "ОС: %s\r\n", v);
    sysinfo_hostname(v, sizeof v);    sb_addf(&o, "Имя ПК: %s\r\n", v);
    sysinfo_anydesk_id(v, sizeof v);  sb_addf(&o, "AnyDesk ID: %s\r\n", v);
    sysinfo_rustdesk_id(v, sizeof v); sb_addf(&o, "RustDesk ID: %s\r\n", v);
    char tr[3000]; sysinfo_rustdesk_trace(tr, sizeof tr);
    if (tr[0]) sb_addf(&o, "  как искали RustDesk ID:\r\n%s", tr);
    char ips[160]; sysinfo_local_ips(ips, sizeof ips); sb_addf(&o, "IP: %s\r\n", ips);
    {   /* некорректный UTF-8 в этих полях ломает разбор заявки на сервере */
        char nd[1500]; netdiag_last_report(nd, sizeof nd);
        char os[200], an[64], rd[64], hn[64];
        sysinfo_os(os, sizeof os); sysinfo_anydesk_id(an, sizeof an); sysinfo_rustdesk_id(rd, sizeof rd); sysinfo_hostname(hn, sizeof hn);
        int bad = !utf8_valid(os) || !utf8_valid(an) || !utf8_valid(rd) || !utf8_valid(hn) || !utf8_valid(ips) || !utf8_valid(nd) || !utf8_valid(ci.company) || !utf8_valid(ci.computer);
        sb_addf(&o, "Проверка данных заявки (UTF-8): %s\r\n\r\n", bad ? "ЕСТЬ некорректные символы (при отправке заменяются на ?)" : "ок");
    }

    NetResp r;
    _snprintf(url, sizeof url, "%s%s", cfg_server(), UPDATE_PATH);
    int rc = net_request("GET", url, "", NULL, 0, &r, 64 * 1024, 15000);
    if (rc == NET_OK && r.status == 200) { char ver[40] = ""; json_get_str(r.body, "version", ver, sizeof ver); sb_addf(&o, "Обновления: OK, на сервере версия %s\r\n", ver); }
    else sb_addf(&o, "Обновления: ОШИБКА (%s, HTTP %d)\r\n", rc ? r.err : "сервер", r.status);
    net_free(&r);

    _snprintf(url, sizeof url, "%s%s", cfg_server(), API_PATH);
    _snprintf(hdr, sizeof hdr, "Content-Type: application/json\r\nX-NSKPC-Key: %s\r\n", APP_KEY);
    rc = net_request("POST", url, hdr, "{\"ping\":1}", 10, &r, 4096, 15000);
    if (rc == NET_OK && r.status == 200 && r.body && strstr(r.body, "\"pong\"")) {
        sb_add(&o, "Приём заявок: OK (ключ принят)\r\n");
        sb_add(&o, strstr(r.body, "\"attach\"") ? "Загрузка скриншотов: сервер поддерживает\r\n" : "Загрузка скриншотов: НЕ поддерживается — на сервере старая версия api_client.php / inc/client_api.php, обновите\r\n");
    }
    else if (rc == NET_OK && r.status == 403) sb_add(&o, "Приём заявок: ОШИБКА — сервер не принял ключ клиента (APP_KEY)\r\n");
    else sb_addf(&o, "Приём заявок: ОШИБКА (%s, HTTP %d)\r\n", rc ? r.err : "ответ сервера", r.status);
    net_free(&r);

    wchar_t p[MAX_PATH + 32]; data_dir(p, MAX_PATH); wcscat(p, L"diag.txt");
    if (o.p) file_write_atomic(p, o.p, o.len);
    if (!quiet && o.p) {
        wchar_t *w = u2w(o.p);
        if (w) { MessageBoxW(NULL, w, L"Поддержка NSKPC — диагностика", MB_OK | MB_ICONINFORMATION); free(w); }
    }
    sb_free(&o);
}
