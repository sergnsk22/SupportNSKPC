/*
 * Диагностика подключения к интернету — «Проверить интернет».
 *   1. Шлюз (роутер) и ping до публичных DNS (8.8.8.8, 77.88.8.8); если ping запрещён — запасная проверка TCP:53.
 *   2. DNS-серверы компьютера: прямой UDP-запрос к каждому (в обход кэша Windows) — видно, упал ли DNS у провайдера или только тут.
 *   3. Разрешение имён штатным способом (ya.ru, google.com) с ограничением по времени.
 *   4. Системный прокси Windows (HKCU\...\Internet Settings): жив ли, ходит ли через него интернет (HTTP CONNECT / SOCKS5).
 *      Нерабочий прокси при исправном прямом интернете отключается (типичный случай: программа-прокси/VPN упала или ПК перезагрузился,
 *      а настройка в Windows осталась — браузеры «не видят интернет»).
 *   5. Сервер заявок.
 * Итог — понятный вывод для клиента + текст для заявки.
 */
#include "app.h"
#include "workplace.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

SOCKET net_connect_socket(const char *host, int port, int timeout_ms);
void net_wsa_init(void);

typedef struct { ULONG Address, Status, RoundTripTime; USHORT DataSize, Reserved; PVOID Data; UCHAR Ttl, Tos, Flags, OptionsSize; PUCHAR OptionsData; } EchoReply;
typedef HANDLE (WINAPI *FnIcmpCreate)(void);
typedef BOOL   (WINAPI *FnIcmpClose)(HANDLE);
typedef DWORD  (WINAPI *FnIcmpEcho)(HANDLE, ULONG, LPVOID, WORD, LPVOID, LPVOID, DWORD, DWORD);
typedef DWORD  (WINAPI *FnAdapters)(PIP_ADAPTER_INFO, PULONG);
typedef DWORD  (WINAPI *FnNetParams)(PFIXED_INFO, PULONG);
typedef BOOL   (WINAPI *FnInetSetOpt)(void *, DWORD, void *, DWORD);

typedef struct {
    DiagStepCb cb; void *ctx;
    HMODULE ip; HANDLE icmp; FnIcmpEcho echo; FnIcmpClose close_icmp;
    char step_title[ND_STEPS][72], step_detail[ND_STEPS][220]; int step_state[ND_STEPS];
    int has_ip, gw_ok, direct_ok, pc_dns_ok, names_ok, pub_dns_ok, server_ok, proxy_disabled, proxy_dead_kept, proxy_locked;
    int deep, no_icmp, hosts_block, dnsclient_stopped, proxy_unsure;
    char hosts_name[64];
    char gw[24], vpn[100], dns_bad[200], proxy_name[160], server_err[160];
    char local_ip[160], external_ip[48]; int apipa;
} Diag;

/* ------------------------------------------------------------ вывод шагов */
static void emit(Diag *D, int idx, int state, const char *title, const char *fmt, ...) {
    DiagStep s; memset(&s, 0, sizeof s);
    s.idx = idx; s.state = state;
    str_copy(s.title, sizeof s.title, title);
    va_list ap; va_start(ap, fmt);
    _vsnprintf(s.detail, sizeof s.detail - 1, fmt ? fmt : "", ap);
    va_end(ap);
    str_copy(D->step_title[idx], sizeof D->step_title[idx], s.title);
    str_copy(D->step_detail[idx], sizeof D->step_detail[idx], s.detail);
    D->step_state[idx] = state;
    nlog("[%d] %s: %s", idx, s.title, s.detail);
    if (D->cb) D->cb(D->ctx, &s);
}
static void running(Diag *D, int idx, const char *title) {
    DiagStep s; memset(&s, 0, sizeof s);
    s.idx = idx; s.state = NS_RUN; str_copy(s.title, sizeof s.title, title); str_copy(s.detail, sizeof s.detail, "проверяю…");
    if (D->cb) D->cb(D->ctx, &s);
}

/* ------------------------------------------------------------ ICMP */
static int do_ping(Diag *D, const char *addr, int *rtt) {
    if (!D->icmp || !D->echo) return 0;
    ULONG a = inet_addr(addr);
    if (a == INADDR_NONE) return 0;
    char data[32]; memset(data, 'a', sizeof data);
    unsigned char buf[320];
    for (int t = 0; t < 2; t++) {
        DWORD n = D->echo(D->icmp, a, data, sizeof data, NULL, buf, sizeof buf, 1200);
        if (n > 0) { EchoReply *r = (EchoReply *)buf; if (r->Status == 0) { *rtt = (int)r->RoundTripTime; return 1; } }
    }
    return 0;
}

/* ------------------------------------------------------------ DNS по UDP (в обход кэша Windows) */
/* 0 = нет ответа, 1 = ответ с адресами, 2 = ответ без адресов/с ошибкой */
static int dns_query(const char *server, const char *name, int timeout_ms, int *rtt) {
    unsigned char q[300]; int n = 0;
    unsigned short id = (unsigned short)(GetTickCount() ^ (GetCurrentThreadId() << 4));
    q[n++] = (unsigned char)(id >> 8); q[n++] = (unsigned char)id; q[n++] = 0x01; q[n++] = 0x00;
    q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.'); size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63 || n + (int)l + 6 > (int)sizeof q) return 0;
        q[n++] = (unsigned char)l; memcpy(q + n, p, l); n += (int)l;
        p += l; if (*p == '.') p++;
    }
    q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
    net_wsa_init();
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_port = htons(53); sa.sin_addr.s_addr = inet_addr(server);
    if (sa.sin_addr.s_addr == INADDR_NONE) { closesocket(s); return 0; }
    DWORD tmo = (DWORD)timeout_ms; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    DWORD t0 = GetTickCount();
    int res = 0;
    if (sendto(s, (const char *)q, n, 0, (struct sockaddr *)&sa, sizeof sa) == n) {
        unsigned char r[600];
        int got = recv(s, (char *)r, sizeof r, 0);
        if (got >= 12 && r[0] == q[0] && r[1] == q[1] && (r[2] & 0x80)) {
            int rcode = r[3] & 0x0F, an = (r[6] << 8) | r[7];
            res = (rcode == 0 && an > 0) ? 1 : 2;
            if (rtt) *rtt = (int)(GetTickCount() - t0);
        }
    }
    closesocket(s);
    return res;
}

/* ------------------------------------------------------------ getaddrinfo с ограничением по времени */
typedef struct { char name[96]; volatile LONG refs; int ok; } RJob;
static DWORD WINAPI resolve_thread(LPVOID p) {
    RJob *j = (RJob *)p;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    j->ok = (getaddrinfo(j->name, "80", &hints, &res) == 0 && res);
    if (res) freeaddrinfo(res);
    if (InterlockedDecrement(&j->refs) == 0) free(j);
    return 0;
}
static int resolve_timeout(const char *name, int ms) {
    net_wsa_init();
    RJob *j = (RJob *)calloc(1, sizeof *j);
    if (!j) return 0;
    str_copy(j->name, sizeof j->name, name); j->refs = 2;
    HANDLE th = CreateThread(NULL, 128 * 1024, resolve_thread, j, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!th) { free(j); return 0; }
    int ok = 0;
    if (WaitForSingleObject(th, (DWORD)ms) == WAIT_OBJECT_0) ok = j->ok;
    CloseHandle(th);
    if (InterlockedDecrement(&j->refs) == 0) free(j);
    return ok;
}

/* ------------------------------------------------------------ список через запятую из support.ini */
static void split_csv(const char *src, char out[][64], int max, int *count) {
    char tmp[256]; str_copy(tmp, sizeof tmp, src);
    *count = 0;
    for (char *t = strtok(tmp, ", ;"); t && *count < max; t = strtok(NULL, ", ;")) str_copy(out[(*count)++], 64, t);
}

/* ------------------------------------------------------------ реестр / прокси */
#define INET_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
static int reg_dword(const wchar_t *name, DWORD *v) {
    HKEY k; DWORD sz = sizeof *v, type = 0; int ok = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, INET_KEY, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        ok = RegQueryValueExW(k, name, NULL, &type, (LPBYTE)v, &sz) == ERROR_SUCCESS && type == REG_DWORD;
        RegCloseKey(k);
    }
    return ok;
}
static void reg_str(const wchar_t *name, char *out, size_t n) {
    HKEY k; wchar_t w[600]; DWORD sz = sizeof w - 2, type = 0;
    out[0] = 0; memset(w, 0, sizeof w);
    if (RegOpenKeyExW(HKEY_CURRENT_USER, INET_KEY, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, name, NULL, &type, (LPBYTE)w, &sz) == ERROR_SUCCESS && type == REG_SZ) w2u_buf(w, out, n);
        RegCloseKey(k);
    }
}
typedef struct { char host[128]; int port; int socks; } ProxyEnt;

/* "host:port" | "http=h:p;https=h:p;socks=h:p" | "socks5://h:p" */
static int parse_proxy(const char *srv, ProxyEnt *p) {
    char tmp[512]; str_copy(tmp, sizeof tmp, srv);
    char *pick = NULL; int socks = 0;
    if (strchr(tmp, '=')) {
        char *prefer[3] = { NULL, NULL, NULL };
        for (char *t = strtok(tmp, ";"); t; t = strtok(NULL, ";")) {
            if (_strnicmp(t, "https=", 6) == 0) prefer[0] = t + 6;
            else if (_strnicmp(t, "http=", 5) == 0) prefer[1] = t + 5;
            else if (_strnicmp(t, "socks=", 6) == 0) prefer[2] = t + 6;
        }
        if (prefer[0]) pick = prefer[0]; else if (prefer[1]) pick = prefer[1]; else if (prefer[2]) { pick = prefer[2]; socks = 1; }
    } else pick = tmp;
    if (!pick) return 0;
    char *sch = strstr(pick, "://");
    if (sch) { if (_strnicmp(pick, "socks", 5) == 0) socks = 1; pick = sch + 3; }
    size_t l = strcspn(pick, "/ "); pick[l] = 0;
    char *colon = strrchr(pick, ':');
    p->port = 80; p->socks = socks;
    if (colon) { p->port = atoi(colon + 1); *colon = 0; }
    str_copy(p->host, sizeof p->host, pick);
    return p->host[0] && p->port > 0 && p->port < 65536;
}

/* 1 = через прокси открывается соединение до target, 2 = прокси просит авторизацию, 0 = не работает */
static int via_proxy_once(const ProxyEnt *p, const char *target, int tport) {
    SOCKET s = net_connect_socket(p->host, p->port, 3000);
    if (s == INVALID_SOCKET) return 0;
    unsigned char buf[512]; int res = 0;
    if (!p->socks) {
        char req[200]; int n = _snprintf(req, sizeof req, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", target, tport, target, tport);
        if (send(s, req, n, 0) == n) {
            int got = recv(s, (char *)buf, sizeof buf - 1, 0);
            if (got >= 12 && memcmp(buf, "HTTP/1.", 7) == 0) { int code = atoi((char *)buf + 9); res = (code == 200) ? 1 : (code == 407 ? 2 : 0); }
        }
    } else {
        unsigned char hello[3] = { 5, 1, 0 };
        int sn = send(s, (const char *)hello, 3, 0);
        int rn = sn == 3 ? recv(s, (char *)buf, 2, 0) : -1;
        nlog("socks5: hello send=%d recv=%d bytes=%02x %02x", sn, rn, rn > 0 ? buf[0] : 0, rn > 1 ? buf[1] : 0);
        if (rn == 2 && buf[0] == 5) {
            if (buf[1] == 0xFF) res = 2;
            else if (buf[1] == 0) {
                unsigned char rq[300]; size_t l = strlen(target); int n = 0;
                rq[n++] = 5; rq[n++] = 1; rq[n++] = 0; rq[n++] = 3; rq[n++] = (unsigned char)l; memcpy(rq + n, target, l); n += (int)l;
                rq[n++] = (unsigned char)(tport >> 8); rq[n++] = (unsigned char)tport;
                int sn2 = send(s, (const char *)rq, n, 0);
                int rn2 = sn2 == n ? recv(s, (char *)buf, 2, 0) : -1;
                nlog("socks5: connect %s send=%d/%d recv=%d bytes=%02x %02x err=%d", target, sn2, n, rn2, rn2 > 0 ? buf[0] : 0, rn2 > 1 ? buf[1] : 0, WSAGetLastError());
                if (rn2 >= 2) res = (buf[0] == 5 && buf[1] == 0) ? 1 : 0;
            }
        }
    }
    closesocket(s);
    return res;
}
static int via_proxy(const ProxyEnt *p) {
    int r = via_proxy_once(p, "ya.ru", 443);
    if (r == 0) r = via_proxy_once(p, "www.google.com", 443);
    return r;
}

static void inet_settings_changed(void) {
    HMODULE m = LoadLibraryW(L"wininet.dll");
    if (!m) return;
    FnInetSetOpt f = (FnInetSetOpt)GetProcAddress(m, "InternetSetOptionW");
    if (f) { f(NULL, 39 /* SETTINGS_CHANGED */, NULL, 0); f(NULL, 37 /* REFRESH */, NULL, 0); }
    FreeLibrary(m);
}
/* отключает системный прокси / PAC, сохранив прежние значения в proxy_backup.txt */
static int proxy_off(int manual, int pac, const char *srv, const char *pacurl) {
#ifdef NO_PROXY_OFF    /* диагностическая сборка: приложение ничего не меняет в настройках прокси */
    (void)manual; (void)pac; (void)srv; (void)pacurl; return 0;
#endif
    wchar_t p[MAX_PATH + 40]; char b[900];
    data_dir(p, MAX_PATH); wcscat(p, L"proxy_backup.txt");
    SYSTEMTIME st; GetLocalTime(&st);
    _snprintf(b, sizeof b, "%04d-%02d-%02d %02d:%02d отключено приложением «Поддержка NSKPC»\r\nProxyEnable=%d\r\nProxyServer=%s\r\nAutoConfigURL=%s\r\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, manual ? 1 : 0, srv, pacurl);
    file_write_atomic(p, b, strlen(b));
    HKEY k; int ok = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, INET_KEY, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) {
        ok = 1;
        if (manual) { DWORD z = 0; if (RegSetValueExW(k, L"ProxyEnable", 0, REG_DWORD, (const BYTE *)&z, sizeof z) != ERROR_SUCCESS) ok = 0; }
        if (pac) { if (RegDeleteValueW(k, L"AutoConfigURL") != ERROR_SUCCESS) ok = 0; }
        RegCloseKey(k);
    }
    if (ok) inet_settings_changed();
    nlog("proxy_off manual=%d pac=%d server=%s pac_url=%s -> %s", manual, pac, srv, pacurl, ok ? "ok" : "ошибка записи в реестр");
    return ok;
}

/* есть ли прямое HTTPS-соединение (в обход прокси): 8.8.8.8:443 / 1.1.1.1:443; для тестов — support.ini diag_direct443=host:port,... */
static int direct_https_ok(void) {
    char tmp[200]; str_copy(tmp, sizeof tmp, cfg_admin("diag_direct443", "8.8.8.8:443,1.1.1.1:443"));
    for (char *t = strtok(tmp, ", ;"); t; t = strtok(NULL, ", ;")) {
        char *c = strrchr(t, ':'); int port = 443;
        if (c) { port = atoi(c + 1); *c = 0; }
        if (net_tcp_probe(t, port, 1800)) return 1;
    }
    return 0;
}

static void proxy_step(Diag *D) {
    const char *T = "Прокси Windows";
    running(D, 5, T);
    DWORD en = 0; char srv[512], pac[512];
    reg_dword(L"ProxyEnable", &en); reg_str(L"ProxyServer", srv, sizeof srv); reg_str(L"AutoConfigURL", pac, sizeof pac);
    int manual = en && srv[0], usepac = pac[0] != 0;
    char vpn[130] = ""; if (D->vpn[0]) _snprintf(vpn, sizeof vpn, "; активен VPN/TUN-адаптер: %s", D->vpn);
    if (!manual && !usepac) { emit(D, 5, NS_OK, T, "не используется%s", vpn); return; }

    int handled = 0;
    if (manual) {
        ProxyEnt pe;
        if (!parse_proxy(srv, &pe)) { emit(D, 5, NS_WARN, T, "включён, но адрес не разобрать: %s", srv); handled = 1; }
        else {
            _snprintf(D->proxy_name, sizeof D->proxy_name, "%s:%d%s", pe.host, pe.port, pe.socks ? " (SOCKS)" : "");
            int listening = net_tcp_probe(pe.host, pe.port, 2000);
            int via = listening ? via_proxy(&pe) : 0;
            if (via == 1) emit(D, 5, NS_OK, T, "включён %s — работает%s", D->proxy_name, vpn);
            else if (via == 2) emit(D, 5, NS_OK, T, "включён %s — требует логин/пароль (не проверить)", D->proxy_name);
            else {
                const char *why = listening ? "отвечает, но интернета через него нет" : "не отвечает (программа-прокси не запущена)";
                int safe = D->direct_ok && (!listening || direct_https_ok());     /* мёртвый прокси отключаем при любом прямом доступе; «живой, но бесполезный» — только при подтверждённом прямом HTTPS */
                if (D->direct_ok && listening && !safe) {
                    D->proxy_unsure = 1;
                    emit(D, 5, NS_WARN, T, "%s — %s; не отключаем (возможно, это рабочий корпоративный прокси)", D->proxy_name, why);
                } else if (safe) {
                    int ok = proxy_off(1, 0, srv, pac);
                    if (ok) { D->proxy_disabled = 1; emit(D, 5, NS_WARN, T, "%s — %s. ОТКЛЮЧЁН", D->proxy_name, why); }
                    else { D->proxy_dead_kept = 1; D->proxy_locked = 1; emit(D, 5, NS_WARN, T, "%s — %s. Windows не разрешает изменить настройку (политика или права)", D->proxy_name, why); }
                } else { D->proxy_dead_kept = 1; emit(D, 5, NS_FAIL, T, "%s — %s", D->proxy_name, why); }
            }
            handled = 1;
        }
    }
    if (usepac && !handled) {
        const char *h = strstr(pac, "://"); h = h ? h + 3 : pac;
        char host[128]; size_t l = strcspn(h, "/:"); if (l >= sizeof host) l = sizeof host - 1; memcpy(host, h, l); host[l] = 0;
        const char *pp = h + l; int port = (*pp == ':') ? atoi(pp + 1) : (_strnicmp(pac, "https", 5) == 0 ? 443 : 80);
        int local = !strcmp(host, "127.0.0.1") || !_stricmp(host, "localhost");
        if (net_tcp_probe(host, port, 2000)) emit(D, 5, NS_OK, T, "автонастройка (PAC): %s — доступна", pac);
        else if (local && D->direct_ok) {
            int ok = proxy_off(0, 1, srv, pac);
            if (ok) { D->proxy_disabled = 1; str_copy(D->proxy_name, sizeof D->proxy_name, "автонастройка (PAC) на этом компьютере"); emit(D, 5, NS_WARN, T, "скрипт автонастройки %s не отвечает. ОТКЛЮЧЁН", pac); }
            else { D->proxy_locked = 1; emit(D, 5, NS_WARN, T, "скрипт %s не отвечает. Windows не разрешает изменить настройку", pac); }
        } else emit(D, 5, NS_WARN, T, "скрипт автонастройки %s недоступен", pac);
    } else if (usepac && handled) { /* ручной прокси разобран выше — PAC лишь упоминаем в журнале */ nlog("также задан PAC: %s", pac); }
}

/* ------------------------------------------------------------ права и «глубокие» проверки */
/* Админ ли текущий процесс (для Vista+ с UAC — только если запущен «от администратора»). Обычному пользователю все основные проверки доступны. */
static int is_admin(void) {
    if (!strcmp(cfg_admin("diag_assume_admin", ""), "0")) return 0;      /* для проверки поведения без прав: support.ini -> diag_assume_admin=0 */
    SID_IDENTIFIER_AUTHORITY nt = { { 0, 0, 0, 0, 0, 5 } };
    PSID sid = NULL; BOOL member = FALSE;
    if (AllocateAndInitializeSid(&nt, 2, 32 /* BUILTIN */, 544 /* Administrators */, 0, 0, 0, 0, 0, 0, &sid)) {
        if (!CheckTokenMembership(NULL, sid, &member)) member = FALSE;
        FreeSid(sid);
    }
    return member ? 1 : 0;
}
/* только админ: сброс кэша DNS (иначе Windows отвечает из кэша и скрывает сбой DNS) */
static void flush_dns_cache(void) {
    HMODULE m = LoadLibraryW(L"dnsapi.dll");
    if (!m) return;
    BOOL (WINAPI *f)(void) = (BOOL (WINAPI *)(void))(void *)GetProcAddress(m, "DnsFlushResolverCache");
    if (f) { BOOL ok = f(); nlog("сброс кэша DNS: %s", ok ? "выполнен" : "не удался"); }
    FreeLibrary(m);
}
/* только админ: служба «DNS-клиент» запущена? (1 = остановлена) */
static int dnsclient_stopped(void) {
    int stopped = 0;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, L"Dnscache", SERVICE_QUERY_STATUS);
    if (svc) { SERVICE_STATUS st; if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_RUNNING) stopped = 1; CloseServiceHandle(svc); }
    CloseServiceHandle(scm);
    return stopped;
}
/* файл hosts читается всеми: нет ли записей, которые «глушат» проверяемые имена или наш сервер (127.0.0.1 / 0.0.0.0) */
static void hosts_check(Diag *D, char names[][64], int nn) {
    wchar_t p[MAX_PATH + 40]; char *b; size_t l;
    UINT n = GetSystemDirectoryW(p, MAX_PATH);
    if (!n || n > MAX_PATH - 30) return;
    wcscat(p, L"\\drivers\\etc\\hosts");
    if (!file_read(p, &b, &l, 512 * 1024)) return;
    const char *sv = strstr(cfg_server(), "://"); sv = sv ? sv + 3 : cfg_server();
    char srvhost[96]; size_t k = strcspn(sv, "/:"); if (k >= sizeof srvhost) k = sizeof srvhost - 1; memcpy(srvhost, sv, k); srvhost[k] = 0;
    for (char *line = b; line && *line && !D->hosts_block;) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        char *c = strchr(line, '#'); if (c) *c = 0;
        char ip[64] = "", host[400] = "";
        if (sscanf(line, "%63s %399[^\r]", ip, host) == 2 && (!strcmp(ip, "127.0.0.1") || !strcmp(ip, "0.0.0.0"))) {
            for (int i = 0; i <= nn && !D->hosts_block; i++) {
                const char *nm = (i < nn) ? names[i] : srvhost;
                if (nm[0] && strstr(host, nm)) { D->hosts_block = 1; str_copy(D->hosts_name, sizeof D->hosts_name, nm); }
            }
        }
        line = nl ? nl + 1 : NULL;
    }
    free(b);
}

/* ------------------------------------------------------------ шаги */
static const char *LAST_REPORT_FMT = "Проверка сети (%02d:%02d)";
static char g_report[1500]; static time_t g_report_time;

int netdiag_last_report(char *out, size_t n) {
    if (!g_report_time || time(NULL) - g_report_time > 30 * 60) { if (n) out[0] = 0; return 0; }
    str_copy(out, n, g_report);
    return 1;
}

void netdiag_run(DiagStepCb cb, void *ctx, DiagResult *res) {
    Diag *D = (Diag *)calloc(1, sizeof *D);
    memset(res, 0, sizeof *res);
    if (!D) { res->verdict = NS_FAIL; str_copy(res->summary, sizeof res->summary, "Недостаточно памяти для проверки."); return; }
    D->cb = cb; D->ctx = ctx;
    net_wsa_init();
    D->deep = is_admin();
    res->deep = D->deep;
    nlog("=== проверка сети (%s) ===", D->deep ? "глубокая, права администратора есть" : "упрощённая, без прав администратора");
    D->ip = LoadLibraryW(L"iphlpapi.dll");
    FnAdapters adapters = NULL; FnNetParams netparams = NULL;
    if (D->ip) {
        FnIcmpCreate cr = (FnIcmpCreate)(void *)GetProcAddress(D->ip, "IcmpCreateFile");
        D->echo = (FnIcmpEcho)GetProcAddress(D->ip, "IcmpSendEcho");
        D->close_icmp = (FnIcmpClose)GetProcAddress(D->ip, "IcmpCloseHandle");
        if (cr) D->icmp = cr();
        if (D->icmp == INVALID_HANDLE_VALUE) D->icmp = NULL;
        if (!D->icmp) D->no_icmp = 1;
        adapters = (FnAdapters)GetProcAddress(D->ip, "GetAdaptersInfo");
        netparams = (FnNetParams)GetProcAddress(D->ip, "GetNetworkParams");
    }

    /* --- 0. сетевой адаптер и шлюз */
    const char *T0 = "Роутер (шлюз)";
    running(D, 0, T0);
    if (adapters) {
        ULONG sz = 0; adapters(NULL, &sz);
        IP_ADAPTER_INFO *ai = sz ? (IP_ADAPTER_INFO *)malloc(sz) : NULL;
        if (ai && adapters(ai, &sz) == NO_ERROR) {
            static const char *tok[] = { "wintun", "tun", "sing-box", "singbox", "v2ray", "xray", "clash", "nekoray", "wireguard", "tap-windows", "openvpn", "vpn", NULL };
            for (IP_ADAPTER_INFO *a = ai; a; a = a->Next) {
                if (a->Type == MIB_IF_TYPE_LOOPBACK) continue;

                /* Собираем адреса всех интерфейсов, а не только первого. */
                for (IP_ADDR_STRING *ip = &a->IpAddressList; ip; ip = ip->Next) {
                    const char *addr = ip->IpAddress.String;
                    if (!addr[0] || !strcmp(addr, "0.0.0.0")) continue;
                    D->has_ip = 1;
                    if (!strncmp(addr, "169.254.", 8)) D->apipa = 1;
                    if (!strstr(D->local_ip, addr)) {
                        size_t used = strlen(D->local_ip);
                        if (used && used + 2 < sizeof D->local_ip)
                            str_copy(D->local_ip + used, sizeof D->local_ip - used, ", ");
                        used = strlen(D->local_ip);
                        if (used < sizeof D->local_ip - 1)
                            str_copy(D->local_ip + used, sizeof D->local_ip - used, addr);
                    }
                }

                const char *g = a->GatewayList.IpAddress.String;
                int hasgw = g[0] && strcmp(g, "0.0.0.0") != 0;
                if (hasgw) {
                    char d[140]; str_copy(d, sizeof d, a->Description);
                    for (char *c = d; *c; c++) *c = (char)tolower((unsigned char)*c);
                    for (int i = 0; tok[i]; i++) if (strstr(d, tok[i])) { str_copy(D->vpn, sizeof D->vpn, a->Description); break; }
                    if (!D->gw[0]) str_copy(D->gw, sizeof D->gw, g);
                }
            }
        }
        free(ai);
    }
    if (D->gw[0]) D->apipa = 0; /* APIPA на отключённом адаптере не должен мешать рабочему интерфейсу */
    if (D->apipa) {
        int requested = workplace_request_network_repair();
        emit(D, 0, NS_FAIL, T0, "локальный IP: %s (169.254.x.x — DHCP не выдал адрес); %s", D->local_ip, requested ? "службе отправлена команда обновить DHCP" : "служба восстановления недоступна");
    }
    else if (!adapters) emit(D, 0, NS_WARN, T0, "не удалось определить настройки сети");
    else if (!D->has_ip) emit(D, 0, NS_FAIL, T0, "локальный IP: не получен — компьютер не подключён к сети");
    else if (!D->gw[0]) emit(D, 0, NS_WARN, T0, "локальный IP: %s; шлюз не задан", D->local_ip);
    else {
        int rtt = 0;
        if (do_ping(D, D->gw, &rtt)) { D->gw_ok = 1; emit(D, 0, NS_OK, T0, "локальный IP: %s; шлюз %s, %d мс", D->local_ip, D->gw, rtt); }
        else if (net_tcp_probe(D->gw, 80, 1200) || net_tcp_probe(D->gw, 443, 1200)) { D->gw_ok = 1; emit(D, 0, NS_OK, T0, "локальный IP: %s; шлюз %s доступен", D->local_ip, D->gw); }
        else emit(D, 0, NS_WARN, T0, "локальный IP: %s; шлюз %s не отвечает на ping", D->local_ip, D->gw);
    }

    /* --- 1, 2. публичные DNS */
    const char *ph[2] = { cfg_admin("diag_ping1", "8.8.8.8"), cfg_admin("diag_ping2", "77.88.8.8") };
    const char *pl[2] = { "Google DNS", "Яндекс DNS" };
    int reach[2] = { 0, 0 };
    for (int i = 0; i < 2; i++) {
        char title[72]; _snprintf(title, sizeof title, "%s %s", pl[i], ph[i]);
        running(D, 1 + i, title);
        int rtt = 0;
        if (do_ping(D, ph[i], &rtt)) { reach[i] = 1; emit(D, 1 + i, NS_OK, title, "ответ за %d мс", rtt); }
        else if (net_tcp_probe(ph[i], 53, 1500)) { reach[i] = 1; if (D->no_icmp) emit(D, 1 + i, NS_OK, title, "соединение есть (ping недоступен, проверено через TCP)"); else emit(D, 1 + i, NS_WARN, title, "ping запрещён сетью, но соединение есть"); }
        else emit(D, 1 + i, NS_FAIL, title, "нет ответа");
    }
    D->direct_ok = reach[0] || reach[1];

    /* --- 3. DNS-серверы компьютера (прямые запросы) */
    const char *T3 = "DNS-серверы компьютера";
    running(D, 3, T3);
    char servers[6][64]; int ns = 0;
    const char *ov = cfg_admin("diag_dns", "");
    if (ov[0]) split_csv(ov, servers, 6, &ns);
    else if (netparams) {
        ULONG sz = 0; netparams(NULL, &sz);
        FIXED_INFO *fi = sz ? (FIXED_INFO *)malloc(sz) : NULL;
        if (fi && netparams(fi, &sz) == NO_ERROR) {
            for (IP_ADDR_STRING *d = &fi->DnsServerList; d && ns < 4; d = d->Next)
                if (d->IpAddress.String[0] && strcmp(d->IpAddress.String, "0.0.0.0") != 0) str_copy(servers[ns++], 64, d->IpAddress.String);
        }
        free(fi);
    }
    const char *qname = cfg_admin("diag_dns_name", "ya.ru");
    if (ns == 0) emit(D, 3, NS_FAIL, T3, "DNS-серверы не заданы в настройках сети");
    else {
        SB sb; sb_init(&sb); int ok = 0, bad = 0;
        for (int i = 0; i < ns; i++) {
            int rtt = 0, q = dns_query(servers[i], qname, 1500, &rtt);
            if (q == 0) q = dns_query(servers[i], qname, 1500, &rtt);
            if (i) sb_add(&sb, "; ");
            if (q == 1) { ok++; sb_addf(&sb, "%s — %d мс", servers[i], rtt); }
            else { bad++; sb_addf(&sb, "%s — %s", servers[i], q == 2 ? "ответил с ошибкой" : "не отвечает"); if (D->dns_bad[0]) strncat(D->dns_bad, ", ", sizeof D->dns_bad - strlen(D->dns_bad) - 1); strncat(D->dns_bad, servers[i], sizeof D->dns_bad - strlen(D->dns_bad) - 1); }
        }
        D->pc_dns_ok = ok > 0;
        emit(D, 3, ok == ns ? NS_OK : (ok ? NS_WARN : NS_FAIL), T3, "%s", sb.p ? sb.p : "");
        sb_free(&sb);
    }

    /* --- 4. разрешение имён штатным способом */
    const char *T4 = "Открытие сайтов по имени";
    running(D, 4, T4);
    char names[4][64]; int nn = 0;
    split_csv(cfg_admin("diag_names", "ya.ru,google.com"), names, 4, &nn);
    if (D->deep) { flush_dns_cache(); D->dnsclient_stopped = dnsclient_stopped(); }     /* глубокая проверка — только с правами администратора */
    hosts_check(D, names, nn);
    { SB sb; sb_init(&sb); int ok = 0;
      for (int i = 0; i < nn; i++) { int r = resolve_timeout(names[i], 4000); ok += r; if (i) sb_add(&sb, ", "); sb_addf(&sb, "%s — %s", names[i], r ? "найден" : "не найден"); }
      D->names_ok = ok > 0;
      if (D->hosts_block) sb_addf(&sb, "; в файле hosts заблокирован %s", D->hosts_name);
      if (D->dnsclient_stopped) sb_add(&sb, "; служба «DNS-клиент» остановлена");
      emit(D, 4, (ok == nn && !D->hosts_block) ? NS_OK : (ok ? NS_WARN : NS_FAIL), T4, "%s", sb.p ? sb.p : "");
      sb_free(&sb); }
    if (!D->names_ok && D->direct_ok) {            /* помогла бы смена DNS? */
        int a = dns_query("8.8.8.8", qname, 1500, NULL), b = a == 1 ? 1 : dns_query("77.88.8.8", qname, 1500, NULL);
        D->pub_dns_ok = (a == 1 || b == 1);
    }

    /* --- 5. прокси */
    proxy_step(D);

    /* --- 6. сервер заявок */
    const char *T6 = "Сервер заявок";
    running(D, 6, T6);
    { NetResp ipr; int irc = net_request("GET", "https://api.ipify.org", "", NULL, 0, &ipr, 128, 6000);
      if (irc == NET_OK && ipr.status == 200 && ipr.body) { str_copy(D->external_ip, sizeof D->external_ip, ipr.body); D->external_ip[strcspn(D->external_ip, "\r\n ")] = 0; }
      net_free(&ipr);
      char url[300]; _snprintf(url, sizeof url, "%s%s", cfg_server(), UPDATE_PATH);
      NetResp r; int rc = net_request("GET", url, "", NULL, 0, &r, 64 * 1024, 8000);
      if (rc == NET_OK && r.status == 200) { D->server_ok = 1; emit(D, 6, NS_OK, T6, "внешний IP: %s; сервер заявок доступен", D->external_ip[0] ? D->external_ip : "не определён"); }
      else if (rc == NET_OK) { D->server_ok = 1; emit(D, 6, NS_WARN, T6, "внешний IP: %s; сервер отвечает (HTTP %d)", D->external_ip[0] ? D->external_ip : "не определён", r.status); }
      else { str_copy(D->server_err, sizeof D->server_err, r.err); emit(D, 6, NS_FAIL, T6, "внешний IP: %s; %s", D->external_ip[0] ? D->external_ip : "не определён", r.err[0] ? r.err : "сервер недоступен"); }
      net_free(&r); }

    /* --- итог */
    const char *S;
    char buf[420];
    if ((!D->has_ip || D->apipa) && adapters) { res->verdict = NS_FAIL; S = "Нет подключения к сети. Проверьте кабель или Wi-Fi."; }
    else if (!D->direct_ok) {
        res->verdict = NS_FAIL;
        S = D->gw_ok ? "Роутер виден, а выхода в интернет нет — проблема у провайдера или в роутере. Позвоните нам."
                     : "Нет связи с роутером и интернетом. Проверьте кабель/Wi-Fi и питание роутера.";
    } else if (D->proxy_disabled) {
        res->verdict = NS_WARN;
        _snprintf(buf, sizeof buf, "В Windows был включён прокси (%s), но он не работал — так бывает, если программа-прокси закрылась или ПК перезагрузился. Мы его отключили. Перезапустите браузер.", D->proxy_name);
        S = buf;
    } else if (D->proxy_unsure) {
        res->verdict = NS_WARN; S = "Включён прокси, который отвечает, но не пропускает трафик. Автоматически не отключали (возможно, это корпоративный прокси). Если сайты не открываются — позвоните нам.";
    } else if (D->proxy_dead_kept) {
        res->verdict = NS_FAIL; S = D->proxy_locked ? "Включён прокси, который не работает, а Windows не даёт его отключить (политика/права). Позвоните нам."
                                                     : "Включён прокси, который не работает. Прямого интернета тоже нет. Позвоните нам.";
    } else if (D->hosts_block) {
        res->verdict = NS_FAIL; _snprintf(buf, sizeof buf, "В файле hosts адрес %s перенаправлен на этот же компьютер — сайт не откроется. Позвоните нам.", D->hosts_name); S = buf;
    } else if (!D->names_ok) {
        res->verdict = NS_FAIL;
        if (!D->pc_dns_ok) _snprintf(buf, sizeof buf, "Интернет есть, но не работает DNS (%s): сайты по именам не открываются.%s Позвоните нам.", D->dns_bad[0] ? D->dns_bad : "серверы не заданы", D->pub_dns_ok ? " Через публичный DNS всё открывается — достаточно сменить DNS." : "");
        else _snprintf(buf, sizeof buf, "DNS-серверы отвечают, но компьютер не находит адреса сайтов (служба «DNS-клиент», файл hosts или VPN). Позвоните нам.");
        S = buf;
    } else if (!D->pc_dns_ok) {
        res->verdict = NS_WARN; S = "DNS-серверы компьютера не отвечают на прямой запрос, сайты пока открываются из кэша. Скоро могут перестать — позвоните нам.";
    } else if (!D->server_ok) {
        res->verdict = NS_WARN; _snprintf(buf, sizeof buf, "Интернет работает, но сервер заявок недоступен (%s). Позвоните нам.", D->server_err[0] ? D->server_err : "нет ответа"); S = buf;
    } else { res->verdict = NS_OK; S = D->proxy_name[0] ? "Интернет работает. В Windows включён рабочий прокси." : "Интернет работает нормально."; }
    str_copy(res->summary, sizeof res->summary, S);
    res->proxy_disabled = D->proxy_disabled;

    /* --- текст для заявки */
    SYSTEMTIME st; GetLocalTime(&st);
    SB rp; sb_init(&rp);
    sb_addf(&rp, LAST_REPORT_FMT, st.wHour, st.wMinute); sb_add(&rp, ":\n");
    static const char *mark[] = { "-", "...", "OK", "!", "X" };
    for (int i = 0; i < ND_STEPS; i++) sb_addf(&rp, "[%s] %s: %s\n", mark[D->step_state[i]], D->step_title[i], D->step_detail[i]);
    sb_addf(&rp, "Итог: %s", S);
    if (rp.p) { str_copy(res->report, sizeof res->report, rp.p); str_copy(g_report, sizeof g_report, rp.p); g_report_time = time(NULL); }
    sb_free(&rp);
    nlog("итог: %s", S);

    if (D->icmp && D->close_icmp) D->close_icmp(D->icmp);
    if (D->ip) FreeLibrary(D->ip);
    free(D);
}

/* SupportNSKPC.exe --netdiag [--quiet]: тот же отчёт без окна -> %APPDATA%\NSKPC\Support\netdiag.txt */
static void cli_cb(void *ctx, const DiagStep *st) {
    if (st->state == NS_RUN) return;
    static const char *mark[] = { "-", "...", "OK  ", "WARN", "FAIL" };
    sb_addf((SB *)ctx, "[%s] %s: %s\r\n", mark[st->state], st->title, st->detail);
}
void netdiag_cli(int quiet) {
    SB o; sb_init(&o);
    DiagResult *r = (DiagResult *)calloc(1, sizeof *r);
    if (!r) return;
    netdiag_run(cli_cb, &o, r);
    sb_addf(&o, "\r\nУровень проверки: %s\r\nИтог: %s\r\n", r->deep ? "глубокая (права администратора есть)" : "упрощённая (без прав администратора)", r->summary);
    wchar_t p[MAX_PATH + 32]; data_dir(p, MAX_PATH); wcscat(p, L"netdiag.txt");
    if (o.p) file_write_atomic(p, o.p, o.len);
    if (!quiet && o.p) { wchar_t *w = u2w(o.p); if (w) { MessageBoxW(NULL, w, L"Поддержка NSKPC — проверка сети", MB_OK | MB_ICONINFORMATION); free(w); } }
    sb_free(&o); free(r);
}
