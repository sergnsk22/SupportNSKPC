/*
 * Минимальный HTTP/1.1 + HTTPS клиент.
 * Зачем свой TLS: на Windows XP системный SChannel умеет только SSL3/TLS1.0, а современные серверы требуют TLS 1.2.
 * Поэтому TLS 1.2 (mbedTLS) и набор корневых сертификатов вшиты в exe. Системное хранилище сертификатов XP не используется
 * (оно устарело), но рядом с exe можно положить cacert.pem — он будет добавлен к доверенным.
 */
#include "app.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mbedtls/ssl.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"

#define RES_CACERT 101

/* потокобезопасный gmtime_r для mbedTLS (MBEDTLS_PLATFORM_GMTIME_R_ALT) */
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf) {
    unsigned long long t = (unsigned long long)(*tt);
    unsigned long long ft = (t + 11644473600ULL) * 10000000ULL;
    FILETIME f; f.dwLowDateTime = (DWORD)(ft & 0xFFFFFFFFu); f.dwHighDateTime = (DWORD)(ft >> 32);
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&f, &st)) return NULL;
    tm_buf->tm_year = st.wYear - 1900; tm_buf->tm_mon = st.wMonth - 1; tm_buf->tm_mday = st.wDay;
    tm_buf->tm_hour = st.wHour; tm_buf->tm_min = st.wMinute; tm_buf->tm_sec = st.wSecond;
    tm_buf->tm_wday = st.wDayOfWeek; tm_buf->tm_yday = 0; tm_buf->tm_isdst = 0;
    return tm_buf;
}

static void seterr(NetResp *r, const char *msg) { str_copy(r->err, sizeof r->err, msg); }

void net_free(NetResp *r) { free(r->body); r->body = NULL; r->len = 0; }

/* ------------------------------------------------------------ URL */
typedef struct { int https; char host[256]; int port; char path[1024]; } Url;
static int url_parse(const char *u, Url *o) {
    memset(o, 0, sizeof *o);
    if (_strnicmp(u, "https://", 8) == 0) { o->https = 1; u += 8; o->port = 443; }
    else if (_strnicmp(u, "http://", 7) == 0) { u += 7; o->port = 80; }
    else return 0;
    const char *e = u;
    while (*e && *e != '/' && *e != ':' && *e != '?') e++;
    size_t hl = (size_t)(e - u);
    if (!hl || hl >= sizeof o->host) return 0;
    memcpy(o->host, u, hl); o->host[hl] = 0;
    if (*e == ':') { o->port = atoi(e + 1); while (*e && *e != '/' && *e != '?') e++; }
    if (*e == 0) str_copy(o->path, sizeof o->path, "/");
    else if (*e == '?') { o->path[0] = '/'; str_copy(o->path + 1, sizeof o->path - 1, e); }
    else str_copy(o->path, sizeof o->path, e);
    return o->port > 0 && o->port < 65536;
}

/* ------------------------------------------------------------ TCP */
static int g_wsa_ok = 0;
static void wsa_once(void) {
    if (g_wsa_ok) return;
    WSADATA d;
    if (WSAStartup(MAKEWORD(2, 2), &d) == 0) g_wsa_ok = 1;
}

/* 0 = DNS, -1 = connect; иначе сокет */
static SOCKET tcp_connect(const char *host, int port, int timeout_ms, int *why) {
    wsa_once();
    struct addrinfo hints, *res = NULL, *a;
    char ps[16];
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; hints.ai_protocol = IPPROTO_TCP;
    _snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) { *why = 1; return INVALID_SOCKET; }
    SOCKET s = INVALID_SOCKET;
    for (a = res; a && s == INVALID_SOCKET; a = a->ai_next) {
        SOCKET c = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (c == INVALID_SOCKET) continue;
        u_long nb = 1; ioctlsocket(c, FIONBIO, &nb);
        int rc = connect(c, a->ai_addr, (int)a->ai_addrlen);
        int ok = (rc == 0);
        if (!ok && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set w, ex; struct timeval tv;
            FD_ZERO(&w); FD_ZERO(&ex); FD_SET(c, &w); FD_SET(c, &ex);
            tv.tv_sec = timeout_ms / 1000; tv.tv_usec = (timeout_ms % 1000) * 1000;
            if (select(0, NULL, &w, &ex, &tv) > 0 && FD_ISSET(c, &w)) {
                int soerr = 0, sl = (int)sizeof soerr;
                getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl);
                ok = (soerr == 0);
            }
        }
        if (ok) {
            nb = 0; ioctlsocket(c, FIONBIO, &nb);
            DWORD tmo = (DWORD)timeout_ms;
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
            setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tmo, sizeof tmo);
            s = c;
        } else closesocket(c);
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) *why = 2;
    return s;
}

int net_tcp_probe(const char *host, int port, int timeout_ms) {
    int why = 0;
    SOCKET s = tcp_connect(host, port, timeout_ms, &why);
    if (s == INVALID_SOCKET) return 0;
    closesocket(s);
    return 1;
}

/* ------------------------------------------------------------ соединение (TCP или TLS) */
typedef struct {
    SOCKET s;
    int tls;
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt ca;
    int tls_inited;
} Conn;

static void conn_close(Conn *c) {
    if (c->tls_inited) {
        if (c->tls) mbedtls_ssl_close_notify(&c->ssl);
        mbedtls_ssl_free(&c->ssl); mbedtls_ssl_config_free(&c->conf);
        mbedtls_ctr_drbg_free(&c->drbg); mbedtls_entropy_free(&c->ent);
        mbedtls_x509_crt_free(&c->ca);
        c->tls_inited = 0;
    }
    if (c->s != INVALID_SOCKET) { closesocket(c->s); c->s = INVALID_SOCKET; }
}

static void load_cacerts(mbedtls_x509_crt *ca) {
    HRSRC rs = FindResourceW(NULL, MAKEINTRESOURCEW(RES_CACERT), RT_RCDATA);
    if (rs) {
        HGLOBAL g = LoadResource(NULL, rs);
        DWORD sz = SizeofResource(NULL, rs);
        const void *p = g ? LockResource(g) : NULL;
        if (p && sz) {
            unsigned char *tmp = (unsigned char *)malloc((size_t)sz + 1);
            if (tmp) { memcpy(tmp, p, sz); tmp[sz] = 0; mbedtls_x509_crt_parse(ca, tmp, (size_t)sz + 1); free(tmp); }
        }
    }
    wchar_t path[MAX_PATH + 16];
    app_dir(path, MAX_PATH); wcscat(path, L"cacert.pem");
    char *extra; size_t el;
    if (file_read(path, &extra, &el, 1024 * 1024)) {
        unsigned char *tmp = (unsigned char *)malloc(el + 1);
        if (tmp) { memcpy(tmp, extra, el); tmp[el] = 0; mbedtls_x509_crt_parse(ca, tmp, el + 1); free(tmp); }
        free(extra);
    }
}

static int clock_looks_wrong(void) {
    SYSTEMTIME st; GetSystemTime(&st);
    return st.wYear < 2024;      /* разряженная батарейка CMOS: часы показывают дату прошлых лет */
}

/* 0 = ок; иначе ненулевой + текст в err */
static int conn_tls_start(Conn *c, const char *host, int timeout_ms, char *err, size_t errsz) {
    int ret;
    c->tls = 1; c->tls_inited = 1;
    mbedtls_net_init(&c->net); c->net.fd = (int)c->s;
    mbedtls_ssl_init(&c->ssl); mbedtls_ssl_config_init(&c->conf);
    mbedtls_entropy_init(&c->ent); mbedtls_ctr_drbg_init(&c->drbg); mbedtls_x509_crt_init(&c->ca);

    if ((ret = mbedtls_ctr_drbg_seed(&c->drbg, mbedtls_entropy_func, &c->ent, (const unsigned char *)"nskpc", 5)) != 0) {
        _snprintf(err, errsz, "TLS: нет источника случайных чисел (%d)", ret); return 1;
    }
    load_cacerts(&c->ca);
    if ((ret = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        _snprintf(err, errsz, "TLS: настройка (%d)", ret); return 1;
    }
    mbedtls_ssl_conf_min_version(&c->conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
    mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_OPTIONAL);      /* проверяем флаги сами — см. ниже */
    mbedtls_ssl_conf_ca_chain(&c->conf, &c->ca, NULL);
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->drbg);
    mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t)timeout_ms);
    if ((ret = mbedtls_ssl_setup(&c->ssl, &c->conf)) != 0) { _snprintf(err, errsz, "TLS: нет памяти (%d)", ret); return 1; }
    mbedtls_ssl_set_hostname(&c->ssl, host);
    mbedtls_ssl_set_bio(&c->ssl, &c->net, mbedtls_net_send, mbedtls_net_recv, mbedtls_net_recv_timeout);

    while ((ret = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (ret == MBEDTLS_ERR_SSL_TIMEOUT) _snprintf(err, errsz, "TLS: сервер не ответил вовремя");
        else _snprintf(err, errsz, "TLS: не удалось установить защищённое соединение (-0x%04x)", (unsigned)-ret);
        return 1;
    }
    uint32_t flags = mbedtls_ssl_get_verify_result(&c->ssl);
    uint32_t allowed = 0;
    #ifdef ALLOW_SERVER_OVERRIDE
    if (clock_looks_wrong() || strcmp(cfg_admin("ignore_cert_time", "0"), "1") == 0)
#else
    if (clock_looks_wrong())     /* неверные дата/время на ПК (разряженная батарейка CMOS): срок сертификата не сверяем */
#endif
        allowed = MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE;
    if (flags & ~allowed) {
        if (flags & MBEDTLS_X509_BADCERT_EXPIRED)       _snprintf(err, errsz, "TLS: сертификат сервера просрочен или на компьютере неверная дата/время");
        else if (flags & MBEDTLS_X509_BADCERT_FUTURE)   _snprintf(err, errsz, "TLS: на компьютере неверная дата/время");
        else if (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) _snprintf(err, errsz, "TLS: имя сервера не совпадает с сертификатом");
        else if (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) _snprintf(err, errsz, "TLS: сертификат сервера не доверенный");
        else _snprintf(err, errsz, "TLS: сертификат сервера не принят (0x%x)", (unsigned)flags);
        return 1;
    }
    return 0;
}

static int conn_write(Conn *c, const unsigned char *b, size_t n) {
    while (n) {
        int w;
        if (c->tls) {
            w = mbedtls_ssl_write(&c->ssl, b, n);
            if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        } else w = send(c->s, (const char *)b, (int)n, 0);
        if (w <= 0) return 0;
        b += w; n -= (size_t)w;
    }
    return 1;
}
/* >0 байт, 0 = конец, <0 = ошибка/таймаут */
static int conn_read(Conn *c, unsigned char *b, size_t n) {
    for (;;) {
        if (c->tls) {
            int r = mbedtls_ssl_read(&c->ssl, b, n);
            if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == MBEDTLS_ERR_NET_CONN_RESET) return 0;
            return r;
        } else {
            int r = recv(c->s, (char *)b, (int)n, 0);
            return r;
        }
    }
}

/* ------------------------------------------------------------ разбор ответа */
static const char *find_hdr(const char *h, const char *hend, const char *name, size_t *vlen) {
    size_t nl = strlen(name);
    const char *p = h;
    while (p < hend) {
        const char *e = (const char *)memchr(p, '\n', (size_t)(hend - p));
        if (!e) e = hend;
        if ((size_t)(e - p) > nl && _strnicmp(p, name, nl) == 0 && p[nl] == ':') {
            const char *v = p + nl + 1;
            while (v < e && (*v == ' ' || *v == '\t')) v++;
            const char *ve = e;
            while (ve > v && (ve[-1] == '\r' || ve[-1] == ' ')) ve--;
            *vlen = (size_t)(ve - v);
            return v;
        }
        p = e + 1;
    }
    return NULL;
}

/* 1 = ответ получен целиком; хвост chunked разбирается отдельно */
static int resp_complete(const char *buf, size_t len, size_t *hdr_len, long long *clen, int *chunked) {
    const char *he = NULL;
    for (size_t i = 3; i < len; i++) if (buf[i] == '\n' && buf[i - 1] == '\r' && buf[i - 2] == '\n' && buf[i - 3] == '\r') { he = buf + i + 1; break; }
    if (!he) return 0;
    *hdr_len = (size_t)(he - buf);
    size_t vl; const char *v;
    *clen = -1; *chunked = 0;
    if ((v = find_hdr(buf, he, "Transfer-Encoding", &vl)) != NULL && vl >= 7 && _strnicmp(v, "chunked", 7) == 0) *chunked = 1;
    else if ((v = find_hdr(buf, he, "Content-Length", &vl)) != NULL) *clen = _atoi64(v);
    size_t have = len - *hdr_len;
    if (*chunked) {
        return have >= 5 && memcmp(buf + len - 5, "0\r\n\r\n", 5) == 0;
    }
    if (*clen >= 0) return (long long)have >= *clen;
    return 0;   /* ждём закрытия соединения */
}

static int dechunk(const char *src, size_t n, char *dst, size_t *outlen) {
    size_t o = 0, i = 0;
    while (i < n) {
        char *e;
        unsigned long cs = strtoul(src + i, &e, 16);
        if (e == src + i) return 0;
        while ((size_t)(e - src) < n && *e != '\n') e++;
        i = (size_t)(e - src) + 1;
        if (cs == 0) break;
        if (i + cs > n) cs = (unsigned long)(n - i);
        memcpy(dst + o, src + i, cs);
        o += cs; i += cs;
        if (i < n && src[i] == '\r') i++;
        if (i < n && src[i] == '\n') i++;
    }
    *outlen = o;
    return 1;
}

typedef struct { char location[1024]; } Extra;

static int do_request(const char *method, const Url *u, const char *headers, const char *body, size_t blen,
                      NetResp *r, size_t maxbody, int timeout_ms, Extra *ex) {
    Conn c; memset(&c, 0, sizeof c); c.s = INVALID_SOCKET;
    int why = 0;
    c.s = tcp_connect(u->host, u->port, timeout_ms, &why);
    if (c.s == INVALID_SOCKET) {
        seterr(r, why == 1 ? "Не удаётся найти сервер (проблема с DNS или интернетом)" : "Нет соединения с сервером");
        return -1;
    }
    if (u->https && conn_tls_start(&c, u->host, timeout_ms, r->err, sizeof r->err)) { conn_close(&c); return -2; }

    SB req; sb_init(&req);
    sb_addf(&req, "%s %s HTTP/1.1\r\nHost: %s", method, u->path, u->host);
    if ((u->https && u->port != 443) || (!u->https && u->port != 80)) sb_addf(&req, ":%d", u->port);
    sb_add(&req, "\r\nUser-Agent: " APP_USER_AGENT "\r\nAccept: */*\r\nConnection: close\r\n");
    if (headers && *headers) sb_add(&req, headers);
    if (body) sb_addf(&req, "Content-Length: %u\r\n", (unsigned)blen);
    sb_add(&req, "\r\n");
    if (body && blen) sb_addn(&req, body, blen);
    int okw = req.p && conn_write(&c, (const unsigned char *)req.p, req.len);
    sb_free(&req);
    if (!okw) { seterr(r, "Ошибка отправки данных"); conn_close(&c); return -3; }

    SB in; sb_init(&in);
    size_t hdr_len = 0; long long clen = -1; int chunked = 0, complete = 0;
    unsigned char tmp[4096];
    size_t limit = maxbody + 65536;
    for (;;) {
        int n = conn_read(&c, tmp, sizeof tmp);
        if (n <= 0) { if (n < 0 && in.len == 0) { seterr(r, "Сервер не ответил"); sb_free(&in); conn_close(&c); return -4; } break; }
        if (!sb_addn(&in, (const char *)tmp, (size_t)n)) break;
        if (in.len > limit) { seterr(r, "Ответ сервера слишком большой"); sb_free(&in); conn_close(&c); return -5; }
        if (resp_complete(in.p, in.len, &hdr_len, &clen, &chunked)) { complete = 1; break; }
    }
    conn_close(&c);
    (void)complete;
    if (!in.p || !resp_complete(in.p, in.len, &hdr_len, &clen, &chunked)) {
        /* закрытие соединения как конец тела (нет Content-Length) */
        size_t hl = 0;
        const char *he = NULL;
        for (size_t i = 3; in.p && i < in.len; i++) if (in.p[i] == '\n' && in.p[i - 1] == '\r' && in.p[i - 2] == '\n' && in.p[i - 3] == '\r') { he = in.p + i + 1; break; }
        if (!he) { seterr(r, "Некорректный ответ сервера"); sb_free(&in); return -6; }
        hl = (size_t)(he - in.p); hdr_len = hl;
        if (clen >= 0 && (long long)(in.len - hl) < clen) { seterr(r, "Ответ сервера получен не полностью"); sb_free(&in); return -6; }
    }
    if (in.len < 12 || strncmp(in.p, "HTTP/1.", 7) != 0) { seterr(r, "Некорректный ответ сервера"); sb_free(&in); return -6; }
    r->status = atoi(in.p + 9);
    size_t vl; const char *lv = find_hdr(in.p, in.p + hdr_len, "Location", &vl);
    if (lv && ex) { size_t l = vl < sizeof ex->location - 1 ? vl : sizeof ex->location - 1; memcpy(ex->location, lv, l); ex->location[l] = 0; }

    size_t blen_out = in.len - hdr_len;
    char *out = (char *)malloc(blen_out + 1);
    if (!out) { sb_free(&in); seterr(r, "Недостаточно памяти"); return -7; }
    if (chunked) {
        size_t ol = 0;
        if (!dechunk(in.p + hdr_len, blen_out, out, &ol)) { free(out); sb_free(&in); seterr(r, "Ошибка разбора ответа"); return -6; }
        blen_out = ol;
    } else {
        if (clen >= 0 && (size_t)clen < blen_out) blen_out = (size_t)clen;
        memcpy(out, in.p + hdr_len, blen_out);
    }
    out[blen_out] = 0;
    sb_free(&in);
    if (blen_out > maxbody) { free(out); seterr(r, "Ответ сервера слишком большой"); return -5; }
    r->body = out; r->len = blen_out;
    return 0;
}

int net_request(const char *method, const char *url, const char *headers, const char *body, size_t blen,
                NetResp *r, size_t maxbody, int timeout_ms) {
    memset(r, 0, sizeof *r);
    char cur[1100];
    str_copy(cur, sizeof cur, url);
    for (int hop = 0; hop < 4; hop++) {
        Url u;
        if (!url_parse(cur, &u)) { seterr(r, "Некорректный адрес сервера"); return -10; }
        Extra ex; ex.location[0] = 0;
        net_free(r);
        int rc = do_request(method, &u, headers, body, blen, r, maxbody, timeout_ms, &ex);
        dlog("%s %s -> rc=%d status=%d %s", method, cur, rc, r->status, rc ? r->err : "");
        if (rc != 0) return rc;
        if ((r->status == 301 || r->status == 302 || r->status == 303 || r->status == 307 || r->status == 308) && ex.location[0]) {
            if (_strnicmp(ex.location, "http", 4) == 0) str_copy(cur, sizeof cur, ex.location);
            else {   /* относительный Location */
                char base[300];
                _snprintf(base, sizeof base, "%s://%s", u.https ? "https" : "http", u.host);
                if (ex.location[0] == '/') _snprintf(cur, sizeof cur, "%s%s", base, ex.location);
                else _snprintf(cur, sizeof cur, "%s/%s", base, ex.location);
            }
            continue;
        }
        return NET_OK;
    }
    seterr(r, "Слишком много перенаправлений");
    return -11;
}

/* ------------------------------------------------------------ для диагностики сети (netdiag.c) */
void net_wsa_init(void) { wsa_once(); }
SOCKET net_connect_socket(const char *host, int port, int timeout_ms) { int why = 0; return tcp_connect(host, port, timeout_ms, &why); }
