#include <stdlib.h>
#include <string.h>
#include "jsonw.h"

static int jb_grow(JB *j, size_t add) {
    if (j->err) return 0;
    if (j->len + add + 1 > j->cap) {
        size_t nc = j->cap ? j->cap : 4096; char *np;
        while (nc < j->len + add + 1) nc *= 2;
        np = (char *)realloc(j->p, nc);
        if (!np) { j->err = 1; return 0; }
        j->p = np; j->cap = nc;
    }
    return 1;
}
static void jb_put(JB *j, const char *s, size_t n) {
    if (!jb_grow(j, n)) return;
    memcpy(j->p + j->len, s, n); j->len += n; j->p[j->len] = 0;
}
static void jb_puts(JB *j, const char *s) { jb_put(j, s, strlen(s)); }

void jb_init(JB *j) { memset(j, 0, sizeof *j); }
void jb_free(JB *j) { free(j->p); memset(j, 0, sizeof *j); }

/* перед значением: запятая, если это не первый элемент контейнера, и ключ (если есть) */
static void jb_pre(JB *j, const char *key) {
    if (j->depth > 0) {
        if (j->started[j->depth - 1]) jb_puts(j, ",");
        j->started[j->depth - 1] = 1;
    }
    if (key) {
        const char *k = key;
        jb_puts(j, "\"");
        for (; *k; k++) { if (*k == '"' || *k == '\\') jb_put(j, "\\", 1); jb_put(j, k, 1); }    /* ключи у нас ASCII-константы */
        jb_puts(j, "\":");
    }
}

static void jb_utf8_esc(JB *j, const char *u, size_t n) {
    size_t i; static const char hx[] = "0123456789abcdef";
    jb_puts(j, "\"");
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)u[i];
        switch (c) {
        case '"': jb_puts(j, "\\\""); break;
        case '\\': jb_puts(j, "\\\\"); break;
        case '\b': jb_puts(j, "\\b"); break;
        case '\f': jb_puts(j, "\\f"); break;
        case '\n': jb_puts(j, "\\n"); break;
        case '\r': jb_puts(j, "\\r"); break;
        case '\t': jb_puts(j, "\\t"); break;
        default:
            if (c < 0x20) { char b[7] = "\\u00"; b[4] = hx[c >> 4]; b[5] = hx[c & 15]; b[6] = 0; jb_puts(j, b); }
            else jb_put(j, (const char *)&c, 1);
        }
    }
    jb_puts(j, "\"");
}

void jb_a(JB *j, const char *key, const char *utf8) { jb_pre(j, key); jb_utf8_esc(j, utf8 ? utf8 : "", utf8 ? strlen(utf8) : 0); }

void jb_s(JB *j, const char *key, const wchar_t *w) {
    char *buf; size_t n = 0, i = 0, cap;
    if (!w) w = L"";
    cap = wcslen(w) * 4 + 1;
    buf = (char *)malloc(cap);
    if (!buf) { j->err = 1; return; }
    while (w[i]) {
        unsigned long cp = (unsigned long)w[i++];
        if (sizeof(wchar_t) == 2 && cp >= 0xD800 && cp <= 0xDBFF && w[i] >= 0xDC00 && w[i] <= 0xDFFF) {        /* суррогатная пара UTF-16 */
            cp = 0x10000UL + ((cp - 0xD800UL) << 10) + ((unsigned long)w[i] - 0xDC00UL); i++;
        } else if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;                                                 /* одиночный суррогат */
        if (cp < 0x80) buf[n++] = (char)cp;
        else if (cp < 0x800) { buf[n++] = (char)(0xC0 | (cp >> 6)); buf[n++] = (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) { buf[n++] = (char)(0xE0 | (cp >> 12)); buf[n++] = (char)(0x80 | ((cp >> 6) & 0x3F)); buf[n++] = (char)(0x80 | (cp & 0x3F)); }
        else { buf[n++] = (char)(0xF0 | (cp >> 18)); buf[n++] = (char)(0x80 | ((cp >> 12) & 0x3F)); buf[n++] = (char)(0x80 | ((cp >> 6) & 0x3F)); buf[n++] = (char)(0x80 | (cp & 0x3F)); }
    }
    jb_pre(j, key); jb_utf8_esc(j, buf, n);
    free(buf);
}

void jb_u(JB *j, const char *key, unsigned long long v) {
    char b[24]; int i = 23; b[23] = 0;
    if (!v) b[--i] = '0';
    while (v) { b[--i] = (char)('0' + (int)(v % 10)); v /= 10; }
    jb_pre(j, key); jb_puts(j, b + i);
}
void jb_i(JB *j, const char *key, long long v) {
    if (v < 0) { jb_pre(j, key); jb_puts(j, "-"); { unsigned long long u = (unsigned long long)(-(v + 1)) + 1ULL; char b[24]; int i = 23; b[23] = 0; while (u) { b[--i] = (char)('0' + (int)(u % 10)); u /= 10; } jb_puts(j, b + i); } }
    else jb_u(j, key, (unsigned long long)v);
}
void jb_b(JB *j, const char *key, int v) { jb_pre(j, key); jb_puts(j, v ? "true" : "false"); }
void jb_null(JB *j, const char *key) { jb_pre(j, key); jb_puts(j, "null"); }

static void jb_open(JB *j, const char *key, char c) {
    jb_pre(j, key);
    jb_put(j, &c, 1);
    if (j->depth < JB_MAXDEPTH) { j->started[j->depth] = 0; j->kind[j->depth] = c; }
    j->depth++;
}
void jb_obj(JB *j, const char *key) { jb_open(j, key, '{'); }
void jb_arr(JB *j, const char *key) { jb_open(j, key, '['); }
void jb_end(JB *j) {
    if (j->depth <= 0) return;
    j->depth--;
    jb_puts(j, (j->depth < JB_MAXDEPTH && j->kind[j->depth] == '[') ? "]" : "}");
}
