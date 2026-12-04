#ifndef NSKPC_SUPPORT_JSONW_H
#define NSKPC_SUPPORT_JSONW_H
#include <stddef.h>
#include <wchar.h>
#define JB_MAXDEPTH 16
typedef struct { char *p; size_t len, cap; int depth; unsigned char started[JB_MAXDEPTH]; char kind[JB_MAXDEPTH]; int err; } JB;
void jb_init(JB *j); void jb_free(JB *j); void jb_obj(JB *j, const char *key); void jb_arr(JB *j, const char *key); void jb_end(JB *j);
void jb_s(JB *j, const char *key, const wchar_t *v); void jb_a(JB *j, const char *key, const char *utf8);
void jb_u(JB *j, const char *key, unsigned long long v); void jb_i(JB *j, const char *key, long long v);
void jb_b(JB *j, const char *key, int v); void jb_null(JB *j, const char *key);
#endif
