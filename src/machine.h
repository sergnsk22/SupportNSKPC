/*
 * Машинное хранилище NSKPC: %ProgramData%\NSKPC\
 *
 *   NSKPC\             SYSTEM и Администраторы — полный доступ, обычные пользователи — только чтение
 *   NSKPC\Settings\    машинные настройки мониторинга (config.dat): пользователи могут менять (через GUI)
 *   NSKPC\State\       состояние службы (метки отправки, отложенный отчёт): пользователи только читают
 *   NSKPC\Logs\        журналы службы: пользователи только читают
 *
 * Служба SYSTEM и графический интерфейс читают и пишут одни и те же настройки (config.dat), поэтому служба
 * больше не зависит от того, кто вошёл в Windows. Каталоги создаёт и защищает только служба или процесс
 * с правами администратора (--setup); GUI от обычного пользователя их не создаёт (защита от подмены каталога).
 */
#ifndef NSKPC_MACHINE_H
#define NSKPC_MACHINE_H

#include <stddef.h>
#include <wchar.h>

/* ----------------------------------------------------------------- каталоги */
int  machine_root(wchar_t *out, size_t n);                          /* %ProgramData%\NSKPC\ (с \ на конце); 0 = не удалось определить */
int  machine_subdir(const wchar_t *name, wchar_t *out, size_t n);   /* корень + name + \ ; 0 = ошибка */
int  machine_log_dir(wchar_t *out, size_t n);                       /* ...\Logs\ , 1 только если каталог уже существует */
int  machine_state_dir(wchar_t *out, size_t n);                     /* ...\State\ , 1 только если каталог уже существует */
int  machine_init(void);                                            /* ТОЛЬКО SYSTEM/администратор: создать каталоги, задать ACL; 1 = готово */
int  machine_secure_dir(const wchar_t *path);                       /* создать/защитить произвольный каталог (SYSTEM+Admins — всё, Users — чтение); 1 = ок */

/* ----------------------------------------------------------------- машинные настройки (Settings\config.dat) */
/* Ключи: wp_monitor, wp_mode_startup, wp_mode_daily, wp_mode_30min, autoupdate. Значения только "0"/"1". */
int         mcfg_is_key(const char *key);
int         mcfg_active(void);                                      /* 1 = машинное хранилище создано (служба/--setup уже отработали) */
const char *mcfg_get(const char *key, const char *def);             /* def, если ключа в машинной конфигурации нет */
int         mcfg_set(const char *key, const char *value);           /* 1 = записано; 0 = хранилища нет/нет доступа (вызывающий пишет в settings.dat) */
void        mcfg_import_missing(const char *key, const char *value);/* перенос значения из settings.dat пользователя, если ключ ещё не задан */
int         mcfg_migrate_profiles(void);                            /* служба/админ: один раз просмотреть профили, перенести настройки 2.0.17; число перенесённых ключей */
void        mcfg_summary(char *out, size_t n);                      /* для журнала: "monitor=1 startup=1 daily=1 30min=0 autoupdate=1" */

/* ----------------------------------------------------------------- маленький key=value-файл (состояние) */
#define KVS_MAX 40
typedef struct { char k[32]; char v[96]; } KvPair;
typedef struct { KvPair p[KVS_MAX]; int n; } KvSet;
#define KVS_OK       1
#define KVS_ABSENT   0
#define KVS_CORRUPT (-1)
int         kvs_load(const wchar_t *path, KvSet *s);                /* KVS_OK / KVS_ABSENT / KVS_CORRUPT (s в любом случае валиден) */
int         kvs_save(const wchar_t *path, const KvSet *s, const char *header);
const char *kvs_get(const KvSet *s, const char *k, const char *def);
long long   kvs_get_ll(const KvSet *s, const char *k, long long def);
void        kvs_set(KvSet *s, const char *k, const char *v);
void        kvs_set_ll(KvSet *s, const char *k, long long v);
void        kvs_del(KvSet *s, const char *k);

#endif
