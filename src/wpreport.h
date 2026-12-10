/*
 * Общий движок отчёта о рабочем месте: сбор -> JSON -> метаданные режима -> отправка -> результат.
 * Им пользуются и служба (SYSTEM), и GUI (резервная отправка и ручной запуск без службы).
 * Отличаются только контекст (права) и источник состояния.
 */
#ifndef NSKPC_WPREPORT_H
#define NSKPC_WPREPORT_H

#include "app.h"

typedef enum { WPK_STARTUP = 0, WPK_DAILY = 1, WPK_30MIN = 2, WPK_MANUAL = 3 } wp_kind_t;   /* 0..2 совпадают с wp_mode_t */
typedef enum { WPC_SYSTEM = 0, WPC_ADMIN = 1, WPC_USER = 2 } wp_ctx_t;
typedef enum { WPR_OK = 0, WPR_SKIPPED, WPR_BUSY, WPR_TRANSIENT, WPR_PERMANENT, WPR_COLLECT_FAIL, WPR_NOT_IDENTIFIED, WPR_CANCELLED } wp_result_t;
typedef enum { WPP_IDLE = 0, WPP_COLLECTING = 1, WPP_SENDING = 2, WPP_DONE = 3 } wp_phase_t;

typedef struct {
    int cim_ok;                     /* 1 = WMI ROOT\CIMV2 подключился */
    int wmi_ok, wmi_fail, wmi_timeouts;
    int disks, smart_ok, nvme_ok, smart_missing;
} WpCollectStats;

typedef struct {
    int  result;                    /* wp_result_t */
    int  http;                      /* последний HTTP-код (0 — не было ответа) */
    int  attempts;                  /* число HTTP-попыток */
    char reason[32];                /* короткий код: ok, no_info, monitor_off, mode_off, busy, collect, wmi_unavailable, too_large,
                                       no_network, tls, http_5xx, http_408, http_429, http_403, http_NNN, rejected, cancelled */
    char detail[160];               /* для журнала, без секретов */
    WpCollectStats st;
    unsigned collect_ms;
    unsigned long json_len;
} WpRunResult;

typedef void (*WpProgressFn)(void *ud, int phase);          /* phase — wp_phase_t; вызывается из потока сбора */
typedef struct {
    wp_kind_t kind;
    wp_ctx_t  ctx;
    WpProgressFn progress; void *ud;
    HANDLE cancel;                  /* событие отмены (останов службы); может быть NULL */
    int allow_partial;              /* 1 = отправлять даже если WMI недоступен (иначе — повторить позже) */
} WpRunOpts;

void wpr_run(const WpRunOpts *o, WpRunResult *r);                  /* блокирующий вызов; не более одного одновременно в процессе */
const char *wpr_kind_name(wp_kind_t k);                             /* startup / daily / 30min / manual */
const char *wpr_ctx_name(wp_ctx_t c);                               /* SYSTEM / ADMIN / USER */

/* Состояние отправки (метки времени, отложенный отчёт). SYSTEM — %ProgramData%\NSKPC\State\state.dat, иначе — папка пользователя. */
typedef struct {
    long long ok_auto, ok_startup, ok_manual;       /* время последней успешной отправки (автоматической / стартовой / ручной) */
    long long auto_next;                            /* не раньше этого времени пробовать автоматический отчёт снова */
    int       auto_tries;
    char      pend_kind[12];                        /* "", "startup" или "manual" — отчёт, который ещё надо доставить */
    long long pend_created, pend_next;
    int       pend_tries;
} WpState;
void wpst_load(wp_ctx_t ctx, WpState *s);
void wpst_save(wp_ctx_t ctx, const WpState *s);

/* ---- реализовано в workplace.c ---- */
int wp_collect_json_ex(char **out, size_t *outlen, WpCollectStats *st);   /* 1 = JSON собран (возможно, неполный) */
int wp_is_admin(void);

#endif
