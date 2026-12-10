#ifndef NSKPC_SUPPORT_WORKPLACE_H
#define NSKPC_SUPPORT_WORKPLACE_H

#include "wpreport.h"

/* Отчёты о состоянии рабочего места (диагностика ПК).
 * Основной режим — служба NSKPCWorkplaceAgent (LocalSystem): работает независимо от вошедшего пользователя, RDP и GUI.
 * Резервный режим — GUI сам собирает и отправляет отчёт от имени текущего пользователя (collect_mode = "user"). */

/* Тихая отправка из трея (только когда службы нет/она не работает): kind — wp_kind_t. 0 = отправка не нужна/запущена, 1 = ошибка запуска. */
int workplace_maybe_send(int force);
int workplace_maybe_send_kind(int kind);

/* Режим «--wpreport» (устаревшие задачи планировщика): отчёты больше не отправляет, снимает старые задачи. */
int workplace_task_main(void);

/* ------------------------------------------------------------ настройки мониторинга (форма «Настройки»)
 * Хранятся в МАШИННОМ хранилище %ProgramData%\NSKPC\Settings\config.dat (общем для службы и всех пользователей); пока оно не создано
 * (служба не ставилась) — в settings.dat пользователя. Доступ через cfg_get/cfg_set, см. settings.c. Общий выключатель перекрывает все режимы. */
typedef enum { WP_MODE_STARTUP = 0, WP_MODE_DAILY = 1, WP_MODE_30MIN = 2 } wp_mode_t;

int  workplace_monitor_enabled(void);               /* общий переключатель «Вести мониторинг системы» */
void workplace_set_monitor_enabled(int on);

int  workplace_mode_enabled(wp_mode_t m);           /* режим включён И общий переключатель включён */
void workplace_set_mode(wp_mode_t m, int on);

/* Галочка «Автообновление» (по умолчанию включено). Всегда возвращает 0, если нет
 * (заполненного) computer_info.json — на неучтённых машинах автопроверка обновлений не идёт
 * вообще, независимо от сохранённого значения галочки. Ручная проверка через меню трея
 * этим не затрагивается. */
int  workplace_autoupdate_enabled(void);
void workplace_set_autoupdate_enabled(int on);

/* Служба сама перечитывает настройки; функция оставлена для совместимости и ничего не делает. */
void workplace_apply_schedule(void);
void workplace_first_run_setup(int allow_prompt);   /* установка службы: молча если уже admin, иначе — диалог согласия + настоящий UAC */

/* Машина считается «нашей» (учтённой), только если на ней лежит заполненный computer_info.json
 * (company_name непустой). На неучтённых машинах мониторинг и попытки получить права
 * администратора не выполняются вообще. */
int workplace_identified(void);

/* Точка входа «--setup» (развёртывание GPO/RMM или GUI через UAC): процесс уже с правами администратора. Проверяет computer_info.json,
 * создаёт машинное хранилище, переносит настройки 2.0.17, ставит/обновляет и запускает службу и ждёт состояния RUNNING.
 * 0 = ок, 1 = нет прав администратора, 2 = машина не учтена, 3 = ошибка SCM/служба не запустилась. */
int workplace_setup_main(void);
/* Запросить восстановление DHCP через установленную службу SYSTEM. */
int workplace_request_network_repair(void);

/* Точка входа «--service»: вызывается Service Control Manager'ом. Блокируется до остановки службы. */
int workplace_service_run(void);

/* Диалог UAC ("runas") + выполнение --setup. 1 = служба установлена и работает (раньше возвращалось 1 уже при согласии в UAC). */
int workplace_request_setup_elevation(void);

/* Общий запуск этого exe с параметром через UAC. */
typedef struct { int started; int uac_denied; int timed_out; unsigned long exit_code; unsigned long error; } WpElevResult;
int workplace_elevate(const wchar_t *params, unsigned long wait_ms, void (*on_started)(void *), void *ud, WpElevResult *r);

/* Служба NSKPCWorkplaceAgent (прав администратора не требуется). */
typedef enum { WPS_UNKNOWN = -1, WPS_NONE = 0, WPS_STOPPED = 1, WPS_START_PENDING = 2, WPS_RUNNING = 3, WPS_STOP_PENDING = 4, WPS_OTHER = 5 } wps_t;
int           workplace_service_state(void);
int           workplace_tasks_installed(void);        /* установлена ли служба */
unsigned long workplace_service_pid(void);            /* 0 = неизвестно */
int           workplace_service_try_start(unsigned long *err);
int           workplace_service_wait_running(unsigned long ms);
int           workplace_in_service(void);

/* Точка входа «--teardown»: останавливает и удаляет службу и снимает задачи планировщика старых версий. Машинные настройки и журналы остаются. */
int workplace_teardown_main(void);
int workplace_request_teardown_elevation(void);

/* ------------------------------------------------------------ ручная отправка (кнопка «Отправить отчёт сейчас»)
 * Блокирующий вызов — запускать в рабочем потоке. Этапы вызывает интерфейс:
 *   WPM_STAGE_AUTO    — без UAC: служба работает -> через неё; иначе вернуть WPM_OUT_NEED_*;
 *   WPM_STAGE_ELEVATE — после согласия пользователя: один UAC (--setup), затем отправка через службу; при неудаче — резервный режим;
 *   WPM_STAGE_USER    — резервная отправка из GUI от имени пользователя (fb — причина перехода, WPM_FB_*). */
enum { WPM_STAGE_AUTO = 0, WPM_STAGE_ELEVATE = 1, WPM_STAGE_USER = 2 };
enum { WPM_OUT_OK_SYSTEM = 1, WPM_OUT_OK_USER = 2, WPM_OUT_FAILED = 3, WPM_OUT_NEED_INSTALL = 4, WPM_OUT_NEED_START = 5, WPM_OUT_NEED_UPDATE = 6 };
enum { WPM_FB_NONE = 0, WPM_FB_UAC_DENIED = 1, WPM_FB_INSTALL_FAILED = 2, WPM_FB_DECLINED = 3 };
enum { WPM_PH_CHECK = 1, WPM_PH_SVC_RUNNING = 2, WPM_PH_ELEVATE = 3, WPM_PH_INSTALL = 4, WPM_PH_COLLECT = 5, WPM_PH_SEND = 6 };
typedef struct {
    int  outcome;            /* WPM_OUT_* */
    int  via;                /* 0 = служба (SYSTEM), 1 = GUI от пользователя, 2 = GUI от администратора */
    int  fallback;           /* WPM_FB_*: почему отправка пошла в резервном режиме */
    int  http;
    int  retry;              /* 1 = служба сохранила задание и повторит отправку сама */
    int  smart_missing;      /* число дисков без SMART (резервный режим) */
    char reason[32];         /* код причины (см. wpreport.h) */
} WpManualResult;
typedef void (*WpManualProgress)(void *ud, int phase);   /* WPM_PH_*; вызывается из рабочего потока */
void workplace_manual_report(int stage, int fb, WpManualProgress cb, void *ud, WpManualResult *out);

#endif
