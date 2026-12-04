#ifndef NSKPC_SUPPORT_WORKPLACE_H
#define NSKPC_SUPPORT_WORKPLACE_H

/* Тихий фоновый сбор быстрого состояния рабочего места.
 * Ничего не показывает пользователю и не создаёт заявок.
 * 0 = отправка не нужна/успешна, 1 = была ошибка (подробности в support.log). */
int workplace_maybe_send(int force);

/* Режим «--wpreport»: запускается задачей планировщика от SYSTEM — собирает отчёт и сам отправляет его на сервер. */
int workplace_task_main(void);

/* ------------------------------------------------------------ настройки мониторинга (форма «Настройки»)
 * Хранятся в settings.dat пользователя (cfg_get/cfg_set). Общий выключатель перекрывает все режимы. */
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

/* Привести задачи планировщика (ONLOGON/DAILY) в соответствие с текущими настройками.
 * Срабатывает, только если сейчас есть права администратора — иначе без изменений
 * (они применятся сами при следующем сборе, выполненном с правами администратора). */
void workplace_apply_schedule(void);
void workplace_first_run_setup(int allow_prompt);   /* установка службы: молча если уже admin, иначе — диалог согласия + настоящий UAC (см. комментарий в workplace.c) */

/* Машина считается «нашей» (учтённой), только если на ней лежит заполненный computer_info.json
 * (company_name непустой). На неучтённых машинах мониторинг и попытки получить права
 * администратора не выполняются вообще — ни фоново, ни по задаче планировщика. */
int workplace_identified(void);

/* Точка входа «--setup»: вызывается ОДИН РАЗ самим процессом развёртывания (GPO/RMM/ручная
 * установка администратором), который и так уже выполняется с правами администратора в момент
 * раскладки computer_info.json и exe на машину. Проверяет, что computer_info.json уже на месте
 * и заполнен, и если да — регистрирует и запускает службу Windows (SYSTEM), без паролей,
 * без обхода UAC и без задач планировщика. Возвращает 0 при успехе, 1 — нет прав администратора,
 * 2 — машина не учтена (нет/не заполнен computer_info.json), 3 — ошибка SCM. */
int workplace_setup_main(void);
/* Запросить восстановление DHCP через установленную службу SYSTEM. */
int workplace_request_network_repair(void);

/* Точка входа «--service»: вызывается Service Control Manager'ом (SCM) самим Windows, когда
 * служба стартует. Блокируется внутри (StartServiceCtrlDispatcherW) до остановки службы. */
int workplace_service_run(void);

/* Показывает обычный системный диалог UAC (ShellExecute "runas") и, если пользователь подтвердил,
 * тут же выполняет --setup с настоящими правами администратора. Возвращает 1, если пользователь
 * согласился (UAC подтверждён), 0 — если отказался/произошла ошибка. Никаких паролей. */
int workplace_request_setup_elevation(void);

/* Установлена ли сейчас служба (SCM, NSKPCWorkplaceAgent). Лёгкий опрос через Service Control
 * Manager, прав администратора не требует (в отличие от былого опроса schtasks). */
int workplace_tasks_installed(void);

/* Точка входа «--teardown»: останавливает и удаляет службу. Заодно, на всякий случай, снимает
 * задачи планировщика от старых версий, если они остались. Требует, чтобы вызывающий процесс
 * уже был elevated (как и --setup) — иначе ничего не делает. */
int workplace_teardown_main(void);

/* То же самое, что workplace_request_setup_elevation(), но для удаления: обычный UAC,
 * затем --teardown. */
int workplace_request_teardown_elevation(void);

#endif
