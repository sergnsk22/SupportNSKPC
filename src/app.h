/*
 * NSKPC Support — клиентское приложение для подачи заявок в техподдержку.
 * Чистый Win32 (C99), 32 бита, Windows XP SP2+ ... Windows 11.
 */
#ifndef NSKPC_APP_H
#define NSKPC_APP_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif
#ifndef WINVER
#define WINVER 0x0501
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <stddef.h>
#include <stdint.h>
#include "jsonw.h"

/* ------------------------------------------------------------------ настройки сборки */
#ifndef APP_VERSION
#define APP_VERSION "2.0.20"            /* только цифры и точки: сравнивается числом по частям */
#endif
#ifndef APP_SERVER
#define APP_SERVER "https://154pk.ru"  /* база для API заявок и файлов обновлений (можно переопределить в support.ini) */
#endif
#ifndef APP_KEY
#define APP_KEY "dev-key-change-me"    /* ключ клиента: передаётся только при сборке (make APP_KEY=...), в репозитории не хранится */
#endif
#define API_PATH     "/api_client.php"
#define UPDATE_PATH  "/support/update.json"
#define APP_TITLE    L"Поддержка NSKPC"
#define APP_USER_AGENT "NSKPC-Support/" APP_VERSION

/* ------------------------------------------------------------------ util.c */
typedef struct { char *p; size_t len, cap; } SB;          /* простой построитель строк (UTF-8) */
void   sb_init(SB *s);
void   sb_free(SB *s);
int    sb_add(SB *s, const char *str);
int    sb_addn(SB *s, const char *str, size_t n);
int    sb_addf(SB *s, const char *fmt, ...);
int    sb_json_str(SB *s, const char *utf8);               /* добавляет "..." с экранированием; битые байты UTF-8 заменяет на ? */
int    utf8_valid(const char *s);                          /* 1 = строка — корректный UTF-8 */

char    *w2u(const wchar_t *w);                            /* malloc: UTF-16 -> UTF-8 */
wchar_t *u2w(const char *u);                               /* malloc: UTF-8 -> UTF-16 */
void     w2u_buf(const wchar_t *w, char *out, size_t outsz);
void     u2w_buf(const char *u, wchar_t *out, size_t outsz);

int  file_read(const wchar_t *path, char **out, size_t *len, size_t maxlen);
int  file_write_atomic(const wchar_t *path, const void *data, size_t len);
void app_dir(wchar_t *out, size_t n);                      /* папка exe, с \ на конце */
void exe_path(wchar_t *out, size_t n);
void data_dir(wchar_t *out, size_t n);                     /* %APPDATA%\NSKPC\Support\ (создаётся) */
int  special_folder(int csidl, wchar_t *out);              /* SHGetFolderPathW через GetProcAddress */

int  json_get_str(const char *json, const char *key, char *out, size_t outsz);   /* "key":"value" на любом уровне; 1 = найдено */
int  json_get_int(const char *json, const char *key, long long *out);
int  ver_cmp(const char *a, const char *b);                /* числовое сравнение 1.10.0 > 1.9.9 */
void hex_encode(const unsigned char *in, size_t n, char *out);   /* out: 2n+1 */
void trim_inplace(char *s);
void str_copy(char *dst, size_t n, const char *src);
void make_req_id(char out[40]);
void dlog(const char *fmt, ...);
void ulog(const char *fmt, ...);
void nlog(const char *fmt, ...);                           /* журнал диагностики сети и действий с прокси: netdiag.log */                           /* журнал обновлений (всегда включён): %APPDATA%\NSKPC\Support\update.log */                           /* лог в файл, только если есть debug=1 в support.ini */
void wlog(const char *fmt, ...);                           /* журнал отчётов о рабочем месте (workplace.log): пишется всегда; служба — в %ProgramData%\NSKPC\Logs */
void log_set_machine_mode(int on);                         /* служба: все журналы — в %ProgramData%\NSKPC\Logs и всегда включены */
int  log_machine_mode(void);

/* ------------------------------------------------------------------ settings.c: support.ini (рядом с exe, правит админ) и settings.dat (данные клиента) */
/* Локальный список поданных заявок (%APPDATA%\\NSKPC\\Support\\tickets.local): пока он пуст, сервер о заявках не опрашивается */
typedef struct { char id[48]; long long created; int state; char status[48]; char title[200]; } LocalTk;
#define TK_LOCAL_MAX 25
void tk_store_init(void);
int  tk_local_load(LocalTk *a, int max);                 /* число записей */
void tk_local_save(const LocalTk *a, int n);
void tk_local_add(const char *id, const char *title);    /* вызывается после успешной отправки заявки */
void  cfg_load(void);
const char *cfg_admin(const char *key, const char *def);   /* support.ini */
const char *cfg_get(const char *key, const char *def);     /* данные клиента: имя, телефон, организация... */
void  cfg_set(const char *key, const char *value);         /* сразу пишет на диск */
const char *cfg_server(void);
int   log_enabled(void);                                    /* 1 = пишется support.log (переключатель «Вести журнал работы» или debug=1 в support.ini) */
int   log_forced(void);                                     /* 1 = журнал включён администратором (debug=1) и в настройках не выключается */
void  log_set_enabled(int on);                              /* переключатель в «Настройках»; хранится в settings.dat (ключ debug_log) */

/* ------------------------------------------------------------------ net.c: HTTP/HTTPS (TLS 1.2 на mbedTLS — на XP системный SChannel не умеет TLS 1.2) */
typedef struct {
    int    status;         /* HTTP-код */
    char  *body;           /* malloc, всегда завершён нулём */
    size_t len;
    char   err[160];       /* человекочитаемая причина при ошибке сети */
} NetResp;
#define NET_OK 0
int  net_request(const char *method, const char *url, const char *headers,
                 const char *body, size_t blen, NetResp *r, size_t maxbody, int timeout_ms);
void net_free(NetResp *r);
int  net_tcp_probe(const char *host, int port, int timeout_ms);   /* 1 = соединение установилось */

/* ------------------------------------------------------------------ shots.c: скриншот области экрана или окна */
typedef struct { unsigned char *data; size_t len; char mime[16]; int w, h; HBITMAP thumb; int tw, th; } Shot;
int  shot_capture(HWND hide_wnd, Shot *out);   /* прячет окно, показывает выбор области/окна; 1 = снято, 0 = отмена */
void shot_free(Shot *s);
void shot_copy(Shot *dst, const Shot *src);    /* глубокая копия данных (без миниатюры) */

/* ------------------------------------------------------------------ netdiag.c: диагностика подключения */
enum { NS_WAIT = 0, NS_RUN, NS_OK, NS_WARN, NS_FAIL };
#define ND_STEPS 7
typedef struct { int idx, state; char title[72]; char detail[220]; } DiagStep;
typedef struct { int verdict; char summary[420]; char report[1500]; int proxy_disabled; int deep; } DiagResult;   /* verdict: NS_OK/NS_WARN/NS_FAIL; deep=0 — проверка без прав администратора (упрощённая) */
typedef void (*DiagStepCb)(void *ctx, const DiagStep *s);
void netdiag_run(DiagStepCb cb, void *ctx, DiagResult *res);     /* блокирующий вызов (до ~40 с при мёртвой сети) — запускать в потоке */
void netdiag_cli(int quiet);                                      /* --netdiag: отчёт в файл/окно без интерфейса заявки */
int  netdiag_last_report(char *out, size_t n);                    /* текст последней проверки (если ей меньше 30 минут); 1 = есть */

/* ------------------------------------------------------------------ sysinfo.c */
typedef struct {
    char company[96], company_full[192], computer[96];
    int  from_file;
} CompanyInfo;
void sysinfo_company(CompanyInfo *ci);
void sysinfo_anydesk_id(char *out, size_t n);
void sysinfo_rustdesk_id(char *out, size_t n);
void sysinfo_rustdesk_trace(char *out, size_t n);          /* что пробовали при поиске ID (для --diag) */
void sysinfo_hostname(char *out, size_t n);
void sysinfo_local_ips(char *out, size_t n);
void sysinfo_os(char *out, size_t n);
void sysinfo_specs_brief(char *out, size_t n);   /* CPU/ОЗУ/диски без прав администратора — для галочки «характеристики ПК» */

/* workplace.c: тихий фоновый сбор конфигурации для сотрудников */
int workplace_maybe_send(int force);
int  launch_remote_tool(int which);                        /* 0 = RustDesk, 1 = AnyDesk; 1 = запущено */

/* ------------------------------------------------------------------ request.c: сбор данных и отправка заявки */
typedef struct {
    char name[128], phone[48], issue[3200], company[192];
    int nshots; Shot shots[3];                  /* скриншоты, загружаются после создания заявки */
    int attach_specs;                           /* галочка «Приложить характеристики ПК» */
} Ticket;
typedef struct { int ok; char message[256]; char task_id[64]; int shots_total, shots_ok; } SendResult;
int request_attach(const char *task_id, const Shot *s, char *err, size_t errsz);   /* загрузить скриншот в заявку; 1 = ок */
void request_send(const Ticket *t, const char *req_id, SendResult *res);   /* блокирующий вызов — запускать в потоке */
int  request_tickets(char **body, char *err, size_t errsz);               /* список заявок этого ПК (JSON); 1 = успех, body — malloc */
int  request_cancel_ticket(const char *task_id, char *err, size_t errsz); /* отменить свою заявку в YouGile */
void diag_run(int quiet);                                                  /* SupportNSKPC.exe --diag: отчёт для администратора */

/* ------------------------------------------------------------------ update.c */
typedef struct {
    char version[32], url[512], sha256[80], notes[256];
    long long size;
    char rel[512], sig[700];                    /* url и подпись как в update.json: для повторной проверки копии в профиле */
} UpdInfo;
void upd_user_root(wchar_t *out, size_t n);    /* util.c: %LOCALAPPDATA%\\NSKPC\\app\\ — копии программы для обновления без прав */
int  upd_in_user_copy(void);                   /* util.c: 1 = этот exe запущен из такой копии */
int  upd_user_handoff(const wchar_t *args, int hidden);   /* запустить более новую проверенную копию из профиля; 1 = запущена, этому процессу пора выйти */
void upd_sync_copies(void);                    /* служба: заменить старые копии (C:\\NSKPC, автозапуск HKLM) своей версией */
int  upd_restart_if_replaced(void);            /* трей: файл на диске уже новее — запустить его; 1 = пора выйти */
int  app_autostart_machine_path(int i, wchar_t *out, size_t n);   /* main.c: путь из i-й записи Run в HKLM; -1 = записи кончились */
int  upd_service_update(void);                 /* для службы: проверить, скачать, заменить свой exe; 1 = заменён, нужно завершиться */
int  upd_check(UpdInfo *u);                     /* 1 = есть новая версия, 0 = актуальна, <0 = ошибка */
int  upd_stage(const UpdInfo *u);               /* скачать+проверить -> exe.new; 1 = готово */
int  upd_staged_ready(void);
int  upd_apply_and_restart(int start_hidden, int manual, char *why, size_t whysz);   /* подменить exe и перезапуститься; 1 = процесс нужно завершить, 0 = не вышло (why — причина) */
int  upd_startup_should_apply(int failed_flag); /* при запуске: есть ли уже скачанная новая версия */
int  upd_recent_failure(const char *ver);       /* 1 = эту версию уже пытались поставить и не вышло (<24 ч назад) */
void upd_fail_clear(void);
unsigned long upd_last_failure_code(void);
int  upd_helper_main(const wchar_t *cmdline);   /* режим --finish-update: копирует себя поверх основного exe и запускает его */
void upd_cleanup_legacy(void);                  /* отложенная уборка хвостов старого апдейтера (updater.bat, update_temp) */
int  upd_cleanup_old(void);                     /* удалить *.old, *.new и хвосты старого Python-приложения; 1 = запуск после старого апдейтера */

/* ------------------------------------------------------------------ ui.c */
void ui_init(HINSTANCE hi);
void ui_show_netcheck(void);                    /* открыть окно сразу на проверке подключения */
HWND ui_show(void);                             /* создать (если нет) и показать окно */
void ui_close(void);                            /* уничтожить окно (освобождает GDI+ и память) */
HWND ui_hwnd(void);
void ui_set_update_state(const wchar_t *text);  /* строка статуса обновления в подвале (NULL = убрать) */

/* ------------------------------------------------------------------ main.c */
#define WM_APP_SENT   (WM_APP + 10)             /* поток отправки -> окно: lParam = SendResult* (освободить) */
#define WM_APP_NETCHK (WM_APP + 11)             /* диагностика закончена -> окно: lParam = DiagResult* (освободить) */
#define WM_APP_NETSTEP (WM_APP + 14)            /* шаг диагностики -> окно: lParam = DiagStep* (освободить) */
#define WM_APP_TICKETS (WM_APP + 13)            /* поток запроса списка заявок -> окно: lParam = TkResult* */
#define WM_APP_CAPTURE (WM_APP + 15)            /* начать выбор области/окна: wParam = 0 (в новую заявку) / 1 (в существующую), lParam = индекс заявки */
#define WM_APP_ATTACHED (WM_APP + 16)           /* результат загрузки скриншота в заявку: lParam = AttachResult* */
#define WM_APP_CANCELLED (WM_APP + 17)          /* результат отмены заявки -> окно: lParam = CancelResult* */
#define WM_APP_UPD    (WM_APP + 12)             /* результат проверки/загрузки обновления -> скрытое окно */
#define WM_APP_REPORT (WM_APP + 19)            /* ручная отправка отчёта: wParam = 0 (шаг, lParam = фаза) / 1 (итог, lParam = WpManualResult*, освободить) */
#define WM_APP_ELEV   (WM_APP + 18)             /* результат запроса UAC на установку задач: wParam = 1 (согласился) / 0 (отказ/ошибка) */
void app_trim_memory(void);
int  app_autostart_ensure(void);   /* main.c: запись автозапуска значка в трее (Run). 0 = не удалось/пропущено, 1 = рабочая запись уже есть, 2 = создана или исправлена */
void app_window_closed(void);
void app_post_update_check(void);

#endif
