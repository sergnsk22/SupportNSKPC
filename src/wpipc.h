/*
 * IPC GUI <-> служба NSKPCWorkplaceAgent: Named Pipe \\.\pipe\NSKPCWorkplaceAgent.
 * Протокол: короткие ASCII-строки "NSKPC-WP1 <КОМАНДА>". Допустимо ровно три команды:
 *   PING          — проверка связи;
 *   SEND          — отправить отчёт сейчас (единственное действие, доступное обычному пользователю);
 *   STATUS <id>   — состояние задания.
 * Произвольных команд, путей, программ и параметров протокол не содержит; всё остальное отвергается (ERR BADCMD).
 */
#ifndef NSKPC_WPIPC_H
#define NSKPC_WPIPC_H

#include "app.h"

#define WPIPC_NAME L"\\\\.\\pipe\\NSKPCWorkplaceAgent"

typedef struct {
    unsigned id;
    int known;            /* 1 = задание известно службе */
    int phase;            /* wp_phase_t */
    int result;           /* wp_result_t (при phase == WPP_DONE) */
    int http;
    char reason[32];
} WpIpcStatus;

enum { WPI_STARTED = 1, WPI_BUSY = 0, WPI_COOLDOWN = -1, WPI_REFUSED = -2 };
typedef struct {
    int  (*start_manual)(unsigned *job_id, int *retry_after_sec);   /* WPI_*; вызывается из потока сервера, должна быть быстрой */
    void (*get_status)(unsigned job_id, WpIpcStatus *st);
} WpIpcOps;

/* сервер (в службе) */
int  wpipc_server_start(const WpIpcOps *ops, HANDLE stop_event);   /* 1 = запущен */
void wpipc_server_stop(void);

/* клиент (в GUI): 1 = ответ получен */
int  wpipc_request(const char *cmd, char *resp, size_t n, DWORD timeout_ms);

#endif
