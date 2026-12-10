/*
 * Named Pipe между GUI и службой (см. wpipc.h).
 * Защита: пайп доступен только локальным аутентифицированным пользователям (сетевой вход и анонимные клиенты запрещены, удалённые
 * клиенты отвергаются флагом PIPE_REJECT_REMOTE_CLIENTS); команды разбираются строго; на запрос отправки есть защита от повторов
 * (см. workplace.c). Клиент открывает пайп с SECURITY_IDENTIFICATION (сервер не может выполнять действия от имени клиента) и, где это
 * возможно, сверяет PID сервера с PID службы.
 */
#include "app.h"
#include "wpipc.h"
#include "wpreport.h"
#include "workplace.h"
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WP_PROTO "NSKPC-WP1 "
#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif
#ifndef FILE_FLAG_FIRST_PIPE_INSTANCE
#define FILE_FLAG_FIRST_PIPE_INSTANCE 0x00080000
#endif
/* Запрет сетевого входа и анонимных; SYSTEM и администраторы — полный доступ; вошедшие пользователи — чтение/запись. */
#define WP_PIPE_SDDL L"D:(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"

static int io_wait(HANDLE h, OVERLAPPED *ov, DWORD timeout, HANDLE stop, DWORD *got) {   /* 1 = операция завершилась успешно */
    HANDLE w[2]; DWORD n = 0, r, dummy = 0;
    w[n++] = ov->hEvent; if (stop) w[n++] = stop;
    r = WaitForMultipleObjects(n, w, FALSE, timeout);
    if (r == WAIT_OBJECT_0) return GetOverlappedResult(h, ov, got, FALSE) ? 1 : 0;
    CancelIo(h);
    GetOverlappedResult(h, ov, &dummy, TRUE);
    return 0;
}

/* ------------------------------------------------------------------ сервер */
static HANDLE g_thread, g_stop_ev; static WpIpcOps g_ops;

static int client_check(HANDLE pipe, int *is_admin) {        /* 1 = клиент допустим */
    HANDLE tok = NULL; PSID anon = NULL, admin = NULL; int ok = 0; BOOL m = FALSE;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    *is_admin = 0;
    if (!ImpersonateNamedPipeClient(pipe)) return 0;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) {
        BYTE buf[256]; DWORD need = 0;
        if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &need)) {
            PSID user = ((TOKEN_USER *)buf)->User.Sid;
            if (AllocateAndInitializeSid(&nt, 1, SECURITY_ANONYMOUS_LOGON_RID, 0, 0, 0, 0, 0, 0, 0, &anon)) ok = !EqualSid(user, anon);
        }
        if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin)) {
            if (CheckTokenMembership(tok, admin, &m) && m) *is_admin = 1;
        }
        CloseHandle(tok);
    }
    RevertToSelf();
    if (anon) FreeSid(anon);
    if (admin) FreeSid(admin);
    return ok;
}
static unsigned long client_pid(HANDLE pipe) {
    typedef BOOL (WINAPI *Fn)(HANDLE, PULONG);
    Fn f = (Fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetNamedPipeClientProcessId");
    ULONG pid = 0;
    if (f && f(pipe, &pid)) return (unsigned long)pid;
    return 0;
}
static int parse_id(const char *s, unsigned *id) {            /* только 1..10 цифр и ничего больше */
    unsigned long long v = 0; int n = 0;
    while (s[n] >= '0' && s[n] <= '9' && n < 10) { v = v * 10 + (unsigned)(s[n] - '0'); n++; }
    if (n == 0 || s[n] != 0 || v > 0xFFFFFFFFULL) return 0;
    *id = (unsigned)v;
    return 1;
}
static void handle_request(const char *req, char *resp, size_t rn, int is_admin, unsigned long cpid) {
    const char *cmd;
    str_copy(resp, rn, "ERR BADCMD");
    if (strncmp(req, WP_PROTO, sizeof WP_PROTO - 1) != 0) { wlog("ipc: клиент pid=%lu admin=%d: неизвестный протокол, отвергнуто", cpid, is_admin); return; }
    cmd = req + sizeof WP_PROTO - 1;
    if (strcmp(cmd, "PING") == 0) {
        _snprintf(resp, rn, "OK PONG %s", APP_VERSION); resp[rn - 1] = 0;
    } else if (strcmp(cmd, "SEND") == 0) {
        unsigned id = 0; int retry = 0, rc;
        rc = g_ops.start_manual(&id, &retry);
        if (rc == WPI_STARTED) _snprintf(resp, rn, "OK STARTED %u", id);
        else if (rc == WPI_BUSY) _snprintf(resp, rn, "OK BUSY %u", id);
        else if (rc == WPI_COOLDOWN) _snprintf(resp, rn, "OK COOLDOWN %d", retry);
        else _snprintf(resp, rn, "OK REFUSED no_info");
        resp[rn - 1] = 0;
        wlog("ipc: клиент pid=%lu admin=%d: команда SEND -> %s", cpid, is_admin, resp);
    } else if (strncmp(cmd, "STATUS ", 7) == 0) {
        unsigned id; WpIpcStatus st;
        if (!parse_id(cmd + 7, &id)) { wlog("ipc: клиент pid=%lu: STATUS с некорректным номером", cpid); return; }
        memset(&st, 0, sizeof st);
        g_ops.get_status(id, &st);
        _snprintf(resp, rn, "OK STATE %u %d %d %d %d %s", id, st.known, st.phase, st.result, st.http, st.reason[0] ? st.reason : "-"); resp[rn - 1] = 0;
    } else wlog("ipc: клиент pid=%lu admin=%d: неизвестная команда, отвергнуто", cpid, is_admin);
}

static void serve_one(HANDLE pipe, HANDLE ev) {
    OVERLAPPED ov; char req[128], resp[160]; DWORD got = 0; int is_admin = 0; unsigned long cpid = client_pid(pipe);
    memset(&ov, 0, sizeof ov); ov.hEvent = ev;
    if (!client_check(pipe, &is_admin)) { wlog("ipc: клиент pid=%lu отвергнут (не удалось проверить права/анонимный)", cpid); return; }
    ResetEvent(ev);
    if (!ReadFile(pipe, req, sizeof req - 1, &got, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING || !io_wait(pipe, &ov, 3000, g_stop_ev, &got)) return;    /* нет запроса за 3 с / слишком длинный / обрыв */
    }
    req[got < sizeof req - 1 ? got : sizeof req - 1] = 0;
    for (size_t l = strlen(req); l && (req[l - 1] == '\r' || req[l - 1] == '\n' || req[l - 1] == ' ' || req[l - 1] == 0); ) req[--l] = 0;
    for (const unsigned char *c = (const unsigned char *)req; *c; c++) if (*c < 0x20 || *c > 0x7E) { wlog("ipc: клиент pid=%lu: недопустимые символы в запросе", cpid); return; }
    handle_request(req, resp, sizeof resp, is_admin, cpid);
    ResetEvent(ev); memset(&ov, 0, sizeof ov); ov.hEvent = ev;
    if (!WriteFile(pipe, resp, (DWORD)strlen(resp), &got, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING || !io_wait(pipe, &ov, 3000, g_stop_ev, &got)) return;
    }
    /* ждём, пока клиент прочитает ответ и закроет пайп (иначе DisconnectNamedPipe выбросит непрочитанные данные) */
    ResetEvent(ev); memset(&ov, 0, sizeof ov); ov.hEvent = ev;
    if (!ReadFile(pipe, req, sizeof req, &got, &ov) && GetLastError() == ERROR_IO_PENDING) io_wait(pipe, &ov, 2000, g_stop_ev, &got);
}

static DWORD WINAPI srv_thread(LPVOID p) {
    PSECURITY_DESCRIPTOR sd = NULL; SECURITY_ATTRIBUTES sa; HANDLE pipe, ev; DWORD flags;
    (void)p;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(WP_PIPE_SDDL, SDDL_REVISION_1, &sd, NULL)) { wlog("ipc: не удалось подготовить права пайпа (ошибка %lu)", (unsigned long)GetLastError()); return 1; }
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) { LocalFree(sd); return 1; }
    flags = PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    pipe = CreateNamedPipeW(WPIPC_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, flags, 1, 512, 512, 0, &sa);
    if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER)            /* XP: флага PIPE_REJECT_REMOTE_CLIENTS нет (доступ закрывает DACL) */
        pipe = CreateNamedPipeW(WPIPC_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 512, 512, 0, &sa);
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) { wlog("ipc: не удалось создать пайп (ошибка %lu) — ручная отправка через службу недоступна", (unsigned long)GetLastError()); CloseHandle(ev); return 1; }
    wlog("ipc: сервер запущен (\\\\.\\pipe\\NSKPCWorkplaceAgent)");
    /* Один экземпляр пайпа живёт до остановки службы: имя не освобождается, подменить его нельзя. */
    for (;;) {
        OVERLAPPED ov; DWORD got = 0; BOOL c; DWORD gle;
        memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
        c = ConnectNamedPipe(pipe, &ov); gle = GetLastError();
        if (!c) {
            if (gle == ERROR_IO_PENDING) { if (!io_wait(pipe, &ov, INFINITE, g_stop_ev, &got)) { if (WaitForSingleObject(g_stop_ev, 0) == WAIT_OBJECT_0) break; DisconnectNamedPipe(pipe); continue; } }
            else if (gle != ERROR_PIPE_CONNECTED) { wlog("ipc: ConnectNamedPipe ошибка %lu", (unsigned long)gle); DisconnectNamedPipe(pipe); if (WaitForSingleObject(g_stop_ev, 500) == WAIT_OBJECT_0) break; continue; }
        }
        serve_one(pipe, ev);
        DisconnectNamedPipe(pipe);
        if (WaitForSingleObject(g_stop_ev, 0) == WAIT_OBJECT_0) break;
    }
    CloseHandle(pipe); CloseHandle(ev);
    return 0;
}
int wpipc_server_start(const WpIpcOps *ops, HANDLE stop_event) {
    if (g_thread || !ops || !stop_event) return 0;
    g_ops = *ops; g_stop_ev = stop_event;
    g_thread = CreateThread(NULL, 128 * 1024, srv_thread, NULL, 0, NULL);
    return g_thread != NULL;
}
void wpipc_server_stop(void) {
    if (!g_thread) return;
    if (WaitForSingleObject(g_thread, 4000) == WAIT_TIMEOUT) wlog("ipc: поток сервера не завершился за 4 с");
    CloseHandle(g_thread); g_thread = NULL;
}

/* ------------------------------------------------------------------ клиент */
static int server_is_service(HANDLE h) {                       /* PID сервера пайпа == PID службы (если это можно узнать) */
    typedef BOOL (WINAPI *Fn)(HANDLE, PULONG);
    Fn f = (Fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetNamedPipeServerProcessId");
    ULONG pid = 0; unsigned long spid;
    if (!f) return 1;                                           /* XP: проверить нельзя */
    spid = workplace_service_pid();
    if (!spid || !f(h, &pid)) return 1;
    return (unsigned long)pid == spid;
}
int wpipc_request(const char *cmd, char *resp, size_t n, DWORD timeout_ms) {
    char line[128]; HANDLE h = INVALID_HANDLE_VALUE, ev; OVERLAPPED ov; DWORD t0 = GetTickCount(), got = 0, mode = PIPE_READMODE_MESSAGE; int ok = 0;
    if (n) resp[0] = 0;
    if (!n || !cmd || strlen(cmd) > 64) return 0;
    _snprintf(line, sizeof line, "%s%s", WP_PROTO, cmd); line[sizeof line - 1] = 0;
    for (;;) {
        h = CreateFileW(WPIPC_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY || GetTickCount() - t0 >= timeout_ms) return 0;
        WaitNamedPipeW(WPIPC_NAME, 1000);
    }
    if (!server_is_service(h)) { wlog("ipc: пайп создан не службой NSKPCWorkplaceAgent — запрос не отправлен"); CloseHandle(h); return 0; }
    SetNamedPipeHandleState(h, &mode, NULL, NULL);
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) { CloseHandle(h); return 0; }
    memset(&ov, 0, sizeof ov); ov.hEvent = ev;
    if (WriteFile(h, line, (DWORD)strlen(line), &got, &ov) || (GetLastError() == ERROR_IO_PENDING && io_wait(h, &ov, 3000, NULL, &got))) {
        char buf[200];
        ResetEvent(ev); memset(&ov, 0, sizeof ov); ov.hEvent = ev; got = 0;
        if (ReadFile(h, buf, sizeof buf - 1, &got, &ov) || (GetLastError() == ERROR_IO_PENDING && io_wait(h, &ov, timeout_ms > 10000 ? 10000 : timeout_ms, NULL, &got))) {
            buf[got < sizeof buf - 1 ? got : sizeof buf - 1] = 0;
            if (strncmp(buf, "OK ", 3) == 0) { str_copy(resp, n, buf + 3); ok = 1; }
        }
    }
    CloseHandle(ev); CloseHandle(h);
    return ok;
}
