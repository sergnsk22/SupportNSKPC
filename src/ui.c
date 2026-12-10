/*
 * Интерфейс: чистый Win32. Фигуры рисует GDI+ (подгружается динамически и выгружается при закрытии окна),
 * текст — GDI. Пока окно закрыто, приложение живёт только в трее и почти не занимает памяти.
 */
#include "app.h"
#include "workplace.h"
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RES_LOGO 102

/* ------------------------------------------------------------ палитра */
#define C_BRAND   0xFF393185u
#define C_BRAND2  0xFF5B4FD6u
#define C_BG      RGB(0xF4, 0xF5, 0xFB)
#define C_TEXT    RGB(0x1D, 0x1D, 0x33)
#define C_MUTED   RGB(0x6B, 0x6B, 0x88)
#define C_RED     RGB(0xD3, 0x2F, 0x2F)
#define C_BRANDRGB RGB(0x39, 0x31, 0x85)

#define ARGB_R(c) (((c) >> 16) & 255)
#define ARGB_G(c) (((c) >> 8) & 255)
#define ARGB_B(c) ((c) & 255)
#define A2C(c) RGB(ARGB_R(c), ARGB_G(c), ARGB_B(c))

/* ------------------------------------------------------------ GDI+ (flat API через GetProcAddress) */
typedef void *GpObj;
typedef struct { UINT32 ver; void *cb; BOOL sbt, sec; } GpStartupInput;
typedef struct { int X, Y; } GpPointI;
static struct {
    HMODULE mod; ULONG_PTR token; int ok;
    int (WINAPI *Startup)(ULONG_PTR *, const GpStartupInput *, void *);
    void (WINAPI *Shutdown)(ULONG_PTR);
    int (WINAPI *CreateFromHDC)(HDC, GpObj *);
    int (WINAPI *DeleteGraphics)(GpObj);
    int (WINAPI *SetSmoothing)(GpObj, int);
    int (WINAPI *SetInterp)(GpObj, int);
    int (WINAPI *CreateSolid)(UINT32, GpObj *);
    int (WINAPI *DeleteBrush)(GpObj);
    int (WINAPI *CreatePen)(UINT32, float, int, GpObj *);
    int (WINAPI *DeletePen)(GpObj);
    int (WINAPI *CreatePath)(int, GpObj *);
    int (WINAPI *DeletePath)(GpObj);
    int (WINAPI *AddArc)(GpObj, float, float, float, float, float, float);
    int (WINAPI *ClosePath)(GpObj);
    int (WINAPI *FillPath)(GpObj, GpObj, GpObj);
    int (WINAPI *DrawPath)(GpObj, GpObj, GpObj);
    int (WINAPI *LineBrushI)(const GpPointI *, const GpPointI *, UINT32, UINT32, int, GpObj *);
    int (WINAPI *FillEllipse)(GpObj, GpObj, float, float, float, float);
    int (WINAPI *DrawLine)(GpObj, GpObj, float, float, float, float);
    int (WINAPI *PenStartCap)(GpObj, int);
    int (WINAPI *PenEndCap)(GpObj, int);
    int (WINAPI *BitmapFromStream)(IStream *, GpObj *);
    int (WINAPI *DrawImageRectI)(GpObj, GpObj, int, int, int, int);
    int (WINAPI *DisposeImage)(GpObj);
    int (WINAPI *SetClipRectI)(GpObj, int, int, int, int, int);
    int (WINAPI *ResetClip)(GpObj);
} gp;

static int gp_load(void) {
    if (gp.ok) return 1;
    gp.mod = LoadLibraryW(L"gdiplus.dll");
    if (!gp.mod) return 0;
#define LD(f, n) do { *(FARPROC *)&gp.f = GetProcAddress(gp.mod, n); if (!gp.f) goto fail; } while (0)
    LD(Startup, "GdiplusStartup"); LD(Shutdown, "GdiplusShutdown");
    LD(CreateFromHDC, "GdipCreateFromHDC"); LD(DeleteGraphics, "GdipDeleteGraphics");
    LD(SetSmoothing, "GdipSetSmoothingMode"); LD(SetInterp, "GdipSetInterpolationMode");
    LD(CreateSolid, "GdipCreateSolidFill"); LD(DeleteBrush, "GdipDeleteBrush");
    LD(CreatePen, "GdipCreatePen1"); LD(DeletePen, "GdipDeletePen");
    LD(CreatePath, "GdipCreatePath"); LD(DeletePath, "GdipDeletePath");
    LD(AddArc, "GdipAddPathArc"); LD(ClosePath, "GdipClosePathFigure");
    LD(FillPath, "GdipFillPath"); LD(DrawPath, "GdipDrawPath");
    LD(LineBrushI, "GdipCreateLineBrushI"); LD(FillEllipse, "GdipFillEllipse");
    LD(DrawLine, "GdipDrawLine"); LD(PenStartCap, "GdipSetPenStartCap"); LD(PenEndCap, "GdipSetPenEndCap");
    LD(BitmapFromStream, "GdipCreateBitmapFromStream"); LD(DrawImageRectI, "GdipDrawImageRectI"); LD(DisposeImage, "GdipDisposeImage");
    LD(SetClipRectI, "GdipSetClipRectI"); LD(ResetClip, "GdipResetClip");
    {
        GpStartupInput in = { 1, NULL, FALSE, FALSE };
        if (gp.Startup(&gp.token, &in, NULL) != 0) goto fail;
    }
    gp.ok = 1;
    return 1;
fail:
    FreeLibrary(gp.mod); memset(&gp, 0, sizeof gp);
    return 0;
}
static void gp_unload(void) {
    if (!gp.ok) return;
    gp.Shutdown(gp.token);
    FreeLibrary(gp.mod);
    memset(&gp, 0, sizeof gp);
}

/* ------------------------------------------------------------ рисование */
typedef struct { HDC dc; GpObj g; } Gx;
static void gx_begin(Gx *x, HDC dc) {
    x->dc = dc; x->g = NULL;
    if (gp.ok && gp.CreateFromHDC(dc, &x->g) == 0) { gp.SetSmoothing(x->g, 4); gp.SetInterp(x->g, 7); }
}
static void gx_end(Gx *x) { if (x->g) gp.DeleteGraphics(x->g); x->g = NULL; }

static GpObj rr_path(float x, float y, float w, float h, float r) {
    GpObj p; float d = r * 2;
    gp.CreatePath(0, &p);
    gp.AddArc(p, x, y, d, d, 180, 90);
    gp.AddArc(p, x + w - d, y, d, d, 270, 90);
    gp.AddArc(p, x + w - d, y + h - d, d, d, 0, 90);
    gp.AddArc(p, x, y + h - d, d, d, 90, 90);
    gp.ClosePath(p);
    return p;
}
/* c1 != c2 -> вертикальный градиент */
static void fill_rr(Gx *x, int px, int py, int w, int h, int r, UINT32 c1, UINT32 c2) {
    if (x->g) {
        GpObj b, p = rr_path((float)px, (float)py, (float)w, (float)h, (float)r);
        if (c1 != c2) { GpPointI a = { px, py }, z = { px, py + h }; gp.LineBrushI(&a, &z, c1, c2, 0, &b); }
        else gp.CreateSolid(c1, &b);
        gp.FillPath(x->g, b, p);
        gp.DeleteBrush(b); gp.DeletePath(p);
    } else {
        HBRUSH b = CreateSolidBrush(A2C(c1)); HPEN pn = CreatePen(PS_SOLID, 1, A2C(c1));
        HGDIOBJ ob = SelectObject(x->dc, b), op = SelectObject(x->dc, pn);
        RoundRect(x->dc, px, py, px + w, py + h, r * 2, r * 2);
        SelectObject(x->dc, ob); SelectObject(x->dc, op); DeleteObject(b); DeleteObject(pn);
    }
}
static void stroke_rr(Gx *x, int px, int py, int w, int h, int r, UINT32 c, float width) {
    if (x->g) {
        GpObj pen, p = rr_path(px + width / 2, py + width / 2, w - width, h - width, (float)r);
        gp.CreatePen(c, width, 2, &pen);
        gp.DrawPath(x->g, pen, p);
        gp.DeletePen(pen); gp.DeletePath(p);
    } else {
        HPEN pn = CreatePen(PS_SOLID, (int)width, A2C(c)); HGDIOBJ ob = SelectObject(x->dc, GetStockObject(NULL_BRUSH)), op = SelectObject(x->dc, pn);
        RoundRect(x->dc, px, py, px + w, py + h, r * 2, r * 2);
        SelectObject(x->dc, ob); SelectObject(x->dc, op); DeleteObject(pn);
    }
}
static void line_round(Gx *x, float x1, float y1, float x2, float y2, UINT32 c, float w) {
    if (!x->g) return;
    GpObj pen; gp.CreatePen(c, w, 2, &pen);
    gp.PenStartCap(pen, 2); gp.PenEndCap(pen, 2);
    gp.DrawLine(x->g, pen, x1, y1, x2, y2);
    gp.DeletePen(pen);
}

/* ------------------------------------------------------------ состояние окна */
enum { ID_COMPANY = 101, ID_NAME, ID_PHONE, ID_ISSUE, ID_SEND = 201, ID_RUSTDESK, ID_ANYDESK, ID_NET, ID_WA, ID_TG, ID_SHOT, ID_PV_SEND, ID_PV_RETAKE, ID_PV_CANCEL, ID_CAPTCHA, ID_ELEV, ID_SENDNOW };
enum { ST_NONE = 0, ST_INFO, ST_OK, ST_ERR, ST_WARN };
#define WND_CLASS L"NSKPCSupportMain"
#define BTN_CLASS L"NSKPCBtn"
#define LOGO_W 500
#define LOGO_H 222

static HINSTANCE g_hi;
static HWND g_wnd;
static int g_dpi = 96;
static HFONT f_norm, f_bold, f_small, f_title, f_btn, f_phone, f_tool, f_foot;
static GpObj g_logo;
static HWND h_company, h_name, h_phone, h_issue, h_send, h_rust, h_any, h_net, h_wa, h_tg;
static CompanyInfo g_ci;
static int g_has_company_field;
static int g_attach_specs = 1;                 /* галочка «Приложить характеристики ПК» на форме заявки */
static int g_cap_a, g_cap_b;                    /* капча для неучтённых машин: g_cap_a + g_cap_b */
static HWND h_captcha;
static void cap_roll(void) { g_cap_a = 2 + (rand() % 7); g_cap_b = 2 + (rand() % 7); }
static int g_status_kind;
static wchar_t g_status[300];
static wchar_t g_update_text[80];
static wchar_t g_draft[3200];
static int g_sending, g_dots;
static char g_req_id[40];
static HWND g_focus_card;      /* поле, у которого сейчас рамка фокуса */
static int  g_availH = 700;    /* доступная высота рабочего стола (для пересчёта раскладки) */
static int  g_view;              /* 0 = форма, 1 = «Мои заявки», 2 = проверка подключения, 3 = предпросмотр скриншота */
#define SHOT_MAX 3
#define TK_BTN_MAX 25
static HWND h_shot, h_pv_send, h_pv_retake, h_pv_cancel;
static Shot g_shots[SHOT_MAX];            /* скриншоты, прикреплённые к новой заявке */
static int g_nshots;
static Shot g_pv; static int g_pv_have, g_pv_uploading, g_capturing;    /* скриншот на предпросмотре (для существующей заявки) */
static int g_pv_tk; static char g_pv_id[48]; static wchar_t g_pv_title[100];
static RECT g_shot_x[SHOT_MAX], g_tk_btn[TK_BTN_MAX];
static RECT g_tk_cancel_btn[TK_BTN_MAX], g_tk_yes_btn[TK_BTN_MAX], g_tk_no_btn[TK_BTN_MAX];
static int g_tk_canceling;
static char g_tk_confirm[48];      /* id заявки, у которой на карточке показан вопрос «Точно?» */
static char g_tk_cancel_id[48];    /* id заявки, которая сейчас отменяется на сервере */
static HWND g_splash;          /* окно «заявка отправлена» (живёт после закрытия формы) */

static struct {
    int W, H, headerH, accentY;
    RECT phones, card[4], status, sendbtn, divider, tools[3], social[2], tabs[3], list, refresh, shots, shotbtn, pv_img, pv_btn[3];
    int labelY[4], footerY;
    int editPadX, editH;
    RECT set_master, set_mode[3], set_log, set_log_open, set_autoupdate;  /* форма «Настройки»: галочки */
    RECT attach_chk, captcha_row;                     /* форма заявки: «приложить характеристики ПК» + капча для неучтённых машин */
    RECT set_elev_label, set_elev;                     /* форма «Настройки»: статус прав администратора + кнопка «Настроить» */
    RECT set_send, set_send_label;                     /* форма «Настройки»: кнопка «Отправить отчёт сейчас» и строка состояния под ней */
    int  set_end;                                      /* нижняя граница содержимого «Настроек» */
} L;
static HWND h_elev, h_sendnow;
static int g_elev_busy;
/* ручная отправка отчёта: g_rep_busy — идёт операция (повторное нажатие игнорируется); g_rep_kind: 0 — подсказка, 1 — успех, 2 — ошибка, 3 — предупреждение */
static volatile LONG g_rep_busy;
static int g_rep_kind;
static wchar_t g_rep_msg[420];
static wchar_t g_elev_msg[160];
static int g_tasks_installed = -1;        /* -1 = ещё не проверяли, 0 = нет задач, 1 = задачи стоят */
static HWND g_fields[4];         /* company(optional), name, phone, issue */
static const wchar_t *g_labels[4] = { L"Организация", L"Как вас зовут?", L"Ваш телефон", L"С чем нужна помощь?" };

#define S(x) MulDiv((x), g_dpi, 96)

/* ------------------------------------------------------------ текст */
static void txt(HDC dc, HFONT f, COLORREF c, const wchar_t *s, int x, int y, int w, int h, UINT fl) {
    RECT r = { x, y, x + w, y + h };
    SelectObject(dc, f); SetTextColor(dc, c); SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s, -1, &r, fl | DT_NOPREFIX);
}
static void txt_center_multiline(HDC dc, HFONT f, COLORREF c, const wchar_t *s, const RECT *box) {
    RECT calc = *box; SelectObject(dc, f);
    DrawTextW(dc, s, -1, &calc, DT_CALCRECT | DT_CENTER | DT_NOPREFIX | DT_WORDBREAK);
    int th = calc.bottom - calc.top;
    RECT r = *box; r.top = box->top + ((box->bottom - box->top) - th) / 2; r.bottom = r.top + th;
    SetTextColor(dc, c); SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s, -1, &r, DT_CENTER | DT_NOPREFIX | DT_WORDBREAK);
}

/* ------------------------------------------------------------ кастомная кнопка */
typedef struct { wchar_t text[64]; int kind; UINT32 c1, c2; UINT32 border; COLORREF tc; int hover, down, tracking; } Btn;
enum { BK_PRIMARY, BK_OUTLINE, BK_PILL };

static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    Btn *b = (Btn *)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (m) {
    case WM_NCCREATE: { Btn *nb = (Btn *)calloc(1, sizeof(Btn)); SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)nb); return nb ? TRUE : FALSE; }
    case WM_NCDESTROY: free(b); SetWindowLongPtrW(h, GWLP_USERDATA, 0); break;
    case WM_ERASEBKGND: return 1;
    case WM_ENABLE: InvalidateRect(h, NULL, FALSE); return 0;
    case WM_MOUSEMOVE:
        if (b && !b->tracking) { TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, h, 0 }; TrackMouseEvent(&t); b->tracking = 1; }
        if (b && !b->hover) { b->hover = 1; InvalidateRect(h, NULL, FALSE); }
        return 0;
    case WM_MOUSELEAVE: if (b) { b->hover = 0; b->tracking = 0; InvalidateRect(h, NULL, FALSE); } return 0;
    case WM_LBUTTONDOWN: if (IsWindowEnabled(h) && b) { b->down = 1; SetCapture(h); InvalidateRect(h, NULL, FALSE); } return 0;
    case WM_LBUTTONUP:
        if (b && b->down) {
            b->down = 0; ReleaseCapture(); InvalidateRect(h, NULL, FALSE);
            RECT r; GetClientRect(h, &r); POINT p = { (short)LOWORD(l), (short)HIWORD(l) };
            if (PtInRect(&r, p)) SendMessageW(GetParent(h), WM_COMMAND, MAKEWPARAM(GetDlgCtrlID(h), BN_CLICKED), (LPARAM)h);
        }
        return 0;
    case WM_SETCURSOR: SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_HAND)); return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT rc; GetClientRect(h, &rc);
        int W = rc.right, H = rc.bottom;
        HDC md = CreateCompatibleDC(dc); HBITMAP bm = CreateCompatibleBitmap(dc, W, H); HGDIOBJ ob = SelectObject(md, bm);
        HBRUSH bg = CreateSolidBrush(C_BG); FillRect(md, &rc, bg); DeleteObject(bg);
        if (b) {
            Gx x; gx_begin(&x, md);
            int en = IsWindowEnabled(h);
            UINT32 c1 = b->c1, c2 = b->c2; COLORREF tc = b->tc;
            int r = b->kind == BK_PILL ? H / 2 : S(9);
            if (!en) { c1 = c2 = 0xFFB9B7D6u; tc = RGB(255, 255, 255); if (b->kind == BK_OUTLINE) { c1 = c2 = 0xFFF1F1F6u; tc = RGB(0xA0, 0xA0, 0xB0); } }
            else if (b->down) { if (b->kind == BK_OUTLINE) { c1 = c2 = 0xFFE4E4F2u; } else { c1 = ((c1 >> 1) & 0x7F7F7F7Fu) | 0xFF000000u; c2 = c1; c1 += 0x00101010u; } }
            else if (b->hover) { if (b->kind == BK_OUTLINE) c1 = c2 = 0xFFF0F0FAu; else { c1 += 0x00101018u; c2 += 0x00101018u; } }
            fill_rr(&x, 0, 0, W, H, r, c1, c2);
            if (b->kind == BK_OUTLINE) stroke_rr(&x, 0, 0, W, H, r, en && b->hover ? (0xFF000000u | (b->border & 0xFFFFFF)) : 0xFFD6D6E8u, 1.0f);
            gx_end(&x);
            RECT tr = { S(4), 0, W - S(4), H };
            txt_center_multiline(md, b->kind == BK_OUTLINE ? f_tool : f_btn, tc, b->text, &tr);
        }
        BitBlt(dc, 0, 0, W, H, md, 0, 0, SRCCOPY);
        SelectObject(md, ob); DeleteObject(bm); DeleteDC(md);
        EndPaint(h, &ps);
        return 0; }
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND make_btn(HWND parent, int id, const wchar_t *text, int kind, UINT32 c1, UINT32 c2, UINT32 border, COLORREF tc, const RECT *r) {
    HWND h = CreateWindowExW(0, BTN_CLASS, L"", WS_CHILD | WS_VISIBLE, r->left, r->top, r->right - r->left, r->bottom - r->top, parent, (HMENU)(INT_PTR)id, g_hi, NULL);
    Btn *b = (Btn *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (b) { wcsncpy(b->text, text, 63); b->kind = kind; b->c1 = c1; b->c2 = c2; b->border = border; b->tc = tc; }
    return h;
}
static void btn_text(HWND h, const wchar_t *t) { Btn *b = (Btn *)GetWindowLongPtrW(h, GWLP_USERDATA); if (b) { wcsncpy(b->text, t, 63); b->text[63] = 0; InvalidateRect(h, NULL, FALSE); } }
static void refresh_tasks_status(void) {
    g_tasks_installed = workplace_identified() ? workplace_tasks_installed() : 0;
    if (h_elev) btn_text(h_elev, (g_tasks_installed == 1) ? L"Удалить службы" : L"Установить в качестве службы");
}

/* ------------------------------------------------------------ поля ввода (подкласс: подсказка, Tab/Enter) */
static void do_send(void);
static void focus_next(HWND from, int dir) {
    int idx = -1, i;
    for (i = 0; i < 4; i++) if (g_fields[i] == from) idx = i;
    for (i = 1; i <= 4; i++) {
        int j = ((idx + dir * i) % 4 + 4) % 4;
        if (g_fields[j]) { SetFocus(g_fields[j]); SendMessageW(g_fields[j], EM_SETSEL, 0, -1); return; }
    }
}
static LRESULT CALLBACK EditProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    WNDPROC old = (WNDPROC)GetPropW(h, L"nsk_old");
    int multi = (h == h_issue);
    switch (m) {
    case WM_KEYDOWN:
        if (w == VK_TAB) { focus_next(h, GetKeyState(VK_SHIFT) < 0 ? -1 : 1); return 0; }
        if (w == VK_RETURN) {
            if (!multi) { focus_next(h, 1); return 0; }
            if (GetKeyState(VK_CONTROL) < 0) { do_send(); return 0; }
        }
        break;
    case WM_CHAR:
        if (w == VK_TAB) return 0;
        if (!multi && (w == VK_RETURN || w == '\n')) return 0;
        if (multi && w == '\n') return 0;            /* Ctrl+Enter */
        break;
    case WM_PAINT: {
        LRESULT r = CallWindowProcW(old, h, m, w, l);
        if (GetWindowTextLengthW(h) == 0 && GetFocus() != h) {
            const wchar_t *hint = (const wchar_t *)GetPropW(h, L"nsk_hint");
            if (hint) {
                HDC dc = GetDC(h); RECT rc; GetClientRect(h, &rc);
                SelectObject(dc, f_norm); SetBkMode(dc, TRANSPARENT); SetTextColor(dc, RGB(0xA3, 0xA3, 0xBA));
                rc.left += 1;
                DrawTextW(dc, hint, -1, &rc, DT_WORDBREAK | DT_NOPREFIX);
                ReleaseDC(h, dc);
            }
        }
        return r; }
    case WM_NCDESTROY: RemovePropW(h, L"nsk_old"); RemovePropW(h, L"nsk_hint"); SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old); break;
    }
    return CallWindowProcW(old, h, m, w, l);
}
static HWND make_edit(HWND parent, int id, int multi, const RECT *r, const wchar_t *hint, int limit) {
    DWORD st = WS_CHILD | WS_VISIBLE | WS_TABSTOP | (multi ? (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) : ES_AUTOHSCROLL);
    HWND h = CreateWindowExW(0, L"EDIT", L"", st, r->left, r->top, r->right - r->left, r->bottom - r->top, parent, (HMENU)(INT_PTR)id, g_hi, NULL);
    SendMessageW(h, WM_SETFONT, (WPARAM)f_norm, FALSE);
    SendMessageW(h, EM_SETLIMITTEXT, (WPARAM)limit, 0);
    SetPropW(h, L"nsk_hint", (HANDLE)hint);
    SetPropW(h, L"nsk_old", (HANDLE)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)EditProc));
    return h;
}

/* ------------------------------------------------------------ телефон */
static void fmt_phone(wchar_t *s) {
    wchar_t d[32]; int n = 0;
    for (const wchar_t *c = s; *c && n < 30; c++) if (*c >= L'0' && *c <= L'9') d[n++] = *c;
    d[n] = 0;
    if (n == 11 && (d[0] == L'8' || d[0] == L'7')) { memmove(d, d + 1, 11 * sizeof(wchar_t)); n = 10; }
    if (n == 10) swprintf(s, 32, L"+7 %.3ls %.3ls-%.2ls-%.2ls", d, d + 3, d + 6, d + 8);
}
static int count_digits(const wchar_t *s) { int n = 0; for (; *s; s++) if (*s >= L'0' && *s <= L'9') n++; return n; }

/* ------------------------------------------------------------ шрифты, раскладка */
static HFONT mkfont(const wchar_t *face, int pt10, int bold) {
    return CreateFontW(-MulDiv(pt10, g_dpi, 720), 0, 0, 0, bold ? FW_BOLD : FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}
static void make_fonts(void) {
    const wchar_t *face = ((BYTE)GetVersion() >= 6) ? L"Segoe UI" : L"Tahoma";
    f_norm = mkfont(face, 95, 0); f_bold = mkfont(face, 90, 1); f_small = mkfont(face, 80, 0);
    f_title = mkfont(face, 150, 1); f_btn = mkfont(face, 105, 1); f_phone = mkfont(face, 110, 1);
    f_tool = mkfont(face, 85, 1); f_foot = mkfont(face, 75, 0);
}
static void free_fonts(void) {
    HFONT *a[] = { &f_norm, &f_bold, &f_small, &f_title, &f_btn, &f_phone, &f_tool, &f_foot };
    for (int i = 0; i < 8; i++) if (*a[i]) { DeleteObject(*a[i]); *a[i] = NULL; }
}

static void compute_layout(int availH) {
    int M = S(20), CW = S(320);
    L.W = S(360);
    L.headerH = S(78); L.accentY = L.headerH;
    int ty = L.headerH + S(3) + S(10);
    for (int i = 0; i < 3; i++) { L.tabs[i].left = M + i * (CW / 3); L.tabs[i].right = M + (i + 1) * (CW / 3); L.tabs[i].top = ty; L.tabs[i].bottom = ty + S(34); }
    int y = ty + S(34) + S(12);
    {   /* форма «Настройки»: общая галочка + 3 режима с отступом, кнопка «Отправить отчёт сейчас» со строкой состояния, затем остальное */
        int sy = y, rowH = S(40), modeH = S(32), indent = S(26);
        L.set_master.left = M; L.set_master.right = M + CW; L.set_master.top = sy; L.set_master.bottom = sy + rowH;
        sy += rowH + S(2);
        for (int i = 0; i < 3; i++) {
            L.set_mode[i].left = M + indent; L.set_mode[i].right = M + CW; L.set_mode[i].top = sy; L.set_mode[i].bottom = sy + modeH;
            sy += modeH + S(2);
        }
        sy += S(8);
        L.set_send.left = M; L.set_send.right = M + CW; L.set_send.top = sy; L.set_send.bottom = sy + S(36);
        sy += S(36) + S(4);
        L.set_send_label.left = M; L.set_send_label.right = M + CW; L.set_send_label.top = sy; L.set_send_label.bottom = sy + S(60);
        sy += S(60) + S(4);
        L.set_autoupdate.left = M; L.set_autoupdate.right = M + CW; L.set_autoupdate.top = sy; L.set_autoupdate.bottom = sy + rowH;
        sy += rowH + S(4);
        L.set_log.left = M; L.set_log.right = M + CW; L.set_log.top = sy; L.set_log.bottom = sy + rowH;
        sy += rowH + S(8);
        L.set_elev_label.left = M; L.set_elev_label.right = M + CW; L.set_elev_label.top = sy; L.set_elev_label.bottom = sy + S(30);
        sy += S(30) + S(6);
        L.set_elev.left = M; L.set_elev.right = M + CW; L.set_elev.top = sy; L.set_elev.bottom = sy + S(38);
        L.set_end = L.set_elev.bottom;
    }
    L.phones.left = M; L.phones.right = M + CW; L.phones.top = y; L.phones.bottom = y + S(52);
    y = L.phones.bottom + S(12);
    HDC dc = GetDC(NULL); SelectObject(dc, f_norm); TEXTMETRICW tm; GetTextMetricsW(dc, &tm); ReleaseDC(NULL, dc);
    L.editH = tm.tmHeight; L.editPadX = S(10);
    int issueH = S(92);
    for (int pass = 0; pass < 2; pass++) {
        int yy = y;
        for (int i = 0; i < 4; i++) {
            if (i == 0 && !g_has_company_field) continue;
            int ch = (i == 3) ? issueH : S(34);
            L.labelY[i] = yy;
            L.card[i].left = M; L.card[i].right = M + CW; L.card[i].top = yy + S(20); L.card[i].bottom = L.card[i].top + ch;
            if (i == 3) { L.shotbtn.right = M + CW; L.shotbtn.left = M + CW - S(112); L.shotbtn.top = yy - S(2); L.shotbtn.bottom = yy + S(20); }
            yy = L.card[i].bottom + S(12);
        }
        if (g_has_company_field) {                 /* если computer_info.json уже есть — характеристики и так уходят через фоновый мониторинг, галочка не нужна */
            L.attach_chk.left = M; L.attach_chk.right = M + CW; L.attach_chk.top = yy; L.attach_chk.bottom = yy + S(26);
            yy = L.attach_chk.bottom + S(8);
        } else memset(&L.attach_chk, 0, sizeof L.attach_chk);
        if (g_has_company_field) {                 /* машина не учтена — просим решить простой пример, чтобы отсечь автоматическую рассылку заявок */
            L.captcha_row.left = M; L.captcha_row.right = M + CW; L.captcha_row.top = yy; L.captcha_row.bottom = yy + S(34);
            yy = L.captcha_row.bottom + S(12);
        } else memset(&L.captcha_row, 0, sizeof L.captcha_row);
        if (g_view == 0 && g_nshots > 0) { L.shots.left = M; L.shots.right = M + CW; L.shots.top = yy - S(6); L.shots.bottom = L.shots.top + S(54); yy = L.shots.bottom + S(8); }
        else memset(&L.shots, 0, sizeof L.shots);
        if (g_view == 0 && g_status_kind != ST_NONE) {          /* место под сообщение — только пока оно есть */
            L.status.left = M; L.status.right = M + CW; L.status.top = yy; L.status.bottom = yy + S(38);
            yy = L.status.bottom + S(10);
        } else {
            memset(&L.status, 0, sizeof L.status);
            yy += S(2);
        }
        L.sendbtn.left = M; L.sendbtn.right = M + CW; L.sendbtn.top = yy; L.sendbtn.bottom = yy + S(44);
        yy = L.sendbtn.bottom + S(14);
        if (g_view == 4 && yy < L.set_end + S(12)) yy = L.set_end + S(12);     /* «Настройки» выше формы заявки: окно на этой вкладке чуть вытягивается вниз */
        L.divider.left = M; L.divider.right = M + CW; L.divider.top = yy; L.divider.bottom = yy + 1;
        L.list.left = M; L.list.right = M + CW; L.list.top = L.phones.top; L.list.bottom = yy - S(10);
        { int bw[3] = { S(128), S(96), S(80) }, x0 = M, by = L.list.bottom - S(40);
          for (int i = 0; i < 3; i++) { L.pv_btn[i].left = x0; L.pv_btn[i].right = x0 + bw[i]; L.pv_btn[i].top = by; L.pv_btn[i].bottom = by + S(40); x0 += bw[i] + S(8); }
          L.pv_img.left = M; L.pv_img.right = M + CW; L.pv_img.top = L.list.top + S(56); L.pv_img.bottom = by - S(34); }
        yy += S(13);
        int gap = S(8), bw = (CW - 2 * gap) / 3;
        for (int i = 0; i < 3; i++) { L.tools[i].left = M + i * (bw + gap); L.tools[i].right = L.tools[i].left + bw; L.tools[i].top = yy; L.tools[i].bottom = yy + S(42); }
        yy += S(42) + S(10);
        int sw = (CW - gap) / 2;
        for (int i = 0; i < 2; i++) { L.social[i].left = M + i * (sw + gap); L.social[i].right = L.social[i].left + sw; L.social[i].top = yy; L.social[i].bottom = yy + S(32); }
        yy += S(32) + S(12);
        L.footerY = yy;
        L.H = yy + S(24);
        if (L.H > availH && issueH > S(52)) { issueH -= (L.H - availH); if (issueH < S(52)) issueH = S(52); } else break;
    }
}

/* ------------------------------------------------------------ рисование окна */

/* ------------------------------------------------------------ сообщение-плашка */
static void draw_status_box(Gx *x, HDC dc, const RECT *r, int kind, const wchar_t *text) {
    UINT32 bgc, bar; COLORREF tc;
    if (kind == ST_OK) { bgc = 0xFFE6F6ECu; bar = 0xFF1F9D55u; tc = RGB(0x13, 0x65, 0x35); }
    else if (kind == ST_ERR) { bgc = 0xFFFDECEAu; bar = 0xFFD93025u; tc = RGB(0x9C, 0x1F, 0x17); }
    else if (kind == ST_WARN) { bgc = 0xFFFFF3DCu; bar = 0xFFE0A100u; tc = RGB(0x7A, 0x4F, 0x00); }
    else { bgc = 0xFFE8F1FBu; bar = 0xFF2F7BD0u; tc = RGB(0x1B, 0x5F, 0xA6); }
    int sw = r->right - r->left, sh = r->bottom - r->top;
    fill_rr(x, r->left, r->top, sw, sh, S(8), bgc, bgc);
    fill_rr(x, r->left, r->top + S(6), S(4), sh - S(12), S(2), bar, bar);
    RECT tr = { r->left + S(14), r->top + S(3), r->right - S(8), r->bottom - S(3) };
    SelectObject(dc, f_small);
    RECT calc = tr; DrawTextW(dc, text, -1, &calc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    int th = calc.bottom - calc.top; tr.top += ((tr.bottom - tr.top) - th) / 2;
    SetTextColor(dc, tc); SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, text, -1, &tr, DT_WORDBREAK | DT_NOPREFIX);
}

/* ------------------------------------------------------------ «Мои заявки» */
enum { TS_NEW, TS_WORK, TS_APPR, TS_CLOSED, TS_OTHER };
typedef struct { char id[48]; wchar_t title[640]; wchar_t status[40]; int state; long long created; } TkItem;
#define TK_MAX 25
static TkItem g_tk[TK_MAX];
static int g_tk_n, g_tk_open, g_tk_loading, g_tk_scroll, g_tk_ever;
static wchar_t g_tk_msg[140];

static void tk_colors(int st, UINT32 *bg, COLORREF *fg) {
    switch (st) {
    case TS_NEW:    *bg = 0xFFE8F1FBu; *fg = RGB(0x1B, 0x5F, 0xA6); break;
    case TS_WORK:   *bg = 0xFFFFF1D6u; *fg = RGB(0x8A, 0x5A, 0x00); break;
    case TS_APPR:   *bg = 0xFFEFE7FBu; *fg = RGB(0x5B, 0x2E, 0xA6); break;
    case TS_CLOSED: *bg = 0xFFE9ECEFu; *fg = RGB(0x6B, 0x6B, 0x88); break;
    default:        *bg = 0xFFECEBF8u; *fg = RGB(0x39, 0x31, 0x85);
    }
}
static long long day_of(const SYSTEMTIME *s) {
    SYSTEMTIME d = *s; d.wHour = d.wMinute = d.wSecond = d.wMilliseconds = 0;
    FILETIME ft; SystemTimeToFileTime(&d, &ft);
    return ((((long long)ft.dwHighDateTime) << 32) | ft.dwLowDateTime) / 864000000000LL;
}
static void tk_when(long long t, wchar_t *out, size_t n) {
    unsigned long long u = ((unsigned long long)t + 11644473600ULL) * 10000000ULL;
    FILETIME f, lf; f.dwLowDateTime = (DWORD)(u & 0xFFFFFFFFu); f.dwHighDateTime = (DWORD)(u >> 32);
    SYSTEMTIME st, now;
    if (!FileTimeToLocalFileTime(&f, &lf) || !FileTimeToSystemTime(&lf, &st)) { out[0] = 0; return; }
    GetLocalTime(&now);
    long long dd = day_of(&now) - day_of(&st);
    if (dd == 0) swprintf(out, n, L"сегодня %02d:%02d", st.wHour, st.wMinute);
    else if (dd == 1) swprintf(out, n, L"вчера %02d:%02d", st.wHour, st.wMinute);
    else swprintf(out, n, L"%02d.%02d %02d:%02d", st.wDay, st.wMonth, st.wHour, st.wMinute);
}

static void draw_tabs(Gx *x, HDC dc) {
    int w = L.tabs[2].right - L.tabs[0].left, h = L.tabs[0].bottom - L.tabs[0].top;
    fill_rr(x, L.tabs[0].left, L.tabs[0].top, w, h, S(10), 0xFFE4E5F2u, 0xFFE4E5F2u);
    static const wchar_t *names[3] = { L"Новая заявка", L"Мои заявки", L"Настройки" };
    for (int i = 0; i < 3; i++) {
        int act = (i == g_view) || (g_view == 3 && i == 1) || (g_view == 4 && i == 2);
        int tw = L.tabs[i].right - L.tabs[i].left;
        if (act) {
            fill_rr(x, L.tabs[i].left + S(3), L.tabs[i].top + S(3), tw - S(6), h - S(6), S(8), 0xFFFFFFFFu, 0xFFFFFFFFu);
            stroke_rr(x, L.tabs[i].left + S(3), L.tabs[i].top + S(3), tw - S(6), h - S(6), S(8), 0xFFD0D0E4u, 1.0f);
        }
        RECT tr = L.tabs[i];
        SelectObject(dc, f_bold);
        RECT calc = tr; DrawTextW(dc, names[i], -1, &calc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        int textw = calc.right - calc.left;
        int badge = (i == 1 && g_tk_open > 0);
        int total = textw + (badge ? S(24) : 0);
        int tx = (tr.left + tr.right - total) / 2;
        txt(dc, f_bold, act ? C_BRANDRGB : C_MUTED, names[i], tx, tr.top, textw + S(2), h, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (badge) {
            int d = S(17), bx = tx + textw + S(7), by = tr.top + (h - d) / 2;
            fill_rr(x, bx, by, d, d, d / 2, 0xFFD93025u, 0xFFD93025u);
            wchar_t nb[8]; swprintf(nb, 8, L"%d", g_tk_open > 99 ? 99 : g_tk_open);
            txt(dc, f_foot, RGB(255, 255, 255), nb, bx, by, d, d, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

static void draw_tickets(Gx *x, HDC dc) {
    memset(g_tk_btn, 0, sizeof g_tk_btn);
    memset(g_tk_cancel_btn, 0, sizeof g_tk_cancel_btn);
    memset(g_tk_yes_btn, 0, sizeof g_tk_yes_btn);
    memset(g_tk_no_btn, 0, sizeof g_tk_no_btn);
    int M = L.list.left, W = L.list.right - L.list.left, top = L.list.top, bottom = L.list.bottom;
    if (g_status_kind != ST_NONE) {                      /* результат проверки интернета и т.п. — внизу списка */
        RECT sb = { M, bottom - S(38), M + W, bottom };
        draw_status_box(x, dc, &sb, g_status_kind, g_status);
        bottom -= S(46);
    }
    wchar_t h[64];
    if (g_tk_open > 0) swprintf(h, 64, L"Текущие заявки: %d", g_tk_open); else wcscpy(h, L"Текущих заявок нет");
    txt(dc, f_bold, RGB(0x45, 0x45, 0x66), h, M + S(2), top, W, S(20), DT_LEFT | DT_SINGLELINE);
    const wchar_t *lk = g_tk_loading ? L"Обновление…" : L"Обновить";
    SelectObject(dc, f_small);
    RECT lc = { 0, 0, 0, 0 }; DrawTextW(dc, lk, -1, &lc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
    int lw = lc.right - lc.left;
    L.refresh.left = M + W - lw - S(6); L.refresh.right = M + W; L.refresh.top = top; L.refresh.bottom = top + S(22);
    txt(dc, f_small, g_tk_loading ? C_MUTED : C_BRANDRGB, lk, L.refresh.left, top + S(2), lw + S(6), S(18), DT_RIGHT | DT_SINGLELINE);

    int cy0 = top + S(26);
    if (g_tk_msg[0]) { txt(dc, f_foot, RGB(0xB0, 0x4A, 0x2A), g_tk_msg, M + S(2), cy0 - S(3), W, S(16), DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS); cy0 += S(18); }
    int viewH = bottom - cy0;
    if (g_tk_n == 0) {
        RECT box = { M, cy0, M + W, bottom };
        if (!g_tk_ever) txt_center_multiline(dc, f_norm, C_MUTED, g_tk_loading ? L"Загрузка…" : L"Не удалось получить список заявок", &box);
        else {
            int d = S(54), cx = M + (W - d) / 2, cy = cy0 + (viewH - d) / 2 - S(24);
            fill_rr(x, cx, cy, d, d, d / 2, 0xFFE6F6ECu, 0xFFE6F6ECu);
            if (x->g) { line_round(x, cx + d * 0.30f, cy + d * 0.52f, cx + d * 0.44f, cy + d * 0.66f, 0xFF1F9D55u, (float)S(4)); line_round(x, cx + d * 0.44f, cy + d * 0.66f, cx + d * 0.72f, cy + d * 0.36f, 0xFF1F9D55u, (float)S(4)); }
            RECT t1 = { M, cy + d + S(10), M + W, cy + d + S(34) };
            txt_center_multiline(dc, f_btn, RGB(0x45, 0x45, 0x66), L"Текущих заявок нет", &t1);
            RECT t2 = { M + S(20), cy + d + S(38), M + W - S(20), cy + d + S(80) };
            txt_center_multiline(dc, f_small, C_MUTED, L"Отправленная заявка появится здесь и исчезнет, когда её выполнят.", &t2);
        }
        return;
    }
    int ch = S(140), gap = S(8), total = g_tk_n * (ch + gap) - gap;
    int maxs = total > viewH ? total - viewH : 0;
    if (g_tk_scroll > maxs) g_tk_scroll = maxs;
    if (g_tk_scroll < 0) g_tk_scroll = 0;
    int sbw = maxs ? S(10) : 0, cw = W - sbw;
    SaveDC(dc);
    IntersectClipRect(dc, M, cy0, M + W, bottom);
    if (x->g) gp.SetClipRectI(x->g, M, cy0, W, viewH, 0);
    for (int i = 0; i < g_tk_n; i++) {
        int y = cy0 + i * (ch + gap) - g_tk_scroll;
        if (y + ch < cy0 || y > bottom) continue;
        TkItem *t = &g_tk[i];
        UINT32 cbg; COLORREF cfg; tk_colors(t->state, &cbg, &cfg);
        fill_rr(x, M, y, cw, ch, S(10), 0xFFFFFFFFu, 0xFFFFFFFFu);
        stroke_rr(x, M, y, cw, ch, S(10), 0xFFDCDCEA, 1.0f);
        UINT32 bar = 0xFF000000u | ((UINT32)GetRValue(cfg) << 16) | ((UINT32)GetGValue(cfg) << 8) | GetBValue(cfg);
        fill_rr(x, M + S(8), y + S(10), S(4), ch - S(20), S(2), bar, bar);
        RECT tr = { M + S(20), y + S(8), M + cw - S(10), y + S(8) + S(66) };
        SelectObject(dc, f_norm); SetTextColor(dc, t->state == TS_CLOSED ? C_MUTED : C_TEXT); SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, t->title, -1, &tr, DT_WORDBREAK | DT_NOPREFIX);
        SelectObject(dc, f_tool);
        RECT sc = { 0, 0, 0, 0 }; DrawTextW(dc, t->status, -1, &sc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        int cwid = (sc.right - sc.left) + S(18), chh = S(19), cx2 = M + S(20), cy2 = y + S(78);
        fill_rr(x, cx2, cy2, cwid, chh, chh / 2, cbg, cbg);
        txt(dc, f_tool, cfg, t->status, cx2, cy2, cwid, chh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        wchar_t when[40]; tk_when(t->created, when, 40);
        txt(dc, f_foot, RGB(0x8A, 0x8A, 0xA2), when, cx2 + cwid + S(8), cy2, cw - S(20) - cwid - S(8) - S(10), chh, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (i < TK_BTN_MAX) {
            /* Нижний ряд карточки (отдельная строка, время не перекрывается):
               обычно — [Скриншот] [Не актуально]; после «Не актуально» — «Точно?» [Да] [Нет]. */
            int rowL = M + S(20), rowR = M + cw - S(10), by = y + S(104), bh = S(22), gapBtn = S(6);
            int bw = (rowR - rowL - gapBtn) / 2;
            int confirming = g_tk_confirm[0] && strcmp(g_tk_confirm, t->id) == 0;
            int working = g_tk_canceling && strcmp(g_tk_cancel_id, t->id) == 0;
            if (working) {
                txt(dc, f_foot, C_MUTED, L"Отменяю…", rowL, by, rowR - rowL, bh, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            } else if (confirming) {
                int bwYN = S(64);
                int xNo = rowR - bwYN, xYes = xNo - gapBtn - bwYN;
                txt(dc, f_bold, RGB(0xA0, 0x35, 0x30), L"Точно?", rowL, by, xYes - rowL - S(4), bh, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                RECT yr = { xYes, by, xYes + bwYN, by + bh };
                fill_rr(x, yr.left, yr.top, bwYN, bh, S(8), 0xFFD93025u, 0xFFD93025u);
                txt(dc, f_foot, RGB(255, 255, 255), L"Да", yr.left, yr.top, bwYN, bh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                g_tk_yes_btn[i] = yr;
                RECT nr = { xNo, by, xNo + bwYN, by + bh };
                fill_rr(x, nr.left, nr.top, bwYN, bh, S(8), 0xFFF3F2FBu, 0xFFF3F2FBu);
                stroke_rr(x, nr.left, nr.top, bwYN, bh, S(8), 0xFFB5B3D9u, 1.0f);
                txt(dc, f_foot, C_BRANDRGB, L"Нет", nr.left, nr.top, bwYN, bh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                g_tk_no_btn[i] = nr;
            } else {
                RECT br = { rowL, by, rowL + bw, by + bh };
                fill_rr(x, br.left, br.top, bw, bh, S(8), 0xFFF3F2FBu, 0xFFF3F2FBu);
                stroke_rr(x, br.left, br.top, bw, bh, S(8), 0xFFB5B3D9u, 1.0f);
                txt(dc, f_foot, C_BRANDRGB, L"Скриншот", br.left + S(3), br.top, bw - S(6), bh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                g_tk_btn[i] = br;
                RECT cr = { rowR - bw, by, rowR, by + bh };
                fill_rr(x, cr.left, cr.top, bw, bh, S(8), 0xFFFFF0EFu, 0xFFFFF0EFu);
                stroke_rr(x, cr.left, cr.top, bw, bh, S(8), 0xFFE8B7B2u, 1.0f);
                txt(dc, f_foot, RGB(0xA0, 0x35, 0x30), L"Не актуально", cr.left + S(3), cr.top, bw - S(6), bh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                g_tk_cancel_btn[i] = cr;
            }
        }
    }
    if (maxs) {                                          /* полоса прокрутки */
        int thumbH = viewH * viewH / total; if (thumbH < S(28)) thumbH = S(28);
        int ty = cy0 + (viewH - thumbH) * g_tk_scroll / maxs;
        fill_rr(x, M + W - S(5), cy0, S(4), viewH, S(2), 0xFFE4E5F2u, 0xFFE4E5F2u);
        fill_rr(x, M + W - S(5), ty, S(4), thumbH, S(2), 0xFFB5B3D9u, 0xFFB5B3D9u);
    }
    if (x->g) gp.ResetClip(x->g);
    RestoreDC(dc, -1);
}


/* ------------------------------------------------------------ «Проверка подключения» (кнопка «Проверить интернет») */
static const wchar_t *ND_DEF[ND_STEPS] = { L"Роутер (шлюз)", L"Google DNS 8.8.8.8", L"Яндекс DNS 77.88.8.8", L"DNS-серверы компьютера", L"Открытие сайтов по имени", L"Прокси Windows", L"Сервер заявок" };
static struct { int state; wchar_t title[72]; wchar_t detail[220]; } g_nd[ND_STEPS];
static int g_nd_running, g_nd_have, g_nd_verdict, g_nd_deep, g_nd_scroll;
static wchar_t g_nd_summary[420];

static void nd_icon(Gx *x, int cx, int cy, int d, int st) {
    UINT32 c = st == NS_OK ? 0xFF1F9D55u : st == NS_WARN ? 0xFFE0A100u : st == NS_FAIL ? 0xFFD93025u : st == NS_RUN ? 0xFF2F7BD0u : 0xFFD6D6E6u;
    fill_rr(x, cx, cy, d, d, d / 2, c, c);
    float w = (float)(d >= S(16) ? 2 : 1) * (g_dpi / 96.0f) * 1.4f;
    if (st == NS_OK) { line_round(x, cx + d * 0.27f, cy + d * 0.53f, cx + d * 0.43f, cy + d * 0.69f, 0xFFFFFFFFu, w); line_round(x, cx + d * 0.43f, cy + d * 0.69f, cx + d * 0.75f, cy + d * 0.33f, 0xFFFFFFFFu, w); }
    else if (st == NS_FAIL) { line_round(x, cx + d * 0.32f, cy + d * 0.32f, cx + d * 0.68f, cy + d * 0.68f, 0xFFFFFFFFu, w); line_round(x, cx + d * 0.68f, cy + d * 0.32f, cx + d * 0.32f, cy + d * 0.68f, 0xFFFFFFFFu, w); }
    else if (st == NS_WARN) { line_round(x, cx + d * 0.5f, cy + d * 0.26f, cx + d * 0.5f, cy + d * 0.56f, 0xFFFFFFFFu, w); line_round(x, cx + d * 0.5f, cy + d * 0.72f, cx + d * 0.5f, cy + d * 0.73f, 0xFFFFFFFFu, w); }
    else if (st == NS_RUN) { fill_rr(x, cx + d / 2 - d / 6, cy + d / 2 - d / 6, d / 3, d / 3, d / 6, 0xFFFFFFFFu, 0xFFFFFFFFu); }
}

/* Рисует одну строку-галочку: квадратик (закрашенный+белая галочка, если включено; просто обводка, если нет;
 * серый и без обводки, если строка неактивна) + текст справа. */
static void draw_check_row(Gx *x, HDC dc, const RECT *r, const wchar_t *label, const wchar_t *sub, int checked, int enabled) {
    int d = S(20), cy = r->top + (r->bottom - r->top - d) / 2, cx = r->left;
    if (!enabled) {
        stroke_rr(x, cx, cy, d, d, S(5), 0xFFD0D0DCu, 1.5f);
    } else if (checked) {
        fill_rr(x, cx, cy, d, d, S(5), 0xFF393185u, 0xFF5B4FD6u);
        float fx = (float)cx, fy = (float)cy, fd = (float)d;
        line_round(x, fx + fd * 0.22f, fy + fd * 0.52f, fx + fd * 0.42f, fy + fd * 0.72f, 0xFFFFFFFFu, (float)S(2));
        line_round(x, fx + fd * 0.42f, fy + fd * 0.72f, fx + fd * 0.80f, fy + fd * 0.28f, 0xFFFFFFFFu, (float)S(2));
    } else {
        stroke_rr(x, cx, cy, d, d, S(5), 0xFFADADC4u, 1.5f);
    }
    int tx = cx + d + S(10);
    txt(dc, f_norm, enabled ? C_TEXT : C_MUTED, label, tx, r->top + S(1), (r->right - tx), S(18), DT_LEFT | DT_SINGLELINE);
    if (sub) txt(dc, f_foot, C_MUTED, sub, tx, r->top + S(20), (r->right - tx), S(16), DT_LEFT | DT_SINGLELINE);
}

static void draw_settings(Gx *x, HDC dc) {
    int on = workplace_monitor_enabled();
    draw_check_row(x, dc, &L.set_master, L"Вести мониторинг системы", L"Диагностика диска, ошибки — для техподдержки", on, 1);
    draw_check_row(x, dc, &L.set_mode[0], L"При включении компьютера", NULL, on && workplace_mode_enabled(WP_MODE_STARTUP), on);
    draw_check_row(x, dc, &L.set_mode[1], L"Ежедневно в 12:00", NULL, on && workplace_mode_enabled(WP_MODE_DAILY), on);
    draw_check_row(x, dc, &L.set_mode[2], L"Каждые 30 минут", NULL, on && workplace_mode_enabled(WP_MODE_30MIN), on);
    {   /* строка состояния под кнопкой «Отправить отчёт сейчас» */
        COLORREF c = g_rep_kind == 1 ? RGB(0x13, 0x65, 0x35) : g_rep_kind == 2 ? RGB(0x9C, 0x1F, 0x17) : g_rep_kind == 3 ? RGB(0x7A, 0x4F, 0x00) : C_MUTED;
        const wchar_t *m = g_rep_msg[0] ? g_rep_msg : L"Отправляет отчёт о компьютере в техподдержку прямо сейчас — даже если мониторинг выключен.";
        txt(dc, f_foot, c, m, L.set_send_label.left, L.set_send_label.top, L.set_send_label.right - L.set_send_label.left, L.set_send_label.bottom - L.set_send_label.top, DT_LEFT | DT_WORDBREAK);
    }
    draw_check_row(x, dc, &L.set_autoupdate, L"Автообновление", workplace_identified() ? NULL : L"Недоступно: нет computer_info.json", workplace_autoupdate_enabled(), workplace_identified());
    draw_check_row(x, dc, &L.set_log, L"Вести журнал работы",
                   log_forced() ? L"Включено администратором (support.ini)" : L"Для разбора проблем с техподдержкой",
                   log_enabled(), !log_forced());
    {   /* ссылка «Открыть логи» справа в первой строке той же галочки */
        const wchar_t *lk = L"Открыть логи";
        SelectObject(dc, f_small);
        RECT lc = { 0, 0, 0, 0 }; DrawTextW(dc, lk, -1, &lc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        int lw = lc.right - lc.left;
        L.set_log_open.left = L.set_log.right - lw - S(6); L.set_log_open.right = L.set_log.right;
        L.set_log_open.top = L.set_log.top; L.set_log_open.bottom = L.set_log.top + S(22);
        txt(dc, f_small, C_BRANDRGB, lk, L.set_log_open.left, L.set_log.top + S(2), lw + S(6), S(18), DT_RIGHT | DT_SINGLELINE);
    }

    const wchar_t *msg = g_elev_msg[0] ? g_elev_msg
        : !workplace_identified() ? L"Нет файла computer_info.json — диагностика диска недоступна."
        : g_elev_busy ? L"Ждём вашего подтверждения в окне Windows (UAC)…"
        : (g_tasks_installed == 1) ? L"Службы для диагностики диска (SMART) установлены и работают."
        : L"Для диагностики диска (SMART) нужны права администратора — один раз, через обычный запрос Windows (UAC).";
    txt(dc, f_foot, C_MUTED, msg, L.set_elev_label.left, L.set_elev_label.top, L.set_elev_label.right - L.set_elev_label.left, S(34), DT_LEFT | DT_WORDBREAK);
}

static void draw_diag(Gx *x, HDC dc) {
    int M = L.list.left, W = L.list.right - L.list.left, top = L.list.top, bottom = L.list.bottom;
    txt(dc, f_bold, RGB(0x45, 0x45, 0x66), L"Проверка подключения", M + S(2), top, W, S(20), DT_LEFT | DT_SINGLELINE);
    const wchar_t *lk = g_nd_running ? L"Идёт проверка…" : L"Повторить";
    SelectObject(dc, f_small);
    RECT lc = { 0, 0, 0, 0 }; DrawTextW(dc, lk, -1, &lc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
    int lw = lc.right - lc.left;
    L.refresh.left = M + W - lw - S(6); L.refresh.right = M + W; L.refresh.top = top; L.refresh.bottom = top + S(22);
    txt(dc, f_small, g_nd_running ? C_MUTED : C_BRANDRGB, lk, L.refresh.left, top + S(2), lw + S(6), S(18), DT_RIGHT | DT_SINGLELINE);

    /* нижняя часть: итог и (если нет прав администратора) уведомление об упрощённой проверке */
    int sumH = 0, noteH = 0;
    RECT sr = { M + S(14), 0, M + W - S(8), 0 };
    const wchar_t *sumText = NULL; int sumKind = ST_INFO; wchar_t prog[80];
    if (g_nd_running) { int done = 0; for (int i = 0; i < ND_STEPS; i++) if (g_nd[i].state >= NS_OK) done++; swprintf(prog, 80, L"Проверяем соединение… (%d из %d)", done, ND_STEPS); sumText = prog; sumKind = ST_INFO; }
    else if (g_nd_have) { sumText = g_nd_summary; sumKind = g_nd_verdict == NS_OK ? ST_OK : g_nd_verdict == NS_WARN ? ST_WARN : ST_ERR; }
    if (sumText) {
        SelectObject(dc, f_small);
        RECT cr = sr; cr.bottom = 0; DrawTextW(dc, sumText, -1, &cr, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        sumH = (cr.bottom - cr.top) + S(14); if (sumH < S(34)) sumH = S(34);
    }
    static const wchar_t *NOTE = L"Приложение запущено без прав администратора, поэтому глубокая диагностика (сброс кэша DNS, проверка системных служб) недоступна — выполнена упрощённая проверка.";
    int showNote = (!g_nd_deep && g_nd_have && !g_nd_running);
    if (showNote) { SelectObject(dc, f_foot); RECT nr = { M, 0, M + W, 0 }; DrawTextW(dc, NOTE, -1, &nr, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX); noteH = (nr.bottom - nr.top) + S(6); }
    int cy0 = top + S(26), rowsBottom = bottom - sumH - noteH - (sumH ? S(6) : 0);
    int viewH = rowsBottom - cy0;

    /* строки проверок: высота зависит от длины пояснения (1–2 строки) */
    int hts[ND_STEPS], total = 0;
    SelectObject(dc, f_small);
    for (int i = 0; i < ND_STEPS; i++) {
        int lines = 0;
        if (g_nd[i].detail[0]) { RECT dr = { 0, 0, W - S(32), 0 }; DrawTextW(dc, g_nd[i].detail, -1, &dr, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX); lines = (dr.bottom - dr.top + S(12)) / S(13); if (lines > 3) lines = 3; if (lines < 1) lines = 1; }
        hts[i] = S(18) + lines * S(13) + S(6); total += hts[i];
    }
    int maxs = total > viewH ? total - viewH : 0;
    if (g_nd_scroll > maxs) g_nd_scroll = maxs;
    if (g_nd_scroll < 0) g_nd_scroll = 0;
    SaveDC(dc);
    IntersectClipRect(dc, M, cy0, M + W, rowsBottom);
    if (x->g) gp.SetClipRectI(x->g, M, cy0, W, viewH, 0);
    int y = cy0 - g_nd_scroll;
    for (int i = 0; i < ND_STEPS; i++) {
        if (y + hts[i] >= cy0 && y <= rowsBottom) {
            int d = S(16);
            nd_icon(x, M + S(2), y + S(1), d, g_nd[i].state);
            txt(dc, f_bold, g_nd[i].state == NS_WAIT ? C_MUTED : C_TEXT, g_nd[i].title, M + S(28), y, W - S(30), S(17), DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (g_nd[i].detail[0]) {
                COLORREF dc2 = g_nd[i].state == NS_FAIL ? RGB(0xB0, 0x2A, 0x20) : g_nd[i].state == NS_WARN ? RGB(0x8A, 0x5A, 0x00) : C_MUTED;
                RECT dr = { M + S(28), y + S(17), M + W - (maxs ? S(10) : S(2)), y + hts[i] };
                SelectObject(dc, f_small); SetTextColor(dc, dc2); SetBkMode(dc, TRANSPARENT);
                DrawTextW(dc, g_nd[i].detail, -1, &dr, DT_WORDBREAK | DT_NOPREFIX);
            }
        }
        y += hts[i];
    }
    if (maxs) {
        int thumbH = viewH * viewH / total; if (thumbH < S(24)) thumbH = S(24);
        int ty = cy0 + (viewH - thumbH) * g_nd_scroll / maxs;
        fill_rr(x, M + W - S(5), cy0, S(4), viewH, S(2), 0xFFE4E5F2u, 0xFFE4E5F2u);
        fill_rr(x, M + W - S(5), ty, S(4), thumbH, S(2), 0xFFB5B3D9u, 0xFFB5B3D9u);
    }
    if (x->g) gp.ResetClip(x->g);
    RestoreDC(dc, -1);
    if (sumText) { RECT sb = { M, rowsBottom + S(6), M + W, rowsBottom + S(6) + sumH }; draw_status_box(x, dc, &sb, sumKind, sumText); }
    if (showNote) { RECT nr = { M + S(2), bottom - noteH, M + W, bottom }; txt(dc, f_foot, RGB(0x7A, 0x7A, 0x96), NOTE, nr.left, nr.top, nr.right - nr.left, noteH, DT_WORDBREAK | DT_LEFT); }
}


/* ------------------------------------------------------------ скриншоты: миниатюры в форме и предпросмотр */
static void blit_thumb(HDC dc, const Shot *sh, int x, int y, int w, int h) {
    if (!sh->thumb) return;
    HDC md = CreateCompatibleDC(dc); HGDIOBJ ob = SelectObject(md, sh->thumb);
    int dw = w, dh = sh->th * w / (sh->tw ? sh->tw : 1);
    if (dh > h) { dh = h; dw = sh->tw * h / (sh->th ? sh->th : 1); }
    int dx = x + (w - dw) / 2, dy = y + (h - dh) / 2;
    SetStretchBltMode(dc, HALFTONE); SetBrushOrgEx(dc, 0, 0, NULL);
    StretchBlt(dc, dx, dy, dw, dh, md, 0, 0, sh->tw, sh->th, SRCCOPY);
    SelectObject(md, ob); DeleteDC(md);
}
static void draw_shot_strip(Gx *x, HDC dc) {
    memset(g_shot_x, 0, sizeof g_shot_x);
    if (g_nshots <= 0 || L.shots.right == 0) return;
    int tw = S(76), th = S(46), gap = S(10);
    for (int i = 0; i < g_nshots; i++) {
        int px = L.shots.left + S(2) + i * (tw + gap), py = L.shots.top + S(6);
        fill_rr(x, px - S(2), py - S(2), tw + S(4), th + S(4), S(6), 0xFFFFFFFFu, 0xFFFFFFFFu);
        blit_thumb(dc, &g_shots[i], px, py, tw, th);
        stroke_rr(x, px - S(2), py - S(2), tw + S(4), th + S(4), S(6), 0xFFB5B3D9u, 1.0f);
        int d = S(18), cx = px + tw - d / 2 + S(2), cy = py - d / 2 - S(1);               /* крестик «убрать» */
        fill_rr(x, cx, cy, d, d, d / 2, 0xFFD93025u, 0xFFD93025u);
        line_round(x, cx + d * 0.32f, cy + d * 0.32f, cx + d * 0.68f, cy + d * 0.68f, 0xFFFFFFFFu, (float)S(2));
        line_round(x, cx + d * 0.68f, cy + d * 0.32f, cx + d * 0.32f, cy + d * 0.68f, 0xFFFFFFFFu, (float)S(2));
        SetRect(&g_shot_x[i], cx - S(3), cy - S(3), cx + d + S(3), cy + d + S(3));
    }
    wchar_t cap[60]; swprintf(cap, 60, L"Скриншотов: %d из %d", g_nshots, SHOT_MAX);
    int used = S(2) + g_nshots * (tw + gap);
    txt(dc, f_foot, C_MUTED, cap, L.shots.left + used, L.shots.top + S(16), L.shots.right - L.shots.left - used, S(30), DT_LEFT | DT_WORDBREAK);
}

static void draw_preview(Gx *x, HDC dc) {
    int M = L.list.left, W = L.list.right - L.list.left, top = L.list.top;
    txt(dc, f_bold, RGB(0x45, 0x45, 0x66), L"Скриншот для заявки", M + S(2), top, W, S(20), DT_LEFT | DT_SINGLELINE);
    SelectObject(dc, f_small); SetTextColor(dc, C_MUTED); SetBkMode(dc, TRANSPARENT);
    RECT tr = { M + S(2), top + S(20), M + W, top + S(50) };
    DrawTextW(dc, g_pv_title, -1, &tr, DT_WORDBREAK | DT_NOPREFIX | DT_END_ELLIPSIS);
    RECT ir = L.pv_img;
    int status = g_status_kind != ST_NONE;
    if (status) ir.bottom -= S(4);
    fill_rr(x, ir.left, ir.top, ir.right - ir.left, ir.bottom - ir.top, S(8), 0xFFFFFFFFu, 0xFFFFFFFFu);
    if (g_pv_have && g_pv.thumb) {
        int pad = S(6);
        blit_thumb(dc, &g_pv, ir.left + pad, ir.top + pad, ir.right - ir.left - 2 * pad, ir.bottom - ir.top - 2 * pad);
        wchar_t info[80]; swprintf(info, 80, L"%d × %d, %d КБ", g_pv.w, g_pv.h, (int)((g_pv.len + 1023) / 1024));
        txt(dc, f_foot, C_MUTED, info, M, ir.bottom + S(4), W, S(16), DT_LEFT | DT_SINGLELINE);
    }
    stroke_rr(x, ir.left, ir.top, ir.right - ir.left, ir.bottom - ir.top, S(8), 0xFFD0D0E4u, 1.0f);
    if (g_pv_uploading) { RECT sb = { M, L.pv_btn[0].top - S(34), M + W, L.pv_btn[0].top - S(4) }; draw_status_box(x, dc, &sb, ST_INFO, L"Загружаю скриншот в заявку…"); }
    else if (status) { RECT sb = { M, L.pv_btn[0].top - S(40), M + W, L.pv_btn[0].top - S(4) }; draw_status_box(x, dc, &sb, g_status_kind, g_status); }
}

static void paint_all(HDC dc, int W, int H) {
    RECT all = { 0, 0, W, H };
    HBRUSH bg = CreateSolidBrush(C_BG); FillRect(dc, &all, bg); DeleteObject(bg);
    Gx x; gx_begin(&x, dc);
    /* шапка */
    RECT hr = { 0, 0, W, L.headerH }; HBRUSH wb = CreateSolidBrush(RGB(255, 255, 255)); FillRect(dc, &hr, wb); DeleteObject(wb);
    int lh = S(66), lw = lh * LOGO_W / LOGO_H;
    if (x.g && g_logo) gp.DrawImageRectI(x.g, g_logo, S(20), S(6), lw, lh);
    else txt(dc, f_title, C_BRANDRGB, L"NSKPC", S(20), S(20), lw, S(40), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    int tx = S(20) + lw + S(10);
    txt(dc, f_title, C_BRANDRGB, L"Техподдержка", tx, S(14), W - tx - S(8), S(28), DT_LEFT | DT_SINGLELINE);
    txt(dc, f_small, C_MUTED, L"Оставьте заявку — мы\nсвяжемся с вами", tx, S(42), W - tx - S(8), S(32), DT_LEFT);
    /* акцентная полоса */
    { GpObj b = NULL;
      if (x.g) { GpPointI a = { 0, 0 }, z = { W, 0 }; gp.LineBrushI(&a, &z, C_BRAND, C_BRAND2, 0, &b); GpObj p = rr_path(0, (float)L.accentY, (float)W, (float)S(3), 0.5f); gp.FillPath(x.g, b, p); gp.DeletePath(p); gp.DeleteBrush(b); }
      else { RECT ar = { 0, L.accentY, W, L.accentY + S(3) }; HBRUSH ab = CreateSolidBrush(C_BRANDRGB); FillRect(dc, &ar, ab); DeleteObject(ab); } }
    draw_tabs(&x, dc);
    if (g_view == 1) { draw_tickets(&x, dc); goto footer; }
    if (g_view == 2) { draw_diag(&x, dc); goto footer; }
    if (g_view == 4) { draw_settings(&x, dc); goto footer; }
    if (g_view == 3) { draw_preview(&x, dc); goto footer; }
    /* телефоны */
    fill_rr(&x, L.phones.left, L.phones.top, L.phones.right - L.phones.left, L.phones.bottom - L.phones.top, S(10), 0xFFECEBF8u, 0xFFECEBF8u);
    txt(dc, f_small, C_MUTED, L"Срочный вопрос? Позвоните дежурному:", L.phones.left, L.phones.top + S(7), L.phones.right - L.phones.left, S(16), DT_CENTER | DT_SINGLELINE);
    txt(dc, f_phone, C_RED, L"+7 383 2-130-129   +7 913 985 0129", L.phones.left, L.phones.top + S(26), L.phones.right - L.phones.left, S(22), DT_CENTER | DT_SINGLELINE);
    /* поля */
    for (int i = 0; i < 4; i++) {
        if (i == 0 && !g_has_company_field) continue;
        txt(dc, f_bold, RGB(0x45, 0x45, 0x66), g_labels[i], L.card[i].left + S(2), L.labelY[i], S(300), S(18), DT_LEFT | DT_SINGLELINE);
        int cw = L.card[i].right - L.card[i].left, ch = L.card[i].bottom - L.card[i].top;
        fill_rr(&x, L.card[i].left, L.card[i].top, cw, ch, S(8), 0xFFFFFFFFu, 0xFFFFFFFFu);
        int focus = g_focus_card && g_fields[i] == g_focus_card;
        stroke_rr(&x, L.card[i].left, L.card[i].top, cw, ch, S(8), focus ? C_BRAND : 0xFFD0D0E4u, focus ? 2.0f : 1.0f);
    }
    draw_shot_strip(&x, dc);
    if (g_has_company_field) draw_check_row(&x, dc, &L.attach_chk, L"Приложить характеристики ПК", L"Модель, память, диски — ускоряет диагностику", g_attach_specs, 1);
    if (g_has_company_field) {
        wchar_t q[80]; swprintf(q, 80, L"Проверка: сколько будет %d + %d?", g_cap_a, g_cap_b);
        txt(dc, f_norm, C_TEXT, q, L.captcha_row.left, L.captcha_row.top + S(8), S(230), S(20), DT_LEFT | DT_SINGLELINE);
    }
    /* статус */
    if (g_view == 0 && g_status_kind != ST_NONE) draw_status_box(&x, dc, &L.status, g_status_kind, g_status);
footer:
    /* разделитель и подвал */
    fill_rr(&x, L.divider.left, L.divider.top, L.divider.right - L.divider.left, 1, 0, 0xFFD9D9E8u, 0xFFD9D9E8u);
    wchar_t cn[140]; u2w_buf(g_ci.computer[0] ? g_ci.computer : "", cn, 140);
    if (!cn[0]) { char hn[64]; sysinfo_hostname(hn, sizeof hn); u2w_buf(hn, cn, 140); }
    txt(dc, f_foot, RGB(0x8A, 0x8A, 0xA2), cn, L.divider.left, L.footerY, S(130), S(18), DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    wchar_t ver[100]; if (g_update_text[0]) swprintf(ver, 100, L"%ls  ·  v%hs", g_update_text, APP_VERSION); else swprintf(ver, 100, L"v%hs", APP_VERSION);
    txt(dc, f_foot, RGB(0x8A, 0x8A, 0xA2), ver, L.divider.left + S(110), L.footerY, S(210), S(18), DT_RIGHT | DT_SINGLELINE);
    gx_end(&x);
}

/* ------------------------------------------------------------ логика */
static void mv(HWND h, int l, int t, int r, int b) {
    if (h) SetWindowPos(h, NULL, l, t, r - l, b - t, SWP_NOZORDER | SWP_NOACTIVATE);
}
/* Пересчёт раскладки (появилось/исчезло сообщение): двигаем поля и кнопки, меняем высоту окна */
static void relayout(HWND w) {
    compute_layout(g_availH);
    int padY = (S(34) - L.editH) / 2;
    if (h_company) mv(h_company, L.card[0].left + L.editPadX, L.card[0].top + padY, L.card[0].right - L.editPadX, L.card[0].top + padY + L.editH);
    if (h_captcha) mv(h_captcha, L.captcha_row.left + S(240), L.captcha_row.top + S(2), L.captcha_row.left + S(240) + S(70), L.captcha_row.top + S(2) + L.editH);
    mv(h_name,  L.card[1].left + L.editPadX, L.card[1].top + padY, L.card[1].right - L.editPadX, L.card[1].top + padY + L.editH);
    mv(h_phone, L.card[2].left + L.editPadX, L.card[2].top + padY, L.card[2].right - L.editPadX, L.card[2].top + padY + L.editH);
    mv(h_issue, L.card[3].left + L.editPadX, L.card[3].top + S(8), L.card[3].right - L.editPadX, L.card[3].bottom - S(8));
    mv(h_send, L.sendbtn.left, L.sendbtn.top, L.sendbtn.right, L.sendbtn.bottom);
    mv(h_elev, L.set_elev.left, L.set_elev.top, L.set_elev.right, L.set_elev.bottom);
    mv(h_sendnow, L.set_send.left, L.set_send.top, L.set_send.right, L.set_send.bottom);
    if (h_shot) mv(h_shot, L.shotbtn.left, L.shotbtn.top, L.shotbtn.right, L.shotbtn.bottom);
    if (h_pv_send) { mv(h_pv_send, L.pv_btn[0].left, L.pv_btn[0].top, L.pv_btn[0].right, L.pv_btn[0].bottom); mv(h_pv_retake, L.pv_btn[1].left, L.pv_btn[1].top, L.pv_btn[1].right, L.pv_btn[1].bottom); mv(h_pv_cancel, L.pv_btn[2].left, L.pv_btn[2].top, L.pv_btn[2].right, L.pv_btn[2].bottom); }
    mv(h_rust, L.tools[0].left, L.tools[0].top, L.tools[0].right, L.tools[0].bottom);
    mv(h_net,  L.tools[1].left, L.tools[1].top, L.tools[1].right, L.tools[1].bottom);
    mv(h_any,  L.tools[2].left, L.tools[2].top, L.tools[2].right, L.tools[2].bottom);
    mv(h_wa,   L.social[0].left, L.social[0].top, L.social[0].right, L.social[0].bottom);
    mv(h_tg,   L.social[1].left, L.social[1].top, L.social[1].right, L.social[1].bottom);

    DWORD st = (DWORD)GetWindowLongPtrW(w, GWL_STYLE);
    RECT r = { 0, 0, L.W, L.H }; AdjustWindowRectEx(&r, st, FALSE, 0);
    int ww = r.right - r.left, wh = r.bottom - r.top;
    RECT wr, wa; GetWindowRect(w, &wr); SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int x = wr.left, y = wr.top;
    if (wr.bottom >= wa.bottom - S(16)) y = wr.bottom - wh;      /* окно стоит внизу (рядом с треем) — растёт вверх */
    if (y + wh > wa.bottom) y = wa.bottom - wh;
    if (y < wa.top) y = wa.top;
    SetWindowPos(w, NULL, x, y, ww, wh, SWP_NOZORDER | SWP_NOACTIVATE);
    InvalidateRect(w, NULL, FALSE);
}
static void set_status(int kind, const wchar_t *t) {
    int was = g_status_kind != ST_NONE, now = kind != ST_NONE;
    g_status_kind = kind; wcsncpy(g_status, t ? t : L"", 299); g_status[299] = 0;
    if (!g_wnd) return;
    if (g_view != 0) InvalidateRect(g_wnd, NULL, FALSE);
    else if (was != now) relayout(g_wnd);
    else InvalidateRect(g_wnd, &L.status, FALSE);
}
static void set_busy(int busy) {
    g_sending = busy;
    EnableWindow(h_send, !busy);
    if (h_shot) EnableWindow(h_shot, !busy);
    if (busy) { g_dots = 0; SetTimer(g_wnd, 1, 400, NULL); btn_text(h_send, L"Отправка"); }
    else { KillTimer(g_wnd, 1); btn_text(h_send, L"Отправить заявку"); }
    SendMessageW(h_name, EM_SETREADONLY, busy, 0); SendMessageW(h_phone, EM_SETREADONLY, busy, 0); SendMessageW(h_issue, EM_SETREADONLY, busy, 0);
    if (h_company) SendMessageW(h_company, EM_SETREADONLY, busy, 0);
    if (h_captcha) SendMessageW(h_captcha, EM_SETREADONLY, busy, 0);
}

typedef struct { Ticket t; char req_id[40]; HWND wnd; } SendJob;
static DWORD WINAPI send_thread(LPVOID p) {
    SendJob *j = (SendJob *)p;
    SendResult *r = (SendResult *)calloc(1, sizeof *r);
    if (r) request_send(&j->t, j->req_id, r);
    for (int i = 0; i < j->t.nshots; i++) shot_free(&j->t.shots[i]);            /* копии скриншотов, принадлежат потоку */
    if (!r || !PostMessageW(j->wnd, WM_APP_SENT, 0, (LPARAM)r)) free(r);
    free(j);
    return 0;
}
static void nd_cb(void *ctx, const DiagStep *st) {
    DiagStep *c = (DiagStep *)malloc(sizeof *c);
    if (!c) return;
    *c = *st;
    if (!PostMessageW((HWND)ctx, WM_APP_NETSTEP, 0, (LPARAM)c)) free(c);
}
static DWORD WINAPI nd_thread(LPVOID p) {
    HWND w = (HWND)p;
    DiagResult *r = (DiagResult *)calloc(1, sizeof *r);
    if (r) netdiag_run(nd_cb, w, r);
    if (!r || !PostMessageW(w, WM_APP_NETCHK, 0, (LPARAM)r)) free(r);
    return 0;
}
static void nd_start(HWND w) {
    if (g_nd_running || !w) return;
    for (int i = 0; i < ND_STEPS; i++) { g_nd[i].state = NS_WAIT; wcsncpy(g_nd[i].title, ND_DEF[i], 71); g_nd[i].title[71] = 0; g_nd[i].detail[0] = 0; }
    g_nd_have = 0; g_nd_scroll = 0; g_nd_summary[0] = 0;
    g_nd_running = 1;
    HANDLE th = CreateThread(NULL, 256 * 1024, nd_thread, w, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (th) CloseHandle(th); else g_nd_running = 0;
    InvalidateRect(w, NULL, FALSE);
}

static void show_settings_controls(int show);

typedef struct { HWND w; int teardown; } ElevJob;
static DWORD WINAPI elev_thread(LPVOID p) {
    ElevJob *j = (ElevJob *)p;
    int ok = j->teardown ? workplace_request_teardown_elevation() : workplace_request_setup_elevation();
    PostMessageW(j->w, WM_APP_ELEV, (WPARAM)ok, (LPARAM)j->teardown);
    free(j);
    return 0;
}
static void do_elev(HWND w) {
    if (g_elev_busy) return;
    int teardown = (g_tasks_installed == 1);
    g_elev_busy = 1; show_settings_controls(g_view == 4);           /* прячем кнопку, пока ждём решения пользователя в UAC */
    InvalidateRect(w, &L.set_elev_label, FALSE);
    ElevJob *j = (ElevJob *)malloc(sizeof *j);
    if (!j) { g_elev_busy = 0; show_settings_controls(g_view == 4); return; }
    j->w = w; j->teardown = teardown;
    HANDLE th = CreateThread(NULL, 128 * 1024, elev_thread, j, 0, NULL);
    if (th) CloseHandle(th); else { free(j); g_elev_busy = 0; show_settings_controls(g_view == 4); }
}

/* ------------------------------------------------------------ «Отправить отчёт сейчас» */
typedef struct { HWND w; int stage; int fb; } RepJob;
static void rep_set_phase(HWND w, int ph) {
    static const wchar_t *btn[7] = { L"Отправить отчёт сейчас", L"Проверка службы…", L"Служба запущена", L"Запрос прав…", L"Установка службы…", L"Сбор информации…", L"Отправка…" };
    static const wchar_t *lbl[7] = { L"", L"Проверяем службу NSKPCWorkplaceAgent…", L"Служба запущена, передаём ей команду отправки…",
        L"Ждём подтверждения в окне Windows (UAC)…", L"Устанавливаем и запускаем службу…", L"Собираем сведения о компьютере…", L"Отправляем отчёт на сервер…" };
    if (ph < 0 || ph > 6) return;
    g_rep_kind = 0; wcsncpy(g_rep_msg, lbl[ph], 419); g_rep_msg[419] = 0;
    if (h_sendnow) { btn_text(h_sendnow, btn[ph]); EnableWindow(h_sendnow, ph == 0); }
    InvalidateRect(w, &L.set_send_label, FALSE);
}
static void rep_progress_cb(void *ud, int phase) { HWND w = (HWND)ud; if (IsWindow(w)) PostMessageW(w, WM_APP_REPORT, 0, (LPARAM)phase); }
static DWORD WINAPI rep_thread(LPVOID p) {
    RepJob *j = (RepJob *)p;
    WpManualResult *r = (WpManualResult *)calloc(1, sizeof *r);
    if (r) workplace_manual_report(j->stage, j->fb, rep_progress_cb, j->w, r);
    if (!r || !IsWindow(j->w) || !PostMessageW(j->w, WM_APP_REPORT, 1, (LPARAM)r)) { free(r); InterlockedExchange(&g_rep_busy, 0); }   /* окно закрыли — сбрасываем флаг сами */
    free(j);
    return 0;
}
static int rep_spawn(HWND w, int stage, int fb) {
    RepJob *j = (RepJob *)malloc(sizeof *j); HANDLE th;
    if (!j) return 0;
    j->w = w; j->stage = stage; j->fb = fb;
    th = CreateThread(NULL, 256 * 1024, rep_thread, j, 0, NULL);
    if (!th) { free(j); return 0; }
    CloseHandle(th);
    return 1;
}
static void rep_finish_ui(HWND w) {
    InterlockedExchange(&g_rep_busy, 0);
    if (h_sendnow) { btn_text(h_sendnow, L"Отправить отчёт сейчас"); EnableWindow(h_sendnow, TRUE); }
    refresh_tasks_status();
    show_settings_controls(g_view == 4);
    InvalidateRect(w, &L.set_send_label, FALSE); InvalidateRect(w, &L.set_elev_label, FALSE);
}
static void do_send_report(HWND w) {
    if (InterlockedExchange(&g_rep_busy, 1)) return;          /* предыдущая отправка ещё идёт — повторное нажатие игнорируется */
    rep_set_phase(w, WPM_PH_CHECK);
    if (!rep_spawn(w, WPM_STAGE_AUTO, 0)) {
        g_rep_kind = 2; wcscpy(g_rep_msg, L"Не удалось запустить отправку. Повторите позже.");
        rep_finish_ui(w);
    }
}
static const wchar_t *rep_reason_text(const char *r) {
    if (!strcmp(r, "no_info")) return L"Этот компьютер не зарегистрирован в NSKPC (нет файла computer_info.json), отправка отчёта недоступна.";
    if (!strcmp(r, "no_network")) return L"Нет связи с сервером. Проверьте подключение к интернету.";
    if (!strcmp(r, "tls")) return L"Не удалось установить защищённое соединение с сервером. Проверьте дату и время на компьютере.";
    if (!strcmp(r, "http_5xx") || !strcmp(r, "http_408") || !strcmp(r, "http_429")) return L"Сервер временно недоступен или перегружен.";
    if (!strncmp(r, "http_4", 6) || !strcmp(r, "rejected")) return L"Сервер не принял отчёт (отказ в доступе или неверный запрос). Сообщите администратору.";
    if (!strcmp(r, "collect") || !strcmp(r, "wmi_unavailable")) return L"Не удалось собрать сведения о компьютере (служба Windows WMI не отвечает).";
    if (!strcmp(r, "busy")) return L"Отчёт уже собирается или отправляется. Подождите немного.";
    if (!strcmp(r, "cooldown")) return L"Отчёт только что отправлялся. Повторите через несколько секунд.";
    if (!strcmp(r, "too_large")) return L"Отчёт получился слишком большим и не был отправлен.";
    if (!strcmp(r, "timeout") || !strcmp(r, "service_lost") || !strcmp(r, "service_restarted")) return L"Служба не завершила отправку (остановлена или перезапущена).";
    return L"Причина записана в журнал.";
}
static void rep_apply_result(const WpManualResult *r) {
    if (r->outcome == WPM_OUT_OK_SYSTEM) {
        g_rep_kind = 1; wcscpy(g_rep_msg, L"Отчёт собран и отправлен службой NSKPCWorkplaceAgent (SYSTEM) — в полном объёме, включая SMART. Сервер подтвердил приём.");
    } else if (r->outcome == WPM_OUT_OK_USER && r->via == 2) {
        g_rep_kind = 1; wcscpy(g_rep_msg, L"Отчёт отправлен с правами администратора (служба не использовалась). Сервер подтвердил приём.");
    } else if (r->outcome == WPM_OUT_OK_USER) {
        g_rep_kind = 3;
        _snwprintf(g_rep_msg, 419, L"Отчёт отправлен в ограниченном режиме. Для получения полной системной информации установите службу NSKPCWorkplaceAgent.%ls Без прав администратора могут отсутствовать SMART/NVMe и часть сведений об оборудовании.",
                 r->fallback == WPM_FB_UAC_DENIED ? L" (Запрос UAC отклонён.)" : r->fallback == WPM_FB_INSTALL_FAILED ? L" (Служба не установилась.)" : L"");
        g_rep_msg[419] = 0;
    } else {
        g_rep_kind = 2;
        _snwprintf(g_rep_msg, 419, L"Отчёт не отправлен. %ls%ls", rep_reason_text(r->reason), r->retry ? L" Служба повторит попытку автоматически." : L"");
        g_rep_msg[419] = 0;
    }
}
/* Вызывается из WM_APP_REPORT: итог этапа. Если нужно согласие пользователя — спрашиваем один раз и запускаем следующий этап. */
static void rep_stage_done(HWND w, WpManualResult *r) {
    const wchar_t *q = NULL;
    if (r->outcome == WPM_OUT_NEED_INSTALL)
        q = L"Для полноценного системного отчёта рекомендуется установить службу NSKPCWorkplaceAgent. Она позволит собирать расширенную информацию о компьютере с системными правами, даже если пользователь не вошёл в Windows.\n\n"
            L"Установить службу сейчас? Будет показан стандартный запрос Windows (UAC). Если отказаться, отчёт будет отправлен в ограниченном режиме.";
    else if (r->outcome == WPM_OUT_NEED_START)
        q = L"Служба NSKPCWorkplaceAgent установлена, но остановлена, а запустить её без прав администратора нельзя.\n\n"
            L"Запустить службу сейчас? Будет показан стандартный запрос Windows (UAC). Если отказаться, отчёт будет отправлен в ограниченном режиме.";
    else if (r->outcome == WPM_OUT_NEED_UPDATE)
        q = L"Служба NSKPCWorkplaceAgent не отвечает на команду отправки (возможно, работает старая версия).\n\n"
            L"Переустановить и перезапустить службу? Будет показан стандартный запрос Windows (UAC). Если отказаться, отчёт будет отправлен в ограниченном режиме.";
    if (q) {
        int yes = MessageBoxW(w, q, APP_TITLE, MB_YESNO | MB_ICONQUESTION) == IDYES;
        free(r);
        if (yes) rep_set_phase(w, WPM_PH_ELEVATE); else rep_set_phase(w, WPM_PH_COLLECT);
        if (!rep_spawn(w, yes ? WPM_STAGE_ELEVATE : WPM_STAGE_USER, WPM_FB_DECLINED)) {
            g_rep_kind = 2; wcscpy(g_rep_msg, L"Не удалось запустить отправку. Повторите позже.");
            rep_finish_ui(w);
        }
        return;
    }
    rep_apply_result(r);
    free(r);
    rep_finish_ui(w);
}

/* Открывает папку с журналами (support.log, update.log, netdiag.log); если support.log уже есть — сразу выделяет его. */
static void open_logs(void) {
    wchar_t dir[MAX_PATH + 32], file[MAX_PATH + 64], arg[MAX_PATH + 96];
    data_dir(dir, MAX_PATH);
    wcscpy(file, dir); wcscat(file, L"support.log");
    if (GetFileAttributesW(file) != INVALID_FILE_ATTRIBUTES) {
        wcscpy(arg, L"/select,\""); wcscat(arg, file); wcscat(arg, L"\"");
        if ((INT_PTR)ShellExecuteW(NULL, L"open", L"explorer.exe", arg, NULL, SW_SHOWNORMAL) > 32) return;
    }
    ShellExecuteW(NULL, L"open", dir, NULL, NULL, SW_SHOWNORMAL);
}

static void do_send(void) {
    if (g_sending) return;
    wchar_t name[128], phone[48], issue[3200], comp[192] = L"";
    GetWindowTextW(h_name, name, 128); GetWindowTextW(h_phone, phone, 48); GetWindowTextW(h_issue, issue, 3200);
    if (h_company) GetWindowTextW(h_company, comp, 192);
    wchar_t *c;
    /* обрезка пробелов */
    for (c = name + wcslen(name); c > name && c[-1] <= L' '; ) *--c = 0;
    if (wcslen(name) < 2) { set_status(ST_ERR, L"Укажите, как к вам обращаться."); SetFocus(h_name); return; }
    fmt_phone(phone); SetWindowTextW(h_phone, phone);
    if (count_digits(phone) < 10) { set_status(ST_ERR, L"Укажите телефон для связи, например +7 913 123-45-67."); SetFocus(h_phone); return; }
    wchar_t *it = issue; while (*it && *it <= L' ') it++;
    if (wcslen(it) < 5) { set_status(ST_ERR, L"Опишите, что случилось (хотя бы пару слов)."); SetFocus(h_issue); return; }
    if (h_company && wcslen(comp) < 2) { set_status(ST_ERR, L"Укажите название вашей организации."); SetFocus(h_company); return; }
    if (h_captcha) {
        wchar_t cap[8]; GetWindowTextW(h_captcha, cap, 8);
        if (_wtoi(cap) != g_cap_a + g_cap_b) {
            set_status(ST_ERR, L"Неверный ответ на проверочный вопрос. Попробуйте ещё раз.");
            cap_roll(); SetWindowTextW(h_captcha, L""); InvalidateRect(g_wnd, &L.captcha_row, FALSE); SetFocus(h_captcha);
            return;
        }
    }

    SendJob *j = (SendJob *)calloc(1, sizeof *j);
    if (!j) return;
    w2u_buf(name, j->t.name, sizeof j->t.name); w2u_buf(phone, j->t.phone, sizeof j->t.phone);
    w2u_buf(it, j->t.issue, sizeof j->t.issue); w2u_buf(comp, j->t.company, sizeof j->t.company);
    j->t.attach_specs = g_has_company_field && g_attach_specs;
    if (!g_req_id[0]) make_req_id(g_req_id);
    memcpy(j->req_id, g_req_id, sizeof j->req_id);
    j->wnd = g_wnd;
    j->t.nshots = g_nshots;                                                   /* скриншоты уйдут вместе с заявкой (копии) */
    for (int i = 0; i < g_nshots; i++) shot_copy(&j->t.shots[i], &g_shots[i]);
    cfg_set("name", j->t.name); cfg_set("phone", j->t.phone);          /* запоминаем сразу, чтобы не вводить заново */
    if (h_company) cfg_set("company", j->t.company);
    set_status(ST_NONE, NULL);
    set_busy(1);
    HANDLE th = CreateThread(NULL, 256 * 1024, send_thread, j, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!th) { for (int i = 0; i < j->t.nshots; i++) shot_free(&j->t.shots[i]); free(j); set_busy(0); set_status(ST_ERR, L"Не удалось запустить отправку."); }
    else CloseHandle(th);
}

static void set_view(HWND w, int v);
static void on_tool(int which) {
    if (!launch_remote_tool(which)) {
        if (g_view == 2) set_view(g_wnd, 0);       /* сообщение показывается на вкладке с формой */
        set_status(ST_ERR, which == 0 ? L"RustDesk не найден на этом компьютере. Позвоните дежурному — подскажем." : L"AnyDesk не найден на этом компьютере. Позвоните дежурному — подскажем.");
    } else set_status(ST_NONE, NULL);
}
static void open_url(const wchar_t *u) { ShellExecuteW(NULL, L"open", u, NULL, NULL, SW_SHOWNORMAL); }


/* ------------------------------------------------------------ «Мои заявки»: получение, разбор, кэш */
typedef struct { int ok; char *body; char err[160]; } TkResult;

static const char *skip_obj(const char *p) {      /* p на '{' -> за соответствующую '}' (строки учитываются) */
    int depth = 0, instr = 0;
    for (; *p; p++) {
        if (instr) { if (*p == '\\' && p[1]) p++; else if (*p == '"') instr = 0; continue; }
        if (*p == '"') instr = 1;
        else if (*p == '{') depth++;
        else if (*p == '}' && --depth == 0) return p + 1;
    }
    return NULL;
}
static void tk_parse(const char *body) {
    g_tk_n = 0; g_tk_open = 0;
    const char *a = body ? strstr(body, "\"items\"") : NULL;
    if (!a || !(a = strchr(a, '['))) return;
    a++;
    while (g_tk_n < TK_MAX) {
        const char *o = strchr(a, '{'), *close = strchr(a, ']');
        if (!o || (close && close < o)) break;
        const char *e = skip_obj(o);
        if (!e) break;
        size_t n = (size_t)(e - o);
        char *obj = (char *)malloc(n + 1);
        if (!obj) break;
        memcpy(obj, o, n); obj[n] = 0;
        char title[1800], status[100], state[24]; long long created = 0;
        json_get_str(obj, "title", title, sizeof title);
        json_get_str(obj, "status", status, sizeof status);
        json_get_str(obj, "state", state, sizeof state);
        json_get_int(obj, "created", &created);
        char tid[60] = ""; json_get_str(obj, "id", tid, sizeof tid);
        free(obj);
        TkItem *t = &g_tk[g_tk_n++]; str_copy(t->id, sizeof t->id, tid);
        u2w_buf(title, t->title, 640);
        u2w_buf(status, t->status, 40);
        t->state = !strcmp(state, "new") ? TS_NEW : !strcmp(state, "work") ? TS_WORK : !strcmp(state, "approval") ? TS_APPR : !strcmp(state, "closed") ? TS_CLOSED : TS_OTHER;
        t->created = created;
        if (t->state == TS_CLOSED) { g_tk_n--; a = e; continue; }   /* выполненные не показываем */
        g_tk_open++;
        a = e;
    }
}
/* локальный список заявок -> экран (последние известные статусы) */
static void tk_cache_load(void) {
    LocalTk a[TK_LOCAL_MAX];
    int n = tk_local_load(a, TK_LOCAL_MAX);
    g_tk_n = 0; g_tk_open = 0;
    for (int i = 0; i < n && g_tk_n < TK_MAX; i++) {
        if (a[i].state == TS_CLOSED) continue;
        TkItem *t = &g_tk[g_tk_n++];
        str_copy(t->id, sizeof t->id, a[i].id);
        u2w_buf(a[i].title, t->title, 100); u2w_buf(a[i].status, t->status, 40);
        t->state = a[i].state; t->created = a[i].created;
        g_tk_open++;
    }
    g_tk_ever = 1;
}
/* ответ сервера -> локальный список: невыполненные обновляются, выполненные (их сервер не возвращает) стираются */
static void tk_store_from_screen(void) {
    LocalTk a[TK_LOCAL_MAX];
    for (int i = 0; i < g_tk_n; i++) {
        memset(&a[i], 0, sizeof a[i]);
        str_copy(a[i].id, sizeof a[i].id, g_tk[i].id); a[i].created = g_tk[i].created; a[i].state = g_tk[i].state;
        w2u_buf(g_tk[i].status, a[i].status, sizeof a[i].status); w2u_buf(g_tk[i].title, a[i].title, sizeof a[i].title);
    }
    tk_local_save(a, g_tk_n);
}
static DWORD WINAPI tk_thread(LPVOID p) {
    HWND w = (HWND)p;
    TkResult *r = (TkResult *)calloc(1, sizeof *r);
    if (r) r->ok = request_tickets(&r->body, r->err, sizeof r->err);
    if (!r || !PostMessageW(w, WM_APP_TICKETS, 0, (LPARAM)r)) { if (r) { free(r->body); free(r); } }
    return 0;
}
static DWORD g_tk_last_tick;
static void tk_fetch(HWND w) {
    if (g_tk_loading || !w) return;
    g_tk_last_tick = GetTickCount();
    { LocalTk probe[1];                                   /* нет невыполненных заявок — сервер вообще не опрашиваем */
      if (tk_local_load(probe, 1) == 0) {
          g_tk_n = 0; g_tk_open = 0; g_tk_ever = 1; g_tk_msg[0] = 0;
          InvalidateRect(w, NULL, FALSE);
          return;
      } }
    g_tk_loading = 1;
    HANDLE th = CreateThread(NULL, 256 * 1024, tk_thread, w, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (th) CloseHandle(th); else g_tk_loading = 0;
    if (g_view == 1) InvalidateRect(w, &L.list, FALSE);
}
static void tk_done(HWND w, TkResult *r) {
    g_tk_loading = 0;
    if (r && r->ok && r->body) {
        tk_parse(r->body); g_tk_ever = 1; g_tk_msg[0] = 0;
        tk_store_from_screen();
        if (g_tk_confirm[0]) { int found = 0; for (int i = 0; i < g_tk_n; i++) if (strcmp(g_tk[i].id, g_tk_confirm) == 0) found = 1; if (!found) g_tk_confirm[0] = 0; }
    } else {
        wchar_t em[140]; u2w_buf(r ? r->err : "нет ответа", em, 140);
        if (g_tk_ever) wcscpy(g_tk_msg, L"Нет связи с сервером — показаны сохранённые данные");
        else swprintf(g_tk_msg, 140, L"Не удалось загрузить: %ls", em);
    }
    if (r) { free(r->body); free(r); }
    if (g_tk_scroll < 0) g_tk_scroll = 0;
    InvalidateRect(w, NULL, FALSE);
}

static void tk_fetch_soft(HWND w) {          /* при переключении вкладок не чаще раза в 15 с */
    if (g_tk_last_tick && GetTickCount() - g_tk_last_tick < 15000) return;
    tk_fetch(w);
}
static void show_form_controls(int show) {
    HWND a[] = { h_company, h_name, h_phone, h_issue, h_send, h_shot, h_captcha };
    for (int i = 0; i < 7; i++) if (a[i]) ShowWindow(a[i], show ? SW_SHOWNA : SW_HIDE);
}
static void show_pv_controls(int show) {
    HWND a[] = { h_pv_send, h_pv_retake, h_pv_cancel };
    for (int i = 0; i < 3; i++) if (a[i]) ShowWindow(a[i], show ? SW_SHOWNA : SW_HIDE);
}
static void show_settings_controls(int show) {
    if (!h_elev) return;
    ShowWindow(h_elev, (show && workplace_identified() && !g_elev_busy) ? SW_SHOWNA : SW_HIDE);
    if (h_sendnow) ShowWindow(h_sendnow, show ? SW_SHOWNA : SW_HIDE);
}
static void set_view(HWND w, int v) {
    if (v == g_view) return;
    if (g_view == 3 && !g_pv_uploading && g_pv_have) { shot_free(&g_pv); g_pv_have = 0; }        /* ушли с предпросмотра — снимок не храним */
    g_view = v; g_focus_card = NULL; g_tk_scroll = 0; g_nd_scroll = 0; g_tk_confirm[0] = 0;
    if (v == 4) { g_elev_msg[0] = 0; refresh_tasks_status(); if (!g_rep_busy) { g_rep_msg[0] = 0; g_rep_kind = 0; } }
    show_form_controls(v == 0); show_pv_controls(v == 3); show_settings_controls(v == 4);
    relayout(w);
    if (v == 2) { SetFocus(w); nd_start(w); }
    else if (v == 1) { SetFocus(w); tk_fetch_soft(w); }
    else if (v == 3 || v == 4) SetFocus(w);
    else if (h_name) SetFocus(h_name);
    InvalidateRect(w, NULL, FALSE);
}
static int hit_ui(POINT p) {
    if (g_view == 0) for (int i = 0; i < g_nshots; i++) if (PtInRect(&g_shot_x[i], p)) return 40 + i;
    if (g_view == 1) for (int i = 0; i < g_tk_n && i < TK_BTN_MAX; i++) {
        if (g_tk_no_btn[i].right && PtInRect(&g_tk_no_btn[i], p)) return 400 + i;
        if (g_tk_yes_btn[i].right && PtInRect(&g_tk_yes_btn[i], p)) return 300 + i;
        if (g_tk_cancel_btn[i].right && PtInRect(&g_tk_cancel_btn[i], p)) return 200 + i;
        if (g_tk_btn[i].right && PtInRect(&g_tk_btn[i], p)) return 100 + i;
    }
    if (g_view == 4) {
        if (PtInRect(&L.set_master, p)) return 50;
        if (workplace_monitor_enabled()) {                 /* подрежимы кликабельны, только пока общий переключатель включён */
            if (PtInRect(&L.set_mode[0], p)) return 51;
            if (PtInRect(&L.set_mode[1], p)) return 52;
            if (PtInRect(&L.set_mode[2], p)) return 53;
        }
        if (workplace_identified() && PtInRect(&L.set_autoupdate, p)) return 54;
        if (L.set_log_open.right && PtInRect(&L.set_log_open, p)) return 55;     /* «Открыть логи» */
        if (!log_forced() && PtInRect(&L.set_log, p)) return 56;                 /* галочка «Вести журнал работы» */
    }
    if (g_view == 0 && g_has_company_field && PtInRect(&L.attach_chk, p)) return 60;
    if (PtInRect(&L.tabs[0], p)) return 1;
    if (PtInRect(&L.tabs[1], p)) return 2;
    if (PtInRect(&L.tabs[2], p)) return 4;
    if (g_view == 1 && PtInRect(&L.refresh, p) && !g_tk_loading) return 3;
    if (g_view == 2 && PtInRect(&L.refresh, p) && !g_nd_running) return 3;
    return 0;
}

static void create_children(HWND w) {
    RECT r;
    int padY = (S(34) - L.editH) / 2;
    if (g_has_company_field) {
        r.left = L.card[0].left + L.editPadX; r.right = L.card[0].right - L.editPadX; r.top = L.card[0].top + padY; r.bottom = r.top + L.editH;
        h_company = make_edit(w, ID_COMPANY, 0, &r, L"Название вашей организации", 150);
        cap_roll();
        r.left = L.captcha_row.left + S(240); r.right = L.captcha_row.left + S(240) + S(70);
        r.top = L.captcha_row.top + S(2); r.bottom = r.top + L.editH;
        h_captcha = make_edit(w, ID_CAPTCHA, 0, &r, L"ответ", 4);
    }
    r.left = L.card[1].left + L.editPadX; r.right = L.card[1].right - L.editPadX; r.top = L.card[1].top + padY; r.bottom = r.top + L.editH;
    h_name = make_edit(w, ID_NAME, 0, &r, L"Например: Иван Петров", 100);
    r.left = L.card[2].left + L.editPadX; r.right = L.card[2].right - L.editPadX; r.top = L.card[2].top + padY; r.bottom = r.top + L.editH;
    h_phone = make_edit(w, ID_PHONE, 0, &r, L"+7 900 000-00-00", 30);
    r.left = L.card[3].left + L.editPadX; r.right = L.card[3].right - L.editPadX; r.top = L.card[3].top + S(8); r.bottom = L.card[3].bottom - S(8);
    h_issue = make_edit(w, ID_ISSUE, 1, &r, L"Опишите проблему: что не работает, когда началось, какая ошибка. Ctrl+Enter — отправить.", 2000);
    g_fields[0] = h_company; g_fields[1] = h_name; g_fields[2] = h_phone; g_fields[3] = h_issue;

    h_send = make_btn(w, ID_SEND, L"Отправить заявку", BK_PRIMARY, 0xFF4A40B8u, C_BRAND, 0, RGB(255, 255, 255), &L.sendbtn);
    h_elev = make_btn(w, ID_ELEV, L"Установить в качестве службы", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00393185u, RGB(0x39, 0x31, 0x85), &L.set_elev);
    h_sendnow = make_btn(w, ID_SENDNOW, L"Отправить отчёт сейчас", BK_PRIMARY, 0xFF4A40B8u, C_BRAND, 0, RGB(255, 255, 255), &L.set_send);
    h_shot = make_btn(w, ID_SHOT, L"+ Скриншот", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00393185u, RGB(0x39, 0x31, 0x85), &L.shotbtn);
    h_pv_send = make_btn(w, ID_PV_SEND, L"Отправить", BK_PRIMARY, 0xFF4A40B8u, C_BRAND, 0, RGB(255, 255, 255), &L.pv_btn[0]);
    h_pv_retake = make_btn(w, ID_PV_RETAKE, L"Переснять", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00393185u, RGB(0x39, 0x31, 0x85), &L.pv_btn[1]);
    h_pv_cancel = make_btn(w, ID_PV_CANCEL, L"Отмена", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00E53935u, RGB(0xE5, 0x39, 0x35), &L.pv_btn[2]);
    ShowWindow(h_pv_send, SW_HIDE); ShowWindow(h_pv_retake, SW_HIDE); ShowWindow(h_pv_cancel, SW_HIDE);
    h_rust = make_btn(w, ID_RUSTDESK, L"Запустить\nRustDesk", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x001E88E5u, RGB(0x1E, 0x88, 0xE5), &L.tools[0]);
    h_net  = make_btn(w, ID_NET, L"Проверить\nинтернет", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00393185u, RGB(0x2B, 0x2B, 0x45), &L.tools[1]);
    h_any  = make_btn(w, ID_ANYDESK, L"Запустить\nAnyDesk", BK_OUTLINE, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00E53935u, RGB(0xE5, 0x39, 0x35), &L.tools[2]);
    h_wa   = make_btn(w, ID_WA, L"WhatsApp", BK_PILL, 0xFF2BC25Fu, 0xFF22A950u, 0, RGB(255, 255, 255), &L.social[0]);
    h_tg   = make_btn(w, ID_TG, L"Telegram", BK_PILL, 0xFF2AA8E0u, 0xFF1E8CC0u, 0, RGB(255, 255, 255), &L.social[1]);
}

static void load_logo(void) {
    g_logo = NULL;
    if (!gp.ok) return;
    HRSRC rs = FindResourceW(NULL, MAKEINTRESOURCEW(RES_LOGO), RT_RCDATA);
    if (!rs) return;
    DWORD sz = SizeofResource(NULL, rs); const void *p = LockResource(LoadResource(NULL, rs));
    if (!p || !sz) return;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sz);
    if (!hg) return;
    memcpy(GlobalLock(hg), p, sz); GlobalUnlock(hg);
    IStream *st = NULL;
    if (CreateStreamOnHGlobal(hg, TRUE, &st) == S_OK) {
        gp.BitmapFromStream(st, &g_logo);
        st->lpVtbl->Release(st);
    } else GlobalFree(hg);
}

/* ------------------------------------------------------------ окно «Заявка отправлена»
 * Показывается на несколько секунд уже после закрытия формы. Свои шрифты и GDI+ — форма к этому моменту уничтожена.
 * Не забирает фокус; закрывается по таймеру или по щелчку мыши. */
#define SPLASH_CLASS L"NSKPCSupportSplash"
#define SPLASH_MS    3500
#ifndef WS_EX_NOACTIVATE
#define WS_EX_NOACTIVATE 0x08000000L
#endif
static HFONT sp_title, sp_text;

static LRESULT CALLBACK SplashProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        const wchar_t *face = ((BYTE)GetVersion() >= 6) ? L"Segoe UI" : L"Tahoma";
        RECT rc; GetClientRect(w, &rc);
        gp_load();
        sp_title = mkfont(face, 130, 1); sp_text = mkfont(face, 95, 0);
        SetWindowRgn(w, CreateRoundRectRgn(0, 0, rc.right + 1, rc.bottom + 1, S(28), S(28)), TRUE);
        SetTimer(w, 1, SPLASH_MS, NULL);
        return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_LBUTTONDOWN: case WM_TIMER: DestroyWindow(w); return 0;
    case WM_SETCURSOR: SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_HAND)); return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(w, &ps);
        RECT rc; GetClientRect(w, &rc);
        int W = rc.right, H = rc.bottom;
        HDC md = CreateCompatibleDC(dc); HBITMAP bm = CreateCompatibleBitmap(dc, W, H); HGDIOBJ ob = SelectObject(md, bm);
        HBRUSH wb = CreateSolidBrush(RGB(255, 255, 255)); FillRect(md, &rc, wb); DeleteObject(wb);
        Gx x; gx_begin(&x, md);
        int d = S(52), cx = (W - d) / 2, cy = S(22);
        fill_rr(&x, cx, cy, d, d, d / 2, 0xFF2BAE66u, 0xFF1F9D55u);                  /* зелёный круг */
        if (x.g) {                                                                    /* галочка */
            float fx = (float)cx, fy = (float)cy, fd = (float)d;
            line_round(&x, fx + fd * 0.29f, fy + fd * 0.52f, fx + fd * 0.44f, fy + fd * 0.67f, 0xFFFFFFFFu, (float)S(5));
            line_round(&x, fx + fd * 0.44f, fy + fd * 0.67f, fx + fd * 0.73f, fy + fd * 0.35f, 0xFFFFFFFFu, (float)S(5));
        } else {
            HPEN pn = CreatePen(PS_SOLID, S(4), RGB(255, 255, 255)); HGDIOBJ op = SelectObject(md, pn);
            MoveToEx(md, cx + d * 29 / 100, cy + d * 52 / 100, NULL); LineTo(md, cx + d * 44 / 100, cy + d * 67 / 100); LineTo(md, cx + d * 73 / 100, cy + d * 35 / 100);
            SelectObject(md, op); DeleteObject(pn);
        }
        stroke_rr(&x, 0, 0, W, H, S(14), 0xFF1F9D55u, 2.0f);
        gx_end(&x);
        txt(md, sp_title, RGB(0x13, 0x65, 0x35), L"Заявка отправлена", 0, S(84), W, S(28), DT_CENTER | DT_SINGLELINE);
        txt(md, sp_text, C_MUTED, L"Дежурный специалист свяжется с вами в ближайшее время.", S(24), S(116), W - S(48), S(44), DT_CENTER | DT_WORDBREAK);
        BitBlt(dc, 0, 0, W, H, md, 0, 0, SRCCOPY);
        SelectObject(md, ob); DeleteObject(bm); DeleteDC(md);
        EndPaint(w, &ps);
        return 0; }
    case WM_DESTROY:
        KillTimer(w, 1);
        if (sp_title) { DeleteObject(sp_title); sp_title = NULL; }
        if (sp_text)  { DeleteObject(sp_text);  sp_text = NULL; }
        gp_unload();
        g_splash = NULL;
        app_window_closed();                    /* отложенное обновление можно ставить, только когда исчезло и окно, и сплэш */
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}
static void splash_show(const RECT *anchor) {
    if (g_splash) return;
    int w = S(320), h = S(170);
    RECT wa; SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int x = (anchor->left + anchor->right - w) / 2, y = (anchor->top + anchor->bottom - h) / 2;
    if (x + w > wa.right) x = wa.right - w;
    if (y + h > wa.bottom) y = wa.bottom - h;
    if (x < wa.left) x = wa.left;
    if (y < wa.top) y = wa.top;
    g_splash = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, SPLASH_CLASS, L"", WS_POPUP, x, y, w, h, NULL, NULL, g_hi, NULL);
    if (g_splash) { ShowWindow(g_splash, SW_SHOWNOACTIVATE); UpdateWindow(g_splash); }
}


/* ------------------------------------------------------------ скриншоты: действия */
typedef struct { int ok; char err[256]; } AttachResult;
typedef struct { HWND w; char id[48]; Shot s; } PvJob;
static DWORD WINAPI pv_thread(LPVOID p) {
    PvJob *j = (PvJob *)p;
    AttachResult *r = (AttachResult *)calloc(1, sizeof *r);
    if (r) r->ok = request_attach(j->id, &j->s, r->err, sizeof r->err);
    shot_free(&j->s);
    if (!r || !PostMessageW(j->w, WM_APP_ATTACHED, 0, (LPARAM)r)) free(r);
    free(j);
    return 0;
}
static void pv_enable(int en) { EnableWindow(h_pv_send, en); EnableWindow(h_pv_retake, en); EnableWindow(h_pv_cancel, en); }
static void do_pv_send(HWND w) {
    if (!g_pv_have || g_pv_uploading) return;
    PvJob *j = (PvJob *)calloc(1, sizeof *j);
    if (!j) return;
    j->w = w; str_copy(j->id, sizeof j->id, g_pv_id); shot_copy(&j->s, &g_pv);
    set_status(ST_NONE, NULL);
    g_pv_uploading = 1; pv_enable(0);
    HANDLE th = CreateThread(NULL, 256 * 1024, pv_thread, j, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (th) CloseHandle(th);
    else { shot_free(&j->s); free(j); g_pv_uploading = 0; pv_enable(1); set_status(ST_ERR, L"Не удалось запустить загрузку."); }
    InvalidateRect(w, NULL, FALSE);
}
/* purpose 0 — к новой заявке (миниатюра в форме), 1 — к существующей (предпросмотр и отправка) */
static void do_capture(HWND w, int purpose, int tk) {
    if (g_sending || g_pv_uploading || g_capturing) return;
    if (purpose == 0 && g_nshots >= SHOT_MAX) { set_status(ST_INFO, L"К заявке можно прикрепить не больше трёх скриншотов."); return; }
    char id[48] = ""; wchar_t title[100] = L"";
    if (purpose == 1) {
        if (tk < 0 || tk >= g_tk_n) return;
        str_copy(id, sizeof id, g_tk[tk].id); wcsncpy(title, g_tk[tk].title, 99);       /* список может обновиться, пока выбираем область */
    }
    Shot sh; g_capturing = 1;
    int ok = shot_capture(w, &sh);
    g_capturing = 0;
    if (!ok) return;
    if (!IsWindow(w) || w != g_wnd) { shot_free(&sh); return; }
    if (purpose == 0) {
        g_shots[g_nshots++] = sh;
        set_status(ST_NONE, NULL);
        if (g_view != 0) set_view(w, 0); else { relayout(w); InvalidateRect(w, NULL, FALSE); }
    } else {
        if (g_pv_have) shot_free(&g_pv);
        g_pv = sh; g_pv_have = 1; g_pv_tk = tk;
        str_copy(g_pv_id, sizeof g_pv_id, id); wcsncpy(g_pv_title, title, 99); g_pv_title[99] = 0;
        set_status(ST_NONE, NULL);
        if (g_view != 3) set_view(w, 3); else InvalidateRect(w, NULL, FALSE);
    }
}


typedef struct { HWND w; char id[48]; } CancelJob;
typedef struct { int ok; char id[48]; char err[220]; } CancelResult;
static DWORD WINAPI cancel_thread(LPVOID p) {
    CancelJob *j = (CancelJob *)p;
    CancelResult *r = (CancelResult *)calloc(1, sizeof *r);
    if (r) { str_copy(r->id, sizeof r->id, j->id); r->ok = request_cancel_ticket(j->id, r->err, sizeof r->err); }
    if (!r || !PostMessageW(j->w, WM_APP_CANCELLED, 0, (LPARAM)r)) free(r);
    free(j);
    return 0;
}
/* «Не актуально» -> на самой карточке спрашиваем «Точно?» */
static void ask_cancel_ticket(HWND w, int index) {
    if (g_tk_canceling || index < 0 || index >= g_tk_n || g_tk[index].state == TS_CLOSED) return;
    str_copy(g_tk_confirm, sizeof g_tk_confirm, g_tk[index].id);
    InvalidateRect(w, &L.list, FALSE);
}
/* «Да» -> отмена на сервере в отдельном потоке */
static void do_cancel_ticket(HWND w, int index) {
    g_tk_confirm[0] = 0;
    if (g_tk_canceling || index < 0 || index >= g_tk_n || g_tk[index].state == TS_CLOSED) return;
    CancelJob *j = (CancelJob *)calloc(1, sizeof *j);
    if (!j) return;
    j->w = w; str_copy(j->id, sizeof j->id, g_tk[index].id);
    str_copy(g_tk_cancel_id, sizeof g_tk_cancel_id, g_tk[index].id);
    g_tk_msg[0] = 0;
    g_tk_canceling = 1;
    InvalidateRect(w, NULL, FALSE);
    HANDLE th = CreateThread(NULL, 256 * 1024, cancel_thread, j, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (th) CloseHandle(th);
    else { free(j); g_tk_canceling = 0; g_tk_cancel_id[0] = 0; wcscpy(g_tk_msg, L"Не удалось отменить заявку. Попробуйте ещё раз."); InvalidateRect(w, NULL, FALSE); }
}
static void tk_remove_cancelled(const char *id) {
    LocalTk a[TK_LOCAL_MAX]; int n = tk_local_load(a, TK_LOCAL_MAX), out = 0;
    for (int i = 0; i < n; i++) if (strcmp(a[i].id, id) != 0) a[out++] = a[i];
    tk_local_save(a, out);
    for (int i = 0; i < g_tk_n; i++) if (strcmp(g_tk[i].id, id) == 0) {
        for (int j = i; j + 1 < g_tk_n; j++) g_tk[j] = g_tk[j + 1];
        g_tk_n--; break;
    }
    g_tk_open = g_tk_n;
    if (g_tk_scroll < 0) g_tk_scroll = 0;
}

static LRESULT CALLBACK WndProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        g_wnd = w;
        gp_load(); load_logo(); make_fonts();
        create_children(w);
        refresh_tasks_status();
        show_form_controls(g_view == 0); show_pv_controls(g_view == 3); show_settings_controls(g_view == 4);  /* set_view() тут не вызывается (g_view уже 0) — без этого контролы остаются в состоянии "видимо" по умолчанию от CreateWindowExW */
        char tmp[3300];
        wchar_t ws[3300];
        u2w_buf(cfg_get("name", ""), ws, 130); SetWindowTextW(h_name, ws);
        u2w_buf(cfg_get("phone", ""), ws, 50); SetWindowTextW(h_phone, ws);
        if (h_company) { u2w_buf(cfg_get("company", ""), ws, 190); SetWindowTextW(h_company, ws); }
        SetWindowTextW(h_issue, g_draft);
        (void)tmp;
        tk_cache_load();
        SetTimer(w, 2, 60 * 1000, NULL);         /* обновление списка заявок, пока окно открыто */
        tk_fetch(w);
        return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(w, &ps);
        RECT rc; GetClientRect(w, &rc);
        HDC md = CreateCompatibleDC(dc); HBITMAP bm = CreateCompatibleBitmap(dc, rc.right, rc.bottom); HGDIOBJ ob = SelectObject(md, bm);
        paint_all(md, rc.right, rc.bottom);
        BitBlt(dc, 0, 0, rc.right, rc.bottom, md, 0, 0, SRCCOPY);
        SelectObject(md, ob); DeleteObject(bm); DeleteDC(md);
        EndPaint(w, &ps);
        return 0; }
    case WM_CTLCOLOREDIT: {
        static HBRUSH wb; if (!wb) wb = CreateSolidBrush(RGB(255, 255, 255));
        SetBkColor((HDC)wp, RGB(255, 255, 255)); SetTextColor((HDC)wp, C_TEXT);
        return (LRESULT)wb; }
    case WM_LBUTTONDOWN: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        int h = hit_ui(pt);
        if (h == 4) { set_view(w, 4); return 0; }
        if (h == 60) { g_attach_specs = !g_attach_specs; InvalidateRect(w, &L.attach_chk, FALSE); return 0; }
        if (h == 50 || h == 51 || h == 52 || h == 53) {
            if (h == 50) {
                int on = !workplace_monitor_enabled();
                workplace_set_monitor_enabled(on);
            } else {
                wp_mode_t m = (h == 51) ? WP_MODE_STARTUP : (h == 52) ? WP_MODE_DAILY : WP_MODE_30MIN;
                workplace_set_mode(m, !workplace_mode_enabled(m));
            }
            workplace_apply_schedule();
            InvalidateRect(w, &L.set_master, FALSE); InvalidateRect(w, &L.set_mode[0], FALSE);
            InvalidateRect(w, &L.set_mode[1], FALSE); InvalidateRect(w, &L.set_mode[2], FALSE);
            return 0;
        }
        if (h == 54) {
            workplace_set_autoupdate_enabled(!workplace_autoupdate_enabled());
            InvalidateRect(w, &L.set_autoupdate, FALSE);
            return 0;
        }
        if (h == 55) { open_logs(); return 0; }
        if (h == 56) { log_set_enabled(!log_enabled()); InvalidateRect(w, &L.set_log, FALSE); return 0; }
        if (g_tk_confirm[0] && (h < 300 || h >= 400)) { g_tk_confirm[0] = 0; InvalidateRect(w, &L.list, FALSE); }   /* клик мимо «Да» снимает вопрос */
        if (h >= 400) { /* «Нет»: вопрос уже снят */ }
        else if (h >= 300) do_cancel_ticket(w, h - 300);
        else if (h >= 200) ask_cancel_ticket(w, h - 200);
        else if (h >= 100) PostMessageW(w, WM_APP_CAPTURE, 1, h - 100);
        else if (h >= 40) { int k = h - 40; if (k < g_nshots) { shot_free(&g_shots[k]); for (int j = k; j < g_nshots - 1; j++) g_shots[j] = g_shots[j + 1]; memset(&g_shots[g_nshots - 1], 0, sizeof(Shot)); g_nshots--; relayout(w); InvalidateRect(w, NULL, FALSE); } }
        else if (h == 1) set_view(w, 0); else if (h == 2) set_view(w, 1); else if (h == 3) { if (g_view == 2) nd_start(w); else tk_fetch(w); }
        return 0; }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt; GetCursorPos(&pt); ScreenToClient(w, &pt);
            if (hit_ui(pt)) { SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_HAND)); return TRUE; }
        }
        break;
    case WM_MOUSEWHEEL:
        if (g_view == 1) { g_tk_scroll -= (short)HIWORD(wp) * S(40) / WHEEL_DELTA; InvalidateRect(w, &L.list, FALSE); return 0; }
        if (g_view == 2) { g_nd_scroll -= (short)HIWORD(wp) * S(40) / WHEEL_DELTA; InvalidateRect(w, &L.list, FALSE); return 0; }
        break;
    case WM_APP_TICKETS: tk_done(w, (TkResult *)lp); return 0;
    case WM_APP_CANCELLED: {
        CancelResult *r = (CancelResult *)lp;
        g_tk_canceling = 0; g_tk_cancel_id[0] = 0;
        if (r && r->ok) {
            tk_remove_cancelled(r->id);        /* карточка просто исчезает из списка */
        } else {
            wcscpy(g_tk_msg, L"Не удалось отменить заявку. Проверьте связь и повторите.");
        }
        free(r);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp), code = HIWORD(wp);
        if (id >= ID_COMPANY && id <= ID_ISSUE) {
            if (code == EN_SETFOCUS) { g_focus_card = (HWND)lp; InvalidateRect(w, NULL, FALSE); InvalidateRect((HWND)lp, NULL, TRUE); }
            else if (code == EN_KILLFOCUS) {
                if (id == ID_PHONE) { wchar_t p[48]; GetWindowTextW(h_phone, p, 48); fmt_phone(p); SetWindowTextW(h_phone, p); }
                if (g_focus_card == (HWND)lp) g_focus_card = NULL;
                InvalidateRect(w, NULL, FALSE); InvalidateRect((HWND)lp, NULL, TRUE);
            } else if (code == EN_CHANGE && g_status_kind == ST_ERR) set_status(ST_NONE, NULL);
            return 0;
        }
        if (code != BN_CLICKED) return 0;
        switch (id) {
        case ID_SEND: do_send(); break;
        case ID_ELEV: do_elev(w); break;
        case ID_SENDNOW: do_send_report(w); break;
        case ID_RUSTDESK: on_tool(0); break;
        case ID_ANYDESK: on_tool(1); break;
        case ID_NET: if (g_view != 2) set_view(w, 2); else nd_start(w); break;
        case ID_SHOT: PostMessageW(w, WM_APP_CAPTURE, 0, 0); break;
        case ID_PV_SEND: do_pv_send(w); break;
        case ID_PV_RETAKE: if (!g_pv_uploading) PostMessageW(w, WM_APP_CAPTURE, 1, g_pv_tk); break;
        case ID_PV_CANCEL: if (!g_pv_uploading) set_view(w, 1); break;
        case ID_WA: open_url(L"https://api.whatsapp.com/send?phone=79139850129"); break;
        case ID_TG: open_url(L"https://t.me/Nskpcru"); break;
        }
        return 0; }
    case WM_TIMER:
        if (wp == 2) { tk_fetch(w); return 0; }
        if (wp == 1) { g_dots = (g_dots + 1) % 4; wchar_t t[32] = L"Отправка"; for (int i = 0; i < g_dots; i++) wcscat(t, L"."); btn_text(h_send, t); }
        return 0;
    case WM_APP_REPORT:
        if (wp == 0) { if (g_rep_busy) rep_set_phase(w, (int)lp); return 0; }
        if (!lp) { rep_finish_ui(w); return 0; }
        rep_stage_done(w, (WpManualResult *)lp);
        return 0;
    case WM_APP_ELEV: {
        g_elev_busy = 0;
        int teardown = (int)lp;
        if (wp) { refresh_tasks_status(); wcscpy(g_elev_msg, teardown ? L"Готово: служба остановлена и удалена." : L"Готово: служба установлена и запущена."); }
        else wcscpy(g_elev_msg, teardown ? L"Не удалось снять задачи (отказано в окне UAC или вы не администратор этого ПК)." : L"Не удалось получить права администратора (отказано в окне UAC или вы не администратор этого ПК).");
        show_settings_controls(g_view == 4);
        InvalidateRect(w, &L.set_elev_label, FALSE);
        return 0; }
    case WM_APP_SENT: {
        SendResult *r = (SendResult *)lp;
        set_busy(0);
        if (r && r->ok) {
            /* успех: очищаем описание, закрываем форму, на несколько секунд показываем «Заявка отправлена» */
            RECT wr; GetWindowRect(w, &wr);
            int stot = r->shots_total, sok = r->shots_ok; wchar_t sem[256]; u2w_buf(r->message, sem, 256);
            free(r);
            for (int i = 0; i < g_nshots; i++) shot_free(&g_shots[i]);
            g_nshots = 0;
            SetWindowTextW(h_issue, L""); g_draft[0] = 0; g_req_id[0] = 0;
            if (stot > sok) {                                              /* заявка создана, а часть скриншотов не загрузилась */
                wchar_t mm[640];
                swprintf(mm, 640, L"Заявка отправлена, но загрузить удалось не все скриншоты (%d из %d).\n\nПричина: %ls\n\nДобавить их можно позже: вкладка «Мои заявки» → «Скриншот» у нужной заявки.", sok, stot, sem);
                MessageBoxW(w, mm, APP_TITLE, MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
            }
            DestroyWindow(w);
            splash_show(&wr);
            return 0;
        }
        {
            wchar_t msg[700], em[256];
            u2w_buf(r ? r->message : "Ошибка отправки", em, 256);
            free(r);
            if (!IsWindowVisible(w)) ShowWindow(w, SW_SHOW);
            if (IsIconic(w)) ShowWindow(w, SW_RESTORE);
            swprintf(msg, 700, L"Не удалось отправить сообщение. Возможно, проблемы с интернетом.\n\nПричина: %ls\n\nПовторить отправку?", em);
            if (MessageBoxW(w, msg, APP_TITLE, MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND) == IDYES) { do_send(); return 0; }
            set_status(ST_ERR, L"Заявка не отправлена. Можно повторить позже или позвонить дежурному.");
            if (GetWindowTextLengthW(h_issue) > 0 &&
                MessageBoxW(w, L"Очистить поле с описанием проблемы?\n\nЕсли нажать «Нет», текст останется, и вы сможете отправить его позже.",
                            APP_TITLE, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND) == IDYES) {
                SetWindowTextW(h_issue, L""); g_draft[0] = 0; g_req_id[0] = 0;
                set_status(ST_NONE, NULL);
            }
        }
        return 0; }
    case WM_APP_CAPTURE: do_capture(w, (int)wp, (int)lp); return 0;
    case WM_APP_ATTACHED: {
        AttachResult *r = (AttachResult *)lp;
        g_pv_uploading = 0; pv_enable(1);
        if (r && r->ok) {
            if (g_pv_have) { shot_free(&g_pv); g_pv_have = 0; }
            set_status(ST_OK, L"Скриншот добавлен в заявку.");
            set_view(w, 1);
        } else {
            wchar_t em[256], msg[320]; u2w_buf(r ? r->err : "нет ответа", em, 256);
            swprintf(msg, 320, L"Не удалось загрузить скриншот: %ls", em);
            set_status(ST_ERR, msg);
        }
        free(r);
        InvalidateRect(w, NULL, FALSE);
        return 0; }
    case WM_APP_NETSTEP: {
        DiagStep *st = (DiagStep *)lp;
        if (st && st->idx >= 0 && st->idx < ND_STEPS) {
            g_nd[st->idx].state = st->state;
            u2w_buf(st->title, g_nd[st->idx].title, 72);
            u2w_buf(st->detail, g_nd[st->idx].detail, 220);
            if (g_view == 2) InvalidateRect(w, NULL, FALSE);
        }
        free(st);
        return 0; }
    case WM_APP_NETCHK: {
        DiagResult *r = (DiagResult *)lp;
        g_nd_running = 0; g_nd_have = 1;
        if (r) { g_nd_verdict = r->verdict; g_nd_deep = r->deep; u2w_buf(r->summary, g_nd_summary, 420); }
        else { g_nd_verdict = NS_FAIL; g_nd_deep = 1; wcscpy(g_nd_summary, L"Проверку выполнить не удалось."); }
        free(r);
        if (g_view == 2) InvalidateRect(w, NULL, FALSE);
        return 0; }
    case WM_SETFOCUS: if (h_name) { wchar_t t[4]; GetWindowTextW(h_name, t, 4); SetFocus(t[0] ? (GetWindowTextLengthW(h_phone) ? h_issue : h_phone) : h_name); } return 0;
    case WM_CLOSE:
        if (g_sending) { ShowWindow(w, SW_HIDE); return 0; }
        DestroyWindow(w); return 0;
    case WM_DESTROY:
        KillTimer(w, 2); g_tk_loading = 0; g_tk_canceling = 0; g_tk_confirm[0] = 0; g_tk_cancel_id[0] = 0; g_nd_running = 0;
        if (g_pv_have && !g_pv_uploading) { shot_free(&g_pv); g_pv_have = 0; }
        GetWindowTextW(h_issue, g_draft, 3200);
        if (g_logo) { gp.DisposeImage(g_logo); g_logo = NULL; }
        free_fonts(); gp_unload();
        h_shot = h_pv_send = h_pv_retake = h_pv_cancel = NULL; h_company = h_name = h_phone = h_issue = h_send = h_rust = h_any = h_net = h_wa = h_tg = h_captcha = h_elev = NULL;
        g_wnd = NULL; g_focus_card = NULL;
        app_window_closed();
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

/* ------------------------------------------------------------ публичные функции */
void ui_init(HINSTANCE hi) {
    g_hi = hi;
    typedef BOOL (WINAPI *PFN_Aware)(void);
    PFN_Aware aw = (PFN_Aware)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetProcessDPIAware");
    if (aw) aw();
    HDC dc = GetDC(NULL); g_dpi = GetDeviceCaps(dc, LOGPIXELSX); ReleaseDC(NULL, dc);
    if (g_dpi < 96) g_dpi = 96;
    WNDCLASSEXW wc; memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc; wc.lpfnWndProc = WndProc; wc.hInstance = hi; wc.lpszClassName = WND_CLASS;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW); wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1)); wc.hIconSm = wc.hIcon;
    wc.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wc);
    wc.lpszClassName = BTN_CLASS; wc.lpfnWndProc = BtnProc; wc.hIcon = NULL; wc.hIconSm = NULL; wc.style = 0;
    RegisterClassExW(&wc);
    wc.lpszClassName = SPLASH_CLASS; wc.lpfnWndProc = SplashProc;
    RegisterClassExW(&wc);
}

HWND ui_hwnd(void) { return g_wnd ? g_wnd : g_splash; }   /* пока виден сплэш, обновление не применяем */

HWND ui_show(void) {
    if (g_wnd) {
        ShowWindow(g_wnd, SW_SHOW); if (IsIconic(g_wnd)) ShowWindow(g_wnd, SW_RESTORE);
        SetForegroundWindow(g_wnd);
        return g_wnd;
    }
    if (g_splash) DestroyWindow(g_splash);          /* открываем форму снова — сплэш больше не нужен */
    g_status_kind = ST_NONE; g_status[0] = 0;
    g_view = 0; g_tk_scroll = 0;
    sysinfo_company(&g_ci);
    g_has_company_field = !g_ci.from_file;
    /* шрифты нужны для расчёта раскладки до создания окна */
    make_fonts();
    RECT wa; SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT fr = { 0, 0, 0, 0 }; AdjustWindowRectEx(&fr, style, FALSE, 0);
    int frameH = fr.bottom - fr.top;
    g_availH = (wa.bottom - wa.top) - frameH - S(8);
    compute_layout(g_availH);
    free_fonts();                    /* пересоздаются в WM_CREATE */
    RECT r = { 0, 0, L.W, L.H }; AdjustWindowRectEx(&r, style, FALSE, 0);
    int ww = r.right - r.left, wh = r.bottom - r.top;
    int x = wa.right - ww - S(12), y = wa.bottom - wh - S(8);
    if (y < wa.top) y = wa.top;
    CreateWindowExW(0, WND_CLASS, APP_TITLE, style, x, y, ww, wh, NULL, NULL, g_hi, NULL);
    if (!g_wnd) return NULL;
    ShowWindow(g_wnd, SW_SHOW); UpdateWindow(g_wnd);
    SetForegroundWindow(g_wnd);
    return g_wnd;
}

void ui_show_netcheck(void) { HWND w = ui_show(); if (w) set_view(w, 2); }

void ui_close(void) { if (g_splash) DestroyWindow(g_splash); if (g_wnd && !g_sending) DestroyWindow(g_wnd); }

void ui_set_update_state(const wchar_t *text) {
    wcsncpy(g_update_text, text ? text : L"", 79); g_update_text[79] = 0;
    if (g_wnd) { RECT r = { L.divider.left, L.footerY, L.divider.right, L.footerY + S(20) }; InvalidateRect(g_wnd, &r, FALSE); }
}
