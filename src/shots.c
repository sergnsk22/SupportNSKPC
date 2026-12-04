/*
 * Скриншот области экрана или окна.
 *  1. Окно приложения прячется, делается снимок всего экрана (все мониторы).
 *  2. Показывается затемнённый снимок: клик по окну выбирает окно, перетаскивание — произвольную область,
 *     F — весь экран, Esc или правая кнопка — отмена.
 *  3. Выбранное кодируется в PNG (если больше ~2,2 МБ — JPEG), делается миниатюра для окна приложения.
 * Права администратора не нужны. GDI+ подгружается только на время кодирования.
 */
#include "app.h"
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ кодирование (GDI+) */
typedef struct { UINT32 ver; void *cb; BOOL sbt, sec; } GpIn;
typedef struct { GUID Guid; ULONG n; ULONG type; void *value; } EncParam;
typedef struct { UINT count; EncParam p[1]; } EncParams;
static const GUID CLSID_PNG = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID CLSID_JPG = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID ENC_QUALITY = { 0x1d5be4b5, 0xfa4a, 0x452d, { 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb } };

static struct {
    HMODULE m; ULONG_PTR tok; int ok;
    int  (WINAPI *Startup)(ULONG_PTR *, const GpIn *, void *);
    void (WINAPI *Shutdown)(ULONG_PTR);
    int  (WINAPI *FromHBITMAP)(HBITMAP, HPALETTE, void **);
    int  (WINAPI *SaveToStream)(void *, IStream *, const GUID *, const EncParams *);
    int  (WINAPI *Dispose)(void *);
} E;

static int enc_open(void) {
    memset(&E, 0, sizeof E);
    E.m = LoadLibraryW(L"gdiplus.dll");
    if (!E.m) return 0;
    *(FARPROC *)&E.Startup = GetProcAddress(E.m, "GdiplusStartup");
    *(FARPROC *)&E.Shutdown = GetProcAddress(E.m, "GdiplusShutdown");
    *(FARPROC *)&E.FromHBITMAP = GetProcAddress(E.m, "GdipCreateBitmapFromHBITMAP");
    *(FARPROC *)&E.SaveToStream = GetProcAddress(E.m, "GdipSaveImageToStream");
    *(FARPROC *)&E.Dispose = GetProcAddress(E.m, "GdipDisposeImage");
    GpIn in = { 1, NULL, FALSE, FALSE };
    if (!E.Startup || !E.Shutdown || !E.FromHBITMAP || !E.SaveToStream || !E.Dispose || E.Startup(&E.tok, &in, NULL) != 0) { FreeLibrary(E.m); memset(&E, 0, sizeof E); return 0; }
    E.ok = 1;
    return 1;
}
static void enc_close(void) { if (E.ok) { E.Shutdown(E.tok); FreeLibrary(E.m); } memset(&E, 0, sizeof E); }

/* 1 = данные в *out (malloc) */
static int encode(HBITMAP bm, int jpeg, int quality, unsigned char **out, size_t *len) {
    void *img = NULL; IStream *st = NULL; int ok = 0;
    *out = NULL; *len = 0;
    if (!E.ok || E.FromHBITMAP(bm, NULL, &img) != 0 || !img) return 0;
    if (CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK) {
        EncParams ep; LONG q = quality; EncParams *pp = NULL;
        if (jpeg) { ep.count = 1; ep.p[0].Guid = ENC_QUALITY; ep.p[0].n = 1; ep.p[0].type = 4 /* Long */; ep.p[0].value = &q; pp = &ep; }
        if (E.SaveToStream(img, st, jpeg ? &CLSID_JPG : &CLSID_PNG, pp) == 0) {
            LARGE_INTEGER z; ULARGE_INTEGER pos; z.QuadPart = 0; pos.QuadPart = 0;
            HGLOBAL hg = NULL;
            if (st->lpVtbl->Seek(st, z, STREAM_SEEK_CUR, &pos) == S_OK && GetHGlobalFromStream(st, &hg) == S_OK && hg && pos.QuadPart > 0) {
                void *p = GlobalLock(hg);
                if (p) { *out = (unsigned char *)malloc((size_t)pos.QuadPart); if (*out) { memcpy(*out, p, (size_t)pos.QuadPart); *len = (size_t)pos.QuadPart; ok = 1; } GlobalUnlock(hg); }
            }
        }
        st->lpVtbl->Release(st);
    }
    E.Dispose(img);
    return ok;
}

static HBITMAP scaled_copy(HBITMAP src, int sw, int sh, int dw, int dh) {
    HDC scr = GetDC(NULL), a = CreateCompatibleDC(scr), b = CreateCompatibleDC(scr);
    HBITMAP dst = CreateCompatibleBitmap(scr, dw, dh);
    HGDIOBJ oa = SelectObject(a, src), ob = SelectObject(b, dst);
    SetStretchBltMode(b, HALFTONE); SetBrushOrgEx(b, 0, 0, NULL);
    StretchBlt(b, 0, 0, dw, dh, a, 0, 0, sw, sh, SRCCOPY);
    SelectObject(a, oa); SelectObject(b, ob); DeleteDC(a); DeleteDC(b); ReleaseDC(NULL, scr);
    return dst;
}

/* bm -> Shot: PNG; слишком большое — JPEG; совсем большое — ещё и уменьшить */
static int finalize(HBITMAP bm, int w, int h, Shot *out) {
    memset(out, 0, sizeof *out);
    out->w = w; out->h = h;
    if (!enc_open()) return 0;
    unsigned char *d = NULL; size_t n = 0; int ok = 0;
    str_copy(out->mime, sizeof out->mime, "image/png");
    int want_jpeg = (_stricmp(cfg_admin("shot_format", "png"), "jpeg") == 0 || _stricmp(cfg_admin("shot_format", "png"), "jpg") == 0);   /* support.ini: shot_format=jpeg — меньше размер */
    if (want_jpeg && encode(bm, 1, 85, &d, &n)) { ok = 1; str_copy(out->mime, sizeof out->mime, "image/jpeg"); }
    else if (encode(bm, 0, 0, &d, &n)) ok = 1;
    if (ok && n > 2300 * 1024) {
        unsigned char *dj = NULL; size_t nj = 0;
        if (encode(bm, 1, 85, &dj, &nj) && nj < n) { free(d); d = dj; n = nj; str_copy(out->mime, sizeof out->mime, "image/jpeg"); } else free(dj);
    }
    if (ok && n > 4500 * 1024) {                                  /* крайний случай: многомониторный экран с фотографиями */
        HBITMAP sm = scaled_copy(bm, w, h, w * 7 / 10, h * 7 / 10);
        unsigned char *dj = NULL; size_t nj = 0;
        if (encode(sm, 1, 80, &dj, &nj)) { free(d); d = dj; n = nj; str_copy(out->mime, sizeof out->mime, "image/jpeg"); out->w = w * 7 / 10; out->h = h * 7 / 10; }
        DeleteObject(sm);
    }
    enc_close();
    if (!ok) return 0;
    out->data = d; out->len = n;
    /* миниатюра для окна приложения (не крупнее 320x200) */
    int tw = w, th = h;
    if (tw > 320) { th = th * 320 / tw; tw = 320; }
    if (th > 200) { tw = tw * 200 / th; th = 200; }
    if (tw < 1) tw = 1;
    if (th < 1) th = 1;
    out->thumb = scaled_copy(bm, w, h, tw, th); out->tw = tw; out->th = th;
    return 1;
}

void shot_free(Shot *s) { free(s->data); if (s->thumb) DeleteObject(s->thumb); memset(s, 0, sizeof *s); }
void shot_copy(Shot *dst, const Shot *src) {
    memset(dst, 0, sizeof *dst);
    str_copy(dst->mime, sizeof dst->mime, src->mime); dst->w = src->w; dst->h = src->h; dst->len = src->len;
    dst->data = (unsigned char *)malloc(src->len);
    if (dst->data) memcpy(dst->data, src->data, src->len); else dst->len = 0;
}

/* ------------------------------------------------------------ выбор области / окна */
typedef struct {
    HDC sdc, ddc; HBITMAP sbm, dbm; void *spix, *dpix;
    int vx, vy, vw, vh;
    RECT wins[256]; int nwin; int hover;
    int down, dragging; POINT p0, cur;
    RECT hi; int hasHi;
    int done, ok; RECT res;
    HFONT font; HCURSOR cross; int dpi;
    HMODULE dwm; HRESULT (WINAPI *DwmGet)(HWND, DWORD, PVOID, DWORD);
} Cap;
static Cap *g_cap;

static HBITMAP make_dib(HDC ref, int w, int h, void **bits) {
    BITMAPINFO bi; memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    return CreateDIBSection(ref, &bi, DIB_RGB_COLORS, bits, NULL, 0);
}

static BOOL CALLBACK enum_cb(HWND h, LPARAM lp) {
    Cap *c = (Cap *)lp;
    if (c->nwin >= 256) return FALSE;
    if (!IsWindowVisible(h) || IsIconic(h)) return TRUE;
    DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
    if (pid == GetCurrentProcessId()) return TRUE;
    wchar_t cls[64]; GetClassNameW(h, cls, 64);
    if (!wcscmp(cls, L"Progman") || !wcscmp(cls, L"WorkerW")) return TRUE;           /* рабочий стол выбирают через область / F */
    LONG ex = GetWindowLongW(h, GWL_EXSTYLE);
    if ((ex & WS_EX_TRANSPARENT) && (ex & WS_EX_LAYERED)) return TRUE;               /* «прозрачные для кликов» оверлеи */
    RECT r;
    if (c->DwmGet) {
        DWORD cloaked = 0;
        if (c->DwmGet(h, 14 /* CLOAKED */, &cloaked, sizeof cloaked) == S_OK && cloaked) return TRUE;
        if (c->DwmGet(h, 9 /* EXTENDED_FRAME_BOUNDS */, &r, sizeof r) != S_OK) GetWindowRect(h, &r);
    } else GetWindowRect(h, &r);
    OffsetRect(&r, -c->vx, -c->vy);
    RECT vs = { 0, 0, c->vw, c->vh }, ir;
    if (!IntersectRect(&ir, &r, &vs) || ir.right - ir.left < 30 || ir.bottom - ir.top < 20) return TRUE;
    c->wins[c->nwin++] = ir;
    return TRUE;
}

static void norm(RECT *r, POINT a, POINT b) {
    r->left = a.x < b.x ? a.x : b.x; r->right = (a.x < b.x ? b.x : a.x) + 1;
    r->top = a.y < b.y ? a.y : b.y; r->bottom = (a.y < b.y ? b.y : a.y) + 1;
}
static void compute_hi(Cap *c) {
    if (c->dragging) { norm(&c->hi, c->p0, c->cur); c->hasHi = 1; }
    else if (c->hover >= 0) { c->hi = c->wins[c->hover]; c->hasHi = 1; }
    else c->hasHi = 0;
}
static void inval(HWND h, const RECT *r, int pad) {
    RECT x = *r; InflateRect(&x, pad, pad); InvalidateRect(h, &x, FALSE);
}
#define KS(v) MulDiv((v), c->dpi, 96)

static void draw_frame(HDC md, RECT r, int thick, COLORREF col) {
    HBRUSH b = CreateSolidBrush(col);
    for (int i = 0; i < thick; i++) { FrameRect(md, &r, b); InflateRect(&r, -1, -1); }
    DeleteObject(b);
}

static LRESULT CALLBACK CapProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    Cap *c = g_cap;
    if (!c) return DefWindowProcW(h, m, w, l);
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_SETCURSOR: SetCursor(c->cross); return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT pr = ps.rcPaint; int pw = pr.right - pr.left, ph = pr.bottom - pr.top;
        if (pw > 0 && ph > 0) {
            HDC md = CreateCompatibleDC(dc); HBITMAP mb = CreateCompatibleBitmap(dc, pw, ph); HGDIOBJ ob = SelectObject(md, mb);
            BitBlt(md, 0, 0, pw, ph, c->ddc, pr.left, pr.top, SRCCOPY);                        /* затемнённый фон */
            if (c->hasHi) {
                RECT ir;
                if (IntersectRect(&ir, &c->hi, &pr))
                    BitBlt(md, ir.left - pr.left, ir.top - pr.top, ir.right - ir.left, ir.bottom - ir.top, c->sdc, ir.left, ir.top, SRCCOPY);   /* выбранное — «светлым» */
                RECT fr = c->hi; OffsetRect(&fr, -pr.left, -pr.top);
                InflateRect(&fr, KS(2), KS(2));
                draw_frame(md, fr, KS(2) > 2 ? 3 : 2, RGB(0x2F, 0x7B, 0xD0));
                wchar_t sz[40]; swprintf(sz, 40, L"%d × %d", (int)(c->hi.right - c->hi.left), (int)(c->hi.bottom - c->hi.top));
                SelectObject(md, c->font); SetBkMode(md, OPAQUE); SetBkColor(md, RGB(0x2F, 0x7B, 0xD0)); SetTextColor(md, RGB(255, 255, 255));
                SIZE ts; GetTextExtentPoint32W(md, sz, (int)wcslen(sz), &ts);
                int lx = c->hi.left - pr.left, ly = c->hi.top - pr.top - ts.cy - KS(8);
                if (ly < -pr.top + 2) ly = c->hi.top - pr.top + KS(6);
                TextOutW(md, lx + KS(4), ly, sz, (int)wcslen(sz));
            }
            /* подсказка сверху по центру */
            static const wchar_t *HINT = L"Кликните по окну или выделите область мышью    F — весь экран    Esc — отмена";
            SelectObject(md, c->font);
            SIZE hs; GetTextExtentPoint32W(md, HINT, (int)wcslen(HINT), &hs);
            RECT hb = { (c->vw - hs.cx) / 2 - KS(16), KS(14), (c->vw + hs.cx) / 2 + KS(16), KS(14) + hs.cy + KS(14) }, hir;
            if (IntersectRect(&hir, &hb, &pr)) {
                RECT d = hb; OffsetRect(&d, -pr.left, -pr.top);
                HBRUSH bb = CreateSolidBrush(RGB(0x1B, 0x1B, 0x2E)); FillRect(md, &d, bb); DeleteObject(bb);
                SetBkMode(md, TRANSPARENT); SetTextColor(md, RGB(255, 255, 255));
                TextOutW(md, d.left + KS(16), d.top + KS(7), HINT, (int)wcslen(HINT));
            }
            BitBlt(dc, pr.left, pr.top, pw, ph, md, 0, 0, SRCCOPY);
            SelectObject(md, ob); DeleteObject(mb); DeleteDC(md);
        }
        EndPaint(h, &ps);
        return 0; }
    case WM_MOUSEMOVE: {
        POINT p = { (short)LOWORD(l), (short)HIWORD(l) };
        RECT old = c->hi; int hadOld = c->hasHi;
        c->cur = p;
        if (c->down && !c->dragging && (abs(p.x - c->p0.x) > KS(4) || abs(p.y - c->p0.y) > KS(4))) c->dragging = 1;
        if (!c->dragging) {
            c->hover = -1;
            for (int i = 0; i < c->nwin; i++) if (PtInRect(&c->wins[i], p)) { c->hover = i; break; }
        }
        compute_hi(c);
        if (hadOld) inval(h, &old, KS(50));
        if (c->hasHi) inval(h, &c->hi, KS(50));
        return 0; }
    case WM_LBUTTONDOWN: /* SetCapture не нужен: окно закрывает весь экран */ c->down = 1; c->dragging = 0; c->p0.x = (short)LOWORD(l); c->p0.y = (short)HIWORD(l); c->cur = c->p0; return 0;
    case WM_LBUTTONUP:
        if (c->down) {
            c->down = 0;
            if (c->dragging) {
                RECT r; norm(&r, c->p0, c->cur);
                if (r.right - r.left >= 8 && r.bottom - r.top >= 8) { c->res = r; c->ok = 1; c->done = 1; }
                else { c->dragging = 0; compute_hi(c); InvalidateRect(h, NULL, FALSE); }
            } else if (c->hover >= 0) { c->res = c->wins[c->hover]; c->ok = 1; c->done = 1; }
        }
        return 0;
    case WM_RBUTTONDOWN: c->ok = 0; c->done = 1; return 0;
    case WM_KEYDOWN:
        if (w == VK_ESCAPE) { c->ok = 0; c->done = 1; }
        else if (w == 'F') { SetRect(&c->res, 0, 0, c->vw, c->vh); c->ok = 1; c->done = 1; }
        else if (w == VK_RETURN && c->hover >= 0) { c->res = c->wins[c->hover]; c->ok = 1; c->done = 1; }
        return 0;
    case WM_KILLFOCUS: if (!c->done && !c->down) { /* переключились на другое окно (Alt+Tab) — отмена */ c->ok = 0; c->done = 1; } return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void pump_ms(int ms) {
    DWORD t0 = GetTickCount(); MSG m;
    while (GetTickCount() - t0 < (DWORD)ms) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(15);
    }
}

int shot_capture(HWND hide, Shot *out) {
    memset(out, 0, sizeof *out);
    Cap *c = (Cap *)calloc(1, sizeof *c);
    if (!c) return 0;
    int wasVis = hide && IsWindowVisible(hide);
    if (wasVis) { ShowWindow(hide, SW_HIDE); pump_ms(350); }                 /* дать Windows перерисовать экран без нашего окна */

    c->vx = GetSystemMetrics(SM_XVIRTUALSCREEN); c->vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    c->vw = GetSystemMetrics(SM_CXVIRTUALSCREEN); c->vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (c->vw <= 0 || c->vh <= 0) { c->vx = c->vy = 0; c->vw = GetSystemMetrics(SM_CXSCREEN); c->vh = GetSystemMetrics(SM_CYSCREEN); }
    HDC scr = GetDC(NULL);
    c->dpi = GetDeviceCaps(scr, LOGPIXELSX); if (c->dpi < 96) c->dpi = 96;
    c->sdc = CreateCompatibleDC(scr); c->ddc = CreateCompatibleDC(scr);
    c->sbm = make_dib(scr, c->vw, c->vh, &c->spix); c->dbm = make_dib(scr, c->vw, c->vh, &c->dpix);
    int ok = 0;
    if (c->sbm && c->dbm && c->spix && c->dpix) {
        SelectObject(c->sdc, c->sbm); SelectObject(c->ddc, c->dbm);
        BitBlt(c->sdc, 0, 0, c->vw, c->vh, scr, c->vx, c->vy, SRCCOPY | CAPTUREBLT);
        UINT32 *s = (UINT32 *)c->spix, *d = (UINT32 *)c->dpix;
        size_t n = (size_t)c->vw * (size_t)c->vh;
        for (size_t i = 0; i < n; i++) {                                    /* затемнение до ~56 % яркости */
            UINT32 p = s[i];
            d[i] = ((((p >> 16) & 255) * 9 >> 4) << 16) | ((((p >> 8) & 255) * 9 >> 4) << 8) | (((p & 255) * 9 >> 4));
        }
        ok = 1;
    }
    ReleaseDC(NULL, scr);
    if (!ok) goto cleanup;

    c->dwm = LoadLibraryW(L"dwmapi.dll");                                    /* есть на Vista+; на XP его нет — берём GetWindowRect */
    if (c->dwm) *(FARPROC *)&c->DwmGet = GetProcAddress(c->dwm, "DwmGetWindowAttribute");
    EnumWindows(enum_cb, (LPARAM)c);
    c->hover = -1;
    c->cross = LoadCursorW(NULL, (LPCWSTR)IDC_CROSS);
    { const wchar_t *face = ((BYTE)GetVersion() >= 6) ? L"Segoe UI" : L"Tahoma";
      c->font = CreateFontW(-MulDiv(10, c->dpi, 72), 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face); }

    { static int reg; HINSTANCE hi = GetModuleHandleW(NULL);
      if (!reg) { WNDCLASSEXW wc; memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc; wc.lpfnWndProc = CapProc; wc.hInstance = hi; wc.lpszClassName = L"NSKPCShotWnd"; wc.hCursor = c->cross; RegisterClassExW(&wc); reg = 1; }
      g_cap = c;
      HWND ov = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"NSKPCShotWnd", L"", WS_POPUP, c->vx, c->vy, c->vw, c->vh, NULL, NULL, hi, NULL);
      if (ov) {
          ShowWindow(ov, SW_SHOWNORMAL); SetWindowPos(ov, HWND_TOPMOST, c->vx, c->vy, c->vw, c->vh, SWP_SHOWWINDOW);
          SetForegroundWindow(ov); SetFocus(ov); InvalidateRect(ov, NULL, FALSE);
          MSG m;
          while (!c->done) {
              int r = GetMessageW(&m, NULL, 0, 0);
              if (r <= 0) { if (r == 0) PostQuitMessage((int)m.wParam); c->ok = 0; break; }
              TranslateMessage(&m); DispatchMessageW(&m);
          }
          DestroyWindow(ov);
      }
      g_cap = NULL; }

    if (c->ok) {
        RECT r = c->res; int w = r.right - r.left, h = r.bottom - r.top;
        if (w >= 4 && h >= 4) {
            HCURSOR old = SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_WAIT));
            HDC scr2 = GetDC(NULL); HDC tmp = CreateCompatibleDC(scr2);
            HBITMAP bm = CreateCompatibleBitmap(scr2, w, h);
            HGDIOBJ ob = SelectObject(tmp, bm);
            BitBlt(tmp, 0, 0, w, h, c->sdc, r.left, r.top, SRCCOPY);
            SelectObject(tmp, ob); DeleteDC(tmp); ReleaseDC(NULL, scr2);
            ok = finalize(bm, w, h, out);
            DeleteObject(bm);
            SetCursor(old);
        } else ok = 0;
    } else ok = 0;

cleanup:
    if (c->font) DeleteObject(c->font);
    if (c->dwm) FreeLibrary(c->dwm);
    if (c->sdc) DeleteDC(c->sdc);
    if (c->ddc) DeleteDC(c->ddc);
    if (c->sbm) DeleteObject(c->sbm);
    if (c->dbm) DeleteObject(c->dbm);
    free(c);
    if (wasVis) { ShowWindow(hide, SW_SHOW); SetForegroundWindow(hide); }
    return ok;
}
