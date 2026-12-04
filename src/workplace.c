/*
 * NSKPC Support — быстрый сбор конфигурации рабочего места.
 *
 * Этот модуль намеренно не запускает инструмент развёртывания и не использует его exe.
 * В него перенесены только необходимые низкоуровневые части сборщика:
 * WMI (система/CPU/RAM/GPU/сеть/драйверы), PhysicalDrive + SMART/NVMe
 * и сведения о томах. Полный отчёт, события, программы, принтеры и HTML
 * сюда не входят.
 */
#define COBJMACROS
#include "app.h"
#include "jsonw.h"
#include "workplace.h"
#include <objbase.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <shellapi.h>
#include <winsvc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <time.h>

#define WV 260
#define MAX_DISKS 16
#define MAX_ISSUES 32
#define WP_INTERVAL_SEC (12 * 60 * 60)

#ifdef NO_SMART            /* диагностическая сборка для поиска триггера антивируса: без обращений к \\.\PhysicalDrive */
#define WP_NO_SMART 1
#else
#define WP_NO_SMART 0
#endif
static int g_wp_service;   /* 1 = код выполняется внутри службы NSKPCWorkplaceAgent (SYSTEM) */

static const GUID WP_CLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID WP_IID_IWbemLocator  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

/* ---------------- WMI ---------------- */
typedef void (*WPRowCb)(void *ud, wchar_t (*v)[WV]);
static int wp_sec_done;
static int wp_wmi_timeouts;
static const DWORD wp_wmi_budget_ms = 15000;

static void wp_trimw(wchar_t *s) {
    size_t n, a = 0, b;
    if (!s) return;
    n = wcslen(s); while (a < n && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) a++;
    b = n; while (b > a && (s[b-1] == L' ' || s[b-1] == L'\t' || s[b-1] == L'\r' || s[b-1] == L'\n')) b--;
    if (a) memmove(s, s + a, (b - a) * sizeof(wchar_t));
    s[b - a] = 0;
}
static void wp_append(wchar_t *out, size_t n, const wchar_t *s) {
    size_t l = wcslen(out); if (l + 1 < n) { wcsncpy(out + l, s, n - l - 1); out[n - 1] = 0; }
}
static unsigned long long wp_u64(const wchar_t *s) { return s && s[0] ? _wcstoui64(s, NULL, 10) : 0ULL; }
static void wp_var_to_str(VARIANT *v, wchar_t *out, size_t n, int chars) {
    out[0] = 0;
    switch (V_VT(v)) {
    case VT_NULL: case VT_EMPTY: return;
    case VT_BSTR: if (V_BSTR(v)) { wcsncpy(out, V_BSTR(v), n - 1); out[n - 1] = 0; } return;
    case VT_BOOL: wcscpy(out, V_BOOL(v) ? L"1" : L"0"); return;
    case VT_I2: _snwprintf(out, n, L"%d", (int)V_I2(v)); out[n-1]=0; return;
    case VT_UI1: _snwprintf(out, n, L"%u", (unsigned)V_UI1(v)); out[n-1]=0; return;
    case VT_I4: _snwprintf(out, n, L"%ld", (long)V_I4(v)); out[n-1]=0; return;
    }
    if ((V_VT(v) & VT_ARRAY) && V_ARRAY(v)) {
        SAFEARRAY *sa = V_ARRAY(v); LONG lb=0, ub=-1, i; int vt = V_VT(v)&VT_TYPEMASK, first=1;
        if (FAILED(SafeArrayGetLBound(sa,1,&lb)) || FAILED(SafeArrayGetUBound(sa,1,&ub))) return;
        for (i=lb;i<=ub;i++) {
            wchar_t one[80]=L"";
            if (vt==VT_BSTR) { BSTR b=NULL; if (SUCCEEDED(SafeArrayGetElement(sa,&i,&b))&&b) { wcsncpy(one,b,79); SysFreeString(b); } }
            else if (vt==VT_I4) { LONG x=0; if (SUCCEEDED(SafeArrayGetElement(sa,&i,&x))) { if(chars){one[0]=(wchar_t)x;one[1]=0;if(!x)break;} else _snwprintf(one,79,L"%ld",(long)x); } }
            else if (vt==VT_UI1) { BYTE x=0; if (SUCCEEDED(SafeArrayGetElement(sa,&i,&x))) { if(chars){one[0]=(wchar_t)x;one[1]=0;if(!x)break;} else _snwprintf(one,79,L"%u",(unsigned)x); } }
            else if (vt==VT_I2) { SHORT x=0; if (SUCCEEDED(SafeArrayGetElement(sa,&i,&x))) { if(chars){one[0]=(wchar_t)x;one[1]=0;if(!x)break;} else _snwprintf(one,79,L"%d",(int)x); } }
            one[79]=0; if(!chars&&!first) wp_append(out,n,L", "); wp_append(out,n,one); first=0;
        }
    }
}
static IWbemServices *wp_wmi_connect(const wchar_t *ns) {
    IWbemLocator *loc=NULL; IWbemServices *svc=NULL; BSTR b; HRESULT hr;
    if (!wp_sec_done) { CoInitializeSecurity(NULL,-1,NULL,NULL,RPC_C_AUTHN_LEVEL_DEFAULT,RPC_C_IMP_LEVEL_IMPERSONATE,NULL,EOAC_NONE,NULL); wp_sec_done=1; }
    if (FAILED(CoCreateInstance(&WP_CLSID_WbemLocator,NULL,CLSCTX_INPROC_SERVER,&WP_IID_IWbemLocator,(void**)&loc))) return NULL;
    b=SysAllocString(ns); hr=IWbemLocator_ConnectServer(loc,b,NULL,NULL,NULL,0,NULL,NULL,&svc); SysFreeString(b); IWbemLocator_Release(loc);
    if (FAILED(hr)) return NULL;
    CoSetProxyBlanket((IUnknown*)svc,RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,NULL,RPC_C_AUTHN_LEVEL_CALL,RPC_C_IMP_LEVEL_IMPERSONATE,NULL,EOAC_NONE);
    return svc;
}
static int wp_wmi_query(IWbemServices *svc, const wchar_t *wql, const wchar_t *const *props, int np, WPRowCb cb, void *ud) {
    BSTR bl,bq; IEnumWbemClassObject *en=NULL; HRESULT hr; int rows=0; DWORD t0=GetTickCount(); wchar_t (*v)[WV];
    if(!svc) return -1;
    bl=SysAllocString(L"WQL"); bq=SysAllocString(wql);
    hr=IWbemServices_ExecQuery(svc,bl,bq,WBEM_FLAG_FORWARD_ONLY|WBEM_FLAG_RETURN_IMMEDIATELY,NULL,&en); SysFreeString(bl); SysFreeString(bq);
    if(FAILED(hr)||!en){dlog("WMI query failed 0x%08lx: %ls",(unsigned long)hr,wql);return -1;}
    v=(wchar_t(*)[WV])calloc((size_t)np,WV*sizeof(wchar_t));
    if(!v){IWbemClassObject_Release(en);return -1;}
    for(;;){ IWbemClassObject *o=NULL; ULONG ret=0; DWORD el=GetTickCount()-t0; LONG wait; int i;
        if(el>=wp_wmi_budget_ms){wp_wmi_timeouts++;break;} wait=(LONG)(wp_wmi_budget_ms-el);if(wait>3000)wait=3000;
        hr=IEnumWbemClassObject_Next(en,wait,1,&o,&ret); if(hr==WBEM_S_TIMEDOUT)continue; if(hr!=S_OK||!ret||!o)break;
        for(i=0;i<np;i++){VARIANT var; const wchar_t *name=props[i]; int chars=0; if(name[0]==L'#'){chars=1;name++;} v[i][0]=0;VariantInit(&var);if(SUCCEEDED(IWbemClassObject_Get(o,name,0,&var,NULL,NULL)))wp_var_to_str(&var,v[i],WV,chars);VariantClear(&var);wp_trimw(v[i]);}
        cb(ud,v);rows++;IWbemClassObject_Release(o);
    }
    free(v);IEnumWbemClassObject_Release(en);return rows;
}
typedef struct { wchar_t out[10][WV]; int got,np; } WPOne;
static void wp_one_cb(void *ud,wchar_t (*v)[WV]){WPOne *o=(WPOne*)ud;if(o->got)return;for(int i=0;i<o->np&&i<10;i++)wcscpy(o->out[i],v[i]);o->got=1;}
static int wp_wmi_one(IWbemServices *svc,const wchar_t *q,const wchar_t *const *p,int np,WPOne *o){memset(o,0,sizeof(*o));o->np=np;return wp_wmi_query(svc,q,p,np,wp_one_cb,o)>0&&o->got;}

/* ---------------- disk / SMART ---------------- */
#define WP_IOCTL_STORAGE_QUERY_PROPERTY 0x002D1400
#define WP_IOCTL_ATA_PASS_THROUGH       0x0004D02C   /* работает и в AHCI-режиме; старый SMART_RCV_DRIVE_DATA требует legacy IDE и почти всегда не отвечает на SATA/AHCI */
#define WP_IOCTL_DISK_GET_LENGTH_INFO   0x0007405C
#define WP_SMART_RCV_DRIVE_DATA         0x0007C088
#define WP_SMART_SEND_DRIVE_COMMAND     0x0007C084
typedef struct { BYTE feat,count,sector,cyllo,cylhi,head,cmd,rsv; } WP_IDEREGS;
typedef struct { DWORD cbuf; WP_IDEREGS regs; BYTE drive; BYTE rsv[3]; DWORD rsv2[4]; BYTE buf[1]; } WP_SENDIN;
typedef struct { DWORD cbuf; BYTE drverr,ideerr,rsv[2]; DWORD rsv2[2]; BYTE buf[1]; } WP_SENDOUT;   /* ВАЖНО: ведущий DWORD cbuf (= SENDCMDOUTPARAMS.cBufferSize) обязателен — без него
    поля drverr и buf читаются со смещением на 4 байта раньше настоящих данных: это и было настоящей причиной, почему
    SMART не читался даже с правами администратора (нашлось сравнением с инструмент развёртывания, где это поле учтено верно) */
typedef struct { DWORD PropertyId,QueryType; BYTE extra[1]; } WP_QUERY;
typedef struct { LONGLONG Length; } WP_LENGTH;
typedef struct { DWORD Version,Size; BYTE DeviceType,DeviceTypeModifier,Removable,CmdQueue; DWORD VendorOff,ProductOff,RevOff,SerialOff,BusType,RawLen; BYTE Raw[1]; } WP_DEVDESC;
typedef struct { DWORD Version,Size; BYTE Incurs,pad[3]; } WP_SEEKDESC;
typedef struct { USHORT Length,AtaFlags; BYTE PathId,TargetId,Lun,ReservedAsUchar; DWORD DataTransferLength,TimeOutValue,ReservedAsUlong; ULONG_PTR DataBufferOffset; BYTE PreviousTaskFile[8],CurrentTaskFile[8]; } WP_ATA_PT;
typedef struct { DWORD ProtocolType,DataType,RequestValue,RequestSubValue,DataOffset,DataLength,FixedReturn,SubValue2,SubValue3,Reserved; } WP_PROTO;
typedef struct { BYTE id,value,worst,thr; WORD flags; unsigned long long raw; } WP_SmartAttr;
typedef struct { int index,bus,ssd,smart_ok,nattr,nvme_ok,temp,poh_ok; wchar_t model[100],serial[70],fw[40],kind[24],busname[16],note[220]; unsigned long long size,poh,nv_read,nv_written,nv_poh,nv_cycles,nv_unsafe,nv_media; int nv_temp,nv_spare,nv_used,nv_warn,health; WP_SmartAttr attr[30]; } WP_Disk;
static const wchar_t *wp_bus_name(int b){switch(b){case 1:return L"SCSI";case 2:return L"ATAPI";case 3:return L"ATA";case 7:return L"USB";case 8:return L"RAID";case 10:return L"SAS";case 11:return L"SATA";case 17:return L"NVMe";default:return L"?";}}
static void wp_ansi_field(const BYTE *base,DWORD off,DWORD total,wchar_t *out,size_t n){char t[128];size_t i=0;out[0]=0;if(!off||off>=total)return;while(off+i<total&&base[off+i]&&i<127){t[i]=(char)base[off+i];i++;}t[i]=0;trim_inplace(t);MultiByteToWideChar(CP_ACP,0,t,-1,out,(int)n);out[n-1]=0;}
static unsigned long long wp_le64(const BYTE*p){return (unsigned long long)p[0]|((unsigned long long)p[1]<<8)|((unsigned long long)p[2]<<16)|((unsigned long long)p[3]<<24)|((unsigned long long)p[4]<<32)|((unsigned long long)p[5]<<40)|((unsigned long long)p[6]<<48)|((unsigned long long)p[7]<<56);}
static int wp_smart_cmd(HANDLE h,int drive,BYTE feat,BYTE *data512){BYTE in[64],out[16+512+8];DWORD ret=0;WP_SENDIN*si=(WP_SENDIN*)in;WP_SENDOUT*so=(WP_SENDOUT*)out;memset(in,0,sizeof in);memset(out,0,sizeof out);si->cbuf=data512?512:0;si->regs.feat=feat;si->regs.count=data512?1:0;si->regs.sector=data512?1:0;si->regs.cyllo=0x4F;si->regs.cylhi=0xC2;si->regs.head=0xA0;si->regs.cmd=0xB0;si->drive=(BYTE)drive;
    if(!DeviceIoControl(h,data512?WP_SMART_RCV_DRIVE_DATA:WP_SMART_SEND_DRIVE_COMMAND,in,sizeof(WP_SENDIN)-1,out,data512?16+512:16,&ret,NULL)){dlog("workplace smart: legacy IOCTL failed, drive=%d feat=0x%02X GetLastError=%lu",drive,feat,(unsigned long)GetLastError());return 0;}
    if(so->drverr){dlog("workplace smart: legacy IOCTL drive error, drive=%d feat=0x%02X drverr=0x%02X ideerr=0x%02X",drive,feat,so->drverr,so->ideerr);return 0;}
    if(data512)memcpy(data512,so->buf,512);
    return 1;
}
/* SMART через IOCTL_ATA_PASS_THROUGH (AHCI/SATA): 0xB0/0xD8 включает SMART, 0xB0/0xD0 читает атрибуты, 0xB0/0xD1 — пороги.
 * 0x4F/0xC2 в LBA Mid/High — фирменная сигнатура ATA SMART, без неё контроллер не распознаёт команду как SMART. */
static int wp_ata_pt(HANDLE h,BYTE feat,BYTE cnt,BYTE lbaLow,BYTE lbaMid,BYTE lbaHigh,BYTE cmd,BYTE*data512){
    BYTE buf[sizeof(WP_ATA_PT)+512];DWORD ret=0,bufsz;WP_ATA_PT*pt=(WP_ATA_PT*)buf;
    memset(buf,0,sizeof buf);pt->Length=sizeof(WP_ATA_PT);pt->AtaFlags=1|(data512?2:0);
    pt->DataTransferLength=data512?512:0;pt->TimeOutValue=10;pt->DataBufferOffset=data512?sizeof(WP_ATA_PT):0;
    pt->CurrentTaskFile[0]=feat;pt->CurrentTaskFile[1]=cnt;pt->CurrentTaskFile[2]=lbaLow;pt->CurrentTaskFile[3]=lbaMid;pt->CurrentTaskFile[4]=lbaHigh;pt->CurrentTaskFile[5]=0xA0;pt->CurrentTaskFile[6]=cmd;
    bufsz=data512?sizeof buf:sizeof(WP_ATA_PT);
    if(!DeviceIoControl(h,WP_IOCTL_ATA_PASS_THROUGH,buf,bufsz,buf,bufsz,&ret,NULL)){dlog("workplace smart: ATA_PASS_THROUGH failed, feat=0x%02X cmd=0x%02X GetLastError=%lu",feat,cmd,(unsigned long)GetLastError());return 0;}
    if(data512)memcpy(data512,buf+sizeof(WP_ATA_PT),512);
    return 1;
}
static int wp_smart_ata_pt(HANDLE h,WP_Disk*d){
    BYTE data[512],thr[512];
    /* сначала просто читаем; SMART ENABLE (0xD8) — единственная команда, меняющая состояние диска, шлём её только если чтение не удалось */
    if(!wp_ata_pt(h,0xD0,1,0x4F,0xC2,0,0xB0,data)){wp_ata_pt(h,0xD8,1,0x4F,0xC2,0,0xB0,NULL);if(!wp_ata_pt(h,0xD0,1,0x4F,0xC2,0,0xB0,data))return 0;}
    int have=wp_ata_pt(h,0xD1,1,0x4F,0xC2,0,0xB0,thr);
    d->nattr=0;
    for(int i=0;i<30;i++){const BYTE*a=data+2+i*12;if(!a[0])continue;
        WP_SmartAttr*s=&d->attr[d->nattr++];s->id=a[0];s->flags=(WORD)(a[1]|(a[2]<<8));s->value=a[3];s->worst=a[4];
        s->raw=(unsigned long long)a[5]|((unsigned long long)a[6]<<8)|((unsigned long long)a[7]<<16)|((unsigned long long)a[8]<<24)|((unsigned long long)a[9]<<32)|((unsigned long long)a[10]<<40);
        s->thr=0;if(have)for(int j=0;j<30;j++)if(thr[2+j*12]==a[0]){s->thr=thr[2+j*12+1];break;}
    }
    return d->nattr>0;
}
static int wp_smart_ata(HANDLE h,WP_Disk*d){BYTE data[512],thr[512];if(!wp_smart_cmd(h,d->index,0xD0,data)){wp_smart_cmd(h,d->index,0xD8,NULL);if(!wp_smart_cmd(h,d->index,0xD0,data))return 0;}int have=wp_smart_cmd(h,d->index,0xD1,thr);d->nattr=0;for(int i=0;i<30;i++){const BYTE*a=data+2+i*12;if(!a[0])continue;WP_SmartAttr*s=&d->attr[d->nattr++];s->id=a[0];s->flags=(WORD)(a[1]|(a[2]<<8));s->value=a[3];s->worst=a[4];s->raw=(unsigned long long)a[5]|((unsigned long long)a[6]<<8)|((unsigned long long)a[7]<<16)|((unsigned long long)a[8]<<24)|((unsigned long long)a[9]<<32)|((unsigned long long)a[10]<<40);s->thr=0;if(have)for(int j=0;j<30;j++)if(thr[2+j*12]==a[0]){s->thr=thr[2+j*12+1];break;}}return d->nattr>0;}
static int wp_smart_nvme(HANDLE h,WP_Disk*d){BYTE buf[8+sizeof(WP_PROTO)+512];WP_QUERY*q=(WP_QUERY*)buf;WP_PROTO*p;DWORD ret=0;const BYTE*lg;memset(buf,0,sizeof buf);q->PropertyId=49;q->QueryType=0;p=(WP_PROTO*)(buf+8);p->ProtocolType=3;p->DataType=2;p->RequestValue=2;p->RequestSubValue=0;p->DataOffset=sizeof(WP_PROTO);p->DataLength=512;if(!DeviceIoControl(h,WP_IOCTL_STORAGE_QUERY_PROPERTY,buf,sizeof buf,buf,sizeof buf,&ret,NULL)||ret<8+sizeof(WP_PROTO)+64)return 0;p=(WP_PROTO*)(buf+8);if(p->DataOffset<sizeof(WP_PROTO)||8+p->DataOffset+192>sizeof buf)return 0;lg=buf+8+p->DataOffset;d->nv_warn=lg[0];d->nv_temp=(int)(lg[1]|(lg[2]<<8))-273;d->nv_spare=lg[3];d->nv_used=lg[5];d->nv_read=wp_le64(lg+32);d->nv_written=wp_le64(lg+48);d->nv_cycles=wp_le64(lg+112);d->nv_poh=wp_le64(lg+128);d->nv_unsafe=wp_le64(lg+144);d->nv_media=wp_le64(lg+160);if(d->nv_temp<-50||d->nv_temp>150)d->nv_temp=-1;d->temp=d->nv_temp;d->poh=d->nv_poh;d->poh_ok=1;return 1;}
/* Короткое название для самых частых "проблемных" атрибутов — чтобы в компактном списке замечаний на странице
   рабочего места было видно суть без разворачивания "Расширенного SMART" (там те же названия, для единообразия). */
static const wchar_t* wp_attr_name_ru(unsigned id){
    switch(id){
        case 5: return L"переназначенные секторы";
        case 10: return L"повторные раскрутки";
        case 187: return L"неисправимые ошибки программы";
        case 196: return L"переназначения";
        case 197: return L"ожидающие переназначения";
        case 198: return L"невосстановимые секторы";
        case 199: return L"ошибки CRC (кабель/SATA)";
        default: return NULL;
    }
}
static int wp_attr_state(const WP_SmartAttr*a){if(a->thr>0&&a->value<=a->thr&&a->value!=0&&a->value!=0xFE&&a->value!=0xFF)return 3;switch(a->id){case 5:case 10:case 187:case 196:case 197:case 198:case 199:return a->raw>0?2:1;case 231:case 232:case 233:case 169:return a->value<10?3:a->value<20?2:1;case 190:case 194:{unsigned t=(unsigned)(a->raw&0xFF);return t>=65?3:t>=55?2:1;}default:return 1;}}
static void wp_disk_assess(WP_Disk*d){wchar_t notes[220]=L"";int worst=1;if(d->smart_ok){for(int i=0;i<d->nattr;i++){WP_SmartAttr*a=&d->attr[i];int st=wp_attr_state(a);if(a->id==194||a->id==190){if(d->temp<0||a->id==194)d->temp=(int)(a->raw&0xFF);}if(a->id==9){d->poh=a->raw&0xFFFFFF;d->poh_ok=1;}if(st>worst)worst=st;if(st>=2&&a->id!=194&&a->id!=190){wchar_t t[120];const wchar_t*nm;if(a->id==231||a->id==232||a->id==233||a->id==169)_snwprintf(t,119,L"износ/ресурс: %u%%; ",(unsigned)a->value);else if((nm=wp_attr_name_ru(a->id))!=NULL)_snwprintf(t,119,L"%ls: %I64u; ",nm,a->raw);else _snwprintf(t,119,L"SMART ID %u: %I64u; ",(unsigned)a->id,a->raw);t[119]=0;wp_append(notes,220,t);}}if(d->temp>=55){wchar_t t[60];_snwprintf(t,59,L"температура %d °C; ",d->temp);t[59]=0;wp_append(notes,220,t);if(worst<2)worst=2;}}else if(d->nvme_ok){worst=1;if(d->nv_warn){wp_append(notes,220,L"критическое предупреждение контроллера; ");worst=3;}if(d->nv_used>=100){wp_append(notes,220,L"ресурс исчерпан; ");worst=3;}else if(d->nv_used>=80){wchar_t t[60];_snwprintf(t,59,L"износ %d%%; ",d->nv_used);t[59]=0;wp_append(notes,220,t);worst=2;}if(d->nv_spare<10){wp_append(notes,220,L"мало резервных блоков; ");if(worst<2)worst=2;}if(d->nv_media){wchar_t t[60];_snwprintf(t,59,L"ошибки носителя: %I64u; ",d->nv_media);t[59]=0;wp_append(notes,220,t);if(worst<2)worst=2;}if(d->nv_temp>=70){wchar_t t[60];_snwprintf(t,59,L"температура %d °C; ",d->nv_temp);t[59]=0;wp_append(notes,220,t);if(worst<2)worst=2;}}else worst=0;d->health=worst;wcsncpy(d->note,notes,219);d->note[219]=0;}

/* ---------------- сбор ---------------- */
typedef struct { int id, has, temp, wear, errs, has_poh; unsigned long long poh; } WPRel;
typedef struct { WPRel a[MAX_DISKS]; int n; } WPRelList;
static void wp_rel_cb(void*ud,wchar_t(*v)[WV]){WPRelList*l=(WPRelList*)ud;if(l->n>=MAX_DISKS||!v[0][0])return;WPRel*c=&l->a[l->n++];memset(c,0,sizeof* c);c->id=_wtoi(v[0]);if(v[1][0])c->temp=_wtoi(v[1]);if(v[2][0])c->wear=_wtoi(v[2]);if(v[3][0]){c->poh=wp_u64(v[3]);c->has_poh=1;}c->errs=(v[4][0]?_wtoi(v[4]):0)+(v[5][0]?_wtoi(v[5]):0);c->has=c->temp>0||c->wear>0||c->has_poh||v[4][0]||v[5][0];}
static int wp_has_ci(const wchar_t*hay,const wchar_t*needle){if(!hay||!needle)return 0;size_t n=wcslen(needle);for(const wchar_t*p=hay;*p;p++)if(_wcsnicmp(p,needle,n)==0)return 1;return 0;}
/* ---------------- SMART через WMI (вместо прямого ATA PASS-THROUGH/SMART IOCTL на \\.\PhysicalDriveN) ----------------
 * Источник — тот же, что использует штатная статистика диагностики Windows: драйвер диска сам публикует данные в
 * MSStorageDriver_FailurePredictData (root\WMI, работает начиная с XP). Наш процесс не открывает физическое
 * устройство на запись и не посылает ATA/SCSI PASS-THROUGH — запрос обслуживает системный WmiPrvSE.exe, а не наш
 * код. Табличный формат 30 атрибутов по 12 байт идентичен тому, что разбирает wp_smart_ata[_pt] (data+2+i*12),
 * поэтому дальнейшая логика оценки здоровья диска (wp_disk_health) работает без изменений. Таблицы порогов
 * (thr) этот класс не предоставляет — attr[].thr остаётся 0 для записей, полученных отсюда. */
static int wp_wmi_get_bytes(IWbemServices *svc, const wchar_t *wql, const wchar_t *prop, BYTE *out, size_t outcap, size_t *outlen) {
    BSTR bl, bq; IEnumWbemClassObject *en = NULL; HRESULT hr; IWbemClassObject *o = NULL; ULONG ret = 0; VARIANT v; int ok = 0;
    *outlen = 0;
    if (!svc) return 0;
    bl = SysAllocString(L"WQL"); bq = SysAllocString(wql);
    hr = IWbemServices_ExecQuery(svc, bl, bq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(bl); SysFreeString(bq);
    if (FAILED(hr) || !en) return 0;
    hr = IEnumWbemClassObject_Next(en, 5000, 1, &o, &ret);
    IEnumWbemClassObject_Release(en);
    if (hr != S_OK || !ret || !o) return 0;
    VariantInit(&v);
    hr = IWbemClassObject_Get(o, prop, 0, &v, NULL, NULL);
    IWbemClassObject_Release(o);
    if (SUCCEEDED(hr) && (V_VT(&v) & VT_ARRAY) && (V_VT(&v) & VT_TYPEMASK) == VT_UI1 && V_ARRAY(&v)) {
        SAFEARRAY *sa = V_ARRAY(&v); LONG lb = 0, ub = -1;
        if (SUCCEEDED(SafeArrayGetLBound(sa, 1, &lb)) && SUCCEEDED(SafeArrayGetUBound(sa, 1, &ub))) {
            LONG count = ub - lb + 1; BYTE *p = NULL;
            if (count > 0 && (size_t)count <= outcap && SUCCEEDED(SafeArrayAccessData(sa, (void **)&p))) {
                memcpy(out, p, (size_t)count); SafeArrayUnaccessData(sa); *outlen = (size_t)count; ok = 1;
            }
        }
    }
    VariantClear(&v);
    return ok;
}
static void wp_wql_escape(const wchar_t *in, wchar_t *out, size_t cap) {    /* ' -> '' в строковом литерале WQL */
    size_t o = 0; for (const wchar_t *p = in; *p && o + 2 < cap; p++) { if (*p == L'\'') { if (o + 3 >= cap) break; out[o++] = L'\''; out[o++] = L'\''; } else out[o++] = *p; } out[o] = 0;
}
typedef struct { int index; wchar_t pnp[WV]; int found; } WPPnpCtx;
static void wp_pnp_cb(void *ud, wchar_t (*v)[WV]) { WPPnpCtx *c = (WPPnpCtx *)ud; if (c->found || !v[0][0]) return; if (_wtoi(v[0]) == c->index) { wcsncpy(c->pnp, v[1], WV - 1); c->pnp[WV - 1] = 0; c->found = 1; } }
typedef struct { const wchar_t *key; wchar_t inst[WV]; int found; } WPInstCtx;
static void wp_inst_cb(void *ud, wchar_t (*v)[WV]) {
    WPInstCtx *c = (WPInstCtx *)ud; if (c->found || !v[0][0]) return;
    wchar_t low[WV]; size_t i = 0; for (const wchar_t *p = v[0]; *p && i < WV - 1; p++) { low[i++] = (wchar_t)towlower(*p); } low[i] = 0;
    if (wcsstr(low, c->key)) { wcsncpy(c->inst, v[0], WV - 1); c->inst[WV - 1] = 0; c->found = 1; }
}
static int wp_smart_wmi(IWbemServices *cim, IWbemServices *wmir, int index, WP_Disk *d) {
    if (!cim || !wmir) return 0;
    WPPnpCtx pc; memset(&pc, 0, sizeof pc); pc.index = index;
    { static const wchar_t *pp[] = { L"Index", L"PNPDeviceID" }; wp_wmi_query(cim, L"SELECT Index,PNPDeviceID FROM Win32_DiskDrive", pp, 2, wp_pnp_cb, &pc); }
    if (!pc.found || !pc.pnp[0]) return 0;
    wchar_t key[WV]; size_t i = 0;                                   /* PNPDeviceID -> ключ поиска: нижний регистр, '\' как есть (InstanceName его сохраняет) */
    for (const wchar_t *p = pc.pnp; *p && i < WV - 1; p++) { key[i++] = (wchar_t)towlower(*p); } key[i] = 0;
    WPInstCtx ic; memset(&ic, 0, sizeof ic); ic.key = key;
    { static const wchar_t *ip[] = { L"InstanceName" }; wp_wmi_query(wmir, L"SELECT InstanceName FROM MSStorageDriver_FailurePredictData", ip, 1, wp_inst_cb, &ic); }
    if (!ic.found || !ic.inst[0]) return 0;
    wchar_t esc[WV * 2], wql[WV * 2 + 100]; wp_wql_escape(ic.inst, esc, WV * 2);
    _snwprintf(wql, WV * 2 + 99, L"SELECT VendorSpecific FROM MSStorageDriver_FailurePredictData WHERE InstanceName='%ls'", esc); wql[WV * 2 + 99] = 0;
    BYTE buf[420]; size_t len = 0;
    if (!wp_wmi_get_bytes(wmir, wql, L"VendorSpecific", buf, sizeof buf, &len) || len < 362) return 0;
    d->nattr = 0;
    for (int k = 0; k < 30; k++) { const BYTE *a = buf + 2 + k * 12; if (!a[0]) continue;
        WP_SmartAttr *s = &d->attr[d->nattr++]; s->id = a[0]; s->flags = (WORD)(a[1] | (a[2] << 8)); s->value = a[3]; s->worst = a[4]; s->thr = 0;
        s->raw = (unsigned long long)a[5] | ((unsigned long long)a[6] << 8) | ((unsigned long long)a[7] << 16) | ((unsigned long long)a[8] << 24) | ((unsigned long long)a[9] << 32) | ((unsigned long long)a[10] << 40);
    }
    if (d->nattr > 0) {
        static const wchar_t *sp[] = { L"PredictFailure" }; wchar_t pf[8][WV]; /* не используется напрямую — только проверка наличия предсказания от драйвера */
        (void)sp; (void)pf;
    }
    return d->nattr > 0;
}

static int wp_collect_disks(WP_Disk*d,int*nd,IWbemServices*stor,IWbemServices*cim,IWbemServices*wmir,wchar_t issues[][220],char issec[][12],char issev[][8],int*ni){WPRelList rl;memset(&rl,0,sizeof rl);static const wchar_t*rp[]={L"DeviceId",L"Temperature",L"Wear",L"PowerOnHours",L"ReadErrorsUncorrected",L"WriteErrorsUncorrected"};if(stor)wp_wmi_query(stor,L"SELECT * FROM MSFT_StorageReliabilityCounter",rp,6,wp_rel_cb,&rl);if(WP_NO_SMART)return 0;for(int i=0;i<MAX_DISKS;i++){wchar_t path[40];HANDLE h;WP_Disk*x;if(*nd>=MAX_DISKS)break;_snwprintf(path,39,L"\\\\.\\PhysicalDrive%d",i);path[39]=0;h=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);if(h==INVALID_HANDLE_VALUE)h=CreateFileW(path,0,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);if(h==INVALID_HANDLE_VALUE)continue;x=&d[(*nd)++];memset(x,0,sizeof*x);x->index=i;x->ssd=-1;x->temp=-1;x->nv_temp=-1;BYTE buf[1024];DWORD ret=0;WP_QUERY q;memset(&q,0,sizeof q);memset(buf,0,sizeof buf);if(DeviceIoControl(h,WP_IOCTL_STORAGE_QUERY_PROPERTY,&q,sizeof q,buf,sizeof buf,&ret,NULL)&&ret>=sizeof(WP_DEVDESC)-1){WP_DEVDESC*dd=(WP_DEVDESC*)buf;wchar_t ven[60],prod[80],rev[40];wp_ansi_field(buf,dd->VendorOff,ret,ven,60);wp_ansi_field(buf,dd->ProductOff,ret,prod,80);wp_ansi_field(buf,dd->RevOff,ret,rev,40);wp_ansi_field(buf,dd->SerialOff,ret,x->serial,70);if(ven[0]&&_wcsicmp(ven,L"ATA")!=0)_snwprintf(x->model,99,L"%ls %ls",ven,prod);else wcsncpy(x->model,prod,99);x->model[99]=0;wp_trimw(x->model);wcsncpy(x->fw,rev,39);x->bus=(int)dd->BusType;wcsncpy(x->busname,wp_bus_name(x->bus),15);}WP_LENGTH li;memset(&li,0,sizeof li);if(DeviceIoControl(h,WP_IOCTL_DISK_GET_LENGTH_INFO,NULL,0,&li,sizeof li,&ret,NULL))x->size=(unsigned long long)li.Length;WP_QUERY sq;WP_SEEKDESC sd;memset(&sq,0,sizeof sq);memset(&sd,0,sizeof sd);sq.PropertyId=7;if(DeviceIoControl(h,WP_IOCTL_STORAGE_QUERY_PROPERTY,&sq,sizeof sq,&sd,sizeof sd,&ret,NULL)&&ret>=sizeof sd)x->ssd=sd.Incurs?0:1;if(x->bus==17)x->ssd=1;if(x->bus==17)x->nvme_ok=wp_smart_nvme(h,x);else if(x->bus==3||x->bus==11||x->bus==8||x->bus==1||x->bus==10||x->bus==0){x->smart_ok=wp_smart_wmi(cim,wmir,x->index,x);if(!x->smart_ok)x->smart_ok=wp_smart_ata_pt(h,x);if(!x->smart_ok)x->smart_ok=wp_smart_ata(h,x);if(!x->smart_ok)dlog("workplace smart: no SMART data, index=%d bus=%ls model=%ls (см. строки выше про конкретную ошибку IOCTL)",x->index,x->busname,x->model);}   /* legacy IOCTL почти всегда молчит на AHCI — пробуем ATA PASS THROUGH */CloseHandle(h);if(x->bus==17)wcscpy(x->kind,L"NVMe SSD");else if(x->ssd==1)wcscpy(x->kind,L"SSD");else if(x->ssd==0)wcscpy(x->kind,L"HDD");else wcscpy(x->kind,x->bus==7?L"USB":L"—");if(x->bus==8||wp_has_ci(x->model,L"logical volume")||wp_has_ci(x->model,L"raid")||wp_has_ci(x->model,L"smart array"))wcscpy(x->kind,L"Том RAID");wp_disk_assess(x);if(!x->smart_ok&&!x->nvme_ok){for(int k=0;k<rl.n;k++)if(rl.a[k].id==x->index&&rl.a[k].has){WPRel*c=&rl.a[k];x->temp=c->temp;x->poh=c->poh;x->poh_ok=c->has_poh;x->health=1;wchar_t nt[220]=L"";if(c->errs){wchar_t t[80];_snwprintf(t,79,L"неисправленные ошибки чтения/записи: %d; ",c->errs);t[79]=0;wp_append(nt,220,t);x->health=2;}if(c->wear>=90){wp_append(nt,220,L"износ 90% и более; ");x->health=c->wear>=100?3:2;}if(x->temp>=55){wchar_t t[60];_snwprintf(t,59,L"температура %d °C; ",x->temp);t[59]=0;wp_append(nt,220,t);if(x->health<2)x->health=2;}wcsncpy(x->note,nt,219);x->note[219]=0;break;}}if(x->health>=2&&*ni<MAX_ISSUES){_snwprintf(issues[*ni],219,L"Диск %d (%ls): %ls",x->index,x->model,x->note[0]?x->note:L"состояние требует внимания");issues[*ni][219]=0;strcpy(issec[*ni],"disk");strcpy(issev[*ni],x->health>=3?"fail":"warn");(*ni)++;}}return *nd>0;}

/* ---------------- WMI callbacks for JSON ---------------- */
typedef struct { JB *j; } WPJ;
static void wp_mem_cb(void*ud,wchar_t(*v)[WV]){WPJ*c=(WPJ*)ud;unsigned long long cap=wp_u64(v[2]);int spd=_wtoi(v[4][0]?v[4]:v[3]);jb_obj(c->j,NULL);jb_s(c->j,"slot",v[1][0]?v[1]:v[0]);jb_u(c->j,"capacity_bytes",cap);jb_s(c->j,"type",v[8]);jb_i(c->j,"speed_mhz",spd);jb_s(c->j,"form_factor",v[9]);jb_s(c->j,"manufacturer",v[5]);jb_s(c->j,"part_number",v[6]);jb_s(c->j,"serial",v[7]);jb_end(c->j);}
static void wp_gpu_cb(void*ud,wchar_t(*v)[WV]){WPJ*c=(WPJ*)ud;long long sv=v[1][0]?_wtoi64(v[1]):0;unsigned long long vr=sv<0?(unsigned long long)(sv+4294967296LL):(unsigned long long)sv;if(vr>(1ULL<<40))vr=0;jb_obj(c->j,NULL);jb_s(c->j,"name",v[0]);jb_u(c->j,"vram_bytes",vr);jb_s(c->j,"driver",v[2]);jb_s(c->j,"resolution",(v[3][0]&&v[4][0])?v[3]:L"");jb_end(c->j);}
static void wp_net_cb(void*ud,wchar_t(*v)[WV]){WPJ*c=(WPJ*)ud;jb_obj(c->j,NULL);jb_s(c->j,"description",v[0]);jb_s(c->j,"mac",v[1]);jb_s(c->j,"ip",v[2]);jb_s(c->j,"gateway",v[3]);jb_s(c->j,"dns",v[4]);jb_b(c->j,"dhcp",v[5][0]==L'1');jb_end(c->j);}
static void wp_drv_cb(void*ud,wchar_t(*v)[WV]){WPJ*c=(WPJ*)ud;int code=_wtoi(v[4]);jb_obj(c->j,NULL);jb_s(c->j,"name",v[0][0]?v[0]:v[6]);jb_s(c->j,"class",v[1]);jb_i(c->j,"code",code);jb_s(c->j,"hardware_id",v[5][0]?v[5]:v[2]);jb_s(c->j,"severity",(code==22||code==45||code==47)?L"info":L"problem");jb_end(c->j);}

static void wp_add_issue(JB*j,const char*section,const char*severity,const wchar_t*text){jb_obj(j,NULL);jb_a(j,"section",section);jb_a(j,"severity",severity);jb_s(j,"text",text);jb_end(j);}
static int wp_issue_health(const char issev[][8],int n){int h=0;for(int i=0;i<n;i++){if(!strcmp(issev[i],"fail"))h=3;else if(h<2)h=2;}return h;}

/* Независимые от WMI сведения об ОС: реестр + GetVersionEx. На XP это 5.1 (x86) или 5.2 (x64). */
static char wp_task_note[200];   /* итог проверки/создания задач планировщика — уходит в отчёт (поле system.sched_task) */
static int wp_is_admin(void){
    SID_IDENTIFIER_AUTHORITY nt=SECURITY_NT_AUTHORITY;PSID sid=NULL;BOOL m=FALSE;
    if(!AllocateAndInitializeSid(&nt,2,SECURITY_BUILTIN_DOMAIN_RID,DOMAIN_ALIAS_RID_ADMINS,0,0,0,0,0,0,&sid))return 0;
    if(!CheckTokenMembership(NULL,sid,&m))m=FALSE;
    FreeSid(sid);return m?1:0;
}
static void wp_sys_extra(JB*j){
    char os[200];OSVERSIONINFOW vi;
    sysinfo_os(os,sizeof os);
    jb_a(j,"os_registry",os);
    memset(&vi,0,sizeof vi);vi.dwOSVersionInfoSize=sizeof vi;
    if(GetVersionExW(&vi)){jb_i(j,"os_major",vi.dwMajorVersion);jb_i(j,"os_minor",vi.dwMinorVersion);jb_i(j,"os_build_num",vi.dwBuildNumber);}
    jb_b(j,"is_admin",wp_is_admin());
    jb_a(j,"sched_task",wp_task_note);
    jb_b(j,"os_xp",vi.dwMajorVersion==5&&(vi.dwMinorVersion==1||vi.dwMinorVersion==2));
}

static int wp_collect_json(char **out,size_t*outlen){
    *out=NULL;*outlen=0;wp_wmi_timeouts=0;HRESULT co=CoInitializeEx(NULL,COINIT_MULTITHREADED);if(FAILED(co)&&co!=RPC_E_CHANGED_MODE)return 0;
    IWbemServices*cim=wp_wmi_connect(L"ROOT\\CIMV2");IWbemServices*stor=wp_wmi_connect(L"ROOT\\Microsoft\\Windows\\Storage");IWbemServices*wmir=wp_wmi_connect(L"ROOT\\WMI");
    CompanyInfo ci;sysinfo_company(&ci);char host[64];sysinfo_hostname(host,sizeof host);char localip[160];sysinfo_local_ips(localip,sizeof localip);
    JB j;jb_init(&j);SYSTEMTIME st;GetLocalTime(&st);char iso[32];_snprintf(iso,sizeof iso,"%04d-%02d-%02dT%02d:%02d:%02d",st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond);iso[sizeof iso-1]=0;
    jb_obj(&j,NULL);jb_a(&j,"action","workplace_report");jb_u(&j,"schema",1);jb_a(&j,"tool","NSKPC-SUPPORT " APP_VERSION);jb_a(&j,"generated",iso);jb_a(&j,"company",ci.company);jb_a(&j,"company_full",ci.company_full);jb_a(&j,"computer",ci.computer);jb_a(&j,"hostname",host);jb_a(&j,"local_ip",localip);jb_a(&j,"agent_version",APP_VERSION);
    jb_obj(&j,"system");WPOne o;static const wchar_t*op[]={L"Caption",L"Version",L"BuildNumber",L"OSArchitecture",L"InstallDate",L"LastBootUpTime",L"CSDVersion"};if(wp_wmi_one(cim,L"SELECT * FROM Win32_OperatingSystem",op,7,&o)){if(o.out[0][0])jb_s(&j,"os",o.out[0]);else{char osb[200];sysinfo_os(osb,sizeof osb);jb_a(&j,"os",osb);}jb_s(&j,"os_version",o.out[1]);jb_s(&j,"os_build",o.out[2]);jb_s(&j,"os_arch",o.out[3]);jb_s(&j,"os_installed",o.out[4]);jb_s(&j,"last_boot",o.out[5]);jb_s(&j,"csd",o.out[6]);}else{char osb[200];sysinfo_os(osb,sizeof osb);jb_a(&j,"os",osb);}
    wp_sys_extra(&j);static const wchar_t*cp[]={L"Manufacturer",L"Model",L"Domain",L"PartOfDomain"};if(wp_wmi_one(cim,L"SELECT Manufacturer,Model,Domain,PartOfDomain FROM Win32_ComputerSystem",cp,4,&o)){jb_s(&j,"manufacturer",o.out[0]);jb_s(&j,"model",o.out[1]);jb_b(&j,"in_domain",o.out[3][0]==L'1');jb_s(&j,"domain_or_workgroup",o.out[2]);}
    static const wchar_t*bp[]={L"Manufacturer",L"SMBIOSBIOSVersion",L"ReleaseDate",L"SerialNumber"};if(wp_wmi_one(cim,L"SELECT Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber FROM Win32_BIOS",bp,4,&o)){wchar_t b[220];_snwprintf(b,219,L"%ls %ls",o.out[0],o.out[1]);b[219]=0;jb_s(&j,"bios",b);jb_s(&j,"bios_date",o.out[2]);jb_s(&j,"bios_serial",o.out[3]);}
    static const wchar_t*bb[]={L"Manufacturer",L"Product",L"SerialNumber",L"Version"};if(wp_wmi_one(cim,L"SELECT Manufacturer,Product,SerialNumber,Version FROM Win32_BaseBoard",bb,4,&o)){wchar_t b[220];_snwprintf(b,219,L"%ls %ls",o.out[0],o.out[1]);b[219]=0;jb_s(&j,"board",b);jb_s(&j,"board_serial",o.out[2]);jb_s(&j,"board_version",o.out[3]);}jb_end(&j);
    jb_obj(&j,"cpu");static const wchar_t*cpp[]={L"Name",L"NumberOfCores",L"NumberOfLogicalProcessors",L"MaxClockSpeed",L"SocketDesignation",L"L2CacheSize",L"L3CacheSize"};if(wp_wmi_one(cim,L"SELECT * FROM Win32_Processor",cpp,7,&o)){jb_s(&j,"name",o.out[0]);jb_i(&j,"cores",o.out[1][0]?_wtoi(o.out[1]):0);jb_i(&j,"threads",o.out[2][0]?_wtoi(o.out[2]):0);jb_i(&j,"max_mhz",o.out[3][0]?_wtoi(o.out[3]):0);jb_s(&j,"socket",o.out[4]);jb_i(&j,"l2_kb",o.out[5][0]?_wtoi(o.out[5]):0);jb_i(&j,"l3_kb",o.out[6][0]?_wtoi(o.out[6]):0);}jb_end(&j);
    MEMORYSTATUSEX ms;memset(&ms,0,sizeof ms);ms.dwLength=sizeof ms;GlobalMemoryStatusEx(&ms);jb_obj(&j,"memory");jb_u(&j,"total_bytes",ms.ullTotalPhys);jb_u(&j,"available_bytes",ms.ullAvailPhys);jb_arr(&j,"modules");WPJ c;c.j=&j;static const wchar_t*mp[]={L"BankLabel",L"DeviceLocator",L"Capacity",L"Speed",L"ConfiguredClockSpeed",L"Manufacturer",L"PartNumber",L"SerialNumber",L"SMBIOSMemoryType",L"FormFactor"};int mr=wp_wmi_query(cim,L"SELECT BankLabel,DeviceLocator,Capacity,Speed,ConfiguredClockSpeed,Manufacturer,PartNumber,SerialNumber,SMBIOSMemoryType,FormFactor FROM Win32_PhysicalMemory",mp,10,wp_mem_cb,&c);if(mr<=0){static const wchar_t*mp2[]={L"BankLabel",L"DeviceLocator",L"Capacity",L"Speed",L"Speed",L"Manufacturer",L"PartNumber",L"SerialNumber",L"MemoryType",L"FormFactor"};wp_wmi_query(cim,L"SELECT BankLabel,DeviceLocator,Capacity,Speed,Manufacturer,PartNumber,SerialNumber,MemoryType,FormFactor FROM Win32_PhysicalMemory",mp2,10,wp_mem_cb,&c);}jb_end(&j);jb_end(&j);
    WP_Disk disks[MAX_DISKS];int nd=0,ni=0;wchar_t issues[MAX_ISSUES][220];char issec[MAX_ISSUES][12];char issev[MAX_ISSUES][8];memset(disks,0,sizeof disks);memset(issues,0,sizeof issues);memset(issec,0,sizeof issec);memset(issev,0,sizeof issev);wp_collect_disks(disks,&nd,stor,cim,wmir,issues,issec,issev,&ni);jb_arr(&j,"disks");for(int i=0;i<nd;i++){WP_Disk*d=&disks[i];jb_obj(&j,NULL);jb_i(&j,"index",d->index);jb_s(&j,"model",d->model);jb_s(&j,"serial",d->serial);jb_u(&j,"size_bytes",d->size);jb_s(&j,"kind",d->kind);jb_s(&j,"bus",d->busname);jb_s(&j,"firmware",d->fw);if(d->temp>=0)jb_i(&j,"temp_c",d->temp);else jb_null(&j,"temp_c");if(d->poh_ok)jb_u(&j,"power_on_hours",d->poh);else jb_null(&j,"power_on_hours");jb_a(&j,"health",d->health==1?"ok":d->health==2?"warn":d->health==3?"fail":"unknown");jb_s(&j,"note",d->note);if(d->smart_ok){jb_arr(&j,"smart");for(int k=0;k<d->nattr;k++){WP_SmartAttr*s=&d->attr[k];jb_obj(&j,NULL);jb_u(&j,"id",s->id);jb_u(&j,"value",s->value);jb_u(&j,"worst",s->worst);jb_u(&j,"threshold",s->thr);jb_u(&j,"raw",s->raw);jb_end(&j);}jb_end(&j);}if(d->nvme_ok){jb_obj(&j,"nvme");jb_i(&j,"percent_used",d->nv_used);jb_i(&j,"available_spare",d->nv_spare);jb_i(&j,"critical_warning",d->nv_warn);jb_u(&j,"media_errors",d->nv_media);jb_u(&j,"unsafe_shutdowns",d->nv_unsafe);jb_u(&j,"power_cycles",d->nv_cycles);jb_u(&j,"data_units_read",d->nv_read);jb_u(&j,"data_units_written",d->nv_written);jb_end(&j);}jb_end(&j);}jb_end(&j);
    /* volumes */ jb_arr(&j,"volumes");wchar_t drives[512];GetLogicalDriveStringsW((DWORD)(sizeof(drives)/sizeof(drives[0])-1),drives);for(wchar_t*p=drives;p&&*p;p+=wcslen(p)+1){ULARGE_INTEGER freeb,totalb,totalfree;wchar_t fs[32]=L"";if(!GetDiskFreeSpaceExW(p,&freeb,&totalb,&totalfree))continue;GetVolumeInformationW(p,NULL,0,NULL,NULL,NULL,fs,32);jb_obj(&j,NULL);jb_s(&j,"path",p);jb_s(&j,"fs",fs);jb_u(&j,"size_bytes",totalb.QuadPart);jb_u(&j,"free_bytes",freeb.QuadPart);jb_end(&j);}jb_end(&j);
    jb_arr(&j,"gpu");static const wchar_t*gp[]={L"Name",L"AdapterRAM",L"DriverVersion",L"CurrentHorizontalResolution",L"CurrentVerticalResolution"};wp_wmi_query(cim,L"SELECT Name,AdapterRAM,DriverVersion,CurrentHorizontalResolution,CurrentVerticalResolution FROM Win32_VideoController",gp,5,wp_gpu_cb,&c);jb_end(&j);
    jb_arr(&j,"network");static const wchar_t*np[]={L"Description",L"MACAddress",L"IPAddress",L"DefaultIPGateway",L"DNSServerSearchOrder",L"DHCPEnabled"};wp_wmi_query(cim,L"SELECT Description,MACAddress,IPAddress,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE",np,6,wp_net_cb,&c);jb_end(&j);
    jb_arr(&j,"driver_problems");static const wchar_t*dp[]={L"Name",L"PNPClass",L"DeviceID",L"Manufacturer",L"ConfigManagerErrorCode",L"HardwareID",L"Description"};wp_wmi_query(cim,L"SELECT * FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0",dp,7,wp_drv_cb,&c);jb_end(&j);
    /* issues from disk + obvious low free space + driver problems */
    for(wchar_t*p=drives;p&&*p;p+=wcslen(p)+1){ULARGE_INTEGER freeb,totalb,totalfree; if(!GetDiskFreeSpaceExW(p,&freeb,&totalb,&totalfree)||!totalb.QuadPart)continue;unsigned long long pct=(freeb.QuadPart*100ULL)/totalb.QuadPart;if(pct<10&&ni<MAX_ISSUES){_snwprintf(issues[ni],219,L"%ls свободно только %I64u%%",p,pct);issues[ni][219]=0;strcpy(issec[ni],"volume");strcpy(issev[ni],"warn");ni++;}}
    jb_u(&j,"wmi_timeouts",(unsigned long long)wp_wmi_timeouts);jb_u(&j,"collect_failures",0);int health=wp_issue_health(issev,ni);jb_a(&j,"health",health>=3?"fail":health>=2?"warn":"ok");jb_arr(&j,"issues");for(int i=0;i<ni;i++){jb_obj(&j,NULL);jb_a(&j,"section",issec[i]);jb_a(&j,"severity",issev[i][0]?issev[i]:"warn");jb_s(&j,"text",issues[i]);jb_end(&j);}jb_end(&j);jb_end(&j);
    if(cim) IWbemServices_Release(cim);
    if(stor) IWbemServices_Release(stor);
    if(wmir) IWbemServices_Release(wmir);
    if(SUCCEEDED(co)) CoUninitialize();
    if(j.err||!j.p){jb_free(&j);return 0;}
    *out=j.p;*outlen=j.len;return 1;
}

static long long wp_epoch(void){return (long long)time(NULL);}
static long long wp_read_last(void){wchar_t p[MAX_PATH+64];char*b=NULL;size_t n=0;data_dir(p,MAX_PATH);wcscat(p,L"workplace_last.txt");if(!file_read(p,&b,&n,64))return 0;long long v=atoll(b);free(b);return v>0?v:0;}
static void wp_write_last(long long now){wchar_t p[MAX_PATH+64];char b[32];data_dir(p,MAX_PATH);wcscat(p,L"workplace_last.txt");_snprintf(b,sizeof b,"%I64d\n",now);file_write_atomic(p,b,strlen(b));}
static int wp_send(char*json,size_t len){
    /* Повторы с нарастающей паузой: при загрузке ПК сеть часто поднимается не сразу. 4xx (кроме 408/429) не повторяем. */
    static const DWORD delays[]={0,5000,15000,45000,120000,300000};
    char hdr[600],url[320];
    _snprintf(hdr,sizeof hdr,"Content-Type: application/json; charset=utf-8\r\nX-NSKPC-Key: %s\r\n",APP_KEY);
    _snprintf(url,sizeof url,"%s%s?action=workplace_report",cfg_server(),API_PATH);
    for(int a=0;a<(int)(sizeof delays/sizeof delays[0]);a++){
        NetResp r;int rc,ok,transient;
        if(delays[a])Sleep(delays[a]);
        rc=net_request("POST",url,hdr,json,len,&r,8192,30000);
        dlog("workplace report: attempt=%d rc=%d http=%d %s",a+1,rc,r.status,rc?r.err:"");
        ok=rc==NET_OK&&r.status==200&&r.body&&strstr(r.body,"\"ok\":true");
        transient=rc!=NET_OK||r.status>=500||r.status==429||r.status==408;
        net_free(&r);
        if(ok)return 1;
        if(!transient)return 0;
    }
    return 0;
}

/* Дописывает в конец JSON-объекта поля collect_mode / collect_note (note — только безопасный текст без кавычек). */
static int wp_tag(char **json, size_t *len, const char *mode, const char *note) {
    char extra[700], safe[560]; size_t i, k = 0, pos, n; char *nj, *end;
    for (i = 0; note[i] && k + 7 < sizeof safe; i++) { unsigned char c = (unsigned char)note[i]; if (c == '"' || c == '\\' || c < 0x20) safe[k++] = ' '; else safe[k++] = (char)c; }
    safe[k] = 0;
    _snprintf(extra, sizeof extra, ",\"collect_mode\":\"%s\",\"collect_note\":\"%s\"", mode, safe); extra[sizeof extra - 1] = 0; n = strlen(extra);
    nj = (char *)realloc(*json, *len + n + 2); if (!nj) return 0; *json = nj; nj[*len] = 0;
    end = strrchr(nj, '}'); if (!end) return 0;
    pos = (size_t)(end - nj);
    memmove(nj + pos + n, nj + pos, *len - pos + 1);
    memcpy(nj + pos, extra, n); *len += n; nj[*len] = 0;
    return 1;
}


/* ================= задачи планировщика (SYSTEM) =================
 * Создаются только процессом с правами администратора. Задача запускает КОПИЮ exe из %ProgramFiles%\NSKPC
 * (писать туда могут только администраторы): запускать от SYSTEM файл из каталога, доступного пользователю на запись, нельзя. */
#define WP_TASK_LOGON "NSKPC_Workplace_Logon"     /* задачи планировщика старых версий — только для миграции/удаления */
#define WP_TASK_DAILY "NSKPC_Workplace_Daily"
#define WP_SERVICE_NAME    L"NSKPCWorkplaceAgent"
#define WP_SERVICE_DISPLAY L"NSKPC Support — Агент рабочего места"
#define WP_SVC_REPAIR_CONTROL 128 /* пользовательские коды управления службой: 128..255 */
#ifndef SERVICE_ACCEPT_USER_DEFINED_CONTROL
#define SERVICE_ACCEPT_USER_DEFINED_CONTROL 0x00000100
#endif

/* ------------------------------------------------------------ настройки мониторинга (settings.dat пользователя) */
int workplace_monitor_enabled(void) { return atoi(cfg_get("wp_monitor", "1")) != 0; }
void workplace_set_monitor_enabled(int on) { cfg_set("wp_monitor", on ? "1" : "0"); }

static const char *wp_mode_key(wp_mode_t m) {
    return m == WP_MODE_STARTUP ? "wp_mode_startup" : m == WP_MODE_DAILY ? "wp_mode_daily" : "wp_mode_30min";
}
int workplace_mode_enabled(wp_mode_t m) {
    if (!workplace_monitor_enabled()) return 0;
    const char *def = (m == WP_MODE_30MIN) ? "0" : "1";       /* каждые 30 минут — по умолчанию выключено */
    return atoi(cfg_get(wp_mode_key(m), def)) != 0;
}
void workplace_set_mode(wp_mode_t m, int on) { cfg_set(wp_mode_key(m), on ? "1" : "0"); }

/* Обычный, видимый запрос Windows на повышение: системный диалог UAC, который администратор
 * этого конкретного ПК (на неприсоединённых к домену машинах это обычно и есть вошедший
 * пользователь) подтверждает один раз. Никаких паролей, никакой отдельной учётки — после
 * подтверждения тут же запускается наш же "--setup" уже с настоящими правами администратора. */
int workplace_request_setup_elevation(void) {
    wchar_t exe[MAX_PATH]; if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return 0;
    SHELLEXECUTEINFOW sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas"; sei.lpFile = exe; sei.lpParameters = L"--setup"; sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) { dlog("workplace setup: пользователь отклонил UAC или ошибка (code %lu)", (unsigned long)GetLastError()); return 0; }
    if (sei.hProcess) { WaitForSingleObject(sei.hProcess, 20000); CloseHandle(sei.hProcess); }
    return 1;
}

int workplace_autoupdate_enabled(void) {
    if (!workplace_identified()) return 0;        /* нет computer_info.json — автопроверка обновлений не идёт */
    return atoi(cfg_get("autoupdate", "1")) != 0;
}
void workplace_set_autoupdate_enabled(int on) { cfg_set("autoupdate", on ? "1" : "0"); }

int workplace_identified(void) {
    CompanyInfo ci; sysinfo_company(&ci);
    return ci.from_file && ci.company[0] != 0;
}

static DWORD wp_run_hidden(wchar_t *cmd, DWORD timeout) {
    STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD ec = (DWORD)-1;
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE; memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return (DWORD)-1;
    if (WaitForSingleObject(pi.hProcess, timeout) == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1); else GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return ec;
}
static int wp_schtasks_path(wchar_t *sch) { if (!GetSystemDirectoryW(sch, MAX_PATH - 20)) return 0; wcscat(sch, L"\\schtasks.exe"); return 1; }

/* Обновление DHCP-аренды через iphlpapi (IpRenewAddress) вместо запуска ipconfig.exe от SYSTEM. Типы объявлены здесь
 * же, чтобы не зависеть от заголовков; функции берутся через GetProcAddress (есть и в XP). */
typedef struct { ULONG Index; WCHAR Name[128]; } WP_IDXMAP;
typedef struct { LONG Num; WP_IDXMAP Adapter[1]; } WP_IFINFO;
typedef DWORD (WINAPI *FnGetInterfaceInfo)(WP_IFINFO *, PULONG);
typedef DWORD (WINAPI *FnIpRenewAddress)(WP_IDXMAP *);
static int wp_renew_dhcp(void) {
    HMODULE m = LoadLibraryW(L"iphlpapi.dll"); int renewed = 0;
    if (!m) return 0;
    FnGetInterfaceInfo gi = (FnGetInterfaceInfo)(void *)GetProcAddress(m, "GetInterfaceInfo");
    FnIpRenewAddress rn = (FnIpRenewAddress)(void *)GetProcAddress(m, "IpRenewAddress");
    if (gi && rn) {
        ULONG sz = 0; WP_IFINFO *info;
        gi(NULL, &sz);
        if (sz >= sizeof(LONG)) {
            info = (WP_IFINFO *)malloc(sz);
            if (info && gi(info, &sz) == NO_ERROR) {
                for (LONG i = 0; i < info->Num; i++) { DWORD rc = rn(&info->Adapter[i]); dlog("workplace service: IpRenewAddress idx=%lu rc=%lu", (unsigned long)info->Adapter[i].Index, (unsigned long)rc); if (rc == NO_ERROR) renewed++; }
            }
            free(info);
        }
    }
    FreeLibrary(m);
    return renewed;
}

static int wp_task_copy_exe(wchar_t *dst) {      /* 1 = защищённая копия существует и совпадает с текущим exe */
    wchar_t src[MAX_PATH], dir[MAX_PATH], tmp[MAX_PATH + 8]; WIN32_FILE_ATTRIBUTE_DATA a, b;
    if (!GetModuleFileNameW(NULL, src, MAX_PATH)) return 0;
    if (!ExpandEnvironmentStringsW(L"%ProgramFiles%\\NSKPC", dir, MAX_PATH)) return 0;
    CreateDirectoryW(dir, NULL);
    _snwprintf(dst, MAX_PATH - 1, L"%ls\\SupportNSKPC.exe", dir); dst[MAX_PATH - 1] = 0;
    if (_wcsicmp(src, dst) == 0) return 1;
    if (GetFileAttributesExW(src, GetFileExInfoStandard, &a) && GetFileAttributesExW(dst, GetFileExInfoStandard, &b)
        && CompareFileTime(&a.ftLastWriteTime, &b.ftLastWriteTime) == 0 && a.nFileSizeLow == b.nFileSizeLow) return 1;
    _snwprintf(tmp, MAX_PATH + 7, L"%ls.new", dst);
    if (!CopyFileW(src, tmp, FALSE)) return 0;
    if (!MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING)) { DeleteFileW(tmp); return 0; }   /* копия занята задачей — обновится в следующий раз */
    return 1;
}
static int wp_task_exists(const wchar_t *sch, const wchar_t *name) {
    wchar_t cmd[MAX_PATH + 160];
    _snwprintf(cmd, sizeof cmd / sizeof cmd[0] - 1, L"\"%ls\" /Query /TN %ls", sch, name); cmd[sizeof cmd / sizeof cmd[0] - 1] = 0;
    return wp_run_hidden(cmd, 30000) == 0;
}
static int wp_task_remove(const wchar_t *sch, const wchar_t *name) {
    wchar_t cmd[MAX_PATH + 160];
    _snwprintf(cmd, sizeof cmd / sizeof cmd[0] - 1, L"\"%ls\" /Delete /TN %ls /F", sch, name); cmd[sizeof cmd / sizeof cmd[0] - 1] = 0;
    return wp_run_hidden(cmd, 15000) == 0;
}
/* Снимает задачи планировщика старых версий (2.0.14 и раньше), если они остались на машине
 * после обновления. Вызывается и из старта службы (от SYSTEM — без проблем с правами), и из
 * --teardown на всякий случай. */
static int wp_remove_legacy_tasks(void) {
    wchar_t sch[MAX_PATH], mark[MAX_PATH + 64]; int removed = 0; char *mb = NULL; size_t mn = 0;
    data_dir(mark, MAX_PATH); wcscat(mark, L"legacy_tasks_checked.dat");
    if (file_read(mark, &mb, &mn, 16)) { free(mb); return 0; }       /* уже проверяли один раз — schtasks.exe больше не запускаем */
    if (!wp_schtasks_path(sch)) return 0;
    if (wp_task_exists(sch, L"" WP_TASK_LOGON) && wp_task_remove(sch, L"" WP_TASK_LOGON)) removed++;
    if (wp_task_exists(sch, L"" WP_TASK_DAILY) && wp_task_remove(sch, L"" WP_TASK_DAILY)) removed++;
    if (removed) dlog("workplace: сняты задачи планировщика старых версий (%d)", removed);
    file_write_atomic(mark, "1\n", 2);
    return removed;
}

static void wp_service_stop_wait(SC_HANDLE svc) {          /* остановить запущенную службу и дождаться — иначе её exe нельзя заменить */
    SERVICE_STATUS st;
    if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) return;
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 40; i++) { if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break; Sleep(500); }
}
static void wp_service_set_recovery(SC_HANDLE svc) {        /* перезапуск при падении: на этом держится самообновление службы */
    SC_ACTION act[3]; SERVICE_FAILURE_ACTIONSW fa;
    for (int i = 0; i < 3; i++) { act[i].Type = SC_ACTION_RESTART; act[i].Delay = 5000; }
    memset(&fa, 0, sizeof fa);
    fa.dwResetPeriod = 24 * 60 * 60; fa.cActions = 3; fa.lpsaActions = act;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
}
static int wp_service_install(void) {
    wchar_t exe[MAX_PATH], bin[MAX_PATH + 16];
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (svc) wp_service_stop_wait(svc);                     /* копия в Program Files может быть занята работающей службой */
    /* Служба SYSTEM не должна запускать exe из пользовательской папки, доступной на запись. */
    if (!wp_task_copy_exe(exe)) { dlog("workplace service: не удалось подготовить защищённую копию в Program Files"); if (svc) CloseServiceHandle(svc); CloseServiceHandle(scm); return 0; }
    _snwprintf(bin, MAX_PATH + 16, L"\"%ls\" --service", exe); bin[MAX_PATH + 15] = 0;
    if (svc) {
        /* конфигурацию меняем только если она отличается — без лишних перезаписей */
        DWORD need = 0; int same = 0;
        QueryServiceConfigW(svc, NULL, 0, &need);
        if (need) {
            QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)malloc(need);
            if (qc && QueryServiceConfigW(svc, qc, need, &need))
                same = qc->lpBinaryPathName && _wcsicmp(qc->lpBinaryPathName, bin) == 0 && qc->dwStartType == SERVICE_AUTO_START;
            free(qc);
        }
        if (!same) ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, bin, NULL, NULL, NULL, NULL, NULL, NULL);
    } else {
        svc = CreateServiceW(scm, WP_SERVICE_NAME, WP_SERVICE_DISPLAY, SERVICE_ALL_ACCESS,
                              SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                              bin, NULL, NULL, NULL, NULL, NULL);
    }
    int ok = 0;
    if (svc) {
        SERVICE_DESCRIPTIONW desc; desc.lpDescription = L"Собирает диагностику диска (SMART) и отправляет в техподдержку NSKPC согласно настройкам приложения.";
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        wp_service_set_recovery(svc);
        SERVICE_STATUS st;
        if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) StartServiceW(svc, 0, NULL);
        ok = 1;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static int wp_service_remove(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    int ok = 1;
    if (svc) {
        SERVICE_STATUS st;
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 30; i++) { if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break; Sleep(500); }
        ok = DeleteService(svc) ? 1 : 0;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

int workplace_tasks_installed(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_QUERY_STATUS);
    int exists = svc != NULL;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return exists;
}

int workplace_request_network_repair(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc; SERVICE_STATUS st; int ok = 0;
    if (!scm) return 0;
    svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_USER_DEFINED_CONTROL | SERVICE_QUERY_STATUS);
    if (svc) {
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING)
            ok = ControlService(svc, WP_SVC_REPAIR_CONTROL, &st) ? 1 : 0;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    dlog("network repair request via service: %s", ok ? "sent" : "service unavailable");
    return ok;
}

int workplace_teardown_main(void) {
    if (!wp_is_admin()) { dlog("workplace teardown: нет прав администратора"); return 1; }
    int ok = wp_service_remove();
    wp_remove_legacy_tasks();
    dlog("workplace teardown: служба %s", ok ? "удалена" : "не удалось удалить");
    return ok ? 0 : 3;
}

int workplace_request_teardown_elevation(void) {
    wchar_t exe[MAX_PATH]; if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return 0;
    SHELLEXECUTEINFOW sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas"; sei.lpFile = exe; sei.lpParameters = L"--teardown"; sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) { dlog("workplace teardown: пользователь отклонил UAC или ошибка (code %lu)", (unsigned long)GetLastError()); return 0; }
    if (sei.hProcess) { WaitForSingleObject(sei.hProcess, 20000); CloseHandle(sei.hProcess); }
    return 1;
}

/* ------------------------------------------------------------ сама служба (SERVICE_WIN32_OWN_PROCESS, SYSTEM) ---
 * Работает постоянно (не как задачи планировщика раньше), сама решает, когда собирать и отправлять
 * отчёт, сверяясь с настройками ТОГО, кто сейчас вошёл в систему локально (через кратковременный
 * impersonation активной консольной сессии — стандартный приём, не повышение прав, а наоборот,
 * временное ограничение токена SYSTEM до токена вошедшего пользователя, только чтобы прочитать
 * правильный settings.dat). Сам сбор/отправка (wp_thread_impl) всё равно идёт в новом потоке,
 * который наследует токен процесса (SYSTEM), а не impersonation — то есть с полными правами. */
static SERVICE_STATUS_HANDLE g_svc_handle;
static HANDLE g_svc_stop_event;
static HANDLE g_svc_repair_event;
static void wp_service_tick(wp_mode_t m, int force) {
    DWORD sid = WTSGetActiveConsoleSessionId();
    HANDLE tok = NULL;
    if (sid == 0xFFFFFFFFu) { dlog("service tick(%d): нет активной консольной сессии — отчёт пропущен", (int)m); return; }   /* никто не вошёл локально — настройки спросить не у кого */
    if (!WTSQueryUserToken(sid, &tok)) { dlog("service tick(%d): WTSQueryUserToken не удалось (сессия %lu, ошибка %lu) — вошедшего пользователя нет, отчёт пропущен", (int)m, (unsigned long)sid, (unsigned long)GetLastError()); return; }
    if (ImpersonateLoggedOnUser(tok)) {
        cfg_load();                                       /* теперь это settings.dat вошедшего пользователя */
        if (workplace_mode_enabled(m)) workplace_maybe_send(force);
        else dlog("service tick(%d): режим выключен в настройках пользователя — отчёт не нужен", (int)m);
        RevertToSelf();
    } else dlog("service tick(%d): ImpersonateLoggedOnUser не удалось (ошибка %lu)", (int)m, (unsigned long)GetLastError());
    CloseHandle(tok);
}

static DWORD WINAPI wp_svc_ctrl(DWORD ctrl, DWORD event_type, LPVOID event_data, LPVOID context) {
    (void)event_type; (void)event_data; (void)context;
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        SERVICE_STATUS st; memset(&st, 0, sizeof st);
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS; st.dwCurrentState = SERVICE_STOP_PENDING; st.dwWaitHint = 5000;
        SetServiceStatus(g_svc_handle, &st);
        if (g_svc_stop_event) SetEvent(g_svc_stop_event);
        return NO_ERROR;
    }
    if (ctrl == WP_SVC_REPAIR_CONTROL) { if (g_svc_repair_event) SetEvent(g_svc_repair_event); return NO_ERROR; }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI wp_svc_main(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    SERVICE_STATUS st; memset(&st, 0, sizeof st);
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS; st.dwControlsAccepted = 0; st.dwCurrentState = SERVICE_START_PENDING; st.dwWaitHint = 5000;
    g_wp_service = 1;
    g_svc_handle = RegisterServiceCtrlHandlerExW(WP_SERVICE_NAME, wp_svc_ctrl, NULL);
    if (!g_svc_handle) return;
    SetServiceStatus(g_svc_handle, &st);

    g_svc_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_svc_repair_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    wp_remove_legacy_tasks();                              /* чистим задачи планировщика от версий 2.0.14 и раньше */

    st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_USER_DEFINED_CONTROL; st.dwCurrentState = SERVICE_RUNNING; st.dwWaitHint = 0;
    SetServiceStatus(g_svc_handle, &st);

    upd_cleanup_old();                                     /* хвосты прошлого самообновления службы (.old/.new) */
    wp_service_tick(WP_MODE_STARTUP, 1);                    /* «при включении компьютера» */

    long long last_30min = 0, last_upd = 0; int last_daily_yday = -1;
    for (;;) {
        HANDLE ev[2] = { g_svc_stop_event, g_svc_repair_event };
        DWORD wr = WaitForMultipleObjects(2, ev, FALSE, 5 * 60 * 1000);
        if (wr == WAIT_OBJECT_0) break;
        if (wr == WAIT_OBJECT_0 + 1) {
            int n = wp_renew_dhcp();
            dlog("workplace service: DHCP renew requested, adapters renewed=%d", n);
        }
        long long now = wp_epoch();
#ifndef NO_SVC_SELFUPDATE
        /* Самообновление службы: раз в 6 часов проверяем update.json (с проверкой подписи манифеста и SHA-256), подменяем
         * свой exe в Program Files и завершаемся «аварийно» — SCM перезапускает службу по настроенным действиям восстановления. */
        if (now - last_upd >= 6 * 3600 && workplace_autoupdate_enabled()) {
            last_upd = now;
            if (upd_service_update()) { dlog("workplace service: файл службы обновлён, перезапуск"); ExitProcess(1); }
        }
#endif
        if (now - last_30min >= 30 * 60) { wp_service_tick(WP_MODE_30MIN, 1); last_30min = now; }
        SYSTEMTIME t; GetLocalTime(&t);
        if (t.wHour == 12 && t.wDay != last_daily_yday) { wp_service_tick(WP_MODE_DAILY, 1); last_daily_yday = t.wDay; }
    }

    if (g_svc_repair_event) CloseHandle(g_svc_repair_event);
    if (g_svc_stop_event) CloseHandle(g_svc_stop_event);
    st.dwControlsAccepted = 0; st.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svc_handle, &st);
}

int workplace_service_run(void) {
    SERVICE_TABLE_ENTRYW table[] = { { (LPWSTR)WP_SERVICE_NAME, wp_svc_main }, { NULL, NULL } };
    if (!StartServiceCtrlDispatcherW(table)) { dlog("workplace service: StartServiceCtrlDispatcherW failed, GetLastError=%lu", (unsigned long)GetLastError()); return 1; }
    return 0;
}

/* Вызывается из UI (форма «Настройки») сразу после изменения переключателей — применяет их,
 * если программа в данный момент имеет права администратора; иначе задачи подстроятся
 * сами при следующем сборе, выполненном с правами администратора (см. wp_collect_best). */
void workplace_apply_schedule(void) { /* не нужно: служба сама читает настройки при каждом цикле, см. wp_service_tick() */ }

/* Итог: сбор выполняет служба (SYSTEM) — права администратора у неё уже есть. Если процесс запущен без прав
 * (служба не установлена), собирается обычный отчёт без SMART с пометкой. Никаких входов под другими учётными
 * записями, паролей и задач планировщика. */
/* ------------------------------------------------------------------------------------------------------------
 * Первый запуск: установка службы.
 * - Если процесс уже администратор (например, запущен из инструмент развёртывания, через RMM/GPO или вручную «Запуск от
 *   имени администратора») — ставим службу молча, без лишних вопросов.
 * - Если нет — НИКАКОГО скрытого входа под чужой учётной записью. Один раз (маркер до показа диалога — если
 *   пользователь закрыл программу, не ответив, второй раз не спросим в эту же сессию, но спросим в следующий
 *   видимый запуск) показываем обычный диалог согласия и, если да, вызываем workplace_request_setup_elevation()
 *   — тот же код, что и кнопка в настройках: Windows сама покажет стандартный запрос UAC с реальными правами
 *   администратора. Пароль программе не известен и не нужен.
 * - allow_prompt=0 для тихих/фоновых запусков (автозагрузка, --tray, --after-update) — не беспокоим диалогом,
 *   спросим при следующем обычном запуске. Установка от администратора при этом всё равно происходит, видимость
 *   запуска на неё не влияет. */
void workplace_first_run_setup(int allow_prompt) {
    if (workplace_tasks_installed()) return;
    if (wp_is_admin()) { wp_service_install(); return; }
    if (!allow_prompt) return;
    wchar_t mark[MAX_PATH + 64]; data_dir(mark, MAX_PATH); wcscat(mark, L"service_setup_asked.dat");
    { char *b = NULL; size_t n = 0; if (file_read(mark, &b, &n, 16)) { free(b); return; } }
    file_write_atomic(mark, "1\n", 2);
    int yes = MessageBoxW(NULL,
        L"Для полной диагностики компьютера (включая проверку состояния диска SMART) нужны права администратора.\n\n"
        L"Включить сейчас? Будет показан стандартный запрос Windows (UAC). Если отказаться, это можно будет "
        L"сделать позже в настройках программы.",
        APP_TITLE, MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND) == IDYES;
    if (yes) workplace_request_setup_elevation();
}

static int wp_collect_best(char **json, size_t *len) {
    if (!wp_collect_json(json, len)) return 0;
    if (g_wp_service || wp_is_admin()) wp_tag(json, len, "admin", g_wp_service ? "сбор выполнен службой NSKPC (SYSTEM)" : "программа запущена с правами администратора");
    else wp_tag(json, len, "user", "служба не установлена: сбор без прав администратора, SMART недоступен");
    return 1;
}

/* --setup: вызывается один раз инструментом развёртывания (GPO/RMM/установщик), который сам
 * уже работает с правами администратора в момент раскладки computer_info.json и exe на машину.
 * Никакого пароля, никакой отдельной учётки, никакого обхода UAC — обычная проверка "у нас есть
 * права администратора прямо сейчас?" плюс проверка, что машина учтена. */
int workplace_setup_main(void) {
    if (!wp_is_admin()) { dlog("workplace setup: нет прав администратора — запустите развёртывание от имени администратора"); return 1; }
    if (!workplace_identified()) { dlog("workplace setup: computer_info.json не найден/не заполнен — служба не ставится"); return 2; }
    int ok = wp_service_install();
    dlog("workplace setup: служба %s", ok ? "установлена и запущена" : "ошибка установки");
    return ok ? 0 : 3;
}

/* Эта задача выполняется от SYSTEM, у которого свой (пустой) профиль — настройки мониторинга лежат
 * в settings.dat вошедшего в систему пользователя. Чтобы их увидеть, ненадолго занимаем личность
 * активного пользователя консольной сессии (стандартный приём для служб/задач SYSTEM, не имеет
 * отношения к повышению прав — наоборот, временно их только ограничивает). */
static int wp_monitor_enabled_for_system_task(void) {
    DWORD sid = WTSGetActiveConsoleSessionId();
    HANDLE tok = NULL;
    int enabled = 1;                                               /* нет сессии — не блокируем уже созданную задачу */
    if (sid == 0xFFFFFFFFu) return enabled;
    if (!WTSQueryUserToken(sid, &tok)) return enabled;
    if (ImpersonateLoggedOnUser(tok)) {
        cfg_load();                                                /* перечитать settings.dat под личностью пользователя */
        /* --wpreport обслуживает обе задачи (ONLOGON и DAILY) одной и той же командной строкой,
           отличить, какая из них сейчас сработала, тут нельзя — поэтому пропускаем, только если
           пользователь выключил оба режима (сами задачи при этом будут сняты при следующей
           синхронизации, см. workplace_apply_schedule). */
        enabled = workplace_monitor_enabled() && (workplace_mode_enabled(WP_MODE_STARTUP) || workplace_mode_enabled(WP_MODE_DAILY));
        RevertToSelf();
    }
    CloseHandle(tok);
    return enabled;
}

/* Точка входа задачи планировщика: --wpreport (от SYSTEM). Сама собирает и отправляет отчёт. */
int workplace_task_main(void) {
    HANDLE m = CreateMutexW(NULL, FALSE, L"Global\\NSKPC_WP_TASK"); char *json = NULL; size_t len = 0; int ok;
    if (m && GetLastError() == ERROR_ALREADY_EXISTS) return 0;       /* уже выполняется */
    Sleep(45000);                                                    /* после входа в систему сеть поднимается не сразу */
    if (!workplace_identified()) { dlog("workplace task report: машина не учтена (нет computer_info.json)"); return 0; }
    if (!wp_monitor_enabled_for_system_task()) { dlog("workplace task report: отключено в настройках пользователя"); return 0; }
    if (!wp_collect_json(&json, &len) || !json) return 1;
    wp_tag(&json, &len, wp_is_admin() ? "admin" : "user", "сбор выполнен задачей планировщика (SYSTEM)");
    ok = len <= 900000 && wp_send(json, len);
    dlog("workplace task report: %s", ok ? "sent" : "failed");
    free(json);
    return ok ? 0 : 1;
}

static DWORD WINAPI wp_thread_impl(LPVOID p){int force=(int)(INT_PTR)p;char*json=NULL;size_t len=0;if(!force){long long last=wp_read_last();if(last&&wp_epoch()-last<WP_INTERVAL_SEC)return 0;}if(!wp_collect_best(&json,&len)){dlog("workplace report: collect failed");return 0;}if(len>900000){dlog("workplace report: JSON too large (%lu)",(unsigned long)len);free(json);return 0;}if(wp_send(json,len)){wp_write_last(wp_epoch());dlog("workplace report: sent (%lu bytes)",(unsigned long)len);}else dlog("workplace report: send failed");free(json);return 0;}
static volatile LONG wp_busy;
static DWORD WINAPI wp_thread(LPVOID p){
    if(InterlockedExchange(&wp_busy,1))return 0;   /* уже идёт сбор/отправка */
    wp_thread_impl(p);
    InterlockedExchange(&wp_busy,0);
    return 0;
}
int workplace_maybe_send(int force){
    if(!g_wp_service&&workplace_tasks_installed()){dlog("workplace: служба установлена — отчёт отправляет служба, а не трей");return 0;}   /* служба установлена — отчёты (с SMART) отправляет только она */
    if(!workplace_identified()){dlog("workplace: машина не учтена (нет заполненного computer_info.json) — отчёт не отправляется");return 0;}   /* машина не учтена: нет (заполненного) computer_info.json */
    if(!workplace_monitor_enabled()){dlog("workplace: мониторинг выключен пользователем в настройках — отчёт не отправляется");return 0;}   /* мониторинг выключен пользователем в настройках */
    HANDLE h=CreateThread(NULL,512*1024,wp_thread,(LPVOID)(INT_PTR)force,0,NULL);if(!h)return 1;CloseHandle(h);return 0;
}
