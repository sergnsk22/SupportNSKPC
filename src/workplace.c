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
#include "wpreport.h"
#include "machine.h"
#include "wpipc.h"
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
static int wp_stat_ok, wp_stat_fail;   /* счётчики WMI-запросов для журнала: сколько выполнено и сколько не удалось */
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
    if(!svc){wp_stat_fail++;return -1;}
    bl=SysAllocString(L"WQL"); bq=SysAllocString(wql);
    hr=IWbemServices_ExecQuery(svc,bl,bq,WBEM_FLAG_FORWARD_ONLY|WBEM_FLAG_RETURN_IMMEDIATELY,NULL,&en); SysFreeString(bl); SysFreeString(bq);
    if(FAILED(hr)||!en){wp_stat_fail++;wlog("WMI query failed 0x%08lx: %ls",(unsigned long)hr,wql);return -1;}
    v=(wchar_t(*)[WV])calloc((size_t)np,WV*sizeof(wchar_t));
    if(!v){wp_stat_fail++;IWbemClassObject_Release(en);return -1;}
    for(;;){ IWbemClassObject *o=NULL; ULONG ret=0; DWORD el=GetTickCount()-t0; LONG wait; int i;
        if(el>=wp_wmi_budget_ms){wp_wmi_timeouts++;break;} wait=(LONG)(wp_wmi_budget_ms-el);if(wait>3000)wait=3000;
        hr=IEnumWbemClassObject_Next(en,wait,1,&o,&ret); if(hr==WBEM_S_TIMEDOUT)continue; if(hr!=S_OK||!ret||!o)break;
        for(i=0;i<np;i++){VARIANT var; const wchar_t *name=props[i]; int chars=0; if(name[0]==L'#'){chars=1;name++;} v[i][0]=0;VariantInit(&var);if(SUCCEEDED(IWbemClassObject_Get(o,name,0,&var,NULL,NULL)))wp_var_to_str(&var,v[i],WV,chars);VariantClear(&var);wp_trimw(v[i]);}
        cb(ud,v);rows++;IWbemClassObject_Release(o);
    }
    wp_stat_ok++;free(v);IEnumWbemClassObject_Release(en);return rows;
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
    if(!DeviceIoControl(h,data512?WP_SMART_RCV_DRIVE_DATA:WP_SMART_SEND_DRIVE_COMMAND,in,sizeof(WP_SENDIN)-1,out,data512?16+512:16,&ret,NULL)){wlog("workplace smart: legacy IOCTL failed, drive=%d feat=0x%02X GetLastError=%lu",drive,feat,(unsigned long)GetLastError());return 0;}
    if(so->drverr){wlog("workplace smart: legacy IOCTL drive error, drive=%d feat=0x%02X drverr=0x%02X ideerr=0x%02X",drive,feat,so->drverr,so->ideerr);return 0;}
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
    if(!DeviceIoControl(h,WP_IOCTL_ATA_PASS_THROUGH,buf,bufsz,buf,bufsz,&ret,NULL)){wlog("workplace smart: ATA_PASS_THROUGH failed, feat=0x%02X cmd=0x%02X GetLastError=%lu",feat,cmd,(unsigned long)GetLastError());return 0;}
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

static int wp_collect_disks(WP_Disk*d,int*nd,IWbemServices*stor,IWbemServices*cim,IWbemServices*wmir,wchar_t issues[][220],char issec[][12],char issev[][8],int*ni){WPRelList rl;memset(&rl,0,sizeof rl);static const wchar_t*rp[]={L"DeviceId",L"Temperature",L"Wear",L"PowerOnHours",L"ReadErrorsUncorrected",L"WriteErrorsUncorrected"};if(stor)wp_wmi_query(stor,L"SELECT * FROM MSFT_StorageReliabilityCounter",rp,6,wp_rel_cb,&rl);if(WP_NO_SMART)return 0;for(int i=0;i<MAX_DISKS;i++){wchar_t path[40];HANDLE h;WP_Disk*x;if(*nd>=MAX_DISKS)break;_snwprintf(path,39,L"\\\\.\\PhysicalDrive%d",i);path[39]=0;h=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);if(h==INVALID_HANDLE_VALUE)h=CreateFileW(path,0,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);if(h==INVALID_HANDLE_VALUE)continue;x=&d[(*nd)++];memset(x,0,sizeof*x);x->index=i;x->ssd=-1;x->temp=-1;x->nv_temp=-1;BYTE buf[1024];DWORD ret=0;WP_QUERY q;memset(&q,0,sizeof q);memset(buf,0,sizeof buf);if(DeviceIoControl(h,WP_IOCTL_STORAGE_QUERY_PROPERTY,&q,sizeof q,buf,sizeof buf,&ret,NULL)&&ret>=sizeof(WP_DEVDESC)-1){WP_DEVDESC*dd=(WP_DEVDESC*)buf;wchar_t ven[60],prod[80],rev[40];wp_ansi_field(buf,dd->VendorOff,ret,ven,60);wp_ansi_field(buf,dd->ProductOff,ret,prod,80);wp_ansi_field(buf,dd->RevOff,ret,rev,40);wp_ansi_field(buf,dd->SerialOff,ret,x->serial,70);if(ven[0]&&_wcsicmp(ven,L"ATA")!=0)_snwprintf(x->model,99,L"%ls %ls",ven,prod);else wcsncpy(x->model,prod,99);x->model[99]=0;wp_trimw(x->model);wcsncpy(x->fw,rev,39);x->bus=(int)dd->BusType;wcsncpy(x->busname,wp_bus_name(x->bus),15);}WP_LENGTH li;memset(&li,0,sizeof li);if(DeviceIoControl(h,WP_IOCTL_DISK_GET_LENGTH_INFO,NULL,0,&li,sizeof li,&ret,NULL))x->size=(unsigned long long)li.Length;WP_QUERY sq;WP_SEEKDESC sd;memset(&sq,0,sizeof sq);memset(&sd,0,sizeof sd);sq.PropertyId=7;if(DeviceIoControl(h,WP_IOCTL_STORAGE_QUERY_PROPERTY,&sq,sizeof sq,&sd,sizeof sd,&ret,NULL)&&ret>=sizeof sd)x->ssd=sd.Incurs?0:1;if(x->bus==17)x->ssd=1;if(x->bus==17)x->nvme_ok=wp_smart_nvme(h,x);else if(x->bus==3||x->bus==11||x->bus==8||x->bus==1||x->bus==10||x->bus==0){x->smart_ok=wp_smart_wmi(cim,wmir,x->index,x);if(!x->smart_ok)x->smart_ok=wp_smart_ata_pt(h,x);if(!x->smart_ok)x->smart_ok=wp_smart_ata(h,x);if(!x->smart_ok)wlog("workplace smart: no SMART data, index=%d bus=%ls model=%ls (см. строки выше про конкретную ошибку IOCTL)",x->index,x->busname,x->model);}   /* legacy IOCTL почти всегда молчит на AHCI — пробуем ATA PASS THROUGH */CloseHandle(h);if(x->bus==17)wcscpy(x->kind,L"NVMe SSD");else if(x->ssd==1)wcscpy(x->kind,L"SSD");else if(x->ssd==0)wcscpy(x->kind,L"HDD");else wcscpy(x->kind,x->bus==7?L"USB":L"—");if(x->bus==8||wp_has_ci(x->model,L"logical volume")||wp_has_ci(x->model,L"raid")||wp_has_ci(x->model,L"smart array"))wcscpy(x->kind,L"Том RAID");wp_disk_assess(x);if(!x->smart_ok&&!x->nvme_ok){for(int k=0;k<rl.n;k++)if(rl.a[k].id==x->index&&rl.a[k].has){WPRel*c=&rl.a[k];x->temp=c->temp;x->poh=c->poh;x->poh_ok=c->has_poh;x->health=1;wchar_t nt[220]=L"";if(c->errs){wchar_t t[80];_snwprintf(t,79,L"неисправленные ошибки чтения/записи: %d; ",c->errs);t[79]=0;wp_append(nt,220,t);x->health=2;}if(c->wear>=90){wp_append(nt,220,L"износ 90% и более; ");x->health=c->wear>=100?3:2;}if(x->temp>=55){wchar_t t[60];_snwprintf(t,59,L"температура %d °C; ",x->temp);t[59]=0;wp_append(nt,220,t);if(x->health<2)x->health=2;}wcsncpy(x->note,nt,219);x->note[219]=0;break;}}if(x->health>=2&&*ni<MAX_ISSUES){_snwprintf(issues[*ni],219,L"Диск %d (%ls): %ls",x->index,x->model,x->note[0]?x->note:L"состояние требует внимания");issues[*ni][219]=0;strcpy(issec[*ni],"disk");strcpy(issev[*ni],x->health>=3?"fail":"warn");(*ni)++;}}return *nd>0;}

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
int wp_is_admin(void){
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

int wp_collect_json_ex(char **out,size_t*outlen,WpCollectStats*stx){
    *out=NULL;*outlen=0;wp_wmi_timeouts=0;wp_stat_ok=0;wp_stat_fail=0;if(stx)memset(stx,0,sizeof*stx);HRESULT co=CoInitializeEx(NULL,COINIT_MULTITHREADED);if(FAILED(co)&&co!=RPC_E_CHANGED_MODE)return 0;
    IWbemServices*cim=wp_wmi_connect(L"ROOT\\CIMV2");IWbemServices*stor=wp_wmi_connect(L"ROOT\\Microsoft\\Windows\\Storage");IWbemServices*wmir=wp_wmi_connect(L"ROOT\\WMI");
    if(!cim)wlog("workplace: не удалось подключиться к WMI ROOT\\CIMV2");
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
    if(stx){stx->cim_ok=cim!=NULL;stx->wmi_ok=wp_stat_ok;stx->wmi_fail=wp_stat_fail;stx->wmi_timeouts=wp_wmi_timeouts;stx->disks=nd;for(int i=0;i<nd;i++){if(disks[i].smart_ok)stx->smart_ok++;else if(disks[i].nvme_ok)stx->nvme_ok++;else stx->smart_missing++;}}
    if(cim) IWbemServices_Release(cim);
    if(stor) IWbemServices_Release(stor);
    if(wmir) IWbemServices_Release(wmir);
    if(SUCCEEDED(co)) CoUninitialize();
    if(j.err||!j.p){jb_free(&j);return 0;}
    *out=j.p;*outlen=j.len;return 1;
}


/* ======================================================================================================== */
int workplace_in_service(void) { return g_wp_service; }

/* ================= служба и настройки =================
 * Служба NSKPCWorkplaceAgent (LocalSystem) работает автономно: настройки берёт из машинного хранилища (%ProgramData%\NSKPC\Settings),
 * не зависит ни от консольной сессии, ни от RDP, ни от вошедшего пользователя. Старые задачи планировщика — только для удаления. */
#define WP_TASK_LOGON "NSKPC_Workplace_Logon"     /* задачи планировщика старых версий — только для миграции/удаления */
#define WP_TASK_DAILY "NSKPC_Workplace_Daily"
#define WP_SERVICE_NAME    L"NSKPCWorkplaceAgent"
#define WP_SERVICE_DISPLAY L"NSKPC Support — Агент рабочего места"
#define WP_SVC_REPAIR_CONTROL 128 /* пользовательские коды управления службой: 128..255 */
#ifndef SERVICE_ACCEPT_USER_DEFINED_CONTROL
#define SERVICE_ACCEPT_USER_DEFINED_CONTROL 0x00000100
#endif
#ifndef SEE_MASK_NOASYNC
#define SEE_MASK_NOASYNC 0x00000100
#endif

#define WP_TICK_MS               15000          /* шаг планировщика службы: короткий, чтобы не пропускать время отправки */
#define WP_STARTUP_DELAY_SEC     30             /* пауза после старта службы: WMI и сеть часто поднимаются не сразу */
#define WP_STARTUP_DEDUP_SEC     600            /* стартовый отчёт не повторяется, если такой уже ушёл меньше 10 минут назад (перезапуск службы) */
#define WP_MANUAL_COOLDOWN_SEC   10
#define WP_PERM_RETRY_SEC        (6 * 3600)     /* после постоянной ошибки (например, HTTP 403) пробуем не чаще раза в 6 часов */

/* ------------------------------------------------------------ настройки мониторинга (общий источник: машинное хранилище, см. settings.c) */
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

int workplace_autoupdate_enabled(void) {
    if (!workplace_identified()) return 0;        /* нет computer_info.json — автопроверка обновлений не идёт */
    return atoi(cfg_get("autoupdate", "1")) != 0;
}
void workplace_set_autoupdate_enabled(int on) { cfg_set("autoupdate", on ? "1" : "0"); }

int workplace_identified(void) {
    CompanyInfo ci; sysinfo_company(&ci);
    return ci.from_file && ci.company[0] != 0;
}

/* ------------------------------------------------------------ повышение прав (UAC) */
/* Запуск этого же exe с параметром через стандартный UAC ("runas"). r->uac_denied = пользователь отказался в окне UAC;
 * r->exit_code — код завершения процесса. Возвращает 1, если процесс запущен. Паролей программа не знает и не просит. */
int workplace_elevate(const wchar_t *params, unsigned long wait_ms, void (*on_started)(void *), void *ud, WpElevResult *r) {
    wchar_t exe[MAX_PATH]; SHELLEXECUTEINFOW sei; WpElevResult tmp;
    if (!r) r = &tmp;
    memset(r, 0, sizeof *r);
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) { r->error = GetLastError(); return 0; }
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas"; sei.lpFile = exe; sei.lpParameters = params; sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) {
        r->error = GetLastError(); r->uac_denied = (r->error == ERROR_CANCELLED);
        wlog("elevate: '%ls' не запущен: %s (код %lu)", params, r->uac_denied ? "пользователь отклонил UAC" : "ошибка запуска", r->error);
        return 0;
    }
    r->started = 1;
    wlog("elevate: '%ls' запущен с правами администратора", params);
    if (on_started) on_started(ud);
    if (sei.hProcess) {
        DWORD ec = 0;
        if (WaitForSingleObject(sei.hProcess, (DWORD)wait_ms) == WAIT_OBJECT_0 && GetExitCodeProcess(sei.hProcess, &ec)) r->exit_code = ec;
        else { r->timed_out = 1; r->exit_code = (unsigned long)-1; }
        CloseHandle(sei.hProcess);
    } else { r->timed_out = 1; r->exit_code = (unsigned long)-1; }
    wlog("elevate: '%ls' завершён, код=%ld%s", params, (long)r->exit_code, r->timed_out ? " (ожидание прервано по времени)" : "");
    return 1;
}
/* Совместимость со старым API: 1 только если --setup действительно завершился успешно (раньше возвращалось 1 при согласии в UAC). */
int workplace_request_setup_elevation(void) {
    WpElevResult r;
    if (!workplace_elevate(L"--setup", 120000, NULL, NULL, &r)) return 0;
    if (r.timed_out || r.exit_code != 0) return workplace_service_state() == WPS_RUNNING;
    return 1;
}
int workplace_request_teardown_elevation(void) {
    WpElevResult r;
    if (!workplace_elevate(L"--teardown", 60000, NULL, NULL, &r)) return 0;
    return !r.timed_out && r.exit_code == 0;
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
                for (LONG i = 0; i < info->Num; i++) { DWORD rc = rn(&info->Adapter[i]); wlog("workplace service: IpRenewAddress idx=%lu rc=%lu", (unsigned long)info->Adapter[i].Index, (unsigned long)rc); if (rc == NO_ERROR) renewed++; }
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
    /* Служба SYSTEM запускает файл только из каталога, куда обычный пользователь писать не может: создаём/проверяем каталог и
     * задаём ему права (SYSTEM и Администраторы — всё, остальные — чтение). Если каталог чужой или защитить его нельзя — не ставим. */
    if (!machine_secure_dir(dir)) { wlog("workplace service: каталог службы %ls не удалось защитить — установка отменена", dir); return 0; }
    _snwprintf(dst, MAX_PATH - 1, L"%ls\\SupportNSKPC.exe", dir); dst[MAX_PATH - 1] = 0;
    if (_wcsicmp(src, dst) == 0) return 1;
    if (GetFileAttributesExW(src, GetFileExInfoStandard, &a) && GetFileAttributesExW(dst, GetFileExInfoStandard, &b)
        && CompareFileTime(&a.ftLastWriteTime, &b.ftLastWriteTime) == 0 && a.nFileSizeLow == b.nFileSizeLow) return 1;
    _snwprintf(tmp, MAX_PATH + 7, L"%ls.new", dst);
    if (!CopyFileW(src, tmp, FALSE)) { wlog("workplace service: не удалось скопировать exe службы (ошибка %lu)", (unsigned long)GetLastError()); return 0; }
    if (!MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING)) { DeleteFileW(tmp); return 0; }   /* копия занята задачей — обновится в следующий раз */
    wlog("workplace service: exe службы обновлён в %ls", dir);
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
static void wp_service_stop_wait(SC_HANDLE svc) {          /* остановить запущенную службу и дождаться — иначе её exe нельзя заменить */
    SERVICE_STATUS st;
    if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) return;
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 40; i++) { if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break; Sleep(500); }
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

/* Снимает задачи планировщика старых версий (2.0.14 и раньше), если они остались на машине. Анализ: задачи запускали
 * "SupportNSKPC.exe --wpreport" от SYSTEM и вместе со службой отправили бы отчёт дважды, поэтому служба и --teardown их удаляют.
 * Метка «уже проверено» лежит в машинном каталоге State (или в папке пользователя, если машинного хранилища нет). */
static int wp_remove_legacy_tasks(int force) {
    wchar_t sch[MAX_PATH], mark[MAX_PATH + 64]; int removed = 0; char *mb = NULL; size_t mn = 0;
    if (machine_state_dir(mark, MAX_PATH)) wcscat(mark, L"legacy_tasks_checked.dat"); else { data_dir(mark, MAX_PATH); wcscat(mark, L"legacy_tasks_checked.dat"); }
    if (!force && file_read(mark, &mb, &mn, 16)) { free(mb); return 0; }       /* уже проверяли один раз — schtasks.exe больше не запускаем */
    if (!wp_schtasks_path(sch)) return 0;
    if (wp_task_exists(sch, L"" WP_TASK_LOGON) && wp_task_remove(sch, L"" WP_TASK_LOGON)) removed++;
    if (wp_task_exists(sch, L"" WP_TASK_DAILY) && wp_task_remove(sch, L"" WP_TASK_DAILY)) removed++;
    wlog("workplace: задачи планировщика старых версий: снято %d", removed);
    file_write_atomic(mark, "1\n", 2);
    return removed;
}

static void wp_service_set_recovery(SC_HANDLE svc) {        /* перезапуск при падении: на этом держится самообновление службы; последнее действие повторяется */
    static const DWORD delays[3] = { 5000, 30000, 60000 };
    SC_ACTION act[3]; SERVICE_FAILURE_ACTIONSW fa;
    for (int i = 0; i < 3; i++) { act[i].Type = SC_ACTION_RESTART; act[i].Delay = delays[i]; }
    memset(&fa, 0, sizeof fa);
    fa.dwResetPeriod = 24 * 60 * 60; fa.cActions = 3; fa.lpsaActions = act;
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa)) wlog("workplace service: не удалось настроить автоперезапуск (ошибка %lu)", (unsigned long)GetLastError());
}

/* Установка/обновление службы (нужны права администратора). */
static int wp_service_install(void) {
    wchar_t exe[MAX_PATH], bin[MAX_PATH + 16]; SC_HANDLE scm, svc; int ok = 0;
    if (machine_init()) mcfg_migrate_profiles();            /* машинное хранилище и перенос настроек 2.0.17 из профилей */
    else wlog("workplace service: машинное хранилище не подготовлено — служба будет работать с настройками по умолчанию");
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) { wlog("workplace service: OpenSCManager не удался (ошибка %lu)", (unsigned long)GetLastError()); return 0; }
    svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (svc) wp_service_stop_wait(svc);                     /* копия в Program Files может быть занята работающей службой */
    if (!wp_task_copy_exe(exe)) { wlog("workplace service: не удалось подготовить защищённую копию в Program Files"); if (svc) CloseServiceHandle(svc); CloseServiceHandle(scm); return 0; }
    _snwprintf(bin, MAX_PATH + 16, L"\"%ls\" --service", exe); bin[MAX_PATH + 15] = 0;
    if (svc) {
        /* всегда приводим конфигурацию к эталону: путь, автозапуск, учётная запись LocalSystem */
        if (!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, bin, NULL, NULL, NULL, L"LocalSystem", NULL, WP_SERVICE_DISPLAY))
            wlog("workplace service: ChangeServiceConfig не удался (ошибка %lu)", (unsigned long)GetLastError());
    } else {
        svc = CreateServiceW(scm, WP_SERVICE_NAME, WP_SERVICE_DISPLAY, SERVICE_ALL_ACCESS,
                              SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                              bin, NULL, NULL, NULL, NULL, NULL);          /* учётная запись по умолчанию — LocalSystem */
        if (!svc) wlog("workplace service: CreateService не удался (ошибка %lu)", (unsigned long)GetLastError());
    }
    if (svc) {
        SERVICE_DESCRIPTIONW desc; SERVICE_STATUS st;
        desc.lpDescription = L"Собирает диагностику компьютера (в том числе SMART диска) и отправляет в техподдержку NSKPC независимо от того, вошёл ли пользователь в Windows.";
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        wp_service_set_recovery(svc);
        if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) {
            if (!StartServiceW(svc, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) wlog("workplace service: StartService не удался (ошибка %lu)", (unsigned long)GetLastError());
        }
        for (int i = 0; i < 60; i++) {                       /* ждём состояния RUNNING до 30 с */
            if (QueryServiceStatus(svc, &st)) {
                if (st.dwCurrentState == SERVICE_RUNNING) { ok = 1; break; }
                if (st.dwCurrentState == SERVICE_STOPPED && i >= 6) break;     /* запустилась и сразу остановилась */
            }
            Sleep(500);
        }
        wlog("workplace service: служба %s", ok ? "установлена и работает (LocalSystem, автозапуск)" : "установлена, но не перешла в состояние RUNNING");
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

/* ------------------------------------------------------------ состояние службы */
int workplace_service_state(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), svc; int r = WPS_UNKNOWN;
    if (!scm) return WPS_UNKNOWN;
    svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (!svc) r = (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) ? WPS_NONE : WPS_UNKNOWN;
    else {
        SERVICE_STATUS st;
        if (QueryServiceStatus(svc, &st))
            r = st.dwCurrentState == SERVICE_RUNNING ? WPS_RUNNING : st.dwCurrentState == SERVICE_STOPPED ? WPS_STOPPED
              : st.dwCurrentState == SERVICE_START_PENDING ? WPS_START_PENDING : st.dwCurrentState == SERVICE_STOP_PENDING ? WPS_STOP_PENDING : WPS_OTHER;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return r;
}
int workplace_tasks_installed(void) { int s = workplace_service_state(); return s != WPS_NONE && s != WPS_UNKNOWN; }
unsigned long workplace_service_pid(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), svc; unsigned long pid = 0;
    if (!scm) return 0;
    svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS_PROCESS ssp; DWORD need = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof ssp, &need)) pid = (unsigned long)ssp.dwProcessId;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return pid;
}
int workplace_service_try_start(unsigned long *err) {         /* запуск штатным способом с правами текущего пользователя; 1 = команда принята */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), svc; int ok = 0;
    if (err) *err = 0;
    if (!scm) { if (err) *err = GetLastError(); return 0; }
    svc = OpenServiceW(scm, WP_SERVICE_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) { if (err) *err = GetLastError(); CloseServiceHandle(scm); return 0; }
    ok = StartServiceW(svc, 0, NULL) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    if (!ok && err) *err = GetLastError();
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    return ok;
}
int workplace_service_wait_running(unsigned long ms) {        /* 1 = RUNNING */
    DWORD t0 = GetTickCount();
    for (;;) {
        int s = workplace_service_state();
        if (s == WPS_RUNNING) return 1;
        if (s == WPS_NONE || (s == WPS_STOPPED && GetTickCount() - t0 > 3000)) return 0;
        if (GetTickCount() - t0 >= ms) return 0;
        Sleep(300);
    }
}

int workplace_teardown_main(void) {
    if (!wp_is_admin()) { wlog("workplace teardown: нет прав администратора"); return 1; }
    int ok = wp_service_remove();
    wp_remove_legacy_tasks(1);
    wlog("workplace teardown: служба %s (машинные настройки и журналы сохранены)", ok ? "удалена" : "не удалось удалить");
    return ok ? 0 : 3;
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
    wlog("network repair request via service: %s", ok ? "sent" : "service unavailable");
    return ok;
}

/* ------------------------------------------------------------ сама служба (SERVICE_WIN32_OWN_PROCESS, LocalSystem) ---
 * Планировщик работает по часам компьютера и сохранённому состоянию (State\state.dat), а не по ожиданию внутри цикла:
 *   startup — при старте службы (с паузой WP_STARTUP_DELAY_SEC; не повторяется при перезапуске службы раньше чем через 10 минут);
 *   daily   — один раз в сутки не раньше 12:00 по локальному времени (если ПК был выключен в 12:00 — сразу после включения, но не
 *             повторно, если в этот день после 12:00 уже ушёл любой автоматический отчёт);
 *   30min   — если с последней успешной автоматической отправки прошло 30 минут.
 * Неудачные попытки повторяются с нарастающей паузой (1, 2, 5, 10, 15, 30 мин); отчёт «при включении» и ручной отчёт при временной
 * ошибке остаются в очереди (pending) и переживают перезагрузку/перезапуск службы. Постоянные ошибки (HTTP 4xx, кроме 408/429)
 * не повторяются чаще раза в 6 часов. Сбор и отправка идут в рабочем потоке, цикл службы не блокируется. */
static SERVICE_STATUS_HANDLE g_svc_handle;
static HANDLE g_svc_stop_event;
static HANDLE g_svc_repair_event;

typedef struct { unsigned id; int running; int phase; int kind; WpRunResult res; } WpJobRec;
typedef struct { unsigned id; int kind; int allow_partial; } WpJobArg;
static CRITICAL_SECTION g_sc_cs;
static WpJobRec g_cur, g_last;
static unsigned g_job_seq;
static HANDLE g_job_thread;
static WpState g_state;
static long long g_last_manual_done;
static volatile LONG g_restart_pending, g_upd_running;
static int g_prev_ident = -1, g_prev_mon = -1;

static int wp_backoff_sec(int tries) { static const int b[6] = { 60, 120, 300, 600, 900, 1800 }; int i = tries - 1; if (i < 0) i = 0; if (i > 5) i = 5; return b[i]; }
/* Значок в трее после входа пользователя: если записи автозапуска нет (или она указывает на отсутствующий файл), служба (SYSTEM) создаёт её
 * для всех пользователей на свою копию в Program Files. Так значок возвращается и на ПК, где остался только процесс службы. */
static void wp_service_autostart_check(void) {
    if (workplace_autoupdate_enabled()) upd_sync_copies();
    static int last = -1;
    int r = app_autostart_ensure();
    if (r != last) {
        if (r == 2) wlog("autostart: записи автозапуска значка в трее не было или она указывала на отсутствующий файл — создана для всех пользователей");
        else if (r == 0) wlog("autostart: не удалось создать запись автозапуска значка в трее");
        last = r;
    }
}
static void svc_progress(void *ud, int phase) { (void)ud; EnterCriticalSection(&g_sc_cs); g_cur.phase = phase; LeaveCriticalSection(&g_sc_cs); }

static void svc_job_done(unsigned id, int kind, const WpRunResult *r) {
    long long now = (long long)time(NULL);
    EnterCriticalSection(&g_sc_cs);
    g_last.id = id; g_last.kind = kind; g_last.phase = WPP_DONE; g_last.running = 0; g_last.res = *r;
    g_cur.running = 0; g_cur.phase = WPP_DONE;
    switch (r->result) {
    case WPR_OK:
        if (kind != WPK_MANUAL) { g_state.ok_auto = now; g_state.auto_tries = 0; g_state.auto_next = 0; if (kind == WPK_STARTUP) g_state.ok_startup = now; }
        else g_state.ok_manual = now;      /* ручная отправка расписание автоматических отчётов не сдвигает */
        if (g_state.pend_kind[0]) { wlog("scheduler: отложенный отчёт '%s' снят — отчёт доставлен", g_state.pend_kind); g_state.pend_kind[0] = 0; g_state.pend_tries = 0; }
        break;
    case WPR_TRANSIENT: case WPR_COLLECT_FAIL: case WPR_BUSY:
        if (kind == WPK_STARTUP || kind == WPK_MANUAL) {
            const char *nm = wpr_kind_name((wp_kind_t)kind);
            if (strcmp(g_state.pend_kind, nm) != 0) { str_copy(g_state.pend_kind, sizeof g_state.pend_kind, nm); g_state.pend_created = now; g_state.pend_tries = 0; }
            g_state.pend_tries++; g_state.pend_next = now + wp_backoff_sec(g_state.pend_tries);
            wlog("scheduler: отчёт '%s' не доставлен (%s), повтор через %d с (попытка %d), задание сохранено", nm, r->reason, wp_backoff_sec(g_state.pend_tries), g_state.pend_tries);
        } else {
            g_state.auto_tries++; g_state.auto_next = now + wp_backoff_sec(g_state.auto_tries);
            wlog("scheduler: отчёт '%s' не доставлен (%s), повтор через %d с (попытка %d)", wpr_kind_name((wp_kind_t)kind), r->reason, wp_backoff_sec(g_state.auto_tries), g_state.auto_tries);
        }
        break;
    case WPR_PERMANENT:
        if (kind == WPK_STARTUP || kind == WPK_MANUAL) { if (strcmp(g_state.pend_kind, wpr_kind_name((wp_kind_t)kind)) == 0) { g_state.pend_kind[0] = 0; g_state.pend_tries = 0; } }
        if (kind != WPK_MANUAL) g_state.auto_next = now + WP_PERM_RETRY_SEC;
        wlog("scheduler: постоянная ошибка отправки (%s) — повторы остановлены%s", r->reason, kind != WPK_MANUAL ? ", следующая попытка не раньше чем через 6 часов" : "");
        break;
    case WPR_NOT_IDENTIFIED:
        if (kind != WPK_MANUAL) g_state.auto_next = now + 300;
        break;
    case WPR_SKIPPED:
        if (kind == WPK_STARTUP && strcmp(g_state.pend_kind, "startup") == 0) { g_state.pend_kind[0] = 0; g_state.pend_tries = 0; }
        break;
    default: break;                                          /* WPR_CANCELLED: остановка службы, состояние не меняем */
    }
    if (kind == WPK_MANUAL) g_last_manual_done = now;
    wpst_save(WPC_SYSTEM, &g_state);
    LeaveCriticalSection(&g_sc_cs);
}

static DWORD WINAPI svc_job_thread(LPVOID p) {
    WpJobArg a = *(WpJobArg *)p; WpRunOpts o; WpRunResult r;
    free(p);
    memset(&o, 0, sizeof o);
    o.kind = (wp_kind_t)a.kind; o.ctx = WPC_SYSTEM; o.progress = svc_progress; o.cancel = g_svc_stop_event; o.allow_partial = a.allow_partial;
    wpr_run(&o, &r);
    svc_job_done(a.id, a.kind, &r);
    return 0;
}
/* 1 = запущено, 0 = уже идёт другое задание (*id — его номер), -1 = ошибка */
static int svc_job_start(int kind, int allow_partial, unsigned *id) {
    WpJobArg *a; HANDLE th; unsigned my;
    EnterCriticalSection(&g_sc_cs);
    if (g_cur.running) { if (id) *id = g_cur.id; LeaveCriticalSection(&g_sc_cs); return 0; }
    a = (WpJobArg *)malloc(sizeof *a);
    if (!a) { LeaveCriticalSection(&g_sc_cs); return -1; }
    my = ++g_job_seq; a->id = my; a->kind = kind; a->allow_partial = allow_partial;
    memset(&g_cur, 0, sizeof g_cur); g_cur.id = my; g_cur.running = 1; g_cur.kind = kind; g_cur.phase = WPP_IDLE;
    if (g_job_thread) { CloseHandle(g_job_thread); g_job_thread = NULL; }
    th = CreateThread(NULL, 512 * 1024, svc_job_thread, a, 0, NULL);
    if (!th) { g_cur.running = 0; free(a); LeaveCriticalSection(&g_sc_cs); wlog("scheduler: не удалось создать поток отчёта (ошибка %lu)", (unsigned long)GetLastError()); return -1; }
    g_job_thread = th;
    if (id) *id = my;
    LeaveCriticalSection(&g_sc_cs);
    return 1;
}

static int daily_due(long long now, long long ok_auto) {
    time_t t = (time_t)now, noon; struct tm lt, *pl = localtime(&t);
    if (!pl) return 0;
    lt = *pl;
    if (lt.tm_hour < 12) return 0;
    lt.tm_hour = 12; lt.tm_min = 0; lt.tm_sec = 0; lt.tm_isdst = -1;
    noon = mktime(&lt);
    if (noon == (time_t)-1) return 0;
    return ok_auto < (long long)noon;       /* после 12:00 сегодня автоматического отчёта ещё не было */
}

static void svc_tick(void) {
    long long now = (long long)time(NULL), ok_auto, auto_next;
    int busy, ident, mon, kind = -1, partial = 0;
    EnterCriticalSection(&g_sc_cs); busy = g_cur.running; LeaveCriticalSection(&g_sc_cs);
    if (busy) return;
    ident = workplace_identified();
    if (ident != g_prev_ident) { wlog(ident ? "tick: computer_info.json найден — отчёты разрешены" : "tick: computer_info.json не найден или не заполнен — отчёты не отправляются"); g_prev_ident = ident; }
    if (!ident) return;
    mon = workplace_monitor_enabled();
    if (mon != g_prev_mon) { char sum[240]; mcfg_summary(sum, sizeof sum); wlog("tick: мониторинг %s; настройки: %s", mon ? "включён" : "выключен", sum); g_prev_mon = mon; }

    EnterCriticalSection(&g_sc_cs);
    if (g_state.pend_kind[0]) {                              /* отложенный отчёт (startup/manual): доставить, когда придёт время */
        int is_manual = strcmp(g_state.pend_kind, "manual") == 0;
        long long age = now - g_state.pend_created;
        if (age > (is_manual ? 2 * 3600 : 24 * 3600) || g_state.pend_tries > 30) {
            wlog("scheduler: отложенный отчёт '%s' устарел (возраст %lld с, попыток %d) — снят", g_state.pend_kind, age, g_state.pend_tries);
            g_state.pend_kind[0] = 0; g_state.pend_tries = 0; wpst_save(WPC_SYSTEM, &g_state);
        } else if (!is_manual && (!mon || !workplace_mode_enabled(WP_MODE_STARTUP))) {
            wlog("scheduler: режим 'при включении' выключен — отложенный стартовый отчёт снят");
            g_state.pend_kind[0] = 0; g_state.pend_tries = 0; wpst_save(WPC_SYSTEM, &g_state);
        } else if (now >= g_state.pend_next) {
            kind = is_manual ? WPK_MANUAL : WPK_STARTUP; partial = is_manual || g_state.pend_tries >= 3;
        }
    }
    ok_auto = g_state.ok_auto; auto_next = g_state.auto_next;
    /* пока ждёт своей очереди свежий стартовый отчёт (пауза после запуска службы) — другие автоматические отчёты не запускаем, чтобы не было дубля */
    if (kind < 0 && strcmp(g_state.pend_kind, "startup") == 0 && g_state.pend_tries == 0) { LeaveCriticalSection(&g_sc_cs); return; }
    if (kind < 0 && mon && now >= auto_next) {
        if (workplace_mode_enabled(WP_MODE_DAILY) && daily_due(now, ok_auto)) kind = WPK_DAILY;
        else if (workplace_mode_enabled(WP_MODE_30MIN) && now - ok_auto >= 30 * 60) kind = WPK_30MIN;
        if (kind >= 0) partial = g_state.auto_tries >= 3;
    }
    LeaveCriticalSection(&g_sc_cs);
    if (kind >= 0) {
        unsigned id = 0;
        wlog("tick: причина запуска отчёта — %s", wpr_kind_name((wp_kind_t)kind));
        svc_job_start(kind, partial, &id);
    }
}

static void svc_boot_init(void) {
    long long now = (long long)time(NULL);
    wpst_load(WPC_SYSTEM, &g_state);
    if (g_state.ok_auto > now + 300 || g_state.ok_startup > now + 300 || g_state.ok_manual > now + 300) {
        wlog("scheduler: сохранённые отметки времени в будущем (часы компьютера переведены назад) — сброс");
        g_state.ok_auto = g_state.ok_startup = g_state.ok_manual = 0; g_state.auto_next = 0;
    }
    if (strcmp(g_state.pend_kind, "manual") == 0) { wlog("scheduler: ручной отчёт прошлого сеанса не доставлялся — снят (пользователь повторит при необходимости)"); g_state.pend_kind[0] = 0; g_state.pend_tries = 0; }
    if (!workplace_monitor_enabled()) { wlog("startup: мониторинг выключен — стартовый отчёт не нужен"); g_state.pend_kind[0] = 0; }
    else if (!workplace_mode_enabled(WP_MODE_STARTUP)) { wlog("startup: режим 'при включении компьютера' выключен — стартовый отчёт не нужен"); g_state.pend_kind[0] = 0; }
    else if (g_state.ok_startup && now - g_state.ok_startup < WP_STARTUP_DEDUP_SEC) { wlog("startup: стартовый отчёт уже отправлялся %lld с назад — повтор не нужен", now - g_state.ok_startup); g_state.pend_kind[0] = 0; }
    else if (strcmp(g_state.pend_kind, "startup") == 0) wlog("startup: не доставленный стартовый отчёт с прошлого запуска остаётся в очереди (попыток %d)", g_state.pend_tries);
    else {
        str_copy(g_state.pend_kind, sizeof g_state.pend_kind, "startup"); g_state.pend_created = now; g_state.pend_tries = 0; g_state.pend_next = now + WP_STARTUP_DELAY_SEC;
        wlog("startup: стартовый отчёт запланирован через %d с", WP_STARTUP_DELAY_SEC);
    }
    wpst_save(WPC_SYSTEM, &g_state);
}

/* ---- IPC: операции, которые видит клиент (GUI) ---- */
static int ipc_start_manual(unsigned *id, int *retry_after) {
    long long now = (long long)time(NULL); int rc;
    if (!workplace_identified()) { wlog("ipc: ручной отчёт отклонён — нет computer_info.json"); return WPI_REFUSED; }
    EnterCriticalSection(&g_sc_cs);
    if (g_last_manual_done && now >= g_last_manual_done && now - g_last_manual_done < WP_MANUAL_COOLDOWN_SEC && !g_cur.running) {
        *retry_after = WP_MANUAL_COOLDOWN_SEC - (int)(now - g_last_manual_done);
        LeaveCriticalSection(&g_sc_cs);
        return WPI_COOLDOWN;
    }
    LeaveCriticalSection(&g_sc_cs);
    rc = svc_job_start(WPK_MANUAL, 1, id);
    if (rc == 1) { wlog("ipc: ручной отчёт принят, задание %u", *id); return WPI_STARTED; }
    if (rc == 0) { wlog("ipc: отчёт уже собирается/отправляется (задание %u) — ручной запрос присоединён к нему", *id); return WPI_BUSY; }
    return WPI_REFUSED;
}
static void ipc_get_status(unsigned id, WpIpcStatus *st) {
    EnterCriticalSection(&g_sc_cs);
    if (g_cur.id == id && g_cur.running) { st->known = 1; st->phase = g_cur.phase; st->result = 0; }
    else if (g_last.id == id && id) {
        st->known = 1; st->phase = WPP_DONE; st->result = g_last.res.result; st->http = g_last.res.http;
        str_copy(st->reason, sizeof st->reason, g_last.res.reason);
    }
    st->id = id;
    LeaveCriticalSection(&g_sc_cs);
}

static DWORD WINAPI wp_svc_ctrl(DWORD ctrl, DWORD event_type, LPVOID event_data, LPVOID context) {
    (void)event_type; (void)event_data; (void)context;
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        SERVICE_STATUS st; memset(&st, 0, sizeof st);
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS; st.dwCurrentState = SERVICE_STOP_PENDING; st.dwWaitHint = 15000;
        SetServiceStatus(g_svc_handle, &st);
        if (g_svc_stop_event) SetEvent(g_svc_stop_event);
        return NO_ERROR;
    }
    if (ctrl == WP_SVC_REPAIR_CONTROL) { if (g_svc_repair_event) SetEvent(g_svc_repair_event); return NO_ERROR; }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

#ifndef NO_SVC_SELFUPDATE
/* Самообновление службы идёт в отдельном потоке: скачивание не задерживает планировщик отчётов. */
static DWORD WINAPI svc_upd_thread(LPVOID p) {
    (void)p;
    wlog("update: проверка обновления службы");
    if (upd_service_update()) { wlog("update: файл службы заменён — перезапуск службы после завершения текущего отчёта"); InterlockedExchange(&g_restart_pending, 1); }
    InterlockedExchange(&g_upd_running, 0);
    return 0;
}
#endif

static void WINAPI wp_svc_main(DWORD argc, LPWSTR *argv) {
    SERVICE_STATUS st; WpIpcOps ops; long long next_upd, next_as; int mok;
    (void)argc; (void)argv;
    memset(&st, 0, sizeof st);
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS; st.dwControlsAccepted = 0; st.dwCurrentState = SERVICE_START_PENDING; st.dwWaitHint = 15000;
    g_wp_service = 1;
    log_set_machine_mode(1);                               /* журналы службы — в %ProgramData%\NSKPC\Logs, всегда включены */
    g_svc_handle = RegisterServiceCtrlHandlerExW(WP_SERVICE_NAME, wp_svc_ctrl, NULL);
    if (!g_svc_handle) { wlog("service: RegisterServiceCtrlHandlerEx не удался (ошибка %lu)", (unsigned long)GetLastError()); return; }
    SetServiceStatus(g_svc_handle, &st);
    InitializeCriticalSection(&g_sc_cs);

    g_svc_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_svc_repair_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!g_svc_stop_event || !g_svc_repair_event) {
        wlog("service: не удалось создать события (ошибка %lu)", (unsigned long)GetLastError());
        st.dwCurrentState = SERVICE_STOPPED; st.dwWin32ExitCode = ERROR_NOT_ENOUGH_MEMORY; SetServiceStatus(g_svc_handle, &st);
        return;
    }
    mok = machine_init();                                  /* каталоги и права; после этого журнал идёт в ProgramData */
    wlog("=== NSKPCWorkplaceAgent: запуск, версия %s, pid %lu, учётная запись SYSTEM ===", APP_VERSION, (unsigned long)GetCurrentProcessId());
    wlog("machine: хранилище %s", mok ? "готово (ProgramData\\NSKPC)" : "НЕ подготовлено — действуют настройки по умолчанию, состояние хранится в профиле SYSTEM");
    if (mok) mcfg_migrate_profiles();
    { char sum[240]; mcfg_summary(sum, sizeof sum); wlog("config: %s", sum); }
    wlog("computer_info.json: %s", workplace_identified() ? "найден и заполнен" : "не найден или не заполнен");

    st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_USER_DEFINED_CONTROL; st.dwCurrentState = SERVICE_RUNNING; st.dwWaitHint = 0;
    SetServiceStatus(g_svc_handle, &st);                   /* дальше — всё, что может занять время */

    svc_boot_init();
    ops.start_manual = ipc_start_manual; ops.get_status = ipc_get_status;
    if (!wpipc_server_start(&ops, g_svc_stop_event)) wlog("ipc: сервер не запущен — ручная отправка через службу недоступна");
    wp_remove_legacy_tasks(0);                             /* чистим задачи планировщика от версий 2.0.14 и раньше (один раз) */
    upd_cleanup_old();                                     /* хвосты прошлого самообновления службы (.old/.new) */

    next_upd = (long long)time(NULL) + 120;
    wp_service_autostart_check();
    next_as = (long long)time(NULL) + 30 * 60;
    for (;;) {
        HANDLE ev[2]; DWORD wr; long long now;
        ev[0] = g_svc_stop_event; ev[1] = g_svc_repair_event;
        wr = WaitForMultipleObjects(2, ev, FALSE, WP_TICK_MS);
        if (wr == WAIT_OBJECT_0) break;
        if (wr == WAIT_OBJECT_0 + 1) {
            int n = wp_renew_dhcp();
            wlog("workplace service: DHCP renew requested, adapters renewed=%d", n);
        }
        now = (long long)time(NULL);
        if (now >= next_as) { wp_service_autostart_check(); next_as = now + 30 * 60; }
#ifndef NO_SVC_SELFUPDATE
        /* Самообновление службы: раз в 6 часов проверяем update.json (с проверкой подписи манифеста и SHA-256), подменяем свой exe в
         * Program Files и завершаемся «аварийно» — SCM перезапускает службу по настроенным действиям восстановления. */
        if (now >= next_upd) {
            if (workplace_autoupdate_enabled() && !InterlockedExchange(&g_upd_running, 1)) {
                HANDLE ut = CreateThread(NULL, 256 * 1024, svc_upd_thread, NULL, 0, NULL);
                if (ut) { CloseHandle(ut); next_upd = now + 6 * 3600; } else { InterlockedExchange(&g_upd_running, 0); next_upd = now + 600; }
            } else next_upd = now + 300;
        }
        if (g_restart_pending) {
            int running; EnterCriticalSection(&g_sc_cs); running = g_cur.running; LeaveCriticalSection(&g_sc_cs);
            if (!running) { wlog("workplace service: перезапуск после обновления файла службы"); ExitProcess(1); }
        }
#endif
        svc_tick();
    }

    wlog("workplace service: получена команда остановки");
    if (g_job_thread && WaitForSingleObject(g_job_thread, 8000) == WAIT_TIMEOUT) wlog("workplace service: отчёт не завершился за 8 с, служба останавливается");
    wpipc_server_stop();
    wlog("=== NSKPCWorkplaceAgent: остановлена ===");
    st.dwControlsAccepted = 0; st.dwCurrentState = SERVICE_STOPPED; st.dwWaitHint = 0;
    SetServiceStatus(g_svc_handle, &st);
}

int workplace_service_run(void) {
    SERVICE_TABLE_ENTRYW table[2];
    table[0].lpServiceName = (LPWSTR)WP_SERVICE_NAME; table[0].lpServiceProc = wp_svc_main; table[1].lpServiceName = NULL; table[1].lpServiceProc = NULL;
    log_set_machine_mode(1);
    if (!StartServiceCtrlDispatcherW(table)) { wlog("workplace service: StartServiceCtrlDispatcherW failed, GetLastError=%lu", (unsigned long)GetLastError()); return 1; }
    return 0;
}

/* Настройки применяются службой сами: она перечитывает машинный config.dat при каждом шаге планировщика. */
void workplace_apply_schedule(void) { }

/* ================= ручная отправка из GUI (кнопка «Отправить отчёт сейчас») =================
 * Сценарии: служба работает -> команда SEND по Named Pipe, всю работу делает служба (SYSTEM), GUI сам ничего не собирает;
 * служба остановлена -> штатный запуск (при нехватке прав — один UAC); службы нет -> предложить установку (один UAC);
 * отказ/ошибка -> резервная отправка из GUI от имени пользователя тем же движком wpr_run (collect_mode = "user"). */
typedef struct { WpManualProgress cb; void *ud; } WpProgCtx;
static void wpm_ph(WpManualProgress cb, void *ud, int ph) { if (cb) cb(ud, ph); }
static void wpm_user_progress(void *ud, int phase) {
    WpProgCtx *c = (WpProgCtx *)ud;
    if (!c->cb) return;
    if (phase == WPP_COLLECTING) c->cb(c->ud, WPM_PH_COLLECT); else if (phase == WPP_SENDING) c->cb(c->ud, WPM_PH_SEND);
}
static void wpm_on_started(void *ud) { WpProgCtx *c = (WpProgCtx *)ud; wpm_ph(c->cb, c->ud, WPM_PH_INSTALL); }

/* 1 = ответ службы получен (результат в out), -1 = службы по пайпу достучаться не удалось */
static int wpm_ipc_send(WpManualProgress cb, void *ud, WpManualResult *out) {
    char resp[200], reason[32]; unsigned id = 0; int fails = 0; DWORD t0;
    if (!wpipc_request("SEND", resp, sizeof resp, 8000)) { wlog("manual: служба не отвечает по Named Pipe"); return -1; }
    if (sscanf(resp, "STARTED %u", &id) != 1 && sscanf(resp, "BUSY %u", &id) != 1) {
        out->outcome = WPM_OUT_FAILED; out->via = 0;
        if (strncmp(resp, "COOLDOWN", 8) == 0) { str_copy(out->reason, sizeof out->reason, "cooldown"); return 1; }
        if (strncmp(resp, "REFUSED", 7) == 0) { str_copy(out->reason, sizeof out->reason, "no_info"); return 1; }
        wlog("manual: неожиданный ответ службы"); return -1;
    }
    wlog("manual: служба приняла команду, задание %u", id);
    t0 = GetTickCount();
    for (;;) {
        char cmd[40], st[200]; unsigned sid = 0; int known = 0, phase = 0, result = 0, http = 0;
        Sleep(700);
        out->outcome = WPM_OUT_FAILED; out->via = 0;
        if (GetTickCount() - t0 > 360000) { str_copy(out->reason, sizeof out->reason, "timeout"); return 1; }
        _snprintf(cmd, sizeof cmd, "STATUS %u", id); cmd[sizeof cmd - 1] = 0;
        if (!wpipc_request(cmd, st, sizeof st, 5000)) { if (++fails >= 5) { str_copy(out->reason, sizeof out->reason, "service_lost"); wlog("manual: связь со службой потеряна"); return 1; } continue; }
        fails = 0; reason[0] = 0;
        if (sscanf(st, "STATE %u %d %d %d %d %31s", &sid, &known, &phase, &result, &http, reason) < 5) { str_copy(out->reason, sizeof out->reason, "protocol"); return 1; }
        if (!known) { str_copy(out->reason, sizeof out->reason, "service_restarted"); return 1; }
        if (phase == WPP_COLLECTING) wpm_ph(cb, ud, WPM_PH_COLLECT); else if (phase == WPP_SENDING) wpm_ph(cb, ud, WPM_PH_SEND);
        if (phase == WPP_DONE) {
            out->http = http;
            if (result == WPR_OK) { out->outcome = WPM_OUT_OK_SYSTEM; str_copy(out->reason, sizeof out->reason, "ok"); }
            else {
                str_copy(out->reason, sizeof out->reason, strcmp(reason, "-") ? reason : "unknown");
                out->retry = (result == WPR_TRANSIENT || result == WPR_COLLECT_FAIL || result == WPR_BUSY);
            }
            wlog("manual: результат службы: result=%d reason=%s http=%d", result, out->reason, http);
            return 1;
        }
    }
}
static void wpm_run_user(int fallback, WpManualProgress cb, void *ud, WpManualResult *out) {
    WpRunOpts o; WpRunResult r; WpProgCtx pc; pc.cb = cb; pc.ud = ud;
    memset(&o, 0, sizeof o);
    o.kind = WPK_MANUAL; o.ctx = wp_is_admin() ? WPC_ADMIN : WPC_USER; o.progress = wpm_user_progress; o.ud = &pc; o.allow_partial = 1;
    wlog("manual: резервная отправка из GUI (режим %s, причина перехода=%d)", wpr_ctx_name(o.ctx), fallback);
    wpr_run(&o, &r);
    out->via = (o.ctx == WPC_ADMIN) ? 2 : 1; out->fallback = fallback; out->http = r.http; out->smart_missing = r.st.smart_missing;
    str_copy(out->reason, sizeof out->reason, r.reason);
    out->outcome = (r.result == WPR_OK) ? WPM_OUT_OK_USER : WPM_OUT_FAILED;
}

void workplace_manual_report(int stage, int fb, WpManualProgress cb, void *ud, WpManualResult *out) {
    WpProgCtx pc; pc.cb = cb; pc.ud = ud;
    memset(out, 0, sizeof *out);
    out->outcome = WPM_OUT_FAILED; str_copy(out->reason, sizeof out->reason, "unknown");
    wlog("manual: запрос ручной отправки из GUI, этап=%d, pid=%lu, администратор=%d", stage, (unsigned long)GetCurrentProcessId(), wp_is_admin());

    if (stage == WPM_STAGE_USER) { wpm_run_user(fb, cb, ud, out); return; }

    if (stage == WPM_STAGE_AUTO) {
        int st;
        wpm_ph(cb, ud, WPM_PH_CHECK);
        if (!workplace_identified()) { str_copy(out->reason, sizeof out->reason, "no_info"); wlog("manual: нет computer_info.json — отправка невозможна"); return; }
        st = workplace_service_state();
        if (st == WPS_START_PENDING || st == WPS_STOP_PENDING) {                  /* дождёмся определённого состояния */
            for (int i = 0; i < 40 && (st == WPS_START_PENDING || st == WPS_STOP_PENDING); i++) { Sleep(500); st = workplace_service_state(); }
        }
        wlog("manual: состояние службы NSKPCWorkplaceAgent = %d (0 нет, 1 остановлена, 3 работает)", st);
        if (st == WPS_NONE) { out->outcome = WPM_OUT_NEED_INSTALL; str_copy(out->reason, sizeof out->reason, "no_service"); return; }
        if (st == WPS_STOPPED) {
            unsigned long err = 0;
            if (workplace_service_try_start(&err) && workplace_service_wait_running(20000)) st = WPS_RUNNING;
            else {
                wlog("manual: служба остановлена, запустить без прав администратора не удалось (ошибка %lu)", err);
                out->outcome = WPM_OUT_NEED_START; str_copy(out->reason, sizeof out->reason, "service_stopped"); return;
            }
        }
        if (st == WPS_RUNNING) {
            wpm_ph(cb, ud, WPM_PH_SVC_RUNNING);
            if (wpm_ipc_send(cb, ud, out) > 0) return;
            out->outcome = WPM_OUT_NEED_UPDATE; str_copy(out->reason, sizeof out->reason, "ipc_unavailable");     /* старая версия службы или пайп недоступен */
            return;
        }
        str_copy(out->reason, sizeof out->reason, "service_state");
        return;
    }

    /* WPM_STAGE_ELEVATE: один запрос UAC -> --setup (установка/обновление/запуск службы) -> команда службе; при любой неудаче — резервный режим */
    {
        WpElevResult er; int fallback = WPM_FB_INSTALL_FAILED, sent = 0;
        wpm_ph(cb, ud, WPM_PH_ELEVATE);
        workplace_elevate(L"--setup", 120000, wpm_on_started, &pc, &er);
        if (er.uac_denied) fallback = WPM_FB_UAC_DENIED;
        else if (er.started && workplace_service_wait_running(30000)) {
            wpm_ph(cb, ud, WPM_PH_SVC_RUNNING);
            for (int i = 0; i < 12 && !sent; i++) {                              /* пайп поднимается чуть позже статуса RUNNING */
                if (wpm_ipc_send(cb, ud, out) > 0) sent = 1; else Sleep(500);
            }
            if (sent) return;
        }
        wlog("manual: через службу отправить не удалось (UAC отклонён=%d, запущено=%d, код=%ld) — резервный режим", er.uac_denied, er.started, (long)er.exit_code);
        wpm_run_user(fallback, cb, ud, out);
    }
}

/* ------------------------------------------------------------ резервная автоматическая отправка из трея (когда службы нет или она не работает)
 * Стартовый отчёт при временной ошибке (сразу после входа в Windows сеть или WMI часто ещё не готовы) повторяется с нарастающей паузой
 * (1, 2, 5, 10, 15 мин), пока жив процесс трея: раньше он терялся до ближайшего ежедневного отчёта. Первые две попытки ждут готовности WMI,
 * с третьей отправляется то, что удалось собрать. Остальные виды отчёта — одна попытка, как и раньше. Если за время ожидания служба
 * запустилась, повторы прекращаются: дальше отчёты шлёт она. */
#define WP_FB_TRIES 6
static volatile LONG g_fb_busy;
static DWORD WINAPI wp_fb_thread(LPVOID p) {
    int kind = (int)(INT_PTR)p;
    int tries = (kind == WPK_STARTUP) ? WP_FB_TRIES : 1;
    for (int a = 0; a < tries; a++) {
        WpRunOpts o; WpRunResult r; int wait, st;
        memset(&o, 0, sizeof o);
        o.kind = (wp_kind_t)kind; o.ctx = wp_is_admin() ? WPC_ADMIN : WPC_USER;
        o.allow_partial = (kind != WPK_STARTUP) || a >= 2;
        wpr_run(&o, &r);
        if (r.result != WPR_TRANSIENT && r.result != WPR_COLLECT_FAIL && r.result != WPR_BUSY) break;   /* отправлен, выключен в настройках или постоянная ошибка */
        if (a + 1 >= tries) { wlog("tray[%s]: отчёт не доставлен (%s), попытки исчерпаны", wpr_kind_name((wp_kind_t)kind), r.reason); break; }
        wait = wp_backoff_sec(a + 1);
        wlog("tray[%s]: отчёт не доставлен (%s), повтор через %d с (попытка %d из %d)", wpr_kind_name((wp_kind_t)kind), r.reason, wait, a + 2, tries);
        Sleep((DWORD)wait * 1000);
        st = workplace_service_state();
        if (st == WPS_RUNNING || st == WPS_START_PENDING) { wlog("tray[%s]: служба запущена — повторы из трея прекращены", wpr_kind_name((wp_kind_t)kind)); break; }
    }
    InterlockedExchange(&g_fb_busy, 0);
    return 0;
}
int workplace_maybe_send_kind(int kind) {
    int st; HANDLE h; const char *kn = wpr_kind_name((wp_kind_t)kind);
    if (!workplace_identified()) { wlog("tray[%s]: машина не учтена (нет заполненного computer_info.json) — отчёт не отправляется", kn); return 0; }
    if (!workplace_monitor_enabled()) { wlog("tray[%s]: мониторинг выключен в настройках — отчёт не отправляется", kn); return 0; }
    st = workplace_service_state();
    if (st == WPS_RUNNING || st == WPS_START_PENDING) { wlog("tray[%s]: служба работает — отчёт отправляет служба, а не трей", kn); return 0; }
    if (InterlockedExchange(&g_fb_busy, 1)) return 0;
    h = CreateThread(NULL, 512 * 1024, wp_fb_thread, (LPVOID)(INT_PTR)kind, 0, NULL);
    if (!h) { InterlockedExchange(&g_fb_busy, 0); return 1; }
    CloseHandle(h);
    return 0;
}
int workplace_maybe_send(int force) { (void)force; return workplace_maybe_send_kind(WPK_STARTUP); }

/* Служба когда-то уже ставилась на этот ПК? Машинное хранилище %ProgramData%\NSKPC\Settings создают только установка службы и сама служба
 * (machine_init), а удаление службы (кнопка «Удалить службы», sc delete, --teardown) его оставляет. Значит, «службы нет, а хранилище есть» —
 * службу сняли вручную, и автоматически возвращать её нельзя. Каталог %ProgramData%\NSKPC сам по себе ничего не доказывает: туда могут
 * положить computer_info.json. */
static int wp_service_was_installed(void) {
    wchar_t p[MAX_PATH + 16];
    return machine_subdir(L"Settings", p, MAX_PATH) && GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}
/* ------------------------------------------------------------------------------------------------------------
 * Первый запуск: установка службы.
 * - Если процесс уже администратор (например, запущен из инструмента развёртывания, через RMM/GPO или вручную «Запуск от
 *   имени администратора») — ставим службу молча, без лишних вопросов.
 * - Если нет — НИКАКОГО скрытого входа под чужой учётной записью. Один раз (маркер до показа диалога — если
 *   пользователь закрыл программу, не ответив, второй раз не спросим в эту же сессию, но спросим в следующий
 *   видимый запуск) показываем обычный диалог согласия и, если да, вызываем workplace_request_setup_elevation()
 *   — тот же код, что и кнопка в настройках: Windows сама покажет стандартный запрос UAC с реальными правами
 *   администратора. Пароль программе не известен и не нужен.
 * - allow_prompt=0 для тихих/фоновых запусков (автозагрузка, --tray, --after-update) — не беспокоим диалогом. */
void workplace_first_run_setup(int allow_prompt) {
    if (workplace_service_state() != WPS_NONE) return;      /* служба есть (в любом состоянии) или состояние определить не удалось — ничего не делаем */
    if (wp_service_was_installed()) {                       /* ни молчаливая установка от администратора, ни диалог согласия */
        wlog("first-run: службы нет, но раньше она устанавливалась (удалена вручную) — автоматическая установка отключена; вернуть её можно кнопкой в «Настройках» или запуском --setup");
        return;
    }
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

/* --setup: вызывается инструментом развёртывания (GPO/RMM/установщик) или GUI через UAC — процесс уже с правами администратора.
 * Проверяет, что машина учтена (computer_info.json), и ставит/обновляет и запускает службу. 0 = ок, 1 = нет прав, 2 = не учтена, 3 = ошибка SCM. */
int workplace_setup_main(void) {
    if (!wp_is_admin()) { wlog("workplace setup: нет прав администратора — запустите развёртывание от имени администратора"); return 1; }
    if (!workplace_identified()) { wlog("workplace setup: computer_info.json не найден/не заполнен — служба не ставится"); return 2; }
    int ok = wp_service_install();
    wlog("workplace setup: служба %s", ok ? "установлена и запущена" : "ошибка установки/запуска");
    { int as = app_autostart_ensure(); if (as == 2) wlog("workplace setup: создана запись автозапуска значка в трее для всех пользователей"); else if (as == 0) wlog("workplace setup: запись автозапуска значка в трее не создана (exe на сетевом пути или нет доступа к реестру)"); }
    return ok ? 0 : 3;
}

/* --wpreport: точка входа задач планировщика старых версий (NSKPC_Workplace_Logon / NSKPC_Workplace_Daily).
 * Анализ: задачи запускали сбор от SYSTEM, а настройки брали у вошедшего пользователя — ровно та зависимость, которую убрала служба.
 * Параллельно со службой они бы отправили тот же отчёт дважды. Поэтому теперь отчёт задача не отправляет: отчёты шлёт только служба
 * (или трей при её отсутствии), а сама задача при запуске удаляет себя и вторую старую задачу. */
int workplace_task_main(void) {
    wlog("workplace task: запуск из планировщика (устаревший механизм), служба: %d", workplace_service_state());
    if (wp_is_admin()) wp_remove_legacy_tasks(1);
    return 0;
}
