# Сборка 32-битного exe под Windows XP+ кросс-компилятором MinGW-w64 (Linux):
#   apt install gcc-mingw-w64-i686-win32 mingw-w64-i686-dev
#   make APP_KEY=ваш_ключ_клиента APP_SERVER=https://154pk.ru
# Ключ клиента в репозитории не хранится и обязателен при сборке.
# Диагностические сборки (поиск триггера антивируса): make EXTRA_DEFS="-DNO_SMART" (или -DNO_PROXY_OFF, -DNO_SVC_SELFUPDATE, -DNO_MANIFEST_SIG).
# Отладочная сборка с support.ini-переопределением сервера: EXTRA_DEFS="-DALLOW_SERVER_OVERRIDE".
CC       = i686-w64-mingw32-gcc-win32
WINDRES  = i686-w64-mingw32-windres
STRIP    = i686-w64-mingw32-strip
VERSION ?= 2.0.20
APP_KEY ?=
APP_SERVER ?= https://154pk.ru
OUT     ?= build/SupportNSKPC.exe
EXTRA_DEFS ?=

ifneq ($(MAKECMDGOALS),clean)
ifeq ($(strip $(APP_KEY)),)
$(error Не задан APP_KEY: make APP_KEY=... )
endif
endif

# Разбор VERSION (x.y.z) для ресурса версии exe: свойства файла всегда совпадают с APP_VERSION
VER_MAJOR = $(word 1,$(subst ., ,$(VERSION)))
VER_MINOR = $(or $(word 2,$(subst ., ,$(VERSION))),0)
VER_PATCH = $(or $(word 3,$(subst ., ,$(VERSION))),0)

ARCH    = -march=i586 -mtune=generic -mno-sse -mno-sse2 -mfpmath=387
DEFS    = -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -DUNICODE -D_UNICODE \
          -DAPP_VERSION='"$(VERSION)"' -DAPP_KEY='"$(APP_KEY)"' -DAPP_SERVER='"$(APP_SERVER)"' \
          -DMBEDTLS_USER_CONFIG_FILE='"nskpc_mbedtls_config.h"' $(EXTRA_DEFS)
INC     = -Ithird_party/include -Ithird_party -Ithird_party/mbedtls-src
CFLAGS  = -MMD -MP -Os -std=gnu99 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-missing-field-initializers \
          -ffunction-sections -fdata-sections -fno-ident -fno-asynchronous-unwind-tables $(ARCH) $(DEFS) $(INC)
LDFLAGS = -mwindows -static -static-libgcc -s -Wl,--gc-sections \
          -Wl,--no-insert-timestamp -Wl,--major-os-version=5 -Wl,--minor-os-version=1 -Wl,--major-subsystem-version=5 -Wl,--minor-subsystem-version=1
LIBS    = -lws2_32 -luser32 -lgdi32 -lshell32 -ladvapi32 -lole32 -loleaut32 -lkernel32 -lwtsapi32 -lversion

APP_SRC = $(wildcard src/*.c)
TLS_SRC = $(shell ls third_party/mbedtls-src/*.c | grep -v -E '/(psa_|mps_|x509_crl|x509_csr|x509write|pkwrite)')
OBJ     = $(patsubst %.c,build/%.o,$(APP_SRC)) $(patsubst %.c,build/%.o,$(TLS_SRC)) build/res.o

all: $(OUT)

-include $(OBJ:.o=.d)

$(OUT): $(OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(OBJ) -o $@ $(LDFLAGS) $(LIBS)

build/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

build/version.h: Makefile
	@mkdir -p build
	@printf '#define VER_MAJOR %s\n#define VER_MINOR %s\n#define VER_PATCH %s\n#define VER_FILE_STR "%s.%s.%s.0"\n' $(VER_MAJOR) $(VER_MINOR) $(VER_PATCH) $(VER_MAJOR) $(VER_MINOR) $(VER_PATCH) > $@

build/res.o: build/version.h res/app.rc res/icon.ico res/logo.png res/cacert.pem res/app.manifest
	@mkdir -p build
	cd res && $(WINDRES) --target=pe-i386 -O coff -c 65001 app.rc ../build/res.o

clean:
	rm -rf build
.PHONY: all clean
