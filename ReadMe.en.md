# SupportNSKPC

[Русская версия](README.md)

Windows client (32-bit, Windows XP and later) for sending support requests to the NSKPC computer service. Written in C; TLS 1.2 is built in (Mbed TLS). The user interface is in Russian.

## Features

- Send support requests (name, phone, description) with screenshots chosen by the user; view and cancel your requests.
- Network diagnostics: adapters, DNS, proxy, server availability. It can turn off a broken system proxy.
- Hardware diagnostics for client organisations (specifications, SMART, problem drivers). Enabled by `computer_info.json`; can be turned off in settings.
- Reads AnyDesk and RustDesk IDs, if installed, for remote support.
- Optional Windows service `NSKPCWorkplaceAgent` for reading SMART data (requires administrator rights).
- Auto-update verified by RSA-SHA256 signature and checksum.

Data handling is described in [PRIVACY.md](PRIVACY.md) (in Russian).

## Installation

Download the exe from [Releases](https://github.com/sergnsk22/SupportNSKPC/releases) and check it against `SHA256SUMS.txt`.

The file is not code-signed yet: Windows may show a warning, and some antivirus products flag it (we believe these are false positives). To verify build provenance:

```
gh attestation verify SupportNSKPC-<version>.exe --repo sergnsk22/SupportNSKPC
```

## Uninstall

Uncheck the start-with-Windows item in the tray menu, run `SupportNSKPC.exe --teardown` as administrator, close the program, then delete the exe and `%APPDATA%\NSKPC\Support`.

## Build (Debian/Ubuntu)

```
sudo apt install gcc-mingw-w64-i686-win32 mingw-w64-i686-dev binutils-mingw-w64-i686
make APP_KEY=your_client_key VERSION=2.0.17
```

## License

[MIT](LICENSE). Third-party components: [THIRD_PARTY.md](THIRD_PARTY.md). The NSKPC name and logo are not covered by the license; forks must use their own.
