#!/usr/bin/env python3
"""Формирует подписанный update.json для SupportNSKPC.
Использование: sign_update.py SupportNSKPC.exe 2.0.17 SupportNSKPC-2.0.17.exe [заметки] > update.json
Третий аргумент — url так, как он будет записан в json (имя файла рядом с update.json или полный URL).
Подписывается строка "NSKPC-UPD1\\n<version>\\n<size>\\n<sha256>\\n<url>\\n" ключом update_signing_key.pem (RSA, SHA-256, PKCS#1 v1.5)."""
import sys, os, json, hashlib, base64, subprocess, tempfile
exe, ver, url = sys.argv[1:4]
notes = sys.argv[4] if len(sys.argv) > 4 else ""
data = open(exe, 'rb').read()
size, sha = len(data), hashlib.sha256(data).hexdigest()
msg = ("NSKPC-UPD1\n%s\n%d\n%s\n%s\n" % (ver, size, sha, url)).encode()
key = os.environ.get('UPDATE_SIGNING_KEY') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'update_signing_key.pem')   # путь к ключу можно задать переменной окружения, чтобы хранить ключ вне репозитория
sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key], input=msg, capture_output=True, check=True).stdout
print(json.dumps({"version": ver, "url": url, "sha256": sha, "size": size, "notes": notes, "sig": base64.b64encode(sig).decode()}, ensure_ascii=False, indent=2))
