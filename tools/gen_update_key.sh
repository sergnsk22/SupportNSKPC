#!/bin/sh
# Создаёт пару ключей для подписи update.json и записывает открытый ключ в src/update_pubkey.h.
# Закрытый ключ update_signing_key.pem храните ТОЛЬКО у себя (не на сервере и не в репозитории).
set -e
cd "$(dirname "$0")/.."
[ -f update_signing_key.pem ] && { echo "update_signing_key.pem уже существует — не перезаписываю"; exit 1; }
openssl genrsa -out update_signing_key.pem 3072
openssl rsa -in update_signing_key.pem -pubout -out update_pubkey.pem
python3 - <<'PY'
pem = open('update_pubkey.pem').read().strip().split('\n')
body = '\n'.join('    "%s\\n"' % l for l in pem)
open('src/update_pubkey.h', 'w').write(
    '#ifndef NSKPC_UPDATE_PUBKEY_H\n#define NSKPC_UPDATE_PUBKEY_H\n#define UPDATE_PUBKEY_PEM \\\n%s\n#endif\n' % body.replace('\n', ' \\\n'))
PY
rm -f update_pubkey.pem
echo "Готово. Откройте src/update_pubkey.h, пересоберите exe. Закрытый ключ: update_signing_key.pem"
