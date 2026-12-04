# Сторонние компоненты

| Компонент | Где | Лицензия |
|-----------|-----|----------|
| Mbed TLS 2.28.8 | `third_party/mbedtls-src`, `third_party/include` | Apache-2.0 OR GPL-2.0-or-later (см. `third_party/MBEDTLS-LICENSE-APACHE2.txt`); используется на условиях Apache-2.0 |
| Корневые сертификаты (Mozilla CA bundle, curl.se/ca/cacert.pem) | `res/cacert.pem` | MPL-2.0; Certificate data from Mozilla as of: Thu Dec 3 04:12:02 2026 GMT |

Файл `res/cacert.pem` нужно периодически обновлять; сам набор встроен в exe, системное хранилище сертификатов не используется.
