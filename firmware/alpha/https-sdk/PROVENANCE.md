# Закреплённые заголовки ESP HTTP Server

Исходный коммит Espressif ESP-IDF `38eeba213aa695aabfd6d89aa9f5078dbe5a94c3`.
Лицензия Apache-2.0 приложена. Заголовки скопированы без изменений.

| Файл | SHA-256 |
| --- | --- |
| [esp_httpd_priv.h](https://github.com/espressif/esp-idf/blob/38eeba213aa695aabfd6d89aa9f5078dbe5a94c3/components/esp_http_server/src/esp_httpd_priv.h) | `7eb3c18b961d043752b22535dc75f3d70e694820a2de6c60e85ed1d8cac9c9e3` |
| [osal.h](https://github.com/espressif/esp-idf/blob/38eeba213aa695aabfd6d89aa9f5078dbe5a94c3/components/esp_http_server/src/port/esp32/osal.h) | `64cc457301a4c834834203b495ef61fef0dd30949e999eff33c1b4748513cf3c` |

Заголовки относятся к SDK Arduino ESP32 2.0.17 для ESP32-S3. Обёртка
проверяет ABI по размеру структур и смещениям из DWARF закреплённой сборки.
Архив `libesp_http_server.a` с SHA-256
`863d6ce6aaac626c15dfcdac61a3e49edd972c869a67dd87267b26b0827ca1ef`
сохраняется без изменений. Линкер направляет внешний вызов
`httpd_sess_new` из `httpd_main.c.obj` в обёртку Nodus. Обычное закрытие
принятой сессии остаётся в SDK.
