# Справочник CLI `oxidium-node`

Все команды принимают глобальные флаги `--config <PATH>` и `--data-dir <DIR>` (или переменные окружения `OXIDIUM_NODE_*`).

| Команда | Описание |
| --- | --- |
| `oxidium-node serve [--bind ADDR]` | Запустить HTTP/WebSocket-сервер |
| `oxidium-node init` | Инициализировать `/data`, БД SQLite и ключи `node_identity` |
| `oxidium-node invite [--user default] [--ttl 15m] [--url URL] [--label NAME]` | Сгенерировать одноразовый инвайт `oxsync-v1:...` |
| `oxidium-node key add --name NAME --pub "oxd-ed25519 ..." [--user default]` | Авторизовать публичный ключ клиента вручную |
| `oxidium-node key list [--user HANDLE \| --all]` | Показать список активных и отозванных устройств |
| `oxidium-node key revoke <ID \| SHA256:...>` | Мгновенно отозвать доступ устройства |
| `oxidium-node user create <HANDLE> [--name NAME] [--quota-mb N]` | Создать изолированное пространство ещё одного участника |
| `oxidium-node user list` / `user disable <HANDLE>` | Просмотр и блокировка пространств участников |
| `oxidium-node vault status [--user HANDLE]` | Показать текущий `seq`, число ревизий и объём CAS |
| `oxidium-node vault gc` | Удалить потерянные файлы `.oxe1` без ссылок из БД |
| `oxidium-node healthcheck` | Проверить локальный `/v1/health` (код возврата `0` или `1`) |
