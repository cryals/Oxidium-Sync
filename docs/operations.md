# Эксплуатация и резервное копирование

## Переменные окружения

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `OXIDIUM_NODE_BIND_ADDR` | `0.0.0.0:8443` | Адрес и порт прослушивания |
| `OXIDIUM_NODE_DATA_DIR` | `/data` | Каталог БД, ключей хоста и CAS-блобов |
| `OXIDIUM_NODE_PUBLIC_URL` | `http://127.0.0.1:8443` | Базовый URL для команды `invite` |
| `OXIDIUM_NODE_MAX_BLOB_BYTES` | `33554432` (32 MiB) | Максимальный размер одного `OXE1` снимка |
| `OXIDIUM_NODE_MAX_VAULT_BYTES` | `268435456` (256 MiB) | Общая квота хранилища CAS на пользователя |
| `OXIDIUM_NODE_RETENTION_COUNT` | `1` (актуальный снимок) | Сколько последних ревизий хранить на пользователя (`1` = только актуальный объединённый снимок) |
| `OXIDIUM_NODE_SESSION_TTL_SECS` | `900` (15 мин) | Время жизни Bearer-токена `oxtok1.*` |
| `OXIDIUM_NODE_CHALLENGE_TTL_SECS` | `60` | Время жизни одноразового auth-challenge |
| `OXIDIUM_NODE_RATE_LIMIT_AUTH_PER_MIN` | `20` | Лимит запросов на `/v1/pair` и `/v1/auth/*` с одного IP |
| `OXIDIUM_NODE_RATE_LIMIT_API_PER_MIN` | `120` | Лимит запросов на устройство |
| `OXIDIUM_NODE_TRUST_PROXY_HEADERS` | `false` | Доверять `X-Forwarded-For` / `X-Real-IP` за реверс-прокси |
| `OXIDIUM_NODE_LOG_FORMAT` | `pretty` | Формат логов: `pretty` или `json` |

## Резервное копирование тома ноды

Все состояние ноды хранится внутри одного тома `/data`:
- `node_identity.key`, `node_identity.pub` — постоянный ключ хоста (`0600`);
- `node.db` (+ `-wal` / `-shm`) — индекс устройств, тикетов и ревизий;
- `blobs/sha256/.../*.oxe1` — зашифрованные снимки в CAS.

Для безопасного бэкапа остановите контейнер на несколько секунд или сделайте копию тома Docker, а затем запустите очистку неиспользуемых файлов при необходимости:

```bash
docker compose exec oxidium-node oxidium-node vault status
docker compose exec oxidium-node oxidium-node vault gc
```
