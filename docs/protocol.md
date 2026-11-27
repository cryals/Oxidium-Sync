# Спецификация протокола `oxsync-v1`

Обе стороны — сервер `oxidium-node` и клиент `Oxidium` — верифицируются на общих тестовых векторах [`protocol-vectors/v1-vectors.json`](https://github.com/cryals/Oxidium-Sync/blob/main/protocol-vectors/v1-vectors.json).

## Ключи и идентификаторы

- Публичный ключ: `oxd-ed25519 <base64_std_no_pad(32 bytes)>`
- Отпечаток ключа: `SHA256:<base64_std_no_pad(sha256(32_byte_pubkey))>`
- Код восстановления хранилища: `oxvault-v1-<BASE32(VMK || SHA256("oxvault-v1" || VMK)[0..4])>` (группами по 4 символа).
- `vault_id`: первые 16 hex-символов `SHA256("oxvault-id" || VMK)`.

## Канонические строки подписи (UTF-8)

```text
pair:             oxsync-v1|pair|{ticket_sha256_hex}|{server_fp}|{client_pub}|{device_name}|{timestamp}
pair-ack:         oxsync-v1|pair-ack|{device_id}|{server_fp}|{client_fp}|{timestamp}
server-challenge: oxsync-v1|server-challenge|{challenge_id}|{server_nonce_b64}|{client_nonce_b64}|{client_fp}|{expires_at}
client-auth:      oxsync-v1|client-auth|{challenge_id}|{server_nonce_b64}|{client_nonce_b64}|{server_fp}|{client_fp}
```

## Формат зашифрованного снимка `OXE1`

```text
+--------+------------+----------------+------------+------------+-------------------------+
| "OXE1" | aad_len BE | AAD JSON UTF-8 | salt (32B) | nonce(24B) | XChaCha20-Poly1305 CT   |
|  4 B   |    4 B     |   <= 4096 B    |            |            | gzip(sqlite) + 16B tag  |
+--------+------------+----------------+------------+------------+-------------------------+
```

Дополнительные аутентифицируемые данные AEAD (`AAD`): конкатенация `"OXE1" || aad_len_be || aad_json_utf8`.

## HTTP и WebSocket эндпоинты

| Метод и путь | Auth | Назначение |
| --- | --- | --- |
| `GET /v1/health` | — | Проверка готовности (`{"status":"ok"}`) |
| `GET /v1/info` | — | Метаданные ноды, протокол, лимиты, `node_pub`, `fingerprint` |
| `POST /v1/pair` | Invite + Ed25519 | Взаимное сопряжение и одноразовое погашение тикета |
| `POST /v1/auth/challenge` | Client Ed25519 pub | Выдача подписанного сервером challenge |
| `POST /v1/auth/verify` | Client Ed25519 sig | Проверка подписи и выдача Bearer-токена `oxtok1.*` |
| `GET /v1/vault/head` | Bearer `oxtok1.*` | Текущий `seq`, автор, размер, `blob_sha256` |
| `POST /v1/vault/snapshots` | Bearer + `X-OxSync-Expected-Seq` | Загрузка `OXE1` с оптимистичной блокировкой (`409` -> клиентский 3-way мердж, `retention_count = 1`) |
| `GET /v1/vault/snapshots/latest` | Bearer | Скачивание последнего `OXE1` снимка |
| `GET /v1/vault/revisions` | Bearer | Список сохранённых ревизий |
| `GET /v1/vault/revisions/{seq}` | Bearer | Скачивание конкретной исторической ревизии для отката |
| `GET /v1/devices` | Bearer | Список всех устройств |
| `DELETE /v1/devices/{id}` | Bearer | Мгновенный отзыв устройства |
| `GET /v1/ws` | Bearer header | Поток `hello` и `head_updated` событий |
