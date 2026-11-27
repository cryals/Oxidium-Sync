<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
    <img src="docs/assets/banner-dark.svg" alt="Oxidium Sync Node" width="900">
  </picture>
</p>

<p align="center">
  <sub><code>RUST · ED25519 SSH-STYLE AUTH · XCHACHA20-POLY1305 · DOCKER</code></sub><br>
  <sub><b>Русский</b> · <a href="README.en.md">English</a></sub>
</p>

<p align="center">
  <b>Self-hosted нода сквозного шифрования для синхронизации Oxidium.</b><br>
  Подключение по одноразовому коду или SSH-ключам Ed25519 — без паролей и открытых данных на сервере.
</p>

<p align="center">
  <a href="#быстрый-старт-на-vps">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/cta-docker-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/cta-docker-light.svg">
      <img src="docs/assets/badges/cta-docker-dark.svg" alt="Docker Compose">
    </picture>
  </a>
  <a href="docs/index.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/cta-docs-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/cta-docs-light.svg">
      <img src="docs/assets/badges/cta-docs-dark.svg" alt="Документация">
    </picture>
  </a>
  <a href="docs/protocol.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/cta-protocol-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/cta-protocol-light.svg">
      <img src="docs/assets/badges/cta-protocol-dark.svg" alt="Протокол oxsync-v1">
    </picture>
  </a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-rust-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-rust-light.svg">
    <img src="docs/assets/badges/chip-rust-dark.svg" alt="Rust 2024">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-ed25519-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-ed25519-light.svg">
    <img src="docs/assets/badges/chip-ed25519-dark.svg" alt="Ed25519 Mutual Auth">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-e2ee-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-e2ee-light.svg">
    <img src="docs/assets/badges/chip-e2ee-dark.svg" alt="XChaCha20-Poly1305">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-docker-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-docker-light.svg">
    <img src="docs/assets/badges/chip-docker-dark.svg" alt="Docker Non-Root">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-sqlite-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-sqlite-light.svg">
    <img src="docs/assets/badges/chip-sqlite-dark.svg" alt="SQLite CAS">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cryals/Oxidium-Sync/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cryals/Oxidium-Sync/ci.yml?branch=main&amp;style=flat-square&amp;logo=githubactions&amp;logoColor=E7DFF8&amp;label=CI&amp;labelColor=2B292D&amp;color=7C6FA6" alt="Статус CI"></a>
  <a href="https://github.com/cryals/Oxidium-Sync/pkgs/container/oxidium-node"><img src="https://img.shields.io/badge/GHCR-oxidium--node-7C6FA6?style=flat-square&amp;logo=docker&amp;logoColor=E7DFF8&amp;labelColor=2B292D" alt="GHCR Image"></a>
  <a href="https://cryals.github.io/Oxidium-Sync/"><img src="https://img.shields.io/badge/DOCS-MKDOCS_MATERIAL-4A4459?style=flat-square&amp;logo=materialformkdocs&amp;logoColor=E7DFF8&amp;labelColor=2B292D" alt="Документация MkDocs Material"></a>
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/LICENSE-MIT-4A4459?style=flat-square&amp;labelColor=2B292D" alt="Лицензия MIT"></a>
</p>

**Oxidium Sync Node** (`oxidium-node`) — выделенный сервер синхронизации для [Oxidium](https://github.com/cryals/Oxidium). Вы поднимаете один контейнер Docker на своём VPS/VDS и соединяете ноутбук, ПК и рабочие станции по взаимным ключам **Ed25519**, а оценки, задачи и заметки шифруются на клиенте до отправки по сети.

## Быстрый старт на VPS

```bash
mkdir -p ~/oxidium-sync && cd ~/oxidium-sync
curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/docker/compose.yml
curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/.env.example
cp .env.example .env

# Укажите в .env публичный адрес: OXIDIUM_NODE_PUBLIC_URL=https://sync.example.com
docker compose up -d

# Выпустите одноразовый инвайт-код для первого устройства
docker compose exec oxidium-node oxidium-node invite --ttl 15m
```

1. Скопируйте полученный код `oxsync-v1:...` и вставьте его в Oxidium (**Настройки → Синхронизация**).
2. После подключения первого устройства сохраните **Ключ хранилища (`oxvault-v1-...`)** — сервер его не знает и он нужен для расшифровки на втором устройстве.
3. Готовые манифесты с автоматическим HTTPS через Caddy находятся в [`docker/compose.caddy.yml`](docker/compose.caddy.yml) и [`docker/Caddyfile.example`](docker/Caddyfile.example).

## Как устроена защита (Zero-Knowledge + SSH-подобный вход)

```text
  Клиент Oxidium                              Нода oxidium-node (VPS)
 ────────────────                            ───────────────────────────
  sync-device.key (Ed25519 priv)              node_identity.key (Ed25519 priv)
  sync-vault.key  (VMK 256-bit)  ── X ──>     НИКОГДА не передаётся на сервер

  1. Challenge–Response Ed25519  <========>   Проверка подписей обеих сторон
  2. Выдача oxtok1.* (15 мин)    <========    HMAC-SHA256 + проверка revoked_at
  3. gzip + XChaCha20-Poly1305   ========>    Проверка заголовка OXE1 + CAS
  4. Батчинг + 3-way авто-мердж <========>   409 Conflict -> слияние -> 1 снимок
  5. Live push уведомлений       <========    WebSocket /v1/ws (head_updated)
```

<table>
  <tr>
    <td><b>Взаимная проверка хоста</b></td>
    <td>Инвайт-код <code>oxsync-v1:...</code> содержит открытый ключ ноды, а ручное подключение проверяет <code>SHA256:...</code> отпечаток — защита от MITM даже на чистом HTTP.</td>
  </tr>
  <tr>
    <td><b>Одноразовые инвайты</b></td>
    <td>128-битный CSPRNG-тикет хранится в SQLite только как SHA-256 хеш, ограничен по TTL и сжигается атомарно внутри <code>BEGIN IMMEDIATE</code>.</td>
  </tr>
  <tr>
    <td><b>Батчинг + авто-мердж SQLite</b></td>
    <td>Клиент объединяет правки в пакет (8 сек), а при конфликте <code>409</code> автоматически выполняет 3-way слияние строк с tombstones и хранит <b>1 актуальный снимок</b> (<code>retention=1</code>).</td>
  </tr>
  <tr>
    <td><b>Мультитенантная изоляция</b></td>
    <td>Фокус на «1 нода — 1 участник» (<code>default</code>), но при необходимости одна нода изолирует несколько пользователей (<code>oxidium-node user create</code>) без доступа друг к другу.</td>
  </tr>
  <tr>
    <td><b>Hardened Runtime</b></td>
    <td>Образ <code>ghcr.io/cryals/oxidium-node</code> работает под <code>uid=10001</code>, совместим с <code>read_only: true</code>, <code>cap_drop: ALL</code> и <code>no-new-privileges</code>.</td>
  </tr>
</table>

## CLI и API

| Команда | Назначение |
| --- | --- |
| `oxidium-node init` | Инициализировать `/data`, `node_identity.{key,pub}` и БД SQLite |
| `oxidium-node invite --ttl 15m` | Выпустить одноразовый инвайт-код `oxsync-v1:...` |
| `oxidium-node key add --name N --pub "oxd-ed25519 ..."` | Авторизовать публичный ключ клиента вручную |
| `oxidium-node key list` / `key revoke <ID\|FP>` | Просмотр и мгновенный отзыв ключей устройств |
| `oxidium-node user create\|list\|disable` | Изолированные пространства участников (по умолчанию `default`) |
| `oxidium-node vault status` / `vault gc` | Состояние хранилища CAS и очистка потерянных блобов |

Подробнее читайте в [документации MkDocs Material](docs/index.md), [модели безопасности](SECURITY.md) и [спецификации протокола `oxsync-v1`](docs/protocol.md).

## Структура репозитория

```text
node/               исходный код Rust (Axum, SQLite WAL, Ed25519 CLI/сервер) и E2E-тесты
protocol-vectors/   золотые криптографические векторы, общие с клиентом Oxidium
docker/             multi-stage Dockerfile, compose.yml и пример Caddy HTTPS-прокси
docs/               документация MkDocs Material и flat M3 Expressive ассеты
.github/workflows/  CI (Rust, Docker hardened smoke test, MkDocs), релизы GHCR и Pages
```

## Проверки и разработка

```sh
cd node
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
cargo deny check
```

## Лицензия

Код распространяется под лицензией [MIT](LICENSE.txt).
