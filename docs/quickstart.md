# Быстрый старт на VPS

## 1. Подготовьте конфигурацию

На сервере с Docker и Docker Compose скачайте файлы из директории `docker/` и создайте `.env`:

```bash
mkdir -p ~/oxidium-sync && cd ~/oxidium-sync
curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/docker/compose.yml
curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/.env.example
cp .env.example .env
```

Укажите в `.env` адрес, по которому устройства будут подключаться к ноде (`https://sync.example.com` за реверс-прокси или `http://<IP_СЕРВЕРА>:8443`):

```dotenv
OXIDIUM_NODE_PUBLIC_URL=https://sync.example.com
OXIDIUM_NODE_TRUST_PROXY_HEADERS=true
```

## 2. Запустите контейнер

=== "Только нода (HTTP / локальная сеть / туннель)"

    ```bash
    docker compose up -d
    docker compose logs -f oxidium-node
    ```

=== "С автоматическим HTTPS (Caddy + Let's Encrypt)"

    ```bash
    curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/docker/compose.caddy.yml
    curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/docker/Caddyfile.example
    # Отредактируйте домен в Caddyfile.example перед запуском
    docker compose -f compose.caddy.yml up -d
    ```

## 3. Создайте одноразовый инвайт-код

```bash
docker compose exec oxidium-node oxidium-node invite --ttl 15m
```

Команда выведет строку вида `oxsync-v1:eyJ2IjoxLCJ1Ijoi...` — вставьте её на первом устройстве в **Настройки → Синхронизация** в приложении Oxidium.

!!! warning "Сохраните ключ хранилища (`oxvault-v1-...`)"
    После подключения первого устройства скопируйте **Ключ хранилища (`oxvault-v1-...`)** из настроек Oxidium в надёжное место (менеджер паролей). На сервере этот ключ **не хранится** и понадобится для подключения второго устройства.
