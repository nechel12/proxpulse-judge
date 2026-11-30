# Развёртывание

[English](deploy.md) | **Русский**

Как запустить judge там, где до него дотянется чекер. Существующим установкам
с прежней моделью доверия через флаги сначала следует прочитать
[миграцию на `TRUSTED_PROXIES`](migration-trusted-proxies.ru.md).

## Готовый образ и бинарники

CI публикует в GHCR мультиархитектурный образ (`linux/amd64`, `linux/arm64`)
со вшитыми базами DB-IP Lite:

```sh
docker pull ghcr.io/nechel12/proxpulse-judge:latest
```

`:latest` — это всегда последний подписанный релиз, а не невыпущенный код из
`main`. Ежемесячные плановые сборки пересобирают этот релиз со свежими базами
и обновляют теги `:latest` и `:YYYYMM`; подписанный релизный тег `vX.Y.Z`
дополнительно публикует `:vX.Y.Z`, который никогда не перезаписывается. Каждый
образ перед публикацией проходит smoke-тест со вшитыми базами и скан Trivy и
несёт подписанную attestation о происхождении сборки:

```sh
gh attestation verify oci://ghcr.io/nechel12/proxpulse-judge:latest --owner nechel12
```

Данных MaxMind в образах нет. На VPS
[`docker-compose.ghcr.yml`](../docker-compose.ghcr.yml) запускает образ с теми же
ограничениями, что и `docker-compose.yml`, но без тома `./geo`, который закрыл
бы вшитые базы:

```sh
cp .env.example .env
docker compose -f docker-compose.ghcr.yml up -d
# обновление до нового релиза или ежемесячных баз:
docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d
```

`JUDGE_IMAGE` по умолчанию следует за последним подписанным релизом. Укажите
digest из `docker buildx imagetools inspect` (или из attestation релиза), если
развёртывание должно оставаться на одном точном образе:

```sh
JUDGE_IMAGE=ghcr.io/nechel12/proxpulse-judge@sha256:<digest> \
  docker compose -f docker-compose.ghcr.yml up -d
```

Со своими файлами MaxMind или DB-IP собирается цель `Dockerfile` по умолчанию
и монтируется `./geo` (`docker-compose.yml`). Другая документируемая цель,
`dbip-image`, содержит DB-IP Lite и не требует записываемого диска.

К каждому [релизу на GitHub](https://github.com/nechel12/proxpulse-judge/releases)
прикладываются статические Linux-бинарники (`x86_64`, `aarch64`) с `SHA256SUMS`
и attestation. В архиве — бинарник, `.env.example` и `download-dbip.sh`. Файл
`.env` бинарник не читает: настройки берутся из окружения, например из systemd:

```sh
GEO_DIR=/opt/proxpulse-judge/geo JUDGE_BIN=./proxpulse-judge bash download-dbip.sh
```

```ini
# /etc/systemd/system/proxpulse-judge.service
[Service]
ExecStart=/opt/proxpulse-judge/proxpulse-judge
Environment=GEO_DIR=/opt/proxpulse-judge/geo
Environment=BIND_ADDR=127.0.0.1
Environment=TRUST_PROXY=1
Environment=TRUSTED_PROXIES=127.0.0.1/32,::1/128
Environment=TRUST_CF=0
DynamicUser=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Значения доверия выше подходят только когда Caddy/nginx на том же хосте идёт к
этому бинарнику через loopback. Путь через Docker другой: проверьте фактический
peer по инструкции ниже.

## Настройки доверия по топологиям

В образе и `.env.example` по умолчанию `TRUST_PROXY=0`, `TRUST_CF=0` и пустой
`TRUSTED_PROXIES`: адрес клиента берётся из сокета. Для `TRUST_PROXY=1`
обязателен непустой корректный список, иначе запуск завершится ошибкой.

| Путь запроса | `TRUST_PROXY` | `TRUSTED_PROXIES` | `TRUST_CF` |
|---|---|---|---|
| Напрямую из интернета | `0` | пусто | `0` |
| Caddy/nginx на хосте → judge на хосте | `1` | `127.0.0.1/32,::1/128` | `0` |
| Caddy/nginx на хосте → опубликованный Docker-порт | `1` | фактический peer/gateway из inspect | `0` |
| Контейнер proxy/cloudflared → контейнер judge | `1` | фактический peer или узкая подсеть сети | `0`; только tunnel: `1` |
| cloudflared на хосте → judge на хосте | `1` | `127.0.0.1/32,::1/128` | `1` |
| Cloudflare → Caddy/nginx на хосте → judge на хосте | `1` | `127.0.0.1/32,::1/128` | `1` только при ограничении доступа к origin через Cloudflare |

Записи — IPv4/IPv6-адреса или CIDR через запятую; адрес без префикса означает
один хост. `0.0.0.0/0` и `::/0` запрещены: нельзя доверять любому сокету. В списке
указывается **непосредственный TCP peer**, а не адрес из входящего XFF и не
предполагаемый диапазон облачного провайдера.

Docker-сеть нужно проверить, а не угадывать:

```sh
docker network inspect proxpulse-net --format '{{json .IPAM.Config}}'
docker network inspect proxpulse-net --format '{{range .Containers}}{{.Name}} {{.IPv4Address}} {{.IPv6Address}}{{"\n"}}{{end}}'
```

Укажите обнаруженный gateway/адрес контейнера с `/32` или `/128`, либо
фактическую узкую подсеть из вывода, если адреса меняются при пересоздании. Не
подставляйте без проверки приватный `/12`. В [инструкции по миграции](migration-trusted-proxies.ru.md)
описано, как безопасно увидеть peer при временно отключенном доверии.

Forwarded identity принимается только при совпадении socket peer со списком.
Judge обходит XFF справа налево, пропускает только дополнительные hop из списка
и выбирает первый недоверенный адрес. Некорректная запись останавливает обход и
возвращает socket address. При нескольких управляемых reverse proxy перечислите
каждый следующий реальный hop; добавление недоверенных адресов создаёт путь для
подмены. Из эхо-цепочки удаляются только вычисленный клиент и доверенный
инфраструктурный хвост, поэтому предыдущие данные прокси остаются видимыми.

`CF-Connecting-IP` имеет приоритет только при `TRUST_CF=1` **и** совпадении
socket peer со списком. Для `TRUST_CF=1` также нужна гарантия входа: Cloudflare
Tunnel либо firewall/Authenticated Origin Pulls, исключающие прямой доступ к
origin. Одна директива Caddy не подтверждает подлинность CF-заголовка.
`EDGE_HEADERS` и ключ клиента rate limit подчиняются тому же решению по сокету.

## Вариант А — Caddy (реверс-прокси)

Требуется **отдельный домен** (без него HTTPS-сертификат не выпускается).
Поддомен может быть любым, например `check.yourdomain.com`: в DNS-панели
регистратора создаётся **A-запись** поддомена на IP сервера, а порты **80 и 443**
должны быть доступны извне. Пример в `Caddyfile.example`:

```caddy
(judge) {
    reverse_proxy 127.0.0.1:8000 {
        trusted_proxies 0.0.0.0/0 ::/0
    }
}

check.yourdomain.com {
    import judge
}

http://check.yourdomain.com {
    @plain path /judge /content /headers /ip
    handle @plain {
        import judge
    }
    handle {
        redir https://{host}{uri} 308
    }
}
```

Caddy сам выпустит сертификат Let's Encrypt. Блок `http://` оставляет `/judge`,
`/content`, `/headers` и `/ip` на обычном HTTP, а всё остальное, включая `/key`,
перенаправляет на HTTPS: анонимность видна только по обычному HTTP (см.
[Подпись ответов](signing.ru.md#подпись-ответов)). Проверка:

```sh
curl https://check.yourdomain.com/healthz
curl -s http://check.yourdomain.com/judge | head -c 200; echo   # JSON, а не редирект
```

`Caddyfile.example` включает `trusted_proxies` самого Caddy: с Caddy 2.5+
входящий `X-Forwarded-For` проверяемого прокси по умолчанию отбрасывается, и
judge не увидит утечку реального IP через XFF. `0.0.0.0/0 ::/0` здесь лишь
сохраняет **публичную входящую цепочку в Caddy**. Caddy дописывает фактический
адрес подключившегося, после чего judge независимо применяет собственный точный
`TRUSTED_PROXIES` к backend-сокету и выбирает первый недоверенный hop справа.
Это разные настройки; `/0` в списке judge по-прежнему запрещён. Backend должен
слушать loopback или изолированную Docker-сеть.

Для этого варианта `TRUST_CF=0`: Cloudflare здесь нет, а CF-заголовки легко
подделать. Тогда judge не берёт адрес клиента из `CF-Connecting-IP` или
`True-Client-IP`, но ищет в них реальный IP чекера, поэтому примеры пропускают их.

Если Cloudflare стоит **перед** Caddy, задайте `trusted_proxies` Caddy по
опубликованным диапазонам Cloudflare, ограничьте порты 80/443 адресами Cloudflare
или включите Authenticated Origin Pulls и установите `TRUST_CF=1`. В списке judge
всё равно остаётся фактический backend-адрес Caddy (в примере с бинарником —
loopback), а не предполагаемый диапазон Cloudflare. Проверьте IPv4 и IPv6 пути.

### nginx вместо Caddy

[`nginx.conf.example`](../nginx.conf.example) — аналогичная конфигурация с тем же
`location` для `/judge`, `/content`, `/headers` и `/ip` по обычному HTTP на
порту 80. Главное в ней:

```nginx
location ~ ^/(judge|content|headers|ip)$ { ... }   # порт 80, без редиректа
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

nginx дописывает адрес подключившегося к входящему XFF. При точном списке
backend peer judge выбирает первую недоверенную запись справа. `X-Real-IP`,
`Via` и `Forwarded` здесь **не добавляются**: judge считает их признаками прокси,
и каждая проверка выйдет `anonymous`. Если без них обойтись нельзя, перечислите
их в `EDGE_HEADERS` (например, `EDGE_HEADERS=x-real-ip`), чтобы не приписывать
проверяемому прокси.

В примере nginx в access log записывается путь без query. Применяйте то же
правило для журналов Caddy, CDN и других реверс-прокси: в query `/judge`
передаётся прямой IP проверяющего. В Docker `--healthcheck` использует
локальный порт мониторинга (`8001` по умолчанию), отдельно от лимита соединений
публичного порта. Публиковать порт мониторинга не нужно.

## Вариант Б — Cloudflare Tunnel (без Caddy и открытых портов)

```sh
cloudflared tunnel --url http://127.0.0.1:8000
```

Или используйте **Zero Trust → Networks → Tunnels → Create a tunnel** на сайте
Cloudflare. На вкладке **Public Hostname** задайте subdomain `check`, домен
`yourdomain.com` и service `http://127.0.0.1:8000`, если cloudflared и бинарник
judge работают на хосте. Для контейнеров — `http://proxpulse-judge:8000` и общую
`proxpulse-net`, создаваемую Compose:

```sh
# cloudflared 2026.11.2, multi-arch digest; обновляйте при апгрейде.
docker run -d --name cf-tunnel --restart unless-stopped \
  --network proxpulse-net \
  cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6 \
  tunnel --no-autoupdate run --token <TOKEN>
```

Существующий туннель подключается командой
`docker network connect proxpulse-net cf-tunnel`. Проверьте оба контейнера через
`docker network inspect proxpulse-net`. `localhost` внутри контейнера коннектора —
это сам коннектор, а не judge.

Для loopback между процессами хоста используйте
`TRUSTED_PROXIES=127.0.0.1/32,::1/128`. Для контейнера или опубликованного
Docker-порта — фактический peer/подсеть из inspect. Задайте `TRUST_PROXY=1` и
`TRUST_CF=1`; корректный CF-заголовок принимается только от разрешённого сокета.
Известные инфраструктурные заголовки Cloudflare исключаются из детекта
анонимности, а неизвестные `cf-*` проверяются на утечку `direct_ip`.

```sh
MYIP=$(curl -s https://api.ipify.org)
curl -s "http://check.yourdomain.com/judge?direct_ip=$MYIP" | head -c 300; echo
# ждём "anonymity":"elite"
```

Для анонимности хост должен отвечать по обычному HTTP: настройка Cloudflare
**Always Use HTTPS** (SSL/TLS → Edge Certificates) для него остаётся выключенной,
иначе каждый HTTP-запрос перенаправляется и чекер не получает вердикта.

## Render не поддерживается

Render исключён из поддерживаемых production-сценариев, а Blueprint удалён. Его
пути запросов не дают требуемой универсальной гарантии доверия
`CF-Connecting-IP`; редирект HTTP на HTTPS также исключает проверку анонимности.
Не обходите это широким списком доверия или CF-only режимом. Существующим
пользователям нужна [миграция с Render](migration-trusted-proxies.ru.md#миграция-с-render).

Универсальный DB-IP-образ можно использовать с другой контейнерной платформой
только при явной настройке её фактической топологии доверенных прокси, `$PORT` и
`/healthz`; ни одна hosted-платформа не считается доверенной автоматически.

## Базы сами обновляются? Нет

`scripts/download-dbip.sh` (без ключей) или `scripts/download-geolite2.sh`
(нужен `MAXMIND_LICENSE_KEY` из бесплатного аккаунта) — ручные: после скачивания
файлы размещаются в `./geo`, затем **требуется перезапуск контейнера** (гео-кэш
живёт в памяти, без рестарта новые файлы не подхватятся). Для автоматизации —
cron раз в месяц + рестарт:

```cron
0 4 3 * * cd /opt/proxpulse-judge && bash scripts/download-dbip.sh >/tmp/dbip.log 2>&1 && docker compose restart judge
```

В docker-compose каталог `./geo` смонтирован **read-only**, поэтому entrypoint
не может туда писать: скачивайте базы на хосте (`bash scripts/download-dbip.sh`)
или используйте `dbip-image`/публикуемый DB-IP-образ. Автоскачивание работает,
только если `GEO_DIR` доступен на запись (например, `docker run` без read-only
mount); иначе в лог пишется warning и сервис стартует без гео. Собственные файлы
(MaxMind или DB-IP) имеют приоритет — фолбэк срабатывает только когда валидных
`.mmdb` нет.

## Обслуживание: логи

Сервис пишет логи в stdout. Драйвер Docker `json-file` по умолчанию хранит их без
ограничения размера, поэтому в `docker-compose.yml` заданы лимиты (`max-size: 10m`,
`max-file: 3` — до ~30 МБ на контейнер). При запуске через compose дополнительная
настройка не требуется. Кроме того, сервис в compose работает с read-only корневой
ФС, без capabilities, с `no-new-privileges` и лимитом памяти 512 МБ.

Без Docker бинарник тоже пишет логи в stdout: под systemd их хранит и ротирует
journald (`journalctl -u proxpulse-judge`).
