# CLAUDE.md

Инструкции для Claude при работе с репозиторием SLeep.

## О проекте

SLeep — учебный проект для выпускной квалификационной работы (КФУ) на тему
**«Сервис для выявления уязвимостей и расследования инцидентов системы»**.

Это мультиарендная (multi-tenant) платформа для аналитиков SOC:

- агент собирает с Linux- и Windows-серверов факты о системе (пакеты, порты,
  процессы, конфигурацию, журналы, учётные записи);
- облако сопоставляет установленное ПО с CVE, группирует сырые записи в события
  и считает объяснимый риск;
- аналитик объединяет события и CVE в инцидент и расследует его по хронологии.

Две половины темы ВКР соответствуют двум частям продукта: **выявление
уязвимостей** — это CVE-находки, риск и безопасные проверки; **расследование
инцидентов** — события, инциденты, хронология и вердикт.

Перед содержательными изменениями прочитай документацию:

- `docs/product-plan.md` — цели, принятая архитектура, граница MVP и порядок
  этапов;
- `docs/cve-minimum.md` — **текущий этап**: минимальная рабочая версия раздела
  CVE (агент → приём снимков → сопоставление → приоритет → интерфейс), решения,
  контракты и критерии готовности;
- `docs/incident-investigation.md` — спецификация упрощённого расследования
  инцидентов (модель данных, хронология, подсказки, API, интерфейс);
- `docs/vulnerability-database.md` — база знаний об уязвимостях: источники,
  схема `vulndb`, алгоритм синхронизации, сравнение версий dpkg;
- `docs/self-hosting.md` — запуск и развёртывание.

## Текущее состояние

- **Текущий этап — раздел CVE** (`docs/cve-minimum.md`). Расследование
  инцидентов не начинаем, пока этап не закрыт по критериям раздела 1 этого
  документа. Задачи вне границы этапа (раздел 2) откладываются.
- **API** хранит данные в PostgreSQL: SQLAlchemy, Alembic (миграции
  `0001`–`0008`), seed демо-данных по флагу, `/ready`, тесты на изоляцию
  организаций. Ветка `feature/postgres-persistence` влита в `main` (PR #1).
- **Приём снимков** (шаг 1 раздела CVE) готов: контракт снимка версии 1
  (`InventorySnapshot` в `models.py`), токены устройств (`agent_tokens`,
  хранится SHA-256), `POST /v1/agent/snapshots` с gzip и лимитами, команда
  `python -m sleep_api.admin` (организации, устройства, токены). Приём только
  записывает снимок.
- **Сопоставление** (шаг 2) готово: `sleep_api.matcher` переводит ОС снимка в
  экосистему OSV, проверяет готовность базы знаний, одним пакетным запросом
  находит CVE и создаёт, обновляет, закрывает (`resolved_at`) и снова
  открывает `cve_findings` с причиной, уверенностью, доказательствами и
  рекомендацией; у устройства — `match_status` и `match_detail`. Статус
  устройства `online`/`offline` вычисляется из `last_seen_at`.
- **Пересчёт** (шаг 3) готов: сервис `matcher` в `compose.yaml`
  (`python -m sleep_api.matcher run`) раз в 15 с сопоставляет устройства с
  новым снимком и все устройства после обновления базы знаний; healthcheck по
  пульсу.
- **Вход аналитиков** готов (сделан раньше плана, `docs/cve-minimum.md`,
  после шага 5): e-mail и пароль (argon2id), сессия в HttpOnly-cookie
  `sleep_session`, организация и роль (`admin`/`analyst`) — из сессии.
  Учётные записи создаёт `python -m sleep_api.admin user create`; демо-seed
  добавляет `admin@sleep.local` и `analyst@sleep.local` с паролем
  `sleep-local-demo`. `basic_auth` в Caddy снят. Интерфейс: страница `/login`
  и личный кабинет `/account` (профиль, пароль и сессии; у администратора —
  устройства с токенами агентов и пользователи организации).
- **База знаний об уязвимостях** (`services/vulndb`) — готова: отдельный
  сервис загружает OSV (Debian, Ubuntu), EPSS и CISA KEV в схему PostgreSQL
  `vulndb` (своя история Alembic), обновляет их по расписанию и умеет отвечать,
  какие CVE затрагивают версию пакета (`sleep-vulndb lookup`). Работает под
  отдельной ролью БД `sleep_vulndb`; ревью закрыто, оставшиеся улучшения —
  в разделе 9 `docs/vulnerability-database.md`.
- **Seed** содержит снимок `prod-web-01` в формате версии 1 с исходными
  именами пакетов (`openssh 1:8.9p1-3ubuntu0.7`, уязвим к CVE-2024-6387) и
  ни одной CVE-находки: их создаёт `matcher`, когда база знаний загружена.
  Тестам находка нужна — её добавляет фикстура `api` в `tests/conftest.py`.
- **Агент на Go** (`agent/`) — не начат: в репозитории только пустые каталоги.
- **Приоритет и риск** (шаг 4) готовы: `sleep_api.risk` считает приоритет
  находки по формуле 6.5 с причинами, `matcher` записывает его в находку;
  риск устройства — максимум приоритетов активных находок, вычисляется при
  чтении.
- **Обработка данных** — кластеризация событий и план исправлений не начаты.
- **Расследование инцидентов** — специфицировано, не реализовано.
- **Веб-интерфейс** (шаг 5) берёт все данные из API: список устройств,
  вкладка `CVE` с поиском, фильтрами и страницами, карточка находки,
  свежесть базы знаний, состояния `match_status`, вкладка `Events`. Типы —
  из OpenAPI. Демо-данных в коде нет.

Если какое-то утверждение здесь расходится с кодом, верь коду и обнови этот
файл.

## Структура репозитория

```text
agent/                 Go-агент (пусто): cmd/sleep-agent, internal/{collector,config,transport}
apps/web/              Интерфейс аналитика: React 19, TypeScript, Vite 8, Tailwind 4, shadcn/ui
  app/app.tsx          Корень: AuthProvider и маршруты (/login, /account[/раздел], остальное — устройства)
  app/login.tsx        Страница входа; app/header.tsx — шапка, навигация и меню пользователя
  app/account/         Личный кабинет: profile, security (пароль, сессии), devices и users (только admin)
  app/page.tsx         Экран устройств: список устройств, устройство с вкладками
  app/cve-tab.tsx      Вкладка CVE: поиск, фильтры, страницы; cve-card.tsx — карточка находки
  app/devices.tsx      Список устройств, статус агентов и свежесть базы; events-tab.tsx, states.tsx
  lib/api/             client.ts (запросы с cookie и X-SLeep-CSRF), use-resource.ts (загрузка),
                       schema.d.ts (сгенерирован из services/api/openapi.json — не править)
  lib/auth.tsx         Кто вошёл (GET /v1/account), выход; 401 от API → страница входа
  lib/router.ts        Минимальный роутер на History API (useLocation, navigate)
  app/globals.css      Тема и CSS-переменные
  components/ui/       Сгенерированные компоненты shadcn (стиль base-nova, @base-ui/react)
  src/main.tsx         Точка входа Vite
services/api/          FastAPI
  src/sleep_api/
    main.py            Маршруты и зависимости: сессия → организация и роль, кабинет, приём снимков агента
    auth.py            Учётные записи, пароли (argon2id), вход, сессии, блокировка
    models.py          Pydantic-модели — контракт API и снимок агента версии 1
    agent.py           Токены агента, хеш содержимого снимка, чтение тела с лимитом и gzip
    admin.py           Команда администрирования: org create, user create/password/disable/enable, device create/token/revoke
    matcher.py         Сопоставление снимка с базой знаний → cve_findings; команды run, once, health
    risk.py            Приоритет находки по формуле 6.5 с причинами
    db_models.py       SQLAlchemy-модели
    repository.py      Доступ к данным (SqlRepository)
    database.py        Engine и сессии
    seed.py            Демо-данные
  openapi.json         Схема API для генерации типов фронтенда (python -m sleep_api.openapi)
  migrations/          Alembic
  tests/               pytest; conftest.py — фикстура api, support.py — помощники и SessionClient
services/vulndb/       Обновление базы знаний об уязвимостях (единственный сервис с выходом в интернет)
  src/sleep_vulndb/
    cli.py             Команды run, sync, status, lookup, health
    scheduler.py       Цикл обновления по интервалам, пульс для healthcheck
    sync.py            Запуск источника: одна транзакция (сеть — до неё), журнал sync_runs, блокировка
    sources/           osv.py (Debian, Ubuntu), epss.py, kev.py
    http.py            Скачивание: условные запросы, повторы, лимит размера
    lookup.py          Какие CVE затрагивают версию пакета
    debversion.py      Сравнение версий как в dpkg
    cvss.py            Базовый балл CVSS v3.1 по вектору
    db_models.py       Таблицы схемы vulndb
  migrations/          Alembic, версия в vulndb.alembic_version
  tests/               pytest; источники подменяются фейковым HTTP
deploy/Caddyfile       Единая точка входа: / → web, /api/* → api (тело до 1 МиБ); POST /api/v1/agent/snapshots — до 10 МиБ
deploy/postgres/vulndb-role.sql  Роль sleep_vulndb: владеет только схемой vulndb
compose.yaml           gateway (Caddy), web (nginx), api, matcher (образ API), vulndb, vulndb-init (создаёт роль), postgres
compose.dev.yaml       Только для разработки: PostgreSQL на 127.0.0.1:5432
docs/                  Документация продукта
```

## Команды

Полный стек (из корня):

```bash
cp .env.example .env
docker compose up --build -d      # http://localhost:8080, API: /api/docs
# С SLEEP_SEED_DEMO=true: admin@sleep.local или analyst@sleep.local, пароль sleep-local-demo
docker compose down
```

Без `POSTGRES_PASSWORD` и `VULNDB_DB_PASSWORD` в `.env` стек не запустится —
так задумано. Локально `SLEEP_SESSION_COOKIE_SECURE=false` (Safari не хранит
`Secure`-cookie на `http://localhost`); на сервере с HTTPS — `true`.

API (из `services/api`, нужен Python 3.12+):

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'           # ставит и sleep-vulndb из ../vulndb (не из PyPI)
pytest                             # unit-тесты и проверка миграций на SQLite
uvicorn sleep_api.main:app --reload
python -m sleep_api.openapi > openapi.json   # после изменения models.py или main.py, затем pnpm gen:api
```

Работа с БД (в основном compose PostgreSQL наружу не публикуется):

```bash
docker compose -f compose.yaml -f compose.dev.yaml up -d postgres   # БД на 127.0.0.1:5432
export SLEEP_DATABASE_URL='postgresql+psycopg://sleep:sleep@localhost:5432/sleep'
alembic upgrade head
python -m sleep_api.seed
alembic revision -m "описание"     # новая миграция, имя файла — см. ниже
python -m sleep_api.admin org create --id org-acme --name "ACME"
python -m sleep_api.admin user create --org org-acme --email anna@acme.example --name "Анна" --role admin  # печатает пароль (один раз)
python -m sleep_api.admin user password --email anna@acme.example   # новый пароль, сессии завершаются
python -m sleep_api.admin user disable --email anna@acme.example    # enable — обратно
python -m sleep_api.admin device create --org org-acme --id web-01   # печатает токен агента (один раз)
python -m sleep_api.admin device token --org org-demo --id prod-web-01  # новый токен, прежний отзывается
python -m sleep_api.admin device revoke --org org-demo --id prod-web-01
docker compose exec -T api python -m sleep_api.admin …              # то же в запущенном стеке
python -m sleep_api.matcher run                                   # цикл пересчёта (в стеке — сервис matcher)
python -m sleep_api.matcher once                                  # сопоставить все устройства один раз
python -m sleep_api.matcher once --org org-demo --device prod-web-01
SLEEP_TEST_DATABASE_URL='postgresql+psycopg://…/test_db' pytest   # тест миграций на PostgreSQL
```

Сервис базы уязвимостей (из `services/vulndb`, Python 3.12+):

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest                             # SQLite; HTTP-источники подменены, интернет не нужен
SLEEP_TEST_DATABASE_URL='postgresql+psycopg://…/test_db' pytest   # + PostgreSQL (суперпользователь; для test_role.py нужен psql)
sleep-vulndb sync --source kev     # разовое обновление (нужен интернет)
sleep-vulndb status                # источники и последний запуск каждого; --runs N — журнал
sleep-vulndb lookup --ecosystem Ubuntu:22.04:LTS --package openssh --version 1:8.9p1-3ubuntu0.6
docker compose exec vulndb sleep-vulndb status   # в запущенном стеке
```

Веб-интерфейс (из `apps/web`, Node 22.13+, pnpm). Версия pnpm закреплена в
`package.json` (`packageManager`), Dockerfile ставит именно её. Не убирай
закрепление: без него в образ попадает самая новая pnpm, и сборка ломается.
Обновляй версию осознанно, вместе с `pnpm-lock.yaml`.

```bash
pnpm install
pnpm dev        # Vite dev server; /api проксируется на 127.0.0.1:8000 (SLEEP_API_URL)
pnpm gen:api    # типы lib/api/schema.d.ts из ../../services/api/openapi.json
pnpm build      # tsc --noEmit + vite build
pnpm lint       # oxlint . (с проверкой типов)
pnpm format     # oxfmt
```

После изменений запускай тесты и линтер той части, которую менял.

## CI

Два workflow в `.github/workflows/`:

**`test.yml` (Test)** — на push в любую ветку и вручную (отдельного триггера
`pull_request` нет: PR показывает статусы push-прогонов своей ветки):

- `api` — `pytest` на Python 3.12 с сервисом PostgreSQL 16, включая проверку
  миграций на PostgreSQL (`SLEEP_TEST_DATABASE_URL`);
- `vulndb` — `pytest` сервиса базы уязвимостей на Python 3.12 с PostgreSQL 16
  (миграции в схеме `vulndb`, синхронизация, блокировки, роль `sleep_vulndb`
  через `psql`); интернет не нужен;
- `web` — `pnpm install --frozen-lockfile`, проверка, что `schema.d.ts`
  совпадает с `openapi.json` (`pnpm gen:api` + `git diff`), `pnpm lint`,
  `pnpm build`;
- `stack` — после `api`, `vulndb` и `web`: собирает весь `docker compose` с
  демо-данными и `SLEEP_VULNDB_SOURCES=none` (без внешних источников), ждёт
  `healthy` и проверяет через шлюз, что интерфейс, `/api/health` и `/api/ready`
  открыты, а API аналитика без сессии (и с одним `X-Organization-ID`) отвечает
  `401`; входит под демо-администратором (без CSRF-заголовка — `403`, неверный
  пароль — `401`), читает кабинет, устройства и пользователей; что
  `POST /api/v1/agent/snapshots` без токена получает `401` с `Bearer`, cookie
  сессии там не принимается, а с токеном, выпущенным через API, снимок
  принимается (`202`, повтор — `200`, gzip); что выход завершает сессию; что сервис `matcher`
  здоров и сам сопоставляет этот снимок, а `matcher once` в контейнере API на
  пустой базе знаний даёт `knowledge_base_not_ready`; затем
  проверяет `sleep-vulndb status` и `health` внутри контейнера и что роль
  `sleep_vulndb` — не суперпользователь, владеет схемой `vulndb` и не читает
  таблицы API.

**`publish.yml` (Publish)** — запускается событием `workflow_run`, когда Test
успешно завершился на push в `main`. Публикует ровно протестированный коммит
(`workflow_run.head_sha`) в GitHub Container Registry:
`ghcr.io/uni-999/sleep-api`, `ghcr.io/uni-999/sleep-vulndb` и
`ghcr.io/uni-999/sleep-web` с тегами
`<12 символов SHA>` и `latest`. Право `packages: write` есть только у этого
workflow; pull request'ы его не запускают. Публикации идут по одной
(`concurrency: publish`), чтобы `latest` указывал на последний push. Push в другие ветки
только тестируется, образы из них не публикуются.

Сервера пока нет, поэтому автоматического развёртывания (CD) нет. Когда
появится VM, задача деплоя добавится в `publish.yml` после публикации.

Новая функциональность должна проходить Test. Если меняешь способ запуска,
порты, логин или healthcheck, обнови смоук-тест в задаче `stack`. Имя
workflow `Test` используется в `publish.yml` — переименовываешь одно, меняй и
другое.

## Архитектурные инварианты

Не нарушай их без явного решения автора; если задача их затрагивает, сначала
предупреди.

1. **Изоляция организаций.** Каждый объект принадлежит `organization_id`.
   Каждый запрос к данным фильтруется по организации. Связи между таблицами
   задаются составными внешними ключами `(organization_id, …)`, чтобы БД сама
   запрещала ссылки между организациями. Чужой объект в API — `404`, а не `403`.
2. **Организация и роль — только из сессии.** Каждый маршрут аналитика
   зависит от `OrganizationId`/`CurrentPrincipal` (`main.py`), которые
   проверяют cookie `sleep_session`; заголовок `X-Organization-ID` не читается
   нигде. Без сессии отвечают только `/health`, `/ready`,
   `POST /v1/auth/login`, `POST /v1/auth/logout`, `/docs` и `/openapi.json`;
   эндпоинт агента защищает токен устройства (инвариант 11). Действия администратора (устройства, токены
   агентов, пользователи) — через `AdminPrincipal`. Изменяющие запросы
   требуют `X-SLeep-CSRF: 1`. Новый маршрут без этих зависимостей — ошибка.
   Эндпоинты агента перечисляются в `Caddyfile` поимённо (сейчас только
   `POST /api/v1/agent/snapshots`), без шаблонов вида `/api/v1/agent/*`.
3. **Никакого удалённого управления хостами.** Платформа отправляет агенту
   только декларативные задания из разрешённого списка (сейчас `probe = "safe"`),
   никогда — произвольные команды.
4. **Агент лёгкий.** Граф и тяжёлые вычисления — только в облаке.
5. **Детерминированность и объяснимость.** Расчёт риска, кластеризация событий и
   подсказки в инцидентах — правила, а не «чёрный ящик». Каждый результат
   возвращает причины и ссылки на доказательства.
6. **Доказательства не теряются.** Событие хранит `raw_record_refs`; CVE-находка
   хранит `evidence`. Находки не удаляются, а закрываются (`resolved_at`);
   если база знаний не готова или ОС не поддерживается, `matcher` находки не
   трогает.
7. **Производные значения не храним.** Счётчики CVE устройства
   (`cve_count`, `critical_cve_count`) вычисляются запросом из `cve_findings`
   (`SqlRepository._devices_with_cve_counts`, только активные находки). Не
   возвращай их в таблицу `devices`. Так же вычисляются риск устройства
   (`risk_score` — максимальный `priority_score` активных находок,
   `risk_finding` — находка, которая его задаёт) и статус `online`/`offline`
   (из `last_seen_at`). Хранится только приоритет самой находки: его пишет
   `matcher`.
8. **Внешние и внутренние ID.** В БД — UUID; в API — внешние идентификаторы
   (`prod-web-01`, `evt-01842`, `CVE-2024-6387`, `INC-0001`). Внутренние UUID
   наружу не отдаются.
9. **Выход в интернет — только у `vulndb`.** Он подключён к сети `egress`;
   API, PostgreSQL и веб остаются во внутренней сети `backend`. Новые внешние
   источники данных добавляются в `vulndb` (интерфейс `FeedSource`), а не в API.
   В БД `vulndb` работает под ролью `sleep_vulndb`, которой принадлежит только
   схема `vulndb`; не давай ей прав на `public` и не подключай его под
   владельцем БД.
10. **База знаний — общая и отдельная.** Таблицы `vulndb.*` — справочные данные
    для всех организаций, без `organization_id`; данные организаций туда не
    пишутся. У схемы своя история Alembic; таблицы API в `public` её не
    касаются, и наоборот. Обновление источника атомарно: данные, курсор и
    запись журнала фиксируются одной транзакцией. Сетевые запросы к
    источникам выполняются до её начала, а не внутри.
11. **Агент аутентифицируется токеном устройства.** Организация и устройство
    берутся только из токена; эндпоинты агента не читают `X-Organization-ID`.
    В БД хранится SHA-256 токена, сам токен показывается один раз. У
    устройства не больше одного активного токена. Токен проверяется до чтения
    тела запроса. Cookie сессии аналитика эндпоинты агента не принимают.
12. **Сессии аналитиков.** В БД — только SHA-256 токена сессии; cookie
    `HttpOnly`, `SameSite=Strict`, `Secure` (кроме локального http). Пароли —
    argon2id, не короче 12 символов. Неверный пароль, неизвестный e-mail и
    заблокированная учётка дают при входе одинаковый ответ (`401`); `429` —
    только лимит неудачных попыток с одного адреса (`auth.login_throttle`, в
    памяти процесса API). Неверный текущий пароль при его смене считается в
    ту же блокировку. Завершённые сессии удаляются через 30 дней. Смена пароля завершает остальные сессии,
    отключение учётной записи — все. Администратор не может понизить или
    отключить себя. Учётные записи создаются только командой
    `sleep_api.admin` (саморегистрации нет).

## Соглашения по коду

### Бэкенд

- Python 3.12+, аннотации типов везде, `StrEnum` для перечислений,
  `datetime.now(UTC)` — только aware-время.
- `models.py` — контракт API (Pydantic); `db_models.py` — хранение
  (SQLAlchemy). Не возвращай ORM-объекты из маршрутов: преобразуй их в
  репозитории.
- Зависимости FastAPI оформляются через `Annotated[..., Depends(...)]`, как в
  `main.py`.
- База знаний об уязвимостях читается из API только через пакет
  `sleep-vulndb` (`services/vulndb`, функции чтения `lookup` и модели
  `db_models`), а не копией его кода. Пакет подключён ссылкой на каталог, не
  из PyPI. Поэтому образ API собирается из корня репозитория: новый файл,
  который копирует `services/api/Dockerfile`, нужно разрешить в
  `services/api/Dockerfile.dockerignore`.
- Ограничения домена (допустимые статусы, диапазоны) дублируются в БД через
  `CheckConstraint` — так сделано для существующих таблиц.

### Миграции

- Имя файла: `YYYYMMDD_NNNN_short_name.py`, `revision = "YYYYMMDD_NNNN"`.
- Используй `op.batch_alter_table`, чтобы миграции работали и на SQLite.
- Обязательно пиши `downgrade()`.
- Модели и миграции должны совпадать: `test_migration_chain_on_sqlite` выполняет
  `upgrade head`, `alembic check` и `downgrade base`.

### Тесты

- Тест API поднимает SQLite в памяти с `PRAGMA foreign_keys=ON`, seed и одной
  тестовой находкой (фикстура `api` в `tests/conftest.py`; база —
  `support.memory_engine()`).
- Клиент тестов — `support.SessionClient`: заголовок `X-Organization-ID` в
  запросе теста он заменяет cookie настоящей сессии тестового аналитика этой
  организации (и CSRF-заголовком). Сам API этот заголовок игнорирует —
  проверки входа и прав пишутся с явной cookie, как в `test_auth.py`.
- Тесты `vulndb` не ходят в интернет: фикстура `feeds` (`tests/conftest.py`)
  отдаёт фейковые ответы OSV, EPSS и KEV через `httpx.MockTransport`. На SQLite
  схема `vulndb` снимается через `schema_translate_map`.
- Для каждой новой сущности, принадлежащей организации, добавляй тест, что её
  нельзя прочитать или связать из другой организации — через API и напрямую
  через БД (`IntegrityError`).

### Фронтенд

- React 19 + TypeScript strict, Vite, Tailwind CSS 4, shadcn/ui на
  `@base-ui/react`, иконки `lucide-react`. Импорты через алиас `@/`.
- Тексты интерфейса — на русском.
- `components/ui/*` генерирует shadcn: не правь их вручную без необходимости,
  добавляй новые через `pnpm dlx shadcn add …`.
- `pnpm lint` проверяет весь проект (`oxlint .`); сгенерированный код
  (`components/ui`, `hooks`, `lib/api/schema.d.ts`) исключён в
  `.oxlintrc.json`.
- Типы данных API не пишутся руками: они берутся из `lib/api/schema.d.ts`
  через `lib/api/client.ts`. Все запросы идут через `request()` в
  `client.ts`: он шлёт cookie и `X-SLeep-CSRF`, а на `401` сообщает
  `lib/auth.tsx`, и интерфейс уходит на `/login`. Изменил контракт API — обнови
  `services/api/openapi.json`, затем `pnpm gen:api`.
- Данные загружаются хуком `useResource` (`lib/api/use-resource.ts`):
  загрузка, ошибка, обновление. Если сопоставление не прошло
  (`match_status` не `ok`), не показывай нули: «—» и причина.
- Форматирование: oxfmt, одинарные кавычки, ширина строки 80.

## Документация и язык

- Общайся с автором на русском.
- `docs/product-plan.md`, `docs/self-hosting.md` и README написаны на английском,
  `docs/incident-investigation.md` — на русском. При правке сохраняй язык файла.
- Принятые продуктовые решения фиксируй в `docs/`, а не только в коде.
  Изменилась архитектура или граница MVP — обнови `product-plan.md`.
- Текст ВКР (пояснительная записка) — на русском. Документы в `docs/` — основа
  для её глав.

## Git

- Основная ветка — `main`; новая работа — в `feature/<кратко>`.
- Сообщения коммитов — на русском, в прошедшем времени, кратко
  («Добавил таблицы инцидентов»).
- Не коммить `.env` и секреты; пароль БД в `.env.example` — только для
  локального запуска.
- Ничего не пушь и не вливай ветки без просьбы автора.

## Что не трогать

- `apps/web/.wrangler`, `.vinext`, `.openai`, `.git.sites-backup` — остатки
  прежнего развёртывания на ChatGPT Sites / Cloudflare. Они в `.gitignore` и не
  используются; удалять только по просьбе автора.
- `apps/web/public/og.png` — картинка для превью ссылок.

## Ближайшие задачи

Этап «Раздел CVE» (`docs/cve-minimum.md`, раздел 7) — по порядку (этапы 0–5
закрыты):

1. ✅ Контракт снимка версии 1, токены устройств, `POST /v1/agent/snapshots`,
   маршрут агента в Caddy, исправленный seed.
2. ✅ Сопоставление снимка с базой знаний → `cve_findings` (upsert и закрытие,
   доказательства, `match_status`).
3. ✅ Процесс `matcher`: пересчёт при новом снимке и после обновления базы.
4. ✅ Приоритет находки и риск устройства.
5. ✅ API для интерфейса и подключение `apps/web` к API.
   ✅ Вне плана: вход аналитиков и личный кабинет.
6. Go-агент (можно вести параллельно с 2–5 после шага 1).
7. Сквозной тест в CI и демонстрация на ВМ.

После этапа — расследование инцидентов по `docs/incident-investigation.md`
(раздел «Этапы реализации»). Отдельная роль БД для API с правом только читать
`vulndb` — в конце этапа CVE, если останется время.
