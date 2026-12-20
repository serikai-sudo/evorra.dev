# CLAUDE.md — evorra.dev

**evorra.dev** (внутренний namespace пакетов — `@mcpshield/*`) — self-hosted платформа (air-gapped, в контуре банка): компилирует политику доступа ИБ из естественного языка в Cedar (deny-by-default), генерирует под неё безопасный MCP-сервер, прогоняет атакующие тесты и выдаёт доказательную базу для регулятора.
Архитектура: [`docs/architecture.md`](docs/architecture.md) — документ добавляется отдельным шагом; до его появления источник истины — этот файл.

Приоритеты при любом решении: **безопасность → детерминизм → проверяемость → фичи**.

---

## 1. Окружение

| Что              | Версия                 | Откуда берётся                                                                 |
| ---------------- | ---------------------- | ------------------------------------------------------------------------------ |
| Node.js          | 24 LTS (`>=24.11 <25`) | `.nvmrc`, `engines` в корневом `package.json`, `engine-strict=true` в `.npmrc` |
| pnpm             | 9.15.9                 | `packageManager` → `corepack enable`                                           |
| Docker + Compose | любой актуальный       | только для локального Postgres                                                 |

Node 20 не используется: EOL с 30.04.2026.

Первый запуск:

```bash
corepack enable
pnpm install
cp .env.example .env        # заменить плейсхолдеры; .env никогда не коммитится
pnpm db:up && pnpm db:migrate
pnpm dev
```

## 2. Команды (из корня)

| Команда                             | Что делает                                                                                               |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `pnpm dev`                          | `turbo run dev`: control-plane на `127.0.0.1:3000`, api на `127.0.0.1:4000` (tsc --watch + node --watch) |
| `pnpm build`                        | `turbo run build` (`dependsOn: ^build`, кэш `.next/**`, `dist/**`)                                       |
| `pnpm typecheck`                    | `tsc --noEmit` во всех воркспейсах (control-plane: `next typegen && tsc --noEmit`)                       |
| `pnpm lint`                         | ESLint (flat config из `@mcpshield/config`) во всех воркспейсах                                          |
| `pnpm test`                         | unit-тесты (Vitest). Независимы от build                                                                 |
| `pnpm test:e2e`                     | Playwright smoke; turbo сам собирает api и control-plane перед запуском                                  |
| `pnpm format` / `pnpm format:check` | Prettier write / check                                                                                   |
| `pnpm db:up` / `pnpm db:down`       | Postgres 16 из `packages/db/docker-compose.yml` (креды из `.env`)                                        |
| `pnpm db:generate`                  | `drizzle-kit generate` — SQL-миграция из схемы (`--name <name>`, без `--`)                               |
| `pnpm db:migrate`                   | `drizzle-kit migrate` — применить миграции к `DATABASE_URL`                                              |
| `pnpm changeset`                    | описать изменение для версии/CHANGELOG                                                                   |

Фильтр по пакету: `pnpm --filter @mcpshield/<name> <script>` или `pnpm turbo run <task> --filter=<name>`.

**Гейт (= CI, `.github/workflows/ci.yml`)**: `pnpm install --frozen-lockfile` → `typecheck` → `lint` → `format:check` → `test` → `build` → `test:e2e`. Работа считается сделанной, только когда весь гейт зелёный локально.

## 3. Карта воркспейсов

| Пакет                        | Путь                           | Ответственность                                                                                                                                                                                       | Статус                                                  |
| ---------------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| `@mcpshield/control-plane`   | `apps/control-plane`           | UI ИБ-службы (Next.js 15 App Router, React 19, Tailwind v4, shadcn) и живая композиция: MCP-эндпоинт с identity, audit-цепочкой, метриками и чекпойнтами                                              | 4 экрана MVP + живой сервер (см. раздел 7)              |
| `@mcpshield/api`             | `apps/api`                     | Backend API, NestJS 11 (CommonJS)                                                                                                                                                                     | `GET /health`                                           |
| `@mcpshield/config`          | `packages/config`              | `tsconfig.base.json`, ESLint flat config, Prettier, `parseEnv` (zod)                                                                                                                                  | готов                                                   |
| `@mcpshield/db`              | `packages/db`                  | Drizzle-схема, миграции, клиент Postgres, `canonicalizeSlug`                                                                                                                                          | + чекпойнты, операторы, версии политик, 8 таблиц Agents |
| `@mcpshield/ui`              | `packages/ui`                  | Дизайн-система: закрытая палитра и шкала (`src/styles/{tokens,typography}.css`), `cn`/`focusRing`, примитивы (Button, Field, Alert, Badge, Tabs, Tooltip, CopyButton, TableScroll, Section, Facts, …) | фундамент 2A (см. раздел 7)                             |
| `@mcpshield/policy-engine`   | `packages/policy-engine`       | PDP: вычисление Cedar-политик, deny-by-default, fail-closed                                                                                                                                           | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/policy-compiler` | `packages/policy-compiler`     | Естественный язык → Cedar: проверка intent модели, рендер, верификация                                                                                                                                | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/server-factory`  | `packages/server-factory`      | Генерация MCP-серверов под политику; привязка подписанного tool-манифеста при конструировании                                                                                                         | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/pep`             | `packages/pep`                 | PEP: PDP policy-engine в worker thread (дедлайн, crash-safety), примитивы дедлайна и лимита параллелизма для портов; изолирован под переписывание на Go                                               | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/audit`           | `packages/audit`               | Append-only, tamper-evident аудит-лог; подписанные чекпойнты как якорь цепочки                                                                                                                        | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/egress-guard`    | `packages/egress-guard`        | Контроль исходящего трафика сгенерированных серверов: решения deny-by-default над `NetworkPolicySpec`                                                                                                 | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/security-gate`   | `packages/security-gate`       | Атакующие тесты, release-гейт                                                                                                                                                                         | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/security-ir`     | `packages/security-ir`         | Security IR: единое представление, lowering в Cedar и БД, cross-layer, tool-манифест                                                                                                                  | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/evidence`        | `packages/evidence`            | Evidence Passport и подпись tool-манифеста: самопроверяемые пакеты доказательств                                                                                                                      | ядро v1 (см. раздел 7)                                  |
| `@mcpshield/connectors`      | `packages/connectors`          | Интеграции с системами банка                                                                                                                                                                          | stub                                                    |
| `@mcpshield/identity`        | `packages/identity`            | Identity & delegation: Ed25519 identity-токены агентов, доверенный resolver личности, запрет token passthrough; операторские токены, TOTP, RBAC-resolver и секреты аккаунтов                          | ядро v1 (см. раздел 7)                                  |
| —                            | `deploy/docker`, `deploy/helm` | Образы и Helm-чарт для air-gapped развёртывания                                                                                                                                                       | README-плейсхолдер                                      |

Новые пакеты не создаются без явного решения. Сначала — расширить существующий.

Compose-проект `packages/db/docker-compose.yml` исторически называется `mcpshield-db`, и `.env.example` использует логин/базу `mcpshield`. Новое название придёт отдельным шагом с миграционным warning (`docker compose -p mcpshield-db down -v`), чтобы не осиротить локальные volume-ы с данными.

### Как пакеты потребляют друг друга (ограничение шага 0)

- Библиотеки в `packages/*` — **source-only internal packages**: `exports` указывают на `./src/*.ts`, build-шага нет. Их компилирует потребитель: Next (`transpilePackages`), Vitest, drizzle-kit.
- `apps/api` — CommonJS-рантайм (`node dist/main.js`) и **не может** импортировать source-only пакеты в рантайме. Поэтому env api валидируется локально (`apps/api/src/env.ts`) с той же семантикой, что `parseEnv`.
- Когда api начнёт использовать `@mcpshield/db` (или другой пакет), этому пакету добавляется build (`tsc` → `dist`, `exports` с `types` → src) — отдельным шагом, не обходными путями.
- Единственный build-артефакт среди `packages/*` — `packages/pep/dist/worker.mjs`: entry воркера, собранный esbuild (`pnpm --filter @mcpshield/pep build` = `node src/build-worker.ts`, Node 24 исполняет `.ts` нативно). Нужен потому, что Node не загрузит воркер из TypeScript с extensionless-импортами policy-engine; бандл инлайнит исходники pep и policy-engine, external остаются только `@cedar-policy/cedar-wasm` (читает `.wasm` через `__dirname`) и `zod`, которые резолвятся из `packages/pep/node_modules` — поэтому pep объявляет их прямыми зависимостями. Главный вход pep (`exports["."]`) по-прежнему source-only; `exports["./worker"]` указывает на бандл. Тесты pep собирают бандл сами (`globalSetup`) и от `turbo build` не зависят.
- Subpath-входы с ролью в имени: `@mcpshield/pep/primitives` (рантайм, без Cedar и воркера), `@mcpshield/pep/testing` (только тесты потребителей: сборка бандлов, faulty-Cedar-воркер), `@mcpshield/server-factory/hardened` (композиция с worker-PDP; не в index, чтобы webpack control-plane не встретил `import.meta.url` воркера). **Цикл в графе пакетов запрещён даже через devDependencies**: turbo при `dependsOn: ["^build"]` отвечает ошибкой на `turbo run build` — тест композиции живёт у пакета, который и так зависит от второго.

## 4. Код-стайл

- **TypeScript strict** везде: `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitOverride`, `noImplicitReturns`, `noPropertyAccessFromIndexSignature` (`process.env["X"]`, не `process.env.X`). Источник — `packages/config/tsconfig.base.json`; воркспейсы только `extends` и переопределяют то, что требует фреймворк.
- **`any` запрещён**: `no-explicit-any` + все `no-unsafe-*` = error (`typescript-eslint` `strictTypeChecked`). Неизвестные данные — `unknown` + zod.
- **Только named exports.** Default export разрешён исключительно там, где его требует фреймворк/инструмент (список в `packages/config/eslint/base.js` → `frameworkDefaultExportFiles`):
  - Next.js special files: `src/app/**/{page,layout,loading,error,not-found,forbidden,template,default,global-error}.tsx`. `forbidden.tsx` — файл, который Next 15.5 рендерит на `forbidden()` при `experimental.authInterrupts: true` (шаг 2A: реальный HTTP 403 внутри shell вместо `notFound()` для роли, которой экран не положен); имя задаёт роутер, поэтому он в списке на тех же правах, что `not-found`;
  - конфиги инструментов: `*.config.{ts,js,mjs}`, `eslint.config.js`, `packages/config/prettier/index.js`;
  - `e2e/global-setup.ts`: Playwright загружает его по пути и вызывает default export.
    Расширять список можно только с обоснованием здесь.
- **kebab-case** для файлов и папок (`eslint-plugin-check-file`). Средние расширения допустимы: `health.controller.ts`, `slug.test.ts`.
  Исключение — папки `apps/control-plane/src/app/**`: там пресет `NEXT_JS_APP_ROUTER_CASE` (динамические сегменты `[id]`, группы, private folders), потому что имена задаёт роутер Next. Остальные папки `src` и `e2e` — kebab-case.
- **zod на всех границах ввода**: env (`parseEnv` / локальная схема в api), HTTP-тела, ответы внешних сервисов, файлы конфигурации. Парсинг — fail closed: невалидно → ошибка/`down`, никогда не «подставить что-нибудь».
- Ошибки env содержат **только имена переменных**, никогда значения.
- Логирование: Nest `Logger` в api; `console.*` запрещён линтером.
- **Без длинного тире (U+2014) в тексте интерфейса**: подписи, подсказки, плейсхолдеры, опции, кнопки, сообщения исходов и валидации, подписи сигналов. Вместо него двоеточие, запятая, точка, скобки или другая формулировка; пустое значение читается «none» или «n/a». Комментарии, commit-сообщения и этот файл интерфейсом не являются. Держит `apps/control-plane/src/design-system.test.ts`: все не-тестовые `.ts/.tsx` control-plane и `packages/ui` с вырезанными комментариями.
- Тесты: Vitest рядом с кодом (`*.test.ts`), Playwright в `apps/control-plane/e2e`. Тесты детерминированы: без сети, без реального времени/рандома без фиксации, без retries.
- Версии зависимостей пинятся точно (`save-exact`); общие — через `catalog:` в `pnpm-workspace.yaml`.
- Импорты внутри control-plane — через алиас `@/` (`src/`).

## 5. Правила безопасности

1. **Deny-by-default во всём, что касается доступа**: политики, роуты, сеть, CORS, порты. Нет явного разрешения → запрещено. Сервисы по умолчанию слушают `127.0.0.1`, порт Postgres привязан к loopback.
2. **Никаких секретов в коде, тестах, фикстурах и коммитах.** Конфигурация — только env; шаблон — `.env.example` с плейсхолдерами. `.env*` (кроме `.env.example`) в `.gitignore`. Секреты не имеют дефолтов (`DATABASE_URL` обязателен).
3. **Любое действие, меняющее доступ или данные, логируемо** (кто, что, когда, результат). На шаге 0 таких действий нет; с появлением — через `@mcpshield/audit`, не через ad-hoc логи. Миграции применяются только `pnpm db:migrate` (drizzle пишет журнал в `drizzle.__drizzle_migrations`); ручной SQL в БД запрещён.
4. **Детерминизм важнее «умности»**: одинаковый вход → одинаковый выход. Никаких эвристик там, где можно правило; LLM-шаги (будущий `policy-compiler`) — только с формальной верификацией результата.
5. **Air-gapped по умолчанию**: никакой сети на этапе build/runtime. Не использовать `next/font/google`, CDN, удалённые схемы/конфиги в рантайме. Телеметрия инструментов отключена (`NEXT_TELEMETRY_DISABLED`, `TURBO_TELEMETRY_DISABLED`, `DO_NOT_TRACK`).
6. **Supply chain**: install-скрипты зависимостей запрещены, кроме whitelist `pnpm.onlyBuiltDependencies` (сейчас только `esbuild`). Lockfile обязателен, CI — `--frozen-lockfile`. GitHub Actions пинятся по commit SHA. Docker-образы — по digest.
7. Fail closed: таймаут, ошибка парсинга, недоступность зависимости → отказ/`down`, а не молчаливый успех.

## 6. Anti-patterns (не делать)

- Не использовать `any`, `as any`, `@ts-ignore`, `eslint-disable` без конкретного правила и причины.
- Не плодить новые компоненты/файлы/пакеты, если можно отредактировать существующий.
- Не добавлять зависимости без необходимости; предпочитать стандартную библиотеку Node и то, что работает offline/air-gapped. Пример: api собирается чистым `tsc`, без `@nestjs/cli` (webpack и сотни транзитивных пакетов).
- Не ставить `console.log` в прод-код.
- Не писать длинное тире в строке, которую видит пользователь (см. §4).
- Не класть бизнес-логику (политики, генерацию серверов, аудит) в скелетные шаги и в UI/контроллеры.
- Не хардкодить креды, URL окружений, токены — только env + `.env.example`.
- Не отключать проверки ради зелёного гейта (skip тестов, `ignoreBuildErrors`, ослабление tsconfig).
- Не коммитить сгенерированное (`dist`, `.next`, `next-env.d.ts`), кроме миграций `packages/db/migrations`.
- Не править применённые миграции — только новая миграция.

## 7. Архитектурные решения

| Решение                                      | Почему                                                                                           |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Монорепо pnpm 9 + Turborepo 2                | Один lockfile, общий конфиг, кэш задач; `catalog:` для единых версий                             |
| Весь код на TypeScript на этапе MVP          | Один язык, общие типы между UI, API и генерацией серверов                                        |
| Cedar — движок политик                       | Формальная семантика, анализируемость, deny-by-default, проверяемость для регулятора             |
| Drizzle ORM + PostgreSQL 16                  | SQL-first, явные SQL-миграции в git (ревьюятся как код), без runtime-магии                       |
| PEP изолирован (`packages/pep`)              | Горячий путь enforcement; узкий контракт, чтобы переписать на Go без изменения остальных пакетов |
| NestJS 11 (CJS) для api                      | Зрелая DI/модульность; CJS — без ESM-сюрпризов на шаге 0                                         |
| Next.js 15 App Router + Tailwind v4 + shadcn | Server Components по умолчанию; shadcn-компоненты живут в `packages/ui`                          |
| Node 24 LTS                                  | Поддержка до 04.2028; Node 20 в EOL                                                              |
| ESLint 10                                    | ESLint 9 снят с поддержки                                                                        |

### policy-engine (PDP): где он строже Cedar

`@cedar-policy/cedar-wasm` 4.15.0 подключается через вход `/nodejs` (WASM читается с локального диска). Публичный контракт нейтрален: Cedar-типы наружу не выходят. Факты ниже проверены на закреплённой сборке и закрыты тестами в `packages/policy-engine/src/engine.test.ts`:

- Cedar не требует, чтобы сущности существовали (несуществующий принципал проходит `permit(principal, action, resource)`), и принимает дубликаты. PDP отказывает: `unknown_entity`, `duplicate_entity`.
- Cedar пропускает политику, упавшую в рантайме (`forbid` с переполнением → allow). PDP отказывает при любой ошибке вычисления: `evaluation_error`.
- Cedar дословно выводит в ошибках контекст и значения атрибутов. Поэтому в diagnostics идут сообщения Cedar только о схеме и политиках, для ошибок запроса и вычисления текст фиксированный.
- Открытые record (`additionalAttributes`) в Cedar 4.15 не поддерживаются. Аргументы инструментов объявляются через `buildAuthzSchemaV1(spec)` как закрытый record: необъявленный аргумент → deny.
- zod 4 `z.record()` молча отбрасывает собственный ключ `__proto__`. Такой ввод отвергается до разбора (`hasNoOwnProtoKey`), чтобы PDP оценивал тот же объект, что держит вызывающий.
- WASM-сборка Cedar рекурсивна по глубине выражения и при переполнении стека делает **trap**, после которого экземпляр в процессе испорчен. Порог — от ~109 вложенных скобок или ~307 звеньев цепочки `+`/`.`/`if`, то есть уже ~300 байт. Поэтому до любого вызова Cedar действуют лексические лимиты: вложенность ≤ 16, цепных операторов ≤ 128 на политику, вложенность схемы ≤ 16 (`policy_too_complex`). Запас до порога ≥ 1,5×, подтверждён тестом `policy-limits.test.ts`. Если trap всё же случится (`RuntimeError`/`RangeError`), бэкенд помечается как сломанный: все движки отвечают deny, `createPolicyEngine()` отклоняется, восстановление — только рестарт процесса. Изоляция Cedar в worker реализована в `pep` (pep.1, см. ниже): там trap стоит один deny и респаун воркера, а не рестарт процесса.
- Вход сначала копируется в plain-data снимок: только собственные enumerable data-свойства, прототипов нет, getter-ы не вызываются, строки — корректный UTF-16. Ключи `context.arguments` (данные вызывающего) в diagnostics не выводятся.
- Ответ Cedar тоже не принимается на веру: каждый reason обязан быть ID политики из bundle, а allow без reasons → deny.
- Любой вызов `authorize` проходит: снимок → zod → проверка сущностей → лимиты сложности → разбор схемы → разбор каждой политики → strict-валидация → `isAuthorized` с `validateRequest: true` → сверка reasons. Allow — только явный и без ошибок.
- **Вторая модель — admission v1** (`admission-schema-v1.ts`, `buildAdmissionSchemaV1()`): standalone-схема, не склеенная с tool-call v1. Принципал `Application` (`bin`, `country`, `kzBvuOutcome`, `ofacOutcome`, `emailDomainOutcome` — все `String`; последний добавлен миграцией `0017`, см. «admissions: коллектор `email_domain`»), ресурс `Platform` (`deploymentId`), действие `approveAdmission`, контекст `{snapshotDate}`. Один `createPolicyEngine`, один конвейер `authorize`; `AuthzRequest = ToolCallAuthzRequest | AdmissionAuthzRequest`. `AuthzAction` **не** расширен: это словарь tool-call модели, который policy-compiler зеркалит исчерпывающе, и компилятор не должен предлагать admission-правила; литерал живёт в `AdmissionAction`. Исходы — строки, а не enum схемы: неизвестное значение (`"maybe"`) доходит до политики и получает deny по политике, а не `request_error`. `ADMISSION_EXAMPLE_POLICY` — единственная рукописная политика (allow ⟺ `kzBvuOutcome == "match" && ofacOutcome == "no_match" && emailDomainOutcome == "corporate"`), NL-компилятор для admission — отдельная работа. **Строже Cedar:** Cedar принимает NUL, C0/C1, bidi и невидимые символы в строковых атрибутах, и пример-политика, читающая только два исхода, давала allow на `bin` с NUL (измерено); поэтому все admission-атрибуты и `snapshotDate` проходят `isAdmissionSafe` (копия правила policy-compiler/security-ir — зависеть от них движок не может) → `invalid_bundle`/`invalid_request` с путём, значение не выводится. tool-call `text` не менялся. Расширение `AuthzRequest` потребовало сужения типов у потребителей, читающих tool-call поля: `ToolCallAuthzRequest` в тестовых рекордерах server-factory и матрице pep, guard-ы в трёх атаках security-gate (admission-запрос в tool-call PDP: `forged-label` → нарушение, у двух других свойство выполнено буквально). Тесты: `admission-schema-v1.test.ts` (8), `admission-authorization.test.ts` (47, включая полную матрицу 4 × 4 × 5 исходов, где allow ровно один). **Ловушка turbo:** у `typecheck` нет `dependsOn: ["^typecheck"]`, поэтому кэш зависимого пакета не инвалидируется правкой типов в policy-engine — локально проверять `--force` или `tsc` в пакете.

### policy-compiler: модель только предлагает

Конвейер `compile(requirement, context)` никогда не бросает. Наружу выходят только политики, прошедшие `engine.validate`:

1. Снимок plain-data (`snapshotPlainData` из policy-engine) + zod для requirement и словаря `CompilerContext`. Дубликаты в словаре и конфликт типов одноимённых аргументов → `invalid_input`, модель не вызывается.
2. `buildAuthzSchemaV1` от объединённых аргументов инструментов. Аргумент `required`, только если он объявлен и обязателен во всех инструментах (закрытый record v1 общий для всех).
3. Вызов `LanguageModel.propose` (недоверенный порт) с замороженной копией словаря. Исключение → `model_failure`.
4. Снимок + zod ответа (`invalid_proposal`). Ссылки вне словаря → `unknown_reference`. Несогласованность (`inconsistent_intent`): неприменимая пара action/resource (Cedar дал бы только warning, и `forbid` молча не срабатывал бы), несовместимый тип ограничения, противоречивые границы, `hourRange` from ≥ to.
5. Детерминированный рендер (`render.ts`): множества сортируются и дедуплицируются, порядок условий фиксирован, ID `forbid-NNNN`/`permit-NNNN` назначаются по отсортированному тексту. Строки экранируют `\` и `"`; управляющие, bidi- и невидимые символы отвергаются на входе.
6. Один проход `engine.validate`, без скрытых повторов. Любое предупреждение движка по `forbid-*` → `rejected`: такой запрет может не сработать. Сообщения движка в `rejected` заменяются фиксированным текстом, потому что они цитируют литералы политики. `clarification` → `needs_clarification` без политик.

Семантика, закреплённая регрессионными тестами по итогам ревью:

- `in` только на скалярных аргументах; на `set<…>` → `inconsistent_intent` (у «подмножества» и «пересечения» есть обходы).
- Невыполнимые ограничения (пересечение `eq`, всех `in` и интервала `gte`/`lte` пусто) → `inconsistent_intent`.
- `branchMatchesOnBehalfOf` принимает только `true`.
- Отсутствующий аргумент: в `permit` ограничение не выполняется; в `forbid` на аргументе, обязательном для инструмента, отсутствие считается нарушением (`if has … then … else true`).
- В путях диагностик выводятся только имена полей схемы и индексы, остальные ключи заменяются на `[key]`.

Рендер Cedar в policy-engine не кладём.

**Prompt** — `src/prompt/builder.ts` (`buildModelPrompt`): чистая детерминированная функция. Без I/O, времени и состояния, результат инвариантен к порядку словаря. system — только инструкции; user — только данные: VOCABULARY и REQUIREMENT, каждый одной строкой JSON, bidi- и невидимые символы экранированы. Транспорты только переносят то, что он строит.

**Адаптер модели** `createOpenAiCompatibleModel` (`src/models/openai-compatible.ts`) — чистый транспорт: `POST {base}/chat/completions` к OpenAI-совместимому серверу **внутри контура** (vLLM/Ollama/TGI). Облачных API нет. Детали:

- **Env** (`OpenAiCompatibleModelEnvSchema`, читает вызывающий через `parseEnv`): `MCPSHIELD_MODEL_BASE_URL` (`https`, либо `http` только на `127.0.0.1`/`localhost`; без кредов, query, fragment и завершающего `/`), `MCPSHIELD_MODEL_API_KEY`, `MCPSHIELD_MODEL_NAME`, `MCPSHIELD_MODEL_TIMEOUT_MS` (1000..300000, по умолчанию 30000), `MCPSHIELD_MODEL_MAX_RESPONSE_BYTES` (1024..4194304, по умолчанию 262144).
- **Запрос:** `stream: false`, `temperature: 0`, `response_format: json_schema` (`strict`). Схема генерируется `z.toJSONSchema` из того же `proposalSchema`, которым компилятор проверяет ответ. `redirect: "error"`; Node `fetch` не читает `HTTP(S)_PROXY`, запрос идёт напрямую.
- **Отказы:** ретраев и backoff нет. Любая ошибка — `Error` с фиксированным кодом (`model_timeout`, `model_network_error`, `model_unauthorized`, `model_rate_limited`, `model_http_<status>`, `model_invalid_content_type`, `model_invalid_json`, `model_empty_response`, `model_response_too_large`, `model_invalid_config`, `model_invalid_request`) без URL, ключа и тел. Ответ отдаётся как есть: форму проверяет `compiler.ts`.

### server-factory: политика становится сервером

`createPolicyEnforcedMcpServer(config)` берёт `{ policies, schema }` из `CompileResult`, словарь инструментов, PDP и три порта (upstream, principal resolver, audit sink) и возвращает `McpServer`. Каждый `tools/call` проходит PDP и audit до вызова реальной реализации.

- **SDK — `@modelcontextprotocol/server@2.4.0`** (официальная v2): +2 пакета, только zod и `@modelcontextprotocol/core`. У `@modelcontextprotocol/sdk` v1 их 95, включая express и hono. В v2 `Server` помечен `@deprecated`, поэтому `McpServer` создаётся без capabilities, `tools: {}` регистрируется через `mcp.server`, а хендлеры `tools/list` и `tools/call` — собственные. `registerTool` и `capabilities.tools` в конструкторе запрещены: встроенные хендлеры отвечают `Tool X not found` и называют аргументы, то есть различают «неизвестен» и «запрещён». Хендлер никогда не бросает: SDK отдаёт клиенту `message` исключения дословно.
- **Конфиг** (snapshot + zod) проверяется при создании. `pdp.validate(bundle)` обязан вернуть `valid`. Иначе `ServerFactoryError("invalid_config")`, в сообщении только имя поля. Bundle и словарь копируются и замораживаются, глобального состояния нет.
- **Порядок `tools/call`:**
  1. `requestId` (`randomUUID`);
  2. resolver: snapshot + strict zod, `requestContext` = `branch`, `hour`, `dataClass`; `onBehalfOf` и `arguments` подставляет только фабрика;
  3. словарь;
  4. аргументы по тому же `ToolArgumentsSpec`, что у компилятора. Дубликаты в set → отказ: PDP оценивает множество, а upstream получил бы массив;
  5. `pdp.authorize` с сущностями Agent, User? и Tool, ответ PDP тоже проверяется zod;
  6. audit `authorize` **до** upstream;
  7. upstream с жёстким таймаутом и отменой клиентом (`notifications/cancelled` → `ctx.mcpReq.signal`): отмена до upstream — он не вызывается; во время — его signal прерывается (`request_cancelled`).
- `upstream.execute` вызывается в одном месте (`runUpstream`), а до него доходит только `executeAllowed` после явного allow без `errors`, хотя бы с одним reason, и принятой записи `authorize`. Закреплено структурным и рантайм-тестом.
- **Audit-запись `authorize`** содержит кто/что: `agentId`, `onBehalfOf` и `argumentsDigest` (SHA-256 канонического JSON того снимка аргументов, который оценил PDP). События передаются sink-у замороженными. Сбои resolver и PDP пишутся как `upstream_error` (`principal_resolve_failed`, `pdp_failed`) — так задано ТЗ шага 3.1.
- **Лимиты ответов портов:** reasons ≤ 1000 по ≤ 128 символов; content upstream ≤ 256 элементов и ≤ 4 194 304 символов. Превышение → `pdp_failed` / `upstream_invalid_result`.
- **Ответы на отказ** — `isError: true` и один из трёх фиксированных текстов:
  - «Access denied by security policy»;
  - «Access check failed» (resolver, в т. ч. его дедлайн, или запрос не принят лимитером);
  - «Tool execution failed» (upstream).

  Ответ на неизвестный tool побайтно совпадает с ответом на запрещённый. Reasons, id политик, метки, аргументы и `message` upstream наружу не выходят.

- **Сбой audit в любой точке** → deny, в том числе после успешного upstream: content не отдаётся. Плюс одна JSON-строка в `process.stderr` (`audit_fallback: true`) без текста ошибки sink. Имя tool в audit пишется только если проходит `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`, иначе `[invalid]`.
- **`tools/list`** — не граница безопасности. Видимость (`src/visibility.ts`) определяется строгим разбором головы `permit`-политик и меток из `when`: если тело `when` — конъюнкция верхнего уровня (нет `||` на глубине 0), атомы `principal.labels.contains("L")` и `containsAll([…])` становятся обязательными метками, и агент без них tool не видит (такой permit для него сработать не может — это sound). Прочие атомы, `unless`, `||`, `if … then … else` на глубине 0 (в Cedar он слабее `&&`, и `&&` может принадлежать одной ветке), `containsAny` и метки с экзотическими escape игнорируются (over-approximation). Нераспознанная голова или тело → tool скрыт. PDP не вызывается, audit не пишется. Без успешного resolve список пуст.
- **Не обслуживаются** `resources/*`, `prompts/*`, `completion/*`: SDK отвечает «Method not found». capabilities ровно `{ tools: {} }`.
- **Известные ограничения v1:**
  - `requestContext` (`branch`, `hour`, `dataClass`) берётся у resolver, и на нём держатся `forbid`. Resolver обязан брать его из доверенного серверного состояния, а не из полей, которые контролирует агент. Что агент на контекст повлиять не может (аргументы, `_meta`, имя tool), закреплено тестами hardened-композиции на worker-пути (pep.3).
  - Повторная попытка клиента может выполнить upstream ещё раз: после таймаута или сбоя `upstream_ok` вызов мог уже произойти. Идемпотентность — задача upstream; маркер начала выполнения — запись `authorize` с allow.
  - Перегрузка наблюдаема только через необязательный `metrics` sink (шаг 15): отвергнутый при приёме запрос по-прежнему не оставляет следа ни в audit, ни в stderr — ни `requestId`, ни resolver, ни PDP, ни записи, — поэтому без sink-а флуд остаётся fail closed, но невидимым. Bound у `tools/list` и `tools/call` раздельный (шаг 15), так что флуд дешёвых `tools/list` больше не выдавливает легитимные `tools/call`.
  - SDK разбирает `arguments` через zod `record` и молча отбрасывает собственный ключ `__proto__`. PDP и upstream получают один и тот же объект после этого, расхождения нет.

- **Дедлайны портов и приём запросов (pep.2, примитивы `@mcpshield/pep/primitives`):**
  - `principalResolver.resolve({ transportContext, signal })` и `audit.record(event)` обёрнуты `withDeadline` с `resolverTimeoutMs` / `sinkTimeoutMs` (целые 100..300000, по умолчанию 30000). Таймаут идёт **ровно тем же путём, что сбой порта**: resolver → `upstream_error` `principal_resolve_failed` + «Access check failed»; sink → `auditFailed`, stderr-строка `audit_fallback` с событием, deny (в т. ч. после успешного upstream — content не отдаётся). Кода «timeout» нет и быть не может: `UpstreamErrorCode` зеркалится в `@mcpshield/audit`. Байтовое равенство ответа и событий закреплено тестом (reject против hang). Resolver получает `signal` (aborted на дедлайне и после завершения вызова, как у upstream; listener-ы на нём не должны бросать — Node превращает это в uncaught exception); сигнал отмены клиента в дедлайн не заводится — resolver обязан завершиться и PDP отработать до проверки `scope.cancel.aborted`. **Бюджет времени запроса** складывается: каждая запись sink стоит до `sinkTimeoutMs`, а записей на запрос до трёх (`authorize`, `upstream_ok`/`upstream_error`, `deny_response`; `deny()` пишет `deny_response` всегда), поэтому худший случай ≈ `resolverTimeoutMs + 3 × sinkTimeoutMs + upstreamTimeoutMs` (по умолчанию ~150 с), и слот лимитера занят всё это время — при мёртвом sink система деградирует в overflow-отказы, то есть fail closed. Поздний commit sink-а после дедлайна может оставить в трейле `upstream_ok` + `deny_response` одного запроса, а также `deny_response` **перед** `authorize allow` (запрос при этом был отклонён и upstream не достиг) — verify цепочки это не ломает (hash chain), но читать трейл надо с учётом этого.
  - Один `createConcurrencyLimiter` **на сервер** (`maxInFlight` 1..100000, по умолчанию 256; `maxQueue` 0..1000000, по умолчанию 1024) принимает `tools/call` и `tools/list`: сверх `maxInFlight` — FIFO-очередь, сверх очереди — немедленно «Access check failed» (`tools/list` → `{ tools: [] }`). Отвергнутый запрос и запрос, отменённый клиентом в очереди, **не приняты**: нет `requestId`, resolver/PDP/sink не вызываются, audit-записи нет — флуд не усиливается в sink. «Access check failed» теперь означает «сбой resolver» или «не принят», клиент их не различает.
  - `runUpstream` оставлен как есть (два исхода: `upstream_timeout` / `request_cancelled`; структурный тест пинит его текст).
  - Дефолты конечны, но нейтральны для всех тестов: 30 с не достигает ни один сценарий, максимальный параллелизм в репо — 50 (`audit.sequence_uniqueness`).

- **Hardened-композиция (pep.3, `@mcpshield/server-factory/hardened`):** `createHardenedMcpServer(config)` = `createEnforcementPdp({ bundle: config.bundle, ...config.worker })` + `createPolicyEnforcedMcpServer({ ...config, pdp })`, возвращает `{ server, pdp }` (`status`/`whenReady`/`close` воркера наружу); при `ServerFactoryError` воркер закрывается. Воркер стартует до валидации фабрикой остального config (отвергнутый config стоит одного старта воркера; порядок ошибок — `PepError`, затем `ServerFactoryError`). Две жизни у вызывающего: `server.close()` воркер не закрывает, а `pdp.close()` при живом сервере превращает каждый вызов в аудированный deny до пересборки. Отдельный вход, а не `index.ts`: control-plane импортирует index, и webpack не должен видеть `new URL(..., import.meta.url)` воркера. Доказано тестами `hardened.test.ts` сквозь настоящий сервер и in-memory MCP-клиент (бандлы воркеров собирает `vitest.config.ts`/`hardened-global-setup.ts` через `@mcpshield/pep/testing` в `packages/pep/node_modules/.cache/mcpshield-server-factory/`, от `turbo build` тесты не зависят):
  - **паритет композиции**: сервер над worker-PDP и сервер над in-process `createPolicyEngine()` на матрице {officer, support} × {almaty/10/pii, banking_secrecy, 20 ч, astana} × {dossier, dossier без `clientId`, dossier с лишним аргументом, transfer, неизвестный tool} = 40 вызовов дают побайтно равные ответы, равные audit-формы и равное число вызовов upstream; allow доходит до upstream с тем же content; unknown = forbidden побайтно; `tools/list`, лимит приёма и дедлайн resolver живы рядом с воркером;
  - **краш сквозь сервер**: faulty-Cedar-воркер (настоящий Cedar) делает `process.exit(2)` посреди решения `tools/call` → клиенту «Access denied by security policy» (PDP **ответил** deny `engine_error`, фабрика пишет `authorize` deny `fail_closed` → `deny_response`; «Access check failed» — только resolver/лимитер, «Tool execution failed» — только upstream), content не отдан, `pdp.status()` → `restarting`/`worker_exit`, `ping` отвечает, после `whenReady` следующий `credit-dossier-read` → allow → upstream; вызовы во время рестарта → тот же deny с audit; `hang` → deny по `authorizeTimeoutMs`, uncaught exception в воркере → deny; после бюджета (`maxConsecutiveFailures`) каждый вызов — deny с audit, `tools/list`/`ping` живы; unhandled rejection = 0;
  - **доверенный `requestContext`**: записывающая обёртка над worker-PDP фиксирует `AuthzRequest`, уходящий в воркер: необъявленные `branch`/`hour`/`dataClass` в `arguments` → `invalid_arguments` deny до PDP; объявленные одноимённые аргументы — только в `context.arguments`, `context.*` = resolver; `_meta` до фабрики не доходит; имя tool с «параметрами» или в другом регистре = unknown = forbidden побайтно; решение меняет только контекст resolver-а.

### pep: Cedar в worker thread (pep.1)

`createEnforcementPdp(config)` отдаёт **тот же синхронный контракт `PolicyEngine`** (`info`, `authorize(request, bundle)`, `validate(bundle)`), что и policy-engine, плюс `status()`, `whenReady()`, `close()`. Cedar живёт в `worker_threads`-воркере с настоящим `createPolicyEngine`; server-factory собирает его с фабрикой в `createHardenedMcpServer` (pep.3, см. server-factory). Зависимость: pep → policy-engine (+ прямые `@cedar-policy/cedar-wasm` и `zod` для external-ов бандла), 0 новых пакетов в lockfile. Ребро server-factory → pep появилось в pep.2 и ведёт только к примитивам.

- **Примитивы `@mcpshield/pep/primitives` (pep.2)** — `src/primitives.ts` реэкспортирует `deadline.ts` и `concurrency.ts`; ни Cedar, ни policy-engine, ни `worker_threads` оттуда не тянутся, поэтому server-factory и его тесты не зависят от `dist/worker.mjs`.
  - `withDeadline(fn, { timeoutMs, signal?, timer? })` → `Promise<{ok: true, value} | {ok: false, reason: "timeout" | "aborted" | "rejected" | "invalid_options"}>`: `fn` получает `AbortSignal`, который abort-ится на дедлайне, при внешнем `signal` и после любого завершения; поздний результат/reject `fn` игнорируется и никогда не unhandled; синхронный throw → `rejected`; опции проверяются без исключений (`timeoutMs` — zod `int 1..3_600_000`, `signal` — `instanceof AbortSignal`, `timer` — наличие методов, лишние ключи → `invalid_options`, `fn` не вызывается; таймер, не умеющий взвести дедлайн → `invalid_options`). Таймер инъектируемый (`TimerPort`), по умолчанию глобальные `setTimeout/clearTimeout`, читаемые **при вызове** — fake timers vitest действуют. Никогда не бросает и не зависает.
  - `createConcurrencyLimiter({ maxInFlight: 1..100000, maxQueue: 0..1000000 })` → `{ run(fn), inFlight, queued }`: `run` исполняет сразу при свободном слоте, иначе ставит в FIFO (массив с движущейся головой, O(1), без таймеров), сверх очереди немедленно отвечает `{ok: false, reason: "queue_overflow"}`; reject/throw `fn` → `rejected`, слот освобождается; `run` никогда не отвергается. Невалидный конфиг → синхронно `PepError("invalid_config", <field>)`.

- **Синхронный RPC.** Контракт policy-engine синхронный, и server-factory зовёт `pdp.authorize` без `await`, поэтому PEP не может быть Promise-based. Вызов делает `snapshotPlainData` запроса и bundle (на главном потоке: structured clone вызвал бы getter-ы и упал бы на Proxy), `postMessage` в воркер и блокируется в `Atomics.wait` на `Int32Array` поверх `SharedArrayBuffer`; воркер отвечает `postMessage` + `Atomics.notify`; главный поток читает ответ `receiveMessageOnPort` (порт не стартован, listener-ов нет), сверяет `seq`, делает снимок и строгий zod (`replySchema`). Если `policies` и `schema` вызова текстуально равны init-bundle и ключей ровно три, в воркер едут только `entities` (`kind: "init"`), иначе — снимок bundle как есть, чтобы воркер судил ровно то, что передал вызывающий (лишние ключи → `invalid_bundle`, как у движка). Паритет закреплён матрицей из 580 запросов north-star (2 tools × 3 набора меток × 2 филиала × 4 часа × 2 класса × 3 набора аргументов × с/без `onBehalfOf` + сбои entity store и невалидный bundle): решения и reasons deep-equal `createPolicyEngine().authorize`; `validate` других bundle — тоже RPC в тот же воркер; `validate(initBundle)` отдаётся из замороженного ответа `ready`.
- **Дедлайн** `authorizeTimeoutMs` (50..60000, по умолчанию 1000). `timed-out` → deny с фиксированным текстом, воркер считается зависшим: `terminate()` + респаун. Поздний ответ не может попасть в следующий вызов: у каждого воркера свой `MessageChannel` и свой сигнал.
- **Crash-safety.** Воркер ставит `process.on("exit")`-хук, который пишет в сигнал `exited` (sticky) — краш во время вызова (`process.exit`, uncaught exception) главный поток видит сразу, а не по дедлайну (измерено в тестах: < 1 с при дедлайне 2 с; обычно ~0 мс). Краш между вызовами → событие `exit`/`error` воркера → `restarting`. Trap Cedar: policy-engine в воркере его ловит и отвечает deny `engine_error`; `worker-logic` после такого deny перепроверяет `engine.validate(initBundle)`, и `valid: false` на заведомо валидном bundle означает `poisoned` — главный поток отдаёт deny движка (allow с флагом `poisoned` принудительно превращается в deny) и меняет воркер. Ответ не по протоколу (`invalid_reply`) тоже стоит воркеру жизни: нарушившему протокол не доверяют. Сюда же относится **корректный по форме, но невозможный для движка ответ** (находка ревью): главный поток повторяет инварианты policy-engine — allow без ошибок, хотя бы с одним reason, и каждый reason — id политики из bundle, который был отправлен воркеру (init-политики или `policies` inline-снимка); `valid: true` — без `errors`. Иначе deny `invalid_reply` + смена воркера: порченный воркер не может вынести allow наружу. Пока новый воркер грузит Cedar, все вызовы — deny `restarting` (ждать нельзя — контракт синхронный), `validate` → `valid: false`. `error` с кодом `ERR_WORKER_OUT_OF_MEMORY` → `resource_limit`.
- **Бюджет** `maxConsecutiveFailures` (1..20, по умолчанию 3): счётчик растёт на каждом сбое (deadline, exit, error, poisoned, invalid_reply, провал старта) и сбрасывается первым обслуженным ответом; при достижении — `broken`: все ответы deny, процесс жив, `status()` = `{state, respawns, consecutiveFailures, lastFailure?}`. Чередование «краш → успех» бюджет не исчерпывает.
- **Границы.** `createEnforcementPdp`: форма config проверяется синхронно (snapshot + strict zod, в `PepError("invalid_config")` только имя поля: `authorizeTimeoutMs`, `bundle.policies`, неизвестный ключ; id политик и значения не выводятся); bundle, который Cedar воркера отвергает → rejection `invalid_config` («bundle»); воркер не дошёл до `ready` за `startupTimeoutMs` (1000..120000, по умолчанию 15000), упал или прислал `init_failed` → `worker_unavailable`. Хот-путь не бросает: `authorize`/`validate` целиком под try/catch → deny `engine_error` (как в policy-engine: бросающий Proxy-trap внутри snapshot — deny, не исключение). Ввод, не являющийся plain-data, отклоняется на главном потоке с кодами движка (`invalid_request`/`invalid_bundle` + path), текст сообщения свой. `workerPath` — только абсолютный путь или `file:`-URL (`data:` отвергается). Воркер стартует с `env: {}`, `argv: []`, `execArgv: []` и `resourceLimits.maxOldGenerationSizeMb = workerMemoryMb` (64..4096, по умолчанию 256); `worker.unref()` и unref-таймер старта — PDP сам не держит процесс, остановка — `close()`: один общий промис, терминирует живой воркер и отменяет респаун в полёте (находка ревью: иначе после `close()` в `restarting` воркер и таймер до `startupTimeoutMs` жили дальше).
- **Тесты (35):** protocol (схемы обеих сторон, полнота `DiagnosticCode` на уровне типов, дефолты и границы config, `__proto__`), worker-logic на fake-engine (poison-probe, протокольные нарушения, бросающий движок), паритет с policy-engine на матрице и для `validate`, дедлайн на chaos-воркере (`hang`, `slow:<ms>`), crash-recovery на реальных `process.exit`/uncaught/poison/garbage/exit-между-вызовами/бюджете/провалах старта (с guard на unhandled rejection), нагрузка (200 решений за одну сессию воркера; burst с крашем на 100-м: 99 allow, 1 deny `workerExit`, 100 deny `restarting`, затем allow), детерминизм (10× один ответ из двух независимых воркеров; матрица в обратном порядке и на свежем воркере = движок), reply-integrity (allow без reasons / с errors / с чужим reason и `valid` с errors → deny `invalid_reply`; `close()` во время `restarting`), init-vs-inline крайние случаи на уровне PDP (переставленные ключи, лишний ключ, нет `entities`, массив политик, нестроковая политика) = движок. Chaos-воркер (`src/test-support/chaos-worker.ts`) говорит тем же протоколом и Cedar не грузит; команда — tool id запроса.
- **pep.3: композиция сквозь сервер.** Хелпер `createHardenedMcpServer` живёт в server-factory (`@mcpshield/server-factory/hardened`): devDep pep → server-factory невозможен — turbo 2.11 на `turbo run build` отвечает ошибкой `Cyclic dependency detected` при цикле в графе пакетов даже с `build`-скриптом лишь у одного из них (проверено). pep даёт для таких тестов вход `@mcpshield/pep/testing` (`buildWorker`, `packageWorkerEntry`, `faultyCedarWorkerEntry`, `pepTestBundleDir(name)`): faulty-Cedar-воркер — настоящий воркер (Cedar, `handleInbound`) с инъекцией сбоя по tool id до решения (`crash` → `process.exit(2)`, `hang`, `throw-uncaught`), а `pepTestBundleDir` даёт потребителю папку под `packages/pep/node_modules/.cache/<name>/` (имя только с префиксом `mcpshield-`, `mcpshield-pep` зарезервировано за pep; внутри потребитель создаёт уникальную папку запуска `mkdtemp` и удаляет в teardown только её — два vitest-процесса никогда не делят бандл; так же устроен и кеш самого pep), где external-ы бандла резолвятся и где два пакета не пишут один файл. Что доказано сквозь реальный `tools/call` — см. server-factory «Hardened-композиция».
- **PEP v1 закрыт** (pep.1 воркер, pep.2 дедлайны и приём, pep.3 композиция, шаг 15 квоты и half-open). Остаётся в ограничениях: лимит кучи воркера кооперативный — жёсткая изоляция памяти за границей процесса (Go-переписывание PEP); Next-интеграция с явным `workerPath` — шаг deploy/control-plane. Закрыто шагом 15: `broken` больше не окончателен (half-open по `recoveryCooldownMs`), bound у `tools/list` и `tools/call` раздельный, перегрузка считается в `metrics`.
- **Ограничения v1 (измерены):**
  - лимит кучи воркера **кооперативный**: `ERR_WORKER_OUT_OF_MEMORY` приходит через 7–56 с при постепенном росте, а плотный синхронный цикл аллокаций успел раздуть кучу до 8 ГБ и убить весь процесс до срабатывания лимита. Для Cedar на bounded-входе policy-engine это не рабочий сценарий, но жёсткая изоляция памяти требует границы процесса (pep.2+/Go); память WASM вне V8-кучи лимит не считает;
  - один воркер, очереди нет: контракт синхронный, параллельных вызовов не бывает, back-pressure принадлежит транспорту (MCP SDK/server-factory);
  - реальный trap Cedar через публичный API недостижим (лексические лимиты policy-engine), poison-путь проверен chaos-воркером с точной формой ответа движка и unit-тестом `worker-logic`;
  - OOM или внешний `terminate()` **во время** вызова не исполняют exit-хук воркера: главный поток ждёт весь дедлайн и записывает `deadline`; `resource_limit` фиксируется только для OOM между вызовами;
  - `broken` окончателен только до `recoveryCooldownMs` (шаг 15): по истечении cooldown PDP переходит в `half_open` и делает **одну** попытку респауна, успех которой возвращает `ready`. Бюджет попытка не возвращает, поэтому первый же следующий сбой — снова `broken` и новый cooldown, а восстанавливает бюджет только первый обслуженный ответ. Воркер, который поднимается и сразу падает, так и остаётся в цикле `broken` ⇄ `half_open` до вмешательства оператора (`status().halfOpenAttempts`);
  - при интеграции в Next `workerPath` передаётся явно (`import.meta.url`-резолв по умолчанию webpack может переписать, а file tracing не скопирует `dist/worker.mjs` и его external-ы), и build pep должен предшествовать запуску потребителя — устаревший `dist` означает устаревший policy-engine в воркере.

### resource-resilience: квоты, раздельные лимитеры, метрики, half-open (шаг 15, домен 15)

Домен 15 (приоритет A, `enforcementTarget: pep+runtime-manager`, `verificationMethod: quotas/deadlines`) был закрыт наполовину: дедлайны портов и admission-лимитер существовали, а квот не было, перегрузка не оставляла следа и `broken` был окончателен. Шаг 15 закрывает ту половину, которая исполняется в `pep` и фабрике; `runtime-manager` придёт шагом 07. 0 новых external, нового пакета нет.

- **`createTokenBucketQuota` (`packages/pep/src/token-bucket.ts`, вход `@mcpshield/pep/primitives`)** — `{capacity: 1..1 000 000, refillPerSecond: 0.001..1 000 000, maxKeys?: 1..1 000 000 (100 000), now?}` → `acquire(key) → {ok, remaining} | {ok: false, reason: "quota_exceeded" | "invalid_key"}`, `close()`, `size()`. Таймеров нет вовсе: пополнение считается лениво от последнего учтённого мгновения, часы инъектируемы (fake timers действуют). **Арифметика целочисленная в нано-токенах**: накопление во `float` теряет последний бит (десять приращений по 0,1 дают 0,999 999 999 999 999 9) и отказывало бы в выдаче, которая уже положена; ставка квантуется в нано-токены на миллисекунду один раз, при создании, а elapsed зажимается тем, что ещё влезает под потолок, поэтому произведение остаётся безопасным целым при любом простое. Ключ отвергается (`invalid_key`), если это не строка, пусто, длиннее **4096** (ровно лимит `agent.id` у фабрики — квота не имеет права отказать принципалу, которого фабрика приняла), либо содержит C0/C1, bidi или невидимые символы: проверка **локальная**, как своя копия `isSafeText` в `factory.ts`, потому что примитивы не тянут ни Cedar, ни policy-engine, ни security-ir. LRU-эвикция по `maxKeys` предпочитает ключ с **полным** балансом (его эвикция ничего не меняет: новый ключ и так начинается с полного), скан ограничен 64 записями; иначе вытесняется самый старый. Невалидный конфиг → синхронно `PepError("invalid_config", <поле>)`. Неработающие часы (NaN, бросок) → `quota_exceeded`: без учёта времени не выдаётся ничего.
- **Half-open в `createEnforcementPdp`** — `recoveryCooldownMs` (5000..3 600 000, по умолчанию 60 000), новое состояние `half_open`, `status() += halfOpenAttempts`, `nextProbeAt?`. **Probe — это сам респаун, ни один вызов клиента не интерпретируется.** В `broken` воркера нет (`fail()` его уничтожает и респаун не запускает), поэтому «следующий вызов служит probe» не дошёл бы до воркера никогда; а трактовать `deny` как провал нельзя в deny-by-default системе, где большинство `authorize` законно отказывают. `spawn()` сам проверяет движок: воркер грузит Cedar и прогоняет `engine.validate(initBundle)`, а `!valid` уже обрабатывается как `startup_failed`. Успех → `ready`, но **бюджет не возвращается** (как и в обычном пути `fail()`: его сбрасывает только обслуженный ответ в `decide`/`check`), поэтому «одна попытка» получается без нового правила — первый же сбой возвращает в `broken` и ставит новый cooldown. Текст deny в `half_open` **байт-идентичен** `broken` (`stateMessage`), новой формы ответа клиент и корпус атак не видят; `whenReady()` ждёт попытку, `close()` снимает таймер (он `unref()`-нут) и отменяет спавн в полёте. `respawns` считает и восстановительные спавны (по смыслу поля), отдельно от `halfOpenAttempts`.
- **Раздельные лимитеры фабрики** — `limiters?: {toolsCall?, toolsList?}` с дефолтами `tools/call` 256/1024 и `tools/list` 64/256 (список дешевле, четверть от call-а). Плоские `maxInFlight`/`maxQueue` **сохранены** и по-прежнему означают один общий bound на оба метода: такой сервер получает буквально один и тот же экземпляр лимитера, то есть прежнее поведение байт-идентично. Заданы и плоские поля, и `limiters` → `ServerFactoryError("invalid_config", "limiters")` синхронно: молчаливого приоритета нет. Поля конфига читаются **по одному разу** (`admissionFieldsOf`), иначе getter мог бы показать число там, где детектируется конфликт, и `undefined` там, где строятся bound-ы.
- **Metrics sink** — `metrics?: {counter(name, labels, delta)}`, необязательный; без него возвращается no-op-рекордер и горячий путь свободен от условий. Четыре счётчика: `requests_admitted_total{method}`, `requests_rejected_total{method, reason}` (`queue_overflow` | `quota_exceeded`), `upstream_outcome_total{result}` (`ok` либо **любой** код `UpstreamErrorCode` — пять значений ТЗ потеряли бы `principal_resolve_failed`, `pdp_failed` и прочие сигналы отказоустойчивости), `inflight_current{method}` (±1 вокруг работы). Значения labels — только имена методов и фиксированные коды; labels замораживаются перед передачей. Sink, который бросил, **снимается на всю жизнь сервера** после одной строки `{"metrics_fallback":true}` в stderr без текста ошибки: сломанный экспортёр стоит наблюдаемости и ничего больше. Не-sink в конфиге → `ServerFactoryError("metrics")`.
- **Квота на принципала** — `quota?: QuotaConfig`; проверяется **после** resolver-а и **до** PDP, по `resolvedPrincipal.agent.id`. Отказ → `upstream_error` с новым кодом `resource_exhausted` (зеркалится в `@mcpshield/audit`, полнота закреплена `Same<>` и списком `UPSTREAM_ERROR_CODES`) + `deny_response` + «Access check failed» — ровно та же форма, что у сбоя resolver-а, поэтому `info.unknown_vs_forbidden_byte_identical` не ломается и клиент не отличает throttling от неудачной идентификации. `authorize`-записи у отброшенного запроса нет: он не дошёл до PDP. `agent.id` в трейл и в labels не выходит. Конфиг валидирует сам примитив, фабрика не дублирует схему: `PepError` → `ServerFactoryError("quota")` без имени поля примитива.
- **Budget-bound** — `maxRequestBudgetMs?` (100..600 000, по умолчанию выключен): при конструировании проверяется `resolverTimeoutMs + sinkTimeoutMs × 3 + upstreamTimeoutMs <= maxRequestBudgetMs`, иначе `ServerFactoryError("request_budget")` (имя причины, не поля; у малформленного значения своё `maxRequestBudgetMs`). Три записи, потому что `deny()` пишет `deny_response` на любом пути. На дефолтах сумма — ровно 150 000 мс.
- **Покрытие домена 15** — `options.attestations.resourceResilience` с дословными `bound`/`verified` = `true` (own data property) даёт инварианту `resource_resilience_enforced` reason `verified_mechanism`, а домену 15 — `enforced` с `backedBy: ["signed_resilience"]` (с профилем — `["profile", "signed_resilience"]`). Три аттестации (06, 15, 22) независимы, каждая читает только свой ключ `ATTESTATION_KEY` — закреплено перекрёстным тестом во все стороны. `proven` недостижим (15 вне `FORMALLY_VERIFIABLE_IDS`).
- **Тесты (+84: pep 50 → 76, server-factory 159 → 212, security-ir 334 → 339; audit 125 и security-gate 127 без изменений):** `token-bucket.test.ts` (20) — refill на границах и на самой медленной ставке, сохранение дробного остатка, потолок и обратный ход часов, fake timers на дефолтных часах, нерабочие часы, независимость ключей, 6 форм `invalid_key` + не-строки + ключ ровно 4096, **fail-closed эвикция** (новый ключ отвергается, пока все кандидаты в долгу; должник сохраняет долг; освободившийся по времени bucket вытесняется) и **закрытый обход чередованием ключей при `maxKeys: 1`**, `close()`, детерминизм 10× с точной транскрипцией, 16 форм невалидного конфига с именем поля; `half-open.test.ts` (6) — cooldown → `half_open` → `ready` без возврата бюджета, рецидив с первого сбоя, провал спавна (удалённая копия воркера рядом с оригиналом, чтобы external-ы резолвились), байтовое равенство deny с `broken`, `close()` в cooldown, `whenReady()`; `split-limiters.test.ts` (15) — та же нагрузка под раздельными и под общим bound-ом (контраст: под общим часть call-ов не обслужена), split-дефолты 64+256, плоские поля = один лимитер, конфликт и 10 форм малформленного `limiters`, независимый overflow; `quota-binding.test.ts` (14) — без квоты поведение прежнее, burst и отказ, отказ **до** PDP и upstream, независимость агентов, id длиной 4096 не отказывает, literal-free, 8 форм конфига; `metrics.test.ts` (9) — четыре счётчика в своих точках, overflow, `principal_resolve_failed`, no-op и не-sink, снятие бросающего sink-а без текста ошибки, **асинхронный sink, чей ответ отвергается** (guard на `unhandledRejection`: 0, sink снят после первого отказа, одна строка fallback), сдвигающийся getter `counter` читается один раз, замкнутое множество значений labels, 20 параллельных вызовов; `request-budget.test.ts` (8) — равенство проходит, миллисекунда меньше нет, три записи sink-а, выключенная проверка, 6 форм значения; `back-compat.test.ts` (4) — 20 вызовов без новых полей дают литерально заданную последовательность audit-записей и ответов, три фиксированных текста, unknown tool и сбой resolver-а как до шага, отказ квоты побайтно равен сбою resolver-а; `coverage.test.ts` (+5) — как у 06/22, включая перекрёстную аттестацию трёх механизмов и недостижимость `proven`.
- **Ограничения v1:**
  - token bucket живёт в памяти процесса; распределённая квота между инстансами — шаг deploy;
  - `maxKeys` LRU — fail-open на уровне памяти для агента, чей bucket эвиктился (получает полный capacity); для DoS это не ухудшение, атакующий освобождает только свой bucket, и эвиктится прежде всего полный;
  - **квота проверяется после resolver-а, то есть внутри занятого слота лимитера, и поэтому не защищает ни приём, ни audit** (находка ревью): отброшенный запрос всё равно держит слот, стоит одного вызова resolver-а с дедлайном `resolverTimeoutMs` и пишет **две** записи sink-а (`upstream_error resource_exhausted` + `deny_response`), а записи сериализуются на `audit_chain_lock`. Значит агент с пустым bucket-ом по-прежнему может насыщать слоты и цепочку аудита. Квота ограничивает **дорогую** половину запроса — PDP и upstream, — и это всё, что она обещает; защита приёма до идентификации принадлежит admission-лимитеру, а перенос квоты перед приёмом требует личности до приёма (шаг интеграции identity);
  - **ключ квоты — `agent.id`, не пользователь** (находка ревью): при делегировании один агент обслуживает многих пользователей, поэтому флуд одного пользователя исчерпывает bucket агента и голодает остальных его пользователей. Ключ при этом доверенный — он приходит из resolver-а, и агент на него не влияет;
  - LRU-эвикция **fail closed**: вытесняется только bucket, который по текущему времени полон (его эвикция равносильна пополнению); если в окне скана (64) такого нет, новый ключ **отвергается** `quota_exceeded`. Иначе эвикция должника возвращала бы ему токены, а при малом `maxKeys` (минимум 1) квота вообще перестала бы работать — две чередующиеся личности никогда не были бы ограничены (закреплено тестом). Цена: под давлением `maxKeys` новая легитимная личность получает отказ, то есть ровно то, зачем квота и нужна;
  - `tools/list` квотой **не** тарифицируется и остаётся общим ресурсом: один клиент может занять свои 64 + 256 слотов (зависший resolver держит их до `resolverTimeoutMs`), и остальные клиенты получают `{ tools: [] }` — fail closed, но неотличимо от «инструментов нет». На `tools/call` это больше не влияет, что и было целью разделения;
  - `agent.id` с C0/C1, bidi или невидимыми символами фабрика принимает, а квота отвергает как `invalid_key`, и в трейле это выглядит как `resource_exhausted`: оператор прочитает малформленный id как событие квоты (fail closed, но предикаты safe-text у фабрики и примитива не объединены);
  - `upstream_outcome_total{result: "ok"}` считает исход **upstream-а**, а не запроса: если после успешного вызова падает sink, content не отдаётся, а счётчик уже сказал `ok`;
  - metrics-sink — порт оператора; дефолтный Prometheus/OTel — шаг deploy, `apps/api` здесь ничего не экспонирует. Без sink-а перегрузка по-прежнему невидима;
  - half-open даёт одну попытку за cooldown и бюджет не возвращает, поэтому воркер, который поднимается и сразу падает, остаётся в цикле `broken` ⇄ `half_open`;
  - превышение квоты не детализируется в audit: только фикс-код `resource_exhausted` и счётчики;
  - `maxRequestBudgetMs` — статическая проверка конфига, а не рантайм-дедлайн на запрос;
  - дефолт `tools/list` изменился с общих 256/1024 на 64/256 для вызывающего, не задающего ничего, — намеренно, это и есть закрытие дыры;
  - аттестация домена 15 — утверждение вызывающего: security-ir ни квот, ни bound-ов не проверяет, поэтому 15 читается `enforced` и никогда `proven`.

### operator-identity: токены, TOTP, RBAC (шаг 20a, домен 20)

Домен 20 (`control-plane-policy-integrity`, приоритет A, `enforcementTarget: control-plane`, `verificationMethod: MFA/RBAC/signed-versions`) был закрыт нулём: в control-plane v1 «нет auth», deploy «ничего не меняет, поэтому audit-события нет», «Rotate signing key» инертна, а список политик фикстурный. То есть изменение политики банка не требовало личности, не требовало второго человека, не подписывалось и **не оставляло следа**. Шаг разбит: **20a даёт весь механизм и ни одного экрана**, 20b включает его в контур. Поэтому после 20a домен 20 в покрытии остаётся `not_enforced` — честно.

- **Три ключа, три области действия.** `MCPSHIELD_IDENTITY_PUBLIC_KEY` проверяет агентские токены банковского issuer-а; `MCPSHIELD_OPERATOR_SESSION_KEY` выпускает и проверяет сессионные токены самого control-plane и больше ничего; `MCPSHIELD_OPERATOR_TOTP_KEY` оборачивает TOTP-секреты в покое. Ни один не является ключом подписи evidence: HKDF от `MCPSHIELD_EVIDENCE_PRIVATE_KEY` (как предполагало ТЗ) заставил бы логин-путь — часто исполняемый путь с формой ввода — держать ключ, которым подписаны паспорта, манифесты, чекпойнты и версии политик, то есть компрометация логина стала бы компрометацией всей доказательной базы. Доменный префикс разделяет namespace криптографически, но не разделяет область действия утечки.
- **`operator-token-v1`** (`packages/identity/src/operator-token.ts`) — формой как агентский токен и намеренно другой протокол: свой header-константа `{"alg":"EdDSA","typ":"mcpshield-operator-v1"}` (принимается только побайтовое равенство) и свой доменный префикс подписи `mcpshield-identity/operator-token-v1\n`. Claims закрытым strict-набором: `{iss, sub (email), aud (скаляр, не `"*"`), iat, exp (мс), roles (1..3 из `reviewer|operator|admin`, без дубликатов), mfaVerified, jti}`. **Нет** `agentLabels`, `onBehalfOf`, `delegationDepth`, `scopes`, и ни одна строка кода не отображает операторский `sub` на `agent.id`, который судит PDP. Порядок проверок тот же, что у агентского: размер → сегменты → header → **подпись** → каноничность base64url и payload → zod claims → время. Агентский токен, предъявленный как операторский, отвергается на header-е; подпись над голыми сегментами или с паспортным префиксом → `bad_signature` (закреплено в обе стороны).
- **Одна личность — одно написание** (находка ревью, four-eyes bypass). `sub` обязан быть уже lowercase и NFC-составленным (`isCanonicalSubject`), потому что four-eyes решается сравнением двух таких строк: `a@bank.example` и `A@bank.example` иначе были бы двумя аккаунтами одного человека, и этот человек утвердил бы собственное изменение политики, а артефакт утверждал бы, что людей было двое. Проверка **отвергает** неканоничное написание, а не складывает его, поэтому ничто ниже не переопределяет, что имелось в виду. То же правило стоит в `operator_accounts` как CHECK (`sub = email`, `email = lower(email)`, `email = normalize(email, NFC)` — `lower` и `normalize` immutable и в CHECK допустимы, измерено), в схеме подписанной версии политики (плюс `isSafeText`) и в `operatorSub` аудит-события. Составленное написание того же адреса (`café@bank.example`) принимается: правило ограничивает написание, а не запрещает диакритику.
- **`createOperatorAuthResolver`** — `authorize(token, requiredRole?)` → `{ok: true, claims}` | `{ok: false, code}` с `invalid_token | audience_mismatch | issuer_mismatch | expired | invalid_claims | insufficient_role | resolver_error`. Запрет passthrough — привязка: `claims.aud === expectedAudience`, скаляр и в env, и в конфиге, `"*"` отвергается с двух сторон; четыре near-miss (пробел, регистр, слеш) — промах. TTL по умолчанию **900 000 мс** (15 минут, втрое дольше агентских пяти: оператор заполняет форму, а не делает один вызов), потолок проверяет resolver, а не issuer. Токен без `mfaVerified` не проходит вовсе. **Роль проверяется последней**, после подписи и времени, поэтому подделанный токен с `roles: ["admin"]` отвергается как подделка, а не как недостаток прав (закреплено тестом). Конфиг захватывается при создании (`verify` биндится, `now` оборачивается): подмена `config.verifier.verify` после сборки ничего не пропускает. `verify(...) !== true` в своём try/catch — та же ловушка, что в 05/06/15/22. **`requiredRole` не опционален** (находка ревью): маршрут, забывший аргумент, получил бы аутентификацию без авторизации, то есть deny-by-default наоборот; маршрут, открытый любому аутентифицированному оператору, говорит это словом `"any"`, и `"any"` не роль — малформленный токен по-прежнему `invalid_format`.
- **TOTP** (`src/totp.ts`) — чистая функция секрета, кода и мгновения: HMAC-SHA1, RFC 6238 §5.2, шаг 30 с, 6 цифр, окно ±1. **Векторы RFC 6238 воспроизведены байт в байт**: ASCII-секрет `12345678901234567890` = base32 `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`, опубликованные восьмизначные `94287082`/`07081804`/`69279037` при t=59/1111111109/2000000000, шестизначные — их последние шесть (`287082`/`081804`/`279037`); ожидания выведены независимо из определения RFC, а не из реализации. Форма кода проверяется **до** HMAC; сравнение `timingSafeEqual` по равной длине, и перебираются все кандидаты окна с накоплением результата, поэтому ни время, ни число сравнений не говорят, какой шаг совпал. Не-base32 секрет, дробные или нефинитные часы, малформленные опции → `{valid: false}` без вычисления. Усечение MAC читается `readUInt8`/`readUInt32BE`, а не по индексу: tsc с `noUncheckedIndexedAccess` и правило `no-unnecessary-condition` расходятся в том, может ли индекс `Buffer` быть `undefined`.
- **Секреты аккаунта** (`src/operator-secrets.ts`) — одно место в репозитории, которое их касается, и оно ничего из них не возвращает, не логирует и не форматирует. Пароль — самоописывающаяся запись `scrypt$cost$blockSize$parallelization$salt$hash` (OWASP 2024: N=16384, r=8, p=1, ~17 МиБ, внутри дефолтного `maxmem` Node), параметры **инъектируемы**, чтобы тесты шли на N=1024; сравнение `timingSafeEqual`, и малформленная запись — такой же `false`, как неверный пароль. TOTP-секрет шифруется AES-256-GCM под ключом `hkdfSync("sha256", MCPSHIELD_OPERATOR_TOTP_KEY, salt, "mcpshield-operator/totp-wrap-v1", 32)`, раскладка `salt(16) | iv(12) | tag(16) | ciphertext`, свежая соль на каждый секрет; порча любого байта и чужой ключ дают один и тот же отказ. Три находки ревью закрыты здесь:
  - **blob принадлежит аккаунту**: `accountSub` (канонический адрес) идёт в GCM как additional data. Без этого всякий, кто может сделать INSERT, создал бы `admin`-аккаунт и положил бы в него обёрнутый seed, скопированный из своего обычного аккаунта: ciphertext расшифровался бы, и второй фактор оказался бы тем, который у него уже есть. Роли в AAD не входят — они иммутабельны, а привязка к ним потребовала бы перешифровки при каждой смене;
  - **стоимость записи ограничена**: `p ≤ 2`, `r ≤ 16` и `N·r ≤ 131 072` (память ровно прод-формы, 16 МиБ). Запись `scrypt$1024$8$16$…` стоила бы ≈15× номинала (измерено: 628 мс против 41 мс), а `verifyPassword` синхронна. Параметры при этом приходят из БД, то есть ограничивают работу одной попытки логина;
  - **малформленная запись отвечает не быстрее неверного пароля**: каждый путь, на котором запись отбрасывается, идёт через `equalWorkFalse` (один scrypt на дефолтных параметрах), включая собственный catch вокруг вызова KDF — scrypt сам отвергает, например, `N=131072, r=1` (требование `N < 2^16r`, измерено), и это тоже был бы быстрый ответ. Иначе мгновенный отказ сообщал бы, что у этого аккаунта нечего проверять. Таймингового теста нет (тесты репозитория детерминированы) — структура закреплена исходным текстом;
  - **ключ не выходит байтами**: `createOperatorSecretsPort(key)` отдаёт `{wrap, unwrap}` с ключом в замыкании, и env возвращает именно порт. Результат с `Uint8Array` раскрывал бы ключ, защищающий все seed-ы развёртывания, любому структурному логу, репортеру ошибок или `JSON.stringify` (измерено ревью: байты восстанавливались из JSON). Ключ из одного повторяющегося байта (прежде всего все нули) отвергается — это незаполненный плейсхолдер, а не ключ.
- **Тесты (identity 47 → 184):** `totp.test.ts` (21) — три вектора RFC байт в байт и их восьмизначные формы, окно и ровно за его пределами, 7 форм битого кода, 5 форм битого секрета, часы, опции, hostile Proxy, `otpauth://` URI; `operator-secrets.test.ts` (19) — round-trip и соль, прод-параметры, 4 формы пароля и 5 форм записи, обёртка и порча четырёх позиций, короткий ключ, отсутствие утечек; `operator-token.test.ts` (29) — round-trip, подделка роли, доменная изоляция в обе стороны и подпись без префикса, агентский токен как операторский, девять не-`true` ответов и бросающий verifier, `unsupported_alg` против `invalid_format`, неканоничность, 6 форм email, 10 форм claims, иерархия ролей таблицей; `operator-resolver.test.ts` (33) — девять пар роль/требование, роль после подписи, audience с четырьмя near-miss, issuer, TTL на границе, отсутствие MFA, 13 форм `invalid_config` с именем поля, захват конфига, literal-free; `operator-integration.test.ts` (13) — полный цикл через env (оба фактора → токен → resolve → роль, код выводится из определения RFC, а не перебором 10^6 кандидатов), два развёртывания не принимают токены и обёрнутые секреты друг друга, blob не переносится между аккаунтами одного развёртывания, в `JSON.stringify` конфигурации нет ключа, 10 кодов отказа env. Плюс регрессии ревью: `operator-secrets.test.ts` +15 (AAD между аккаунтами, 6 форм неканоничного аккаунта, константный ключ, 5 форм дорогой записи, структурный equal-work, порт вместо байтов), `operator-token.test.ts` +5 (три неканоничных написания, составленное принимается, отвергнутый Promise), `operator-resolver.test.ts` +2 (`"any"` аутентифицирует и роль по-прежнему гейтит; отвергнутый Promise).
- **Ограничения v1:** домен 20 остаётся `not_enforced` до 20b; TOTP без anti-replay (`jti` не хранится) — один код проходит дважды внутри своего окна; ротации ключей и backup-кодов нет; один TOTP-секрет на аккаунт, несколько устройств не поддерживаются; иерархия ролей плоская `admin > operator > reviewer`, кастомных permissions нет; rate-limit логина, cookie и `requireOperator` принадлежат 20b — в 20a нет точки входа, которую можно было бы ограничивать.
- **Ограничения, которые ревью нашло и которые 20a не закрывает** (все требуют точки входа или хранилища, то есть 20b и дальше):
  - **токен не перепроверяется против аккаунта**: 15-минутный токен несёт `roles` и не смотрит в `operator_accounts.active`, поэтому деактивированный или понижённый оператор сохраняет права до истечения токена. Resolver в `@mcpshield/identity` не имеет доступа к БД по построению, так что хук принадлежит 20b;
  - **аккаунты не аутентифицированы и их создание не аудируется**: кто может INSERT в `operator_accounts`, создаёт `admin`-строку. AAD закрывает перенос TOTP-blob-а, но сама строка ничем не подписана. Типы событий для жизненного цикла аккаунта с тех пор появились (миграция `0007`, см. «audit: события жизненного цикла аккаунта»), но **их никто не эмитит**: пути создания аккаунта в 20a не существует, и писать их будет шаг, который его создаёт;
  - **тайминг логина различает запись с нестандартными параметрами**: `equalWorkFalse` работает на дефолтных параметрах, поэтому запись, намеренно сохранённая с другими, по-прежнему отличима по времени; логин с единой формой — 20b;
  - **`operatorSub` в трейле ограничен 256 символами и каноничным написанием**, но при неудачном логине его всё равно выбирает атакующий: читаемость трейла этим и держится, а rate-limit — 20b.

### policy-versions: подписанный реестр политик (шаг 20a, домен 20)

- **Две append-only таблицы, миграция `0003`.** drizzle-kit диффит схему целиком, поэтому обе таблицы приходят одной миграцией — и это правильный порядок: `policy_versions` ссылается FK на `operator_accounts`. `operator_accounts`: `sub` PK, уникальный email, `password_hash`, зашифрованный `totp_secret`, `roles` jsonb, `active`, `created_at`. `policy_versions`: `version_number` PK (присваивает writer «последний + 1», как `audit_events.sequence_number` — `bigserial` теряет значения при откате), `requirement_text`, `ir_hash` (32 hex), `bundle_digest` (64 hex), `author_sub` и `approver_sub` FK **без cascade** (оператор остаётся в истории после деактивации), `approved_at`, `signature_key_id`, `signature_value` (64 байта).
- **Four-eyes в схеме, не только в коде:** CHECK `approver_sub IS NULL OR approver_sub <> author_sub`. Плюс CHECK «подписано целиком»: `approver_sub`, `approved_at`, `signature_key_id` и `signature_value` либо все NULL, либо все заполнены — «подписано наполовину» не существует. Сравнение строгое, поэтому его достаточно только при одном написании личности: `operator_accounts` держит CHECK `sub = email`, `email = lower(email)` и `email = normalize(email, NFC)` (находка ревью — без них `a@bank.kz` утверждал бы как `A@bank.kz`; проверено живым SQL в обе стороны).
- **Роли проверяются без subquery.** `jsonb_typeof(roles) = 'array' and jsonb_array_length(roles) between 1 and 3 and roles <@ '["reviewer","operator","admin"]'::jsonb`: PostgreSQL отвечает `cannot use subquery in check constraint` (измерено), а `<@` — это ровно «каждый элемент слева есть справа».
- **Append-only там, где это не ломает работу.** DELETE глотается rule-ом и TRUNCATE поднимает исключение у обеих таблиц. UPDATE **не** глотается: отзыв оператора обязан работать, поэтому вместо `DO INSTEAD NOTHING` стоит триггер, разрешающий изменить **только** `active` и поднимающий исключение на любой другой колонке — иначе `DO INSTEAD NOTHING` молча съел бы и деактивацию (ровно та ловушка, на которой шаг 22 поймал DELETE). У `policy_versions` UPDATE разрешён ровно для перехода «предложено → утверждено»: идентифицирующие колонки иммутабельны, а повторное утверждение поднимает `policy_versions approval is final`.
- **Миграция `0004`** снимает и ставит заново CHECK `audit_events_event_type_known` (четыре прежних значения + `operator_login`, `policy_proposed`, `policy_approved`, `policy_deployed`) и делает `tool_name` nullable. `0001` не правится. Миграции применены на чистой БД с нуля (все пять подряд), и каждый CHECK, PK, FK, rule и триггер проверен живым SQL.
- **Операторские события в той же цепочке** (`packages/audit/src/operator-events.ts`). `AuditEvent` **не менялся** и по-прежнему зеркалит порт server-factory (`Same<>` цел), новый `OperatorEvent` — отдельный тип, а `AuditRecord = AuditEvent | OperatorEvent` принимает только writer: фабрика не должна объявлять события, которых она не эмитит. `prepareEvent(input: unknown)` уже принимал `unknown`, поэтому расширилась только схема; `columns.toolName` стал `string | null`, и `verify` сверяет отсутствие поля в payload с NULL в колонке в обе стороны (`column_mismatch` ловит колонку, дописанную задним числом). `createOperatorAuditWriter` использует **тот же** appender, тот же `LOCK TABLE audit_chain_lock` и ту же SERIALIZABLE-транзакцию, что агентский sink, поэтому один `verifyAuditChain` и один набор чекпойнтов покрывают решения оператора и вызовы агента **вместе, в том порядке, в каком они произошли** — отдельный журнал этого порядка доказать бы не смог. `outcome` — закрытое множество (`success | invalid_credentials | invalid_totp | rate_limited | insufficient_role`): запись говорит, что логин не удался, и ничего больше; свободного текста нет вовсе. Три уточнения по ревью:
  - **каждый писатель объявляет свою половину цепочки**: `createAuditAppender(config, "agent" | "operator")` проверяет вид события в рантайме. Типов недостаточно — фабрика держит `AuditSink` и больше ничего, и скомпрометированная фабрика не должна иметь возможности дописать запись «оператор утвердил политику» (закреплено интеграционным тестом в обе стороны);
  - **когерентность записи — в типе, а не только в схеме**: `OperatorEvent` и `OperatorActionInput` — union из двух форм, логин не называет версию, а политическое действие называет её всегда (`versionNumber` + `irHash`). Утверждение, не называющее ничего, читатель трейла не отличил бы от настоящего;
  - **NULL в `tool_name` привязан к виду события CHECK-ом** (миграция `0004`): `(event_type IN (4 операторских)) = (tool_name IS NULL)`. Иначе агентская строка без имени инструмента проходила бы в БД, и заметил бы её только `verifyAuditChain`.
- **Четвёртый подписанный артефакт.** Конверт и канонический корень — в security-ir (`policy-version.ts`), Ed25519 — в evidence (`policy-version-{seal,verify}.ts`): то же разделение, что у tool-манифеста, по той же причине. Подписывается `{version, versionNumber, requirementHash: sha256(requirement_text), irHash, bundleDigest, authorSub, approverSub, approvedAt}` под префиксом `mcpshield-evidence/policy-version-v1\n`. Текст требования в артефакт не попадает — только его дайджест, поэтому регулятор сверяет текст, который держит, не получая его из подписи. **Four-eyes входит в подписанный материал**: схема отвергает запись, где `authorSub === approverSub`, поэтому такую версию нельзя ни подписать, ни предъявить. `approvedAt` берётся **не** из часов seal-а, а из реестра: подпись обязана покрывать инстант утверждения, а не момент запуска подписи. `verifyPolicyVersion` пересчитывает дайджест из записи и проверяет подпись **над пересчитанным**, поэтому правка записи ломает подпись, а не просто расходится с полем; failures накапливаются; `verify(...) !== true` в своём try/catch, и бросивший порт не теряет уже найденные находки. Множество кодов — только достижимые (`invalid_version`, `bad_signature`, `digest_mismatch`, `verify_error`): `unsigned` и отдельный «не каноничен» были в списке и недостижимы, потому что схема конверта требует подпись и отвергает лишнее поле, а запись на её выходе каноничной является по построению (находка ревью — код, который ничто не может выдать, описывает контракт ложно).
- **Покрытие домена 20** — `options.attestations.controlPlaneIntegrity` с дословными `bound`/`verified` = `true` даёт инварианту `control_plane_integrity` reason `verified_mechanism`, а домену 20 — `enforced` с `backedBy: ["signed_governance"]`. Четыре аттестации (06, 15, 20, 22) независимы, каждая читает только свой ключ — закреплено тестом во все стороны по всем четырём. `proven` недостижим (20 вне `FORMALLY_VERIFIABLE_IDS`). **В 20a аттестация нигде не выставляется.**
- **Тесты (+117 к шагу: audit 125 → 152 unit и 44 → 47 integration, evidence 89 → 140, security-ir 339 → 346, server-factory 212 → 213, identity 47 → 184):** `operator-events.test.ts` (19) — зеркало агентского порта цело, четыре типа канонизируются и хэшируются, NULL в колонке, смесь 10 агентских и 4 операторских записей в одной цепочке проходит `checkChainSegment`, дописанная колонка → `column_mismatch`, отказ свободного текста, 4 формы битого входа, часы, literal-free; `operator-events.integration.test.ts` (3, на живой БД) — 14 записей вперемешку верифицируются и порядок доказан, один подписанный чекпойнт покрывает смешанную цепочку, автор и утвердивший попадают в реестр; `policy-version-seal.test.ts` (17) — привязка текста дайджестом, детерминизм 10×, отказ самоаппрува, 10 форм битого входа, прозрачный Proxy против бросающего геттера, 4 формы сбоя signer-а, попарная prefix-freedom четырёх доменов; `policy-version-verify.test.ts` (20) — правка каждого из семи полей, переписанный дайджест, чужой ключ и keyId, второе написание base64, девять не-`true` ответов и бросающий verifier с сохранением находок, самоаппрув в конверте, 5 форм битого конверта, подпись над чужим корнем, literal-free; `policy-version-integration.test.ts` (3) — реальный `compile()` → lift → `cedarLowering`, с проверкой `canonicalJson(lowered) === canonicalJson(compiled)` (иначе подпись ничего не доказывает), версия одного развёртывания не проходит как версия другого, самоаппрув отвергается и на настоящей политике; `coverage.test.ts` (+5) — как у 06/15/22, включая перекрёстную аттестацию **четырёх** механизмов. Регрессии ревью: `operator-events.test.ts` +8 (5 несогласованных записей, 6 форм неканоничного `operatorSub`, составленный адрес принимается), `operator-events.integration.test.ts` +1 (ни один писатель не дописывает чужую половину), `policy-version-{seal,verify}.test.ts` +8 (5 неканоничных субъектов, один человек под двумя написаниями, отвергнутый Promise, замкнутость кодов), `canonical.test.ts` +2 (`drainThenable`), `verify.test.ts`/`tool-manifest.test.ts`/`checkpoint-verify.test.ts`/`tool-manifest-binding.test.ts` +1 каждый (отвергнутый Promise у паспорта, манифеста, чекпойнта и привязки).
- **Ограничения v1:** `policy_versions` хранит версию и подпись, но **ничего не развёртывает** — привязка к живому серверу принадлежит шагу `pep`/deploy; один evidence-ключ на четыре артефакта, изолированы только доменными префиксами, ротации нет; `version_number` ограничен 2^53 (подписанный JSON); у `operator_accounts` изменяется только `active`, смена пароля потребует отдельной таблицы изменений; append-only rules владелец БД по-прежнему может отключить — подпись версии делает это **обнаруживаемым**, а не невозможным; writer реестра и экраны — шаг 20b.

### audit: события жизненного цикла аккаунта (онбординг операторов, функция 1, миграция `0007`)

Фундамент под экран Team: админ приглашает человека, приглашённый активирует аккаунт сам по
одноразовой ссылке, роль меняется, аккаунт деактивируется — и каждое из четырёх действий должно
попадать в ту же tamper-evident цепочку, что решения по политике и вызовы агента. До шага таких
типов не было вовсе (ограничения 20a называли `operator_created`/`role_changed` отсутствующими).
Шаг даёт **только типы и миграцию**: эмиссии, invite-логики, claim-страницы и UI в нём нет.

- **Четыре вида в `OperatorEvent`** (`packages/audit/src/types.ts`), поверх прежнего
  `OperatorEventBase`: `operator_invited` и `operator_activated` (`subjectSub` + `roles`),
  `role_changed` (`subjectSub` + `fromRoles` + `toRoles`), `operator_deactivated` (`subjectSub`).
  Обе стороны смены роли в записи обязательны: трейл, называющий только новые роли, не отличает
  повышение от понижения. `AuditEvent` — зеркало порта server-factory — **не тронут**, `Same<>`
  цел: фабрика не должна объявлять события, которых не эмитит.
- **`subjectSub` канонизируется тем же предикатом, что `operatorSub`** (lowercase, NFC, `isSafeText`,
  форма адреса; `operatorSubject` в `event.ts` переиспользован как есть). Причина та же, что в 20a:
  трейл читается сопоставлением этих строк, и `a@bank.kz` против `A@bank.kz` были бы двумя людьми.
- **`OPERATOR_ROLES`** объявлен локально в audit (1..3 без дубликатов) — зеркало CHECK-а
  `roles <@ '["reviewer","operator","admin"]'` у `operator_accounts`, по той же причине, по которой
  здесь написан свой предикат адреса: пакет пишет строки и не должен тянуть за собой граф identity.
- **Проверяется только структура, не отношения значений.** Ни `operatorSub === subjectSub` у
  активации, ни `fromRoles !== toRoles`, ни `operatorSub !== subjectSub` у админских действий не
  требуются: four-eyes исполняется там, где происходит действие, а цепочка, отказавшаяся записать
  подозрительное действие, хуже той, которая его записала. Поле чужого вида при этом **отвергается**,
  а не отбрасывается — вызывающий, передавший его, считает, что оно записано.
- **Compile-time guard в `event.ts` расширен третьей ветвью** (`UngroupedOperatorKind`): каждый вид
  обязан принадлежать одной из трёх групп, которые схема расписывает (логин, политика, аккаунт).
  Добавить вид в `OPERATOR_EVENT_KINDS` и забыть про схему теперь роняет `tsc`, а не тихо приводит к
  отказу в рантайме. `tool_name IS NULL` нового кода не потребовал: `prepareEvent` выводит колонку
  как `"toolName" in event ? … : null`, а writer-half guard синка ключуется от `OPERATOR_EVENT_KINDS`.
- **Миграция `0007_operator_account_events`** сгенерирована `db:generate` из правки обоих CHECK-ов в
  `packages/db/src/schema/audit-events.ts` — вопреки первоначальному допущению, drizzle **диффит**
  check-constraints (snapshot хранит их текст дословно, так сделаны `0004` и `0006`). Ручная
  миграция без правки схемы оставила бы схему с 8 типами против 12 в БД, и следующий `db:generate`
  молча вернул бы CHECK на 8 — на таблице аудита. Снапшот `0007` отличается от `0006` ровно двумя
  значениями check-ов; `0000`–`0006` не тронуты.
- **Тесты (+34: audit 152 → 186 unit, integration 49 без изменений).** Unit: форма каждого из
  четырёх видов (точный набор ключей), канонизация с NULL-колонкой, самоактивация, обе стороны смены
  роли, 13 структурных отказов у билдера, 5 форм неканоничного `subjectSub` и составленный адрес,
  отсутствие полей под ссылку-приглашение/пароль/seed, 9 отказов **в обход билдера** (писатель зовёт
  `prepareEvent`, а не `buildOperatorEvent`, поэтому схема и есть настоящая защита), и смешанная
  цепочка из 7 записей (политика + агент + все четыре) через `checkChainSegment`. Integration:
  существующий смешанный тест расширен до 18 записей, `verifyAuditChain` подтверждает порядок
  вставки, 8 операторских строк с NULL в `tool_name`. `buildChain` в `test-chain.ts` расширен с
  `AuditEvent` до `AuditRecord` — одна цепочка несёт и то и другое, значит и фикстура обязана.
- **Мутационные пробы** (каждая обязана покраснеть, проверено): снятие канонизации `subjectSub` — 5
  красных, снятие дедупликации ролей — 1, снятие структурного блока `isAccount` — 13.
- **Живой SQL** (PG 16 с нуля, `0000`→`0007`, 8 миграций): оба CHECK-а принимают четыре новых типа с
  `tool_name IS NULL`, отвергают их же с именем инструмента (`audit_events_tool_name_presence`),
  отвергают неизвестный тип (`audit_events_event_type_known`), и агентская строка по-прежнему
  обязана нести имя инструмента.
- **Ограничения функции 1:** ни одно из четырёх событий никем не пишется — эмиссия, приглашения,
  claim-страница и экран Team приходят функцией 2; `outcome` остаётся прежним закрытым множеством
  (эмитент будет писать `success`, потому что запись делается постфактум); `audit_events` не имеет
  FK на `operator_accounts`, поэтому приглашение законно записывается до того, как строка аккаунта
  существует; четырёхглазое повышение до `admin` из макета — отдельная работа, типа события под него
  в этом шаге нет.

### onboarding: приглашение и claim (функция 2A, миграция `0008`)

Создать оператора можно было только одним способом: админ вводит первый пароль и читает TOTP-seed с
экрана (`lib/operator-invite.ts`). Собственная документация того пути перечисляет цену: создавший
может действовать от имени созданного, поэтому консоль не выдаёт ничего выше `reviewer`, а
four-eyes держится соглашением, а не конструкцией. Функция 1 добавила четыре события аккаунта в
цепочку и честно сказала, что их никто не пишет — писать было неоткуда.

2A даёт механизм и **ни одного экрана**: админ выпускает одноразовую ссылку и больше ничего не
узнаёт, приглашённый сам выбирает пароль и сам регистрирует аутентификатор, и аккаунт возникает в
этот момент. Значит два оператора, утверждающие версию политики, действительно два человека.
Роут claim-страницы, экран Team и отзыв приглашения — 2B. `inviteOperator` и экран governance не
тронуты (их заменит 2B).

- **Ссылка не хранится.** В `operator_invites.token_hash` лежит SHA-256 токена; сам токен
  возвращается вызывающему один раз и не пишется ни в колонку, ни в лог, ни в query-строку.
  Прочитать таблицу целиком не значит получить возможность claim-а. `hashInviteToken` — одно
  определение и для выпуска, и для поиска, поэтому они не могут разойтись; токен не той формы,
  которую выпускает модуль, не хэшируется вовсе и даёт тот же отказ, что истёкший.
- **Атомарность, и почему она здесь обязательна.** Строка и её audit-запись пишутся одной
  транзакцией. Остальные писатели репозитория дописывают событие **после** коммита и отвечают
  `unlogged`, если цепочка отказала, — и для версии политики это правильно: «утверждённая версия
  без записи — пробел, который оператор видит». Для создания аккаунта это неверно: аккаунт, который
  может войти, но о создании которого нет записи, — не видимый пробел, а неотслеживаемый оператор.
- **`createTransactionalAuditAppender(accepts)`** (`packages/audit/src/postgres-sink.ts`) — вторая
  точка входа того же аппендера, принимающая **чужую** транзакцию. `createAuditAppender` внутри
  транзакции использовать нельзя вообще: он замыкает пул, поэтому вызов берёт **второе** соединение
  и встаёт на `LOCK TABLE audit_chain_lock`, который держит внешняя транзакция, ожидающая этот
  самый вызов. Разблокируется только по `lock_timeout` (5 с) и выглядит как `db_unavailable`.
  Отсюда **правило: внутри транзакции — только транзакционный аппендер, никогда
  `createOperatorAuditWriter(...).record`.** Рефактор — вынос тела в приватный `appendPrepared(tx,
prepared)`; `createAuditAppender` сохранил подпись, свои `SET LOCAL`, SERIALIZABLE и
  `toAuditError` дословно, и его 186 тестов прошли без правок. Транзакционный вход `SET LOCAL` **не**
  делает: таймауты принадлежат вызывающему, и библиотека, молча перенастраивающая остаток чужой
  транзакции, была бы неожиданностью. Лок он берёт сам — цепочка не должна расширяться без него.
  `packages/db` получил один производный тип `DatabaseTransaction` (алиаса не было, `tx` везде
  выводился).
- **Почему это безопасно, и для чего на самом деле лок.** `sequence_number` — PRIMARY KEY
  `audit_events`, поэтому транзакция со снимком до чужого коммита получает duplicate key (`23505`,
  уже в `SERIALIZATION_STATES`) → `serialization_failure` → откат целиком. **Разветвить цепочку
  невозможно; худший случай — неудавшееся действие.** Лок первым оператором (до того как SELECT
  зафиксирует снимок) — это liveness: писатели встают в очередь вместо того, чтобы проигрывать
  гонку.
- **Миграция `0008`, чисто аддитивная** (`0000`–`0007`, их снапшоты и journal не тронуты; в
  операторах `0008` не упоминается ни одна прежняя таблица, кроме `operator_accounts` как цели FK).
  `id` — `inv_` + 16 случайных байт base64url с CHECK на форму; `sub` канонический (`lower` + NFC,
  то же правило, что у `operator_accounts` и `memberships`); `roles` jsonb CHECK
  `<@ '["reviewer","operator"]'`, длина 1..2 — **`admin` не выдаётся приглашением на уровне схемы**,
  потому что claim делает тот, за кем никто не смотрит; `token_hash bytea` unique и
  `octet_length = 32`; `invited_by` FK → `operator_accounts(sub)` без каскада; `state` в
  `('pending','claimed','revoked')`; мс-точность у всех трёх дат; `expires_at > created_at`;
  `(state = 'claimed') = (claimed_at IS NOT NULL)`. Состояния `'expired'` нет: истечение — это
  `expires_at` против часов, поэтому приглашение не бывает двумя вещами одновременно и таблицу
  никто не обходит, чтобы колонка оставалась правдой.
- **Первый partial unique index в репозитории**: `UNIQUE (sub) WHERE state = 'pending'` — «одно
  claimable приглашение на адрес». Плоским constraint-ом он быть не может: claimed- и
  revoked-строки обязаны остаться в таблице и не блокировать следующее приглашение. drizzle-kit
  выдал предикат сам (ручной дописки не потребовалось, проверено живым SQL).
- **Append-only по образцу `inbox_events`**: rule `no_delete`, триггер `no_truncate`, и
  UPDATE-guard на `IS DISTINCT FROM`, разрешающий ровно `state` и `claimed_at`. `<>` нельзя:
  `claimed_at` nullable, а `NULL <> NULL` даёт NULL, и guard молча пропустил бы правку (тот же
  запрет на `<>` стоит в обоих прежних schema-тестах). `token_hash`, который UPDATE мог бы
  переписать, был бы одноразовой ссылкой с обходом; `expires_at`, который можно сдвинуть вперёд, —
  истечением, которое не наступает.
- **`'revoked'` пишется уже в 2A**, и это не произвол. Partial-индекс занимает адрес любой
  pending-строкой, истёкшей в том числе, а экрана отзыва ещё нет — значит неиспользованное
  приглашение заблокировало бы адрес навсегда. Поэтому `createInvite`, найдя **истёкшую**
  pending-строку, помечает её `revoked` в той же транзакции и ставит новую на её место: `revoked`
  здесь означает «это приглашение не будет claim-нуто никогда». Живое приглашение по-прежнему даёт
  `pending_exists`.
- **Конверт вынесен, а не скопирован.** `google-oauth.ts` уже содержал нужный примитив
  (`base64url(canonicalJson(payload)).base64url(sig)` над `domain || body`) с пятью несущими
  деталями: подпись до `JSON.parse`, каноничность base64url у обоих сегментов, равенство
  `canonicalJson(parsed)` тексту, `drainThenable`, и приём только литерального `true`. Дублировать
  проверку подписи — худшее из решений (§6), поэтому примитив переехал в
  `lib/signed-envelope.ts` (`sealEnvelope`/`openEnvelope`, срок и привязка оставлены вызывающему), а
  `openTransient` стал шестистрочной обёрткой, добавляющей свой `exp <= now`. Поведение
  `google-oauth.ts` не изменилось — его 20 тестов прошли без правок.
- **`lib/claim-totp.ts`** — enrolment-конверт, домен `evorra-control-plane/claim-totp-v1\n`,
  15 минут. Seed обязан дожить от страницы, которая его показала, до отправки, которая доказывает,
  что аутентификатор его принял, — а строки аккаунта ещё не существует; память процесса не выживет
  второго инстанса, а поле формы без подписи позволило бы claim-анту выбрать seed самому, то есть
  seed перестал бы что-либо доказывать. **Привязан обеими половинами**: `sub` и hex `token_hash`,
  иначе конверт переносился бы между двумя приглашениями одного адреса. Ключ — операторский
  сессионный (не evidence: ничего из этого не является доказательством для регулятора).
  Второго base32-энкодера нет: `generateTotpSecret` получил необязательный инъектируемый источник
  случайности.
- **Порядок `createInvite`** (`forbidden | invalid_email | invalid_role | already_member |
pending_exists | unavailable`): роль-гейт → роль приглашения (`admin` отвергнут) →
  `canonicalSubject` → одна SERIALIZABLE-транзакция, первым оператором чейн-лок: админ существует
  **и `active`** (сессия несёт роли 15 минут и реестр не спрашивает) → адрес не оператор → нет
  живого приглашения → INSERT → `operator_invited` на том же `tx`. Ниже роль-гейта ничего не
  узнаёт, доступен ли реестр: у отказа `forbidden` в логе фейка нет ни одного запроса.
- **Порядок `claimInvite`** (`invalid_or_expired | invalid_enrollment | totp_mismatch |
weak_password | already_member | already_claimed | unavailable`): хэш токена и поиск
  pending-строки с живым сроком (**один код** на «нет», «истекло» и «использовано» — без
  перечисления) → конверт против `sub` и `token_hash` этой строки → `verifyTotp` (±1) → пароль
  12..1024 → **затем** транзакция: чейн-лок, `SELECT … FOR UPDATE` и перепроверка `pending`,
  INSERT `operator_accounts` (`provider: "password"`, `mfa_required: true`, seed запечатан на этот
  адрес), `UPDATE … state='claimed'` с проверкой rowcount, `operator_activated` с
  `operatorSub = subjectSub` (самоактивация — в этом и смысл). scrypt и запечатывание — **до**
  открытия транзакции: чейн-лок сериализует все audit-записи развёртывания, и 40 мс scrypt-а там
  не место (закреплено тестом порядка).
- **Две находки собственных тестов.** (1) Отказ, решённый **после** записи в транзакции, нельзя
  возвращать: `return` коммитит то, что уже вставлено, — аккаунт рядом с ссылкой, которую всё ещё
  можно потратить, то есть ровно одноразовая ссылка, использованная дважды. Поэтому
  `PostWriteRefusal` бросается и переводится в код в `catch`. (2) `created_at` имел дефолт от часов
  БД, а `expires_at` писался от часов приложения: срок жизни, измеренный между двумя часами. При
  коротком TTL и небольшом расхождении строка родилась бы истёкшей либо была бы отвергнута CHECK-ом
  `expires_at > created_at` (так и случилось на живой БД, SQLSTATE `23514`). Теперь обе даты — из
  одних инъектируемых часов, а доказательство момента выпуска — audit-запись, которая как раз
  берёт часы БД под локом.
- **Env**: `MCPSHIELD_INVITE_TTL_MS` (300000..2592000000, по умолчанию 604800000 — семь дней),
  читается `readInviteTtlMs` в `apps/control-plane/src/env.ts` как `OptionalConfig<number>`;
  заданная, но невалидная переменная даёт `invalid`, а не дефолт: окно и есть вся экспозиция
  неиспользованной ссылки. Объявлена в `.env.example` и в `env` задачи `dev` в `turbo.json`.
- **Тесты (+74: control-plane 578 → 633 unit и 75 → 88 integration, audit 186 → 194, db 29 → 37).**
  `signed-envelope.test.ts` (10) — пять несущих деталей как свойства модуля, чтобы правка не прошла
  только потому, что ни один из двух потоков не задел выпавшую деталь: правка тела под своей
  подписью, чужой ключ, чужой домен в обе стороны, подпись без домена, второе написание base64,
  неканоничный JSON под валидной подписью, 11 форм «не конверт», девять не-`true` ответов и
  **отвергнутый Promise с контрольным rejection в том же тике** (без контроля тест был бы
  вакуумным), детерминизм; `claim-totp.test.ts` (11) — round-trip, привязка к адресу и к токену по
  отдельности, граница окна, выбранный claim-антом seed, конверт как transient и обратно,
  prefix-freedom двух доменов, «не минтит то, чего не смог бы проверить» (включая часы), отсутствие
  секрета в тексте конверта; `invite-link.test.ts` (34) — на самопроверяющемся фейке drizzle с
  **упорядоченным логом** всего, о чём его просили, поэтому audit-запись доказуемо внутри той же
  транзакции (`begin … insert:operator_invites … insert:audit_events … commit`), а при сбое
  цепочки — `rollback` после вставки аккаунта; плюс 5 наборов ролей актора, 8 форм роли, 8 форм
  адреса, 12 форм токена, 1000 токенов без коллизии, суперсед истёкшего, отказ квоты кодов и
  literal-free ответы; `transactional-sink.test.ts` (8) — расширение цепочки на переданном `tx`,
  ровно два оператора (лок и часы, никакого `SET LOCAL`), продолжение непустой цепочки, **каждый
  писатель пишет только свою половину в обе стороны**, битая голова, коды отказов;
  `operator-invites.test.ts` (8) — девять колонок, мс у каждой даты, отказ `admin` в SQL, пять
  CHECK-ов дословно, partial-индекс дословно, guard без `<>` со всеми семью охраняемыми колонками и
  без двух разрешённых, аддитивность, читаемость по кодпойнтам.
- **Мутационные пробы** (каждая обязана покраснеть, проверено): снятие роль-гейта, снятие предиката
  partial-индекса, снятие привязки конверта к `token_hash`, `return` вместо `throw` в post-write
  отказе, снятие writer-half guard в аппендере, `IS DISTINCT FROM` → `<>`, снятие самой
  audit-записи.
- **Живой SQL** (PG 16 с нуля, `0000`→`0008`, 15 таблиц): 12 constraint-ов на месте; отвергнуты id
  без префикса, `roles ["admin"]` и `[]`, `sub` в верхнем регистре, `token_hash` в 2 байта, его
  дубликат, неизвестный `invited_by`, второе pending на адрес, `claimed` без `claimed_at`,
  неизвестный `state`, субмиллисекундный `expires_at`, `expires_at` раньше `created_at`; после
  claim-а адрес снова приглашаем; DELETE проглочен и строка выжила, TRUNCATE поднял исключение, все
  семь охраняемых колонок подняли исключение (включая `invited_by` на **другое** значение —
  `IS DISTINCT FROM` на то же значение корректно молчит), `state`+`claimed_at` и `state='revoked'`
  прошли.
- **Ограничения 2A:**
  - ни одного роута и ни одного экрана: `createInvite`/`claimInvite`/`readPendingInvite` вызываются
    только из тестов. Claim-страница, экран Team и ссылка в письме — 2B;
  - отзыв приглашения оператором не реализован: `'revoked'` пишет только суперсед истёкшей строки.
    До 2B живое приглашение нельзя отменить, можно только дождаться `expires_at`;
  - приглашение не доставляется: ссылку админ копирует с экрана (2B), почты в контуре нет;
  - TOTP без anti-replay (наследство 20a): один код проходит дважды внутри своего окна, в том числе
    на claim-е;
  - `createInvite` не пишет в цепочку при отказе — запись принадлежит успешной транзакции, поэтому
    `outcome` здесь всегда `success`; событию об отказанном приглашении нужна своя форма;
  - CHECK-нарушение (кроме duplicate) читается как `unavailable`: после `canonicalSubject` и
    проверки роли это может быть только дефект развёртывания, а не то, что админ может исправить;
    SQLSTATE уходит одной строкой в stderr;
  - `'admin'` по-прежнему не выдаётся ни приглашением (CHECK), ни экраном governance; четырёхглазое
    повышение — отдельная работа;
  - у claim-а нет rate-limit: он принадлежит роуту, то есть 2B;
  - `readPendingInvite` добавлен сверх ТЗ, потому что без него enrolment-конверт нечем привязать:
    страница узнаёт `sub` только из поиска по токену.

### onboarding: два экрана над механизмом 2A (функция 2B)

2A дал весь механизм и ноль экранов, поэтому создать оператора по-прежнему можно было только путём
20a: админ вводит первый пароль и читает TOTP-seed с экрана. Собственная документация того пути
перечисляла цену — создавший может действовать от имени созданного, поэтому консоль не выдавала
ничего выше `reviewer`, — и четырёхглазое правило держалось соглашением, а не конструкцией. 2B
закрывает это двумя экранами: админ выпускает одноразовую ссылку и больше ничего не узнаёт,
приглашённый сам выбирает пароль и сам регистрирует аутентификатор. После этого два оператора,
утверждающие версию политики, действительно два человека. **Логика 2A вызывается, а не
переписывается**: `createInvite`, `readPendingInvite`, `claimInvite`, `mintClaimTotpEnvelope` и
миграции `0000`–`0008` не тронуты, новых env нет.

- **`/claim/[token]` — публичный роут верхнего уровня**, рядом с `signin/`, вне группы `(app)`: у
  посетителя ещё нет аккаунта, значит нет и сессии, которую мог бы прочитать shell. `dynamic =
"force-dynamic"`; **ни `loading.tsx`, ни Suspense** на сегменте — fallback отдал бы 200 в поток
  раньше, чем страница решила, значит ли ссылка в адресной строке что-нибудь.
- **`components/auth-frame.tsx`** — двухколоночная рамка `SignInPanel` + `<main>`, вынесенная из
  `signin/layout.tsx` (его HTML не изменился, он стал трёхстрочным). `width: "narrow" | "wide"` —
  вариант, а не класс, потому что Tailwind ищет имена классов в исходниках; claim берёт `wide` (три
  шага и ключ на экране). Копия сетки во второй layout была бы прямым нарушением §6.
- **Три состояния страницы, у каждого ровно один `h1`** (`claimPageView` в `lib/claim-view.ts`,
  чистая): нет операторских ключей → `KEYS_NOT_SET_COPY`, та же причина и та же фраза, что на
  `/signin` (говорить посетителю «ссылка не работает», когда дело в развёртывании, было бы ложью);
  нет годного приглашения → **одна** фраза «This invitation link is no longer valid or has
  expired.», без формы и без разбора причины, статус 200; иначе форма. **Отсутствие enrolment-а
  терминально, а не пустая форма**: конверт — это то, что при отправке доказывает, что ключ выдан
  здесь, поэтому форма без него не могла бы завершиться успехом, а форма, которая не может
  завершиться успехом, не должна спрашивать пароль.
- **Конверт едет в скрытом поле, не в cookie.** Он подписан и привязан к `sub` + `token_hash`
  (`claim-totp.ts`, 15 минут от рендера), поэтому скрытое поле ничего не ослабляет: подменив его,
  claim-ант получит `invalid_enrollment`. Серверный компонент при рендере cookie поставить не может
  вовсе, и выдумывать для этого route handler незачем — ключ claim-ант и так видит, он его
  регистрирует.
- **Порядок server action-а `claimAccount`** (`claim/[token]/actions.ts`): два поля пароля
  сравниваются **первыми** — это вопрос самого экрана, и у writer-а нет кода для их несовпадения
  (`password_mismatch` объявлен в `ClaimRefusal` рядом с кодами `claimInvite`); затем счётчик
  (`createRateLimiter(LOGIN_LIMIT)` — claim платит полный scrypt и доступен любому, у кого есть
  ссылка, так что тратить время сервера бесплатно нельзя); затем ключи и реестр; затем
  `claimInvite`; успех — `redirect("/signin?claimed=1")`. **Нечитаемый контекст запроса —
  отказ**, а не «ещё один неограниченный вызывающий» (`callerKey()` → `undefined`): то же
  fail-closed чтение, которое `operatorAdmin` даёт непрочитанной сессии, и заодно action никогда не
  бросает, то есть страница показывает фразу, а не error boundary.
- **Ни одной строки в лог** ни на одном пути claim-а: пароль, код и ключ оказались бы в одной
  строке. Закреплено тестом по исходнику.
- **`/signin?claimed=1`** — `CLAIMED_COPY` в `lib/sign-in-view.ts` и `Alert tone="success"
data-testid="claimed-notice"`. Подпись `signInView` не менялась: уведомление не зависит от режима
  входа, поэтому это константа, а не новый аргумент.
- **Экран Invite заменил прежний блок на `/governance`** — та же точка монтирования и тот же
  `data-testid="invite-panel"` (`reviewer.spec.ts` проверяет его отсутствие у reviewer-а): eyebrow
  `MonoLabel`, `h3` «Invite a member» (единственный `h1` страницы — «Governance»), два абзаца и
  `components/invite-member.tsx`. Форма — адрес плюс карточки роли с нативными `radio`
  (`reviewer` по умолчанию, `operator`), а **`admin` — строка вообще без `<input>`**: нет DOM-пути,
  которым это значение можно отправить даже из консоли, и CHECK `operator_invites.roles` отвергает
  его ещё раз.
- **Три слоя гейта, как у остальных действий governance**: страница скрывает панель от всех ниже
  admin (её нет в HTML, а не `disabled`); `inviteMemberAction` зовёт `operatorAdmin(readSession)`
  сам, потому что отсутствие панели — не проверка, и берёт `actorSub`/`actorRoles` из **того же**
  проверенного чтения; `createInvite` перечитывает `operator_accounts.active` под чейн-локом.
  Ниже гейта ничего не узнаётся о реестре — закреплено тестом порядка по исходнику.
- **`readInviteTtlMs` подключён здесь**, и `{kind:"invalid"}` становится отказом `unavailable`, а не
  молчаливым возвратом к семи дням: окно — это вся экспозиция неиспользованной ссылки.
- **Ссылка показывается один раз.** Origin берётся из `headers()` (`x-forwarded-proto` + `host`), а
  `inviteLinkFor` (`lib/invite-view.ts`) принимает только `https` или loopback и иначе отдаёт один
  путь: ссылка, которую админ копирует, — это ссылка, в которую кто-то введёт пароль, поэтому
  заголовок, которому нельзя верить, теряет хост, а не уводит коллегу не туда. Токен живёт в
  состоянии action-а и больше нигде (реестр хранит только хэш), поэтому refresh его теряет — в этом
  и смысл фразы «shown only here».
- **Старый путь удалён целиком**: `lib/operator-invite.ts`, его тест (12) и
  `components/invite-operator.tsx` удалены, из `lib/governance.ts` вырезана invite-половина
  (`InviteOutcome`, `InviteRequest`, `OptionalSecrets`, член порта `invite`, зависимость `secrets`),
  `approve`/`policyApprover`/`operatorAdmin` остались. Проверено, а не предположено: после этого у
  модуля оставались три ссылки — собственный тест, type-only импорт и один вызов в
  `governance.integration.test.ts`, а `invite-claim.integration.test.ts` покрывает строго больше
  (аккаунт, в который можно войти секретами, которых админ не видел; оба события в одной цепочке в
  порядке и с верификацией; одноразовость, истечение, дубликаты, откат, отказ `admin` в схеме,
  reviewer на кнопке, деактивированный админ). `scripts/seed-admin.ts` — по-прежнему путь первого
  админа и этого модуля никогда не касался.
- **Панель `creation-gap` переписана в `approval-gap`**: она утверждала, что создание аккаунта «не
  имеет типа события» и поэтому экран «создаёт только читателей». Миграция `0007` добавила четыре
  события аккаунта, 2B эмитит `operator_invited` и `operator_activated`, значит прежний текст стал
  ложным.
- **Две настоящие утечки в клиентский бандл, найденные `pnpm build`, и guard против третьей.**
  `invite-member.tsx` (клиентский) импортировал `utcInstant` из `lib/policies.ts`, который читает
  `node:crypto` — webpack отказывает на самой схеме; а `claim-view.ts`, чьи слова читает клиентская
  форма, импортировал `totpEnrollmentUri` из барреля `@mcpshield/identity` и через него
  security-ir → policy-engine → WASM Cedar (`Can't resolve 'fs'`). Починено **структурно, без
  дублирования**: форматтер инстанта вынесен в `lib/instant.ts` (чистый) и реэкспортирован из
  `policies.ts`, поэтому девять прежних импортёров не тронуты; URI собирает страница
  (`ClaimEnrolment.uri`), а `claim-view.ts` остался без единого рантайм-импорта и держит только
  `CLAIM_ISSUER`. Сверху — `src/client-graph.test.ts` (2): он обходит граф от каждого файла с
  `"use client"`, следуя `@/`- и относительным импортам (кроме `import type`, которые стирает
  компилятор), и роняет гейт на `node:*`, `pg`, `drizzle-orm`, `next/headers` и барреле любого из
  девяти серверных пакетов, называя **цепочку**, которой webpack не показывает. Обход
  **останавливается на `"use server"`**: экспорты action-а становятся client reference, его
  собственные импорты в браузер не попадают — иначе guard сообщал бы о каждом экране (измерено: 9
  ложных срабатываний до этой остановки). Плюс проверка, что точек входа больше пяти, иначе обход
  был бы вакуумным. Оба настоящих дефекта этот тест ловит за 0,2 с вместо минут сборки.
- **Тесты (+41 unit: control-plane 616 → 657 и 54 файла; e2e: operator 31 → 32, hosted 7 без
  изменений, hosted-db 10 → 17).** `lib/invite-view.test.ts` (11) — исчерпывающие по типу таблицы
  фраз и тонов, «Nothing was created» на четырёх кодах, которые это означают, literal-free регексом,
  порядок ролей и отсутствие `admin` среди них, пины копирайта и `CREATED_EVENT`, заморозка, и три
  группы `inviteLinkFor`: четыре принятых origin-а, 16 отвергнутых (с откатом на путь) и 11
  отвергнутых токенов; `lib/claim-view.test.ts` (14) — те же таблицы, равенство фразы спенденной
  ссылки и терминальной, формулировка `invalid_enrollment` про перезагрузку, группировка ключа по
  четыре, сильнейшая роль приглашения, три состояния (включая «нет конверта → терминал, не пустая
  форма»), детерминизм и отсутствие `token_hash` на экране;
  `app/claim/[token]/actions.test.ts` (6) и `app/(app)/governance/actions.test.ts` (8) — оба
  action-а без контекста запроса отвечают сразу, не бросают, возвращают замороженное состояние и не
  доходят до реестра; плюс структурные пины порядка (пароли → счётчик → ключи → реестр; гейт →
  конфиг → `createInvite`), происхождения `actorSub` и отказа при невалидном окне. E2E в гейте:
  `/claim/<битый токен>` → 200, терминальная фраза, один `h1`, панель на месте и ни одной формы;
  `governance.spec.ts` переписан под новую форму (две роли, `admin` без контрола, отказ без ссылки).
  E2E вне гейта — `e2e/hosted-db/onboarding.spec.ts` (7): админ входит двумя факторами, приглашает
  оператора, читает ссылку; чистый контекст открывает её, читает ключ **с экрана**, вводит код,
  выведенный из RFC 6238, и попадает на `/signin?claimed=1`; строка реестра — `password`,
  `mfa_required`, seed, `["operator"]`; `operator_invited` раньше `operator_activated` и
  `verifyAuditChain` валиден; новый оператор входит своими двумя секретами и панели invite не
  видит; пароль и код админа его аккаунт не открывают; повторное открытие ссылки — терминальная
  фраза и ни одной второй активации; приглашение на занятый адрес отказано.
- **Исправлено по пути (дефект до 2B):** `journey.spec.ts` ожидал от `/governance` **404** для
  reviewer-а, тогда как страница зовёт `forbidden()`, `authInterrupts` включён, `(app)/forbidden.tsx`
  существует и `reviewer.spec.ts` пинит **403** в зелёном наборе. Ассерт был устаревшим, и набор
  hosted-db был красным до этого шага; исправлено на 403.
- **Мутационные пробы** (каждая обязана покраснеть, проверено): снятие try/catch в `callerKey` → три
  красных теста claim-action-а (action бросает вместо фразы); инверсия самого guard-а
  (`caller !== undefined &&`) поведенчески **не** различима — на этом развёртывании реестра тоже
  нет, и оба чтения кончаются одной фразой, — поэтому решение пинится структурно, и тест так и
  назван; возврат импорта `utcInstant` из `lib/policies` в клиентский компонент и импорта
  `totpEnrollmentUri` в `claim-view.ts` → `client-graph.test.ts` краснеет с цепочкой.
- **Ограничения 2B:**
  - приглашение не доставляется: ссылку админ копирует с экрана, почты в контуре нет;
  - отзыв живого приглашения не реализован (`'revoked'` по-прежнему пишет только суперсед истёкшей
    строки): отменить можно только дождавшись `expires_at`;
  - QR на claim-странице рисуется с функции 5 (см. «onboarding: QR enrolment-а» ниже); в 2B вместо
    квадрата были только base32-ключ группами по четыре и строка `otpauth://`, каждая со своей
    кнопкой копирования, и фраза о том, что квадрат придёт позже. Оба написания ключа остались;
  - адрес пригласившего на claim-странице не показывается: `readPendingInvite` возвращает
    `{sub, roles, tokenHash}` и `invitedBy` не несёт, а переписывать его шаг не имеет права. Роль
    показана, пригласивший — нет;
  - срок в карточке результата вычисляется из настоящего `expiresAt`, а не написан «48h», как на
    артборде: реальный TTL — семь дней по умолчанию и настраивается env-ом;
  - у claim-а есть rate-limit по `x-forwarded-for` в памяти процесса — то есть ровно столько же,
    сколько у логина: не защита от распределённой попытки;
  - TOTP без anti-replay (наследство 20a): один код проходит дважды внутри своего окна, в том числе
    на claim-е;
  - окно enrolment-а начинается в момент рендера, поэтому форма, оставленная открытой дольше 15
    минут, даёт `invalid_enrollment`, и фраза просит перезагрузить страницу и добавить новый ключ;
  - `'admin'` не выдаётся ни приглашением (CHECK), ни экраном; четырёхглазое повышение —
    отдельная работа;
  - у claim-страницы нет своего экрана «аккаунт уже существует»: `already_member` показывается как
    фраза в форме, потому что это ответ реестра на отправку, а не состояние ссылки.

### team: экран состава, отзыв приглашения и деактивация (функция 3)

2A дал механизм, 2B — две двери к нему, и обе только **добавляли** людей. Забрать доступ было
нельзя ничем: `operator_accounts.active` была единственной мутабельной колонкой реестра, и ни один
экран, ни одно действие её не ставило — ушедший из банка сотрудник сохранял аккаунт. Живое
приглашение тоже нельзя было отменить: `'revoked'` писал только суперсед истёкшей строки
(ограничение 2A), поэтому неиспользованную ссылку оставалось дождаться, а её адрес держал
partial-индекс до `expires_at` — семь дней по умолчанию. Плюс четыре события аккаунта из функции 1
(`operator_deactivated` среди них) существовали и **никем не писались**.

Функция 3 закрывает всё это одним admin-экраном. **Новой миграции нет**, `0000`–`0008` не тронуты,
новых env нет, ни одна строка `createInvite`/`claimInvite`/`readPendingInvite` не переписана.

- **`/team` в группе `(app)`**, `dynamic = "force-dynamic"`, **без `loading.tsx` и без Suspense** на
  сегменте: fallback отдал бы 200 в поток раньше, чем `forbidden()` решит, — ровно та ловушка, на
  которой 2A потерял все пины 403/404. Admin тремя слоями, как везде: пункт `Team` в `NAV`
  (`needs: "admin"`) **отсутствует в HTML** у всех ниже admin, а не `disabled`; страница зовёт
  `forbidden()` до того, как дождётся хоть одного лоадера; **каждый** server action сам зовёт
  `operatorAdmin(readSession)` и берёт `actorSub`/`actorRoles` из того же проверенного чтения, а не
  из формы.
- **Свой `(app)/team/forbidden.tsx`** вместо групповой границы. Та говорит «Operator access
  required», что оператору здесь было бы **ложью** в опасную сторону: он действительно оператор и
  прочитал бы это как «доступ есть, что-то другое не так», тогда как утверждать версию политики ему
  можно, а снимать коллегу — нет. Сегментная граница Next 15.5 перекрывает групповую; проверено
  живым 403 в `reviewer.spec.ts` и в hosted-db.
- **Три чтения, все `Sourced`, ни одной фикстуры.** Участники — существующий
  `getBackend().operators()` (к селекту добавлен `provider`, к `OperatorSummary` — поле того же
  имени); открытые приглашения — новый `readPendingInvites` (`state='pending'`, read-only
  транзакция, `SET LOCAL statement_timeout`, лимит 100); хвост аккаунтов — новый
  `readAccountEvents` (`inArray(auditEvents.eventType, ACCOUNT_EVENT_KINDS)`, `payload::text` через
  существующий `parsePayload`, keyset `sequence_number < before`, 25 на страницу, `?before=`
  санируется дважды, как на `/activity`). Нет `DATABASE_URL` или он невалиден → `unavailable` с
  причиной, **никогда** фикстура.
- **`lib/team-view.ts` чист и без рантайм-импорта серверного пакета**: кнопки строк — клиентские
  компоненты и берут из него таблицы фраз, а `client-graph.test.ts` роняет гейт на обходе, который
  дойдёт до `@mcpshield/audit`, `pg`, `drizzle-orm` или `node:*`. Результаты писателей и
  `AccountEventKind` импортируются **только как типы** (идиома `invite-view.ts`), поэтому
  `ACCOUNT_EVENT_LABEL` ключуется от `AccountEventKind`: забытый вид — ошибка `tsc`, а рантайм-тест
  сверяет `Object.keys` таблицы с настоящим `ACCOUNT_EVENT_KINDS`. Поля payload читаются
  `Object.getOwnPropertyDescriptor(...)?.value` (getter не зовётся, прототип не обходится) и
  называются `unknown`, потому что `PropertyDescriptor.value` типизирован `any`.
- **`beginChainWrite` вынесен в `lib/chain-write.ts`** и импортируется и `invite-link.ts`, и
  `team-register.ts`. Копировать прологи транзакции, решающие **порядок взятия лока**, — это
  дублирование из §6, которое стоит дороже всех остальных: два писателя разошлись бы в том, что
  берётся первым. `invite-link.ts` сохранил каждое своё решение, и его 34 теста прошли без правок.
- **`revokeInvite` живёт в `invite-link.ts`, а не в `team-register.ts`**: модуль владеет всем
  жизненным циклом `operator_invites`, и отзыв — его четвёртое состояние, а не чужая операция над
  его таблицей. **Цепочки не касается вовсе** и лока не берёт: типа события для отзыва не
  существует, и выдумывать его шаг не имеет права, поэтому единственная плата — одна строка
  реестра, и трейл честно не знает об отмене. Одна `UPDATE … SET state='revoked' WHERE id=$ AND
state='pending'` с проверкой rowcount в read-committed-транзакции с `statement_timeout`;
  `claimed_at` не ставится (CHECK `(state='claimed') = (claimed_at IS NOT NULL)` отверг бы), DELETE
  невозможен в принципе — rule `0008` глотает его молча, то есть отчитался бы успехом, ничего не
  изменив. `expires_at` в предикат **не входит**: истёкшая pending-строка всё ещё держит адрес, и
  отзывать надо именно её. Коды различают три состояния (`not_found | already_claimed |
already_revoked`), потому что нажимает проверенный admin, и «какая-то из трёх» ему бесполезно.
- **`deactivateMember` — первый эмитент `operator_deactivated`.** Строка и запись в цепочку — одна
  транзакция, или ни то, ни другое. Прочие писатели консоли дописывают событие **после** коммита и
  отвечают `unlogged`, и для утверждения политики это правильно (утверждённая версия без записи —
  пробел, который оператор видит); здесь это неверно: изменение прав без записи — не видимый
  пробел, а **неотслеживаемый оператор**. Поэтому исхода `unlogged` в этом писателе нет, а отказ,
  решённый **после** записи, бросается (`PostWriteRefusal`), а не возвращается — `return`
  зафиксировал бы вставку и сообщил, что ничего не произошло.
- **Порядок** (`forbidden | invalid_sub | self | not_found | already_inactive | last_admin |
unavailable`): роль-гейт → `canonicalSubject(sub)` → `canonicalSubject(actorSub)` →
  `actor === sub` → часы → одна SERIALIZABLE-транзакция, первым оператором `beginChainWrite`
  (`SET LOCAL` ×2, затем `LOCK TABLE audit_chain_lock IN EXCLUSIVE MODE` **до** первого SELECT,
  поэтому снимок транзакции фиксируется уже под локом) → актор как его знает реестр **сейчас**
  (`active !== true` или не admin → `forbidden`: сессия несёт роли 15 минут и в реестр не смотрит) →
  цель `.for("update")` → если цель admin, счёт прочих активных админов → `UPDATE … SET active=false
WHERE sub=$ AND active=true` → `appendOperatorEvent(tx, …)`.
- **Самодеактивация запрещена до базы**, и сравниваются **канонические** написания: иначе
  `A@bank.kz` деактивировал бы `a@bank.kz`, то есть себя. Причина запрета не в удобстве: админ,
  выключивший себя, потерял бы единственный экран, который мог бы его включить, — а включить не
  может никакой, потому что типа события `operator_reactivated` не существует, и реактивация была бы
  изменением прав без записи.
- **`last_admin` в этой сборке недостижим, и это написано в коде словом**, а не выдано за защиту:
  актор — активный admin по чтению выше и не является целью по проверке до транзакции, поэтому
  хотя бы один админ остаётся всегда. Отказ становится достижимым в тот момент, когда появится
  писатель, умеющий **снять** `admin` (четырёхглазое понижение, функция 4), и этот писатель
  принадлежит тому же модулю, где вопрос задаётся под тем же локом. Ни один экран не утверждает, что
  это что-то предотвращает сегодня.
- **UPDATE ровно одной колонки**, и измерено, почему именно так: guard `0006` сравнивает через
  `IS DISTINCT FROM`, поэтому `roles: ["reviewer"]` в том же операторе роняет всю транзакцию
  (`operator_accounts allows a change to active only`), а `roles` со **тем же** значением корректно
  молчит. Узкий оператор — единственное честное написание.
- **Форма приглашения переехала с `/governance` на `/team`** целиком, с тем же
  `data-testid="invite-panel"` (его пины живут в `reviewer.spec.ts` и hosted-db) и тем же
  `InviteMember`; `governance/actions.ts` сохранил только `approvePolicyVersion`, а на месте панели
  — admin-only ссылка `team-link`. Список открытых приглашений с кнопкой отзыва должен стоять рядом
  с формой, которая эти ссылки выпускает.
- **Повышение до `admin` — заглушка на экране и ни строки логики**: карточка объясняет
  четырёхглазое правило, не несёт ни контрола, ни ссылки на адрес, которого нет, и `role_changed`
  в этом шаге никем не пишется (функция 4).
- **Деактивация в два нажатия** (`deactivate-button` → `deactivate-confirm`), потому что отменить
  её в этой сборке нечем; у кнопки `aria-label` с адресом, чтобы скринридер не читал десять
  одинаковых «Deactivate».
- **Расхождения с артбордом, каждое с причиной:** нет «Last sign-in» (такой колонки в
  `operator_accounts` нет; показан `created_at` как «Added»); нет «Change role» (функция 4); нет
  «Reactivate» (механически можно — guard пропускает `active`, — но типа события нет); приглашения —
  свой блок, а не строка «pending» в таблице участников (строка, которая не аккаунт, была бы
  экраном, выдумывающим членство); «expires in 48h» **вычисляется** из настоящего `expiresAt`
  (реальный TTL — семь дней и настраивается env-ом); записанные инстанты абсолютные (`utcInstant`),
  относительное время — только у остатка жизни приглашения, где вопрос действительно «сколько
  осталось».
- **Тесты (+44 unit: control-plane 657 → 701; +8 integration: 82 → 90 измеренных; +4 gated e2e:
  32 → 36; +3 hosted-db: 17 → 20).** `team-view.test.ts` (21) — порядок по адресу и тотальность при общей
  миллисекунде, отсутствие вызова `.localeCompare(`, матрица `mayDeactivate`/`blockedReason`, два
  админа против одинокого и против дремлющего, истечение ровно в `now`, `expiresInCopy` по минутам,
  часам и дням, `Object.keys(ACCOUNT_EVENT_LABEL)` = `ACCOUNT_EVENT_KINDS`, все четыре вида с обеими
  сторонами у `role_changed`, 6 неописуемых строк посчитаны, враждебный прототип и getter посчитаны,
  а не прочитаны, курсор из строк, исчерпывающие наборы ключей таблиц фраз, literal-free фразы
  (`PROVIDER_LABEL` проверяется отдельно — одна из них говорит «password» намеренно, потому что
  называет способ входа), заморозка и детерминизм; `team-register.test.ts` (16) — на собственном
  фейке drizzle, **логирующем `execute`**, поэтому порядок «лок до первого SELECT» — поведенческий
  пин, а не комментарий (`begin, execute×3, select, select, update, execute, select, execute,
insert:audit_events, commit`), `.set` исчерпывающе `{active: false}`, payload несёт оба адреса и
  ни слова «roles», не-admin и 7 форм адреса и 3 написания себя не доходят до базы вовсе, 3 формы
  актора → `forbidden` без записей, `updateReturns: []` → rollback, сбой `insert:audit_events` →
  rollback (требование атомарности), 5 битых часов, форма строки stderr и пины исходника
  (`beginChainWrite` первым, `serializable`, `ne(sub)`, `canonicalSubject` до `db.transaction(`, ни
  одного `createOperatorAuditWriter`); `team/actions.test.ts` (10) — три action-а без контекста
  запроса отказывают сразу, не бросают, отдают замороженное состояние, и порядок гейт → конфиг →
  реестр пинится по **телу каждого** action-а. Integration (8, вне гейта, в том же файле, что 2A —
  его bootstrap иначе пришлось бы копировать): отзыв переводит pending→revoked, **не меняет длину
  цепочки** и освобождает адрес; отозванная ссылка даёт `invalid_or_expired` и аккаунт не создаётся;
  отозванное, использованное и неизвестное различаются, 5 форм id и не-admin; деактивация ставит
  `active=false`, строка иначе **побайтно та же** (`{...before, active: false}`), запись несёт
  `tool_name IS NULL`, оба адреса и ровно семь ключей payload, `verifyAuditChain` валиден, второе
  нажатие — `already_inactive`; самодеактивация в двух написаниях и `forbidden` реестру не верящему
  актору не меняют ни строку, ни цепочку; админ при живом втором админе снимается, а одинокий
  получает `self`, а не `last_admin` (тест говорит, какой отказ приходит, вместо того чтобы делать
  вид, что приходит другой); хвост читает только четыре вида в порядке `sequence_number`. E2E:
  `team.spec.ts` (4, в гейте, без БД) — три `unavailable` и ни одной выдуманной строки, форма с
  двумя ролями и `admin` без контрола, карточка повышения без ссылок и кнопок, заголовок-анкорь;
  `reviewer.spec.ts` +1 (403 с «Admin access required», `Team` вне навигации, `team-link` отсутствует
  на governance); hosted-db +3 — admin выпускает ссылку с `/team`, отзывает её, открывает и видит
  терминальную фразу, адрес снова приглашаем; забирает доступ у созданного оператора, строка
  `active=false`, `operator_deactivated` после `operator_activated`, `verifyAuditChain` валиден, **и
  секреты этого оператора больше не открывают консоль** (`active` проверяется на обоих факторах), а
  на своей строке у админа контрола нет; хвост на экране читается из цепочки, новейшее первым.
- **Мутационные пробы** (каждая обязана покраснеть, проверено, все откачены): `return` вместо
  `throw` в post-write отказе; `roles` в `.set` (другим значением); снятие запрета на себя; снятие
  запрета на последнего админа; счёт, включающий цель; снятие чейн-лока; снятие admin-гейта в
  action-е; revoke без предиката `state='pending'` (краснеет интеграционный «различает три
  состояния»); `roles` другим значением в живой транзакции (краснеют два интеграционных).
- **Живой SQL** (PG 16, `0000`→`0008`, 13 случаев): `active` одна проходит; `active` + **другое**
  `roles` поднимает guard; `active` + **то же** `roles` молчит (`IS DISTINCT FROM`); `state` одна
  проходит; `state` + `claimed_at` отвергается CHECK-ом `claimed_at_matches_state`; перезапись
  `token_hash` и сдвиг `expires_at` под видом отзыва поднимают guard; DELETE проглочен и строка
  выжила; `operator_deactivated` с `tool_name` отвергается `audit_events_tool_name_presence` и
  принимается с NULL; после отзыва адрес приглашаем снова, а второе живое приглашение на него
  по-прежнему отвергается partial-индексом.
- **Ограничения функции 3:**
  - **отзыв приглашения не попадает в цепочку**: типа события для него нет, и шаг его не выдумывал.
    Поэтому трейл знает о выпуске ссылки и не знает об её отмене; событию под отзыв нужна своя форма
    (и своя миграция);
  - **реактивации нет** ни экраном, ни писателем: вернуть доступ можно только через SQL, и это
    осознанная цена отсутствия `operator_reactivated` — иначе возврат прав был бы изменением прав
    без записи;
  - `last_admin` недостижим до функции 4 (см. выше);
  - **сессия не перепроверяется против аккаунта** (наследство 20a): деактивированный оператор
    сохраняет свой токен до истечения 15 минут. `deactivateMember` и `createInvite` читают `active`
    под локом, прочие действия — нет;
  - повышение до `admin` — заглушка; `role_changed` не пишется никем;
  - хвост аккаунтов не индексирован специально: он идёт по `audit_events_event_type_idx` и
    `sequence_number`, индекса шаг не добавлял;
  - у `/activity` свои обобщённые подписи для этих четырёх видов, и `subjectSub` он не читает — это
    ограничение того экрана, и шаг его не менял;
  - гейтовый e2e не различает «только admin» и «только operator»: его проект `operator` держит
    admin-сессию. Различие доказано reviewer-проектом (403) и hosted-db (настоящий оператор на
    `/team` → 403);
  - отзыв и деактивация не ограничены по частоте: это admin-only действия за сессией, и счётчик
    принадлежит слою входа.

### role-change: четырёхглазое изменение `admin` (функция 4, миграция `0009`)

`admin` нельзя было создать из консоли вообще, и оба запрета были осознанными. CHECK
`operator_invites.roles` допускает только `reviewer`/`operator`, потому что одноразовую ссылку
активирует тот, за кем никто не смотрит; а `operator_accounts_guard_update` (0006) поднимал
исключение на любом UPDATE, называющем `roles`. Значит кроме админа, посаженного тем, кто
развернул систему, админов не было и сделать их было нечем — и четырёхглазое правило на версиях
политики опиралось на второго админа, который не мог появиться. Функция 3 оставила карточку
«повышение» заглушкой и повесила крючок: счёт «остался бы админ» в `deactivateMember` с комментарием
«в этой сборке недостижим, и это написано словом».

Функция 4 делает и то, и другое настоящим: один админ предлагает изменение, дающее или снимающее
`admin`, **второй** утверждает, и только утверждение двигает роли и пишет `role_changed` в общую
tamper-evident цепочку. **Это первый и единственный эмитент `role_changed`** — вида, который
добавила миграция `0007` и который никто не писал. Переходы `reviewer`↔`operator` в шаг не входят
(они не дают и не снимают `admin`), подписи предложения нет осознанно: записью является
`role_changed` в подписанной цепочке.

- **Миграция `0009`, чисто аддитивная** (`0000`–`0008`, их снапшоты и journal не тронуты; в
  операторах `0009` не упоминается ни одна прежняя таблица, кроме `operator_accounts` как цели
  четырёх FK и как заменяемой функции). `role_change_proposals`: 10 колонок, 13 CHECK, 4 FK без
  каскада, partial unique index. `id` — `rc_` + 22 base64url с CHECK на форму; `proposer_sub` и
  `subject_sub` канонические (те же четыре клаузы, что `operator_invites_sub_canonical`);
  `from_roles`/`to_roles` — jsonb `<@ '["reviewer","operator","admin"]'` длиной 1..3 (containment,
  не subquery: PostgreSQL отвечает `cannot use subquery in check constraint`); `state` в
  `('pending','approved','cancelled')`; мс-точность у `created_at` и `decided_at`.
- **Four-eyes в схеме, а не только в коде:** CHECK `approver_sub is null or approver_sub <>
proposer_sub`, ровно как `policy_versions_four_eyes`. Плюс три импликации «решение и тот, кто его
  принял, — один факт в двух колонках»: `(state='approved') = (approver_sub is not null)`,
  `(state='cancelled') = (cancelled_by is not null)`, `(state='pending') = (decided_at is null)`.
  И `from_roles <> to_roles`: предложение, которое ничего не меняет, не предложение, а его
  утверждение дописало бы `role_changed` о несуществующем изменении.
- **`cancelled_by` — отдельная колонка, а не `approver_sub`.** Отзыв не подпадает под
  четырёхглазый CHECK: предложивший вправе отозвать своё, а субъект — не вправе отозвать
  предложение о себе. Записать инстант и не записать человека значило бы умолчать о действии
  управления, для которого **вида события не существует** (см. ограничения).
- **Второй partial unique index в репозитории** (первый — `operator_invites_pending_sub_key`):
  `UNIQUE (subject_sub) WHERE state = 'pending'` — одно живое предложение на человека. Плоским
  constraint-ом быть не может: утверждённые и отозванные строки обязаны остаться в таблице и не
  блокировать следующее. Он же решает гонку двух предложений об одном человеке, и писатель
  проверяет под своим локом тоже.
- **Append-only по образцу `0008`**: rule `no_delete`, триггер `no_truncate`, UPDATE-guard через
  **`IS DISTINCT FROM`** (не `<>`: `approver_sub`, `cancelled_by` и `decided_at` nullable, а
  `NULL <> NULL` даёт NULL, и guard молча пропустил бы правку). Guard поднимает исключение на
  `id`, `proposer_sub`, `subject_sub`, `from_roles`, `to_roles`, `created_at` — `to_roles`, который
  UPDATE мог бы переписать, был бы утверждением того, чего никто не предлагал, а `proposer_sub` —
  четырёхглазым правилом с обходом, — и отдельно на `OLD.state <> 'pending'`: **решение финально**,
  правило `policy_versions`.
- **Цена, сказанная прямо: guard `operator_accounts` ослаблен.** `0009` заменяет функцию
  (`CREATE OR REPLACE`, триггер `0003` сохраняет привязку) и выпускает из запретного списка
  **одну** колонку — `roles`; сообщение становится «operator_accounts allows a change to active and
  roles only». Без этого у консоли не было бы пути к изменению роли вообще. Следствие: реестр сам
  по себе больше не отказывает голому UPDATE на `roles`, и четырёхглазое правило держится на
  `role_change_proposals_four_eyes` плюс одном писателе. Триггер, читающий таблицу предложений из
  `operator_accounts`, закрыл бы это — ценой связывания двух таблиц; это не этот шаг.
  `deactivateMember` с его узким `SET active = false` не затронут: расширение разрешённого не может
  сломать более узкий UPDATE.
- **`lib/role-change-register.ts`** — три писателя, структура снята с `approvePolicyVersion`
  (`policy-register.ts`) и `deactivateMember` (`team-register.ts`); `beginChainWrite`/`instantOf`,
  `canonicalSubject`, `sqlStateOf`, `createTransactionalAuditAppender("operator")` и
  `buildOperatorEvent` переиспользованы, свой `PostWriteRefusal` — потому что параметр типа и есть
  вся его ценность.
- **`otherActiveAdmins` вынесен из `deactivateMember`**, а не переписан: одно определение, которое
  оба писателя зовут **под своим локом**. Поведение байт-идентично (тот же `count(*)::int`, тот же
  `roles @> '["admin"]'::jsonb`, то же `undefined` → `unavailable`).
- **Предложение принимает намерение, а не набор ролей.** Форма отдаёт `grant`/`revoke` (+ какую
  единственную роль оставить при `revoke`), а `from_roles` и `to_roles` **вычисляются из строки
  субъекта, прочитанной под её локом**. Форма, умеющая назвать роли, назвала бы любую пару, и
  утверждающий соглашался бы с тем, что набрал предложивший.
- **Порядок `proposeRoleChange`** (`forbidden | invalid_sub | invalid_change | not_found |
subject_inactive | already_admin | not_admin | unchanged | last_admin | pending_exists |
unavailable`): роль-гейт → разбор намерения → `canonicalSubject` обоих адресов → часы и id →
  одна SERIALIZABLE-транзакция с **двумя** своими `SET LOCAL` и **без** `audit_chain_lock`
  (`beginRegisterWrite`): этот писатель не дописывает запись, а лок сериализует все audit-записи
  развёртывания, и держать его ради вставки предложения было бы неправильным его употреблением →
  актор как его знает реестр **сейчас** (сессия несёт роли 15 минут и в реестр не смотрит) →
  строка субъекта `FOR UPDATE` → вычисление перехода → при снятии `admin` счёт прочих активных
  админов → проверка живого предложения → INSERT. Ниже роль-гейта ничего не узнаётся о реестре.
  Отозвать свой `admin` разрешено: утверждает всё равно второй админ, и уходящий админ — то, что
  случается; выдать себе нельзя — предложивший уже админ, и это `already_admin`.
- **Порядок `approveRoleChange`** (`forbidden | not_found | already_decided | self_approval |
subject | subject_inactive | stale | last_admin | unavailable`): роль-гейт, канонический актор,
  форма id, часы → одна транзакция **read committed**, первым оператором `beginChainWrite(tx)`
  (эта запись дописывает событие, поэтому чейн-лок берётся до того, как первый SELECT зафиксирует
  снимок: писатели встают в очередь вместо того, чтобы откатываться) → актор жив и всё ещё admin →
  предложение `FOR UPDATE` → `already_decided` → `self_approval` → `subject` → строка субъекта
  `FOR UPDATE` → **`stale`** → счёт админов → `UPDATE operator_accounts SET roles` (rowcount ≠ 1 →
  `PostWriteRefusal`) → `UPDATE role_change_proposals` (то же) → `appendOperatorEvent` с обеими
  сторонами изменения. Read committed, а не serializable, по причине `policy-register`: взаимное
  исключение дают локи строк, а serializable превратил бы ожидание проигравшего в serialization
  failure.
- **`stale` — ответ на вопрос, зачем вообще хранится `from_roles`.** Утверждающий соглашается с
  **переходом**, и если роли субъекта с тех пор сдвинулись, установка `to_roles` дописала бы
  `role_changed` об изменении, которого никто не утверждал. Partial-индекс делает два живых
  предложения об одном человеке невозможными, поэтому достижимо это только после решённого
  предложения; ответ — предложить заново от того, где человек теперь.
- **Строка и запись — одна транзакция, или ни то, ни другое.** Прочие писатели консоли дописывают
  событие после коммита и отвечают `unlogged`, и для утверждения версии политики это правильно
  (утверждённая версия без записи — пробел, который оператор видит); здесь неверно: изменение прав
  без записи — не видимый пробел, а **неотслеживаемый оператор**. Поэтому исхода `unlogged` в этом
  писателе нет вовсе, а отказ, решённый **после** записи, бросается (`PostWriteRefusal`), а не
  возвращается: `return` зафиксировал бы изменение роли и сообщил, что ничего не произошло.
- **Отзыв (`cancelRoleChange`)** — любой активный админ, **кроме субъекта**. Это и есть суть
  исключения: отменяемое своим субъектом понижение — вето, и один админ держал бы `admin`
  бесконечно против предложения другого, то есть четырёхглазое правило было бы побеждено более
  простой из двух кнопок. Цепочки не касается и лока не берёт: вида события для отзыва нет.
- **`last_admin` достижим ровно в одном месте, и это написано словом.** В `propose` — у админа,
  предлагающего отдать **свой** `admin`: актор по чтению выше активный админ, поэтому любой другой
  субъект оставляет актора позади и счёт не меньше единицы. В `approve` он **недостижим**:
  утверждающий — активный админ и не субъект по проверке до него, значит админ остаётся всегда.
  Счёт там оставлен потому, что это транзакция, которая двигает роли, а счёт, взятый где-то ещё, —
  счёт о мгновении, которое уже прошло. Комментарий F3 в `team-register.ts` уточнён до этого
  единственного случая.
- **Экран `/team`**: карточка `promotion-panel` (та же точка монтирования, где у F3 стояла
  заглушка `promotion-planned`) с формой предложения и списком «ждёт второго админа». Форма —
  `<select name="subjectSub">` из уже загруженного чтения участников (без второго запроса), две
  нативные радиокарточки `Grant admin` / `Revoke admin` и — только для отзыва — `remaining`, чтобы
  то, что остаётся, никогда не подразумевалось. **Approve отсутствует в HTML автора предложения**
  (и у субъекта — оба контрола), а причина сказана словами рядом со строкой (`proposal-blocked`),
  как у `member-blocked`. Утверждение — в два нажатия, потому что обратно только таким же путём.
  Три слоя гейта, как у остальных действий: страница admin-only (`forbidden()`), **каждый** action
  зовёт `operatorAdmin(readSession)` сам и берёт `actorSub`/`actorRoles` из того же проверенного
  чтения, писатель перечитывает `operator_accounts.active`/`roles` под локом.
- **`data-testid` на `Card` молча теряется** (находка собственного e2e): `Card` принимает три
  пропса, а дефисное JSX-имя TypeScript против типа пропсов не проверяет вовсе, поэтому
  `tsc` молчит. Имя панели живёт на `<section>`, как у `invite-panel`. В репозитории есть и
  прежние такие случаи (`sandbox-source`, `stage-*`, `audit-card-wrapper` в `sandbox-view.tsx` и
  `servers/[id]/page.tsx`) — они вне этого шага.
- **`knownRoleList` сортировал роли в обратном порядке** (находка собственного теста): `ROLE_ORDER`
  уже «сильнейшая первой», а код его разворачивал, и строка предложения печатала
  `operator → operator, admin` рядом с таблицей участников, где тот же набор стоял как
  `admin, operator` — два написания одного набора на одном экране.
- **Тесты (+89: db 37 → 47, control-plane 701 → 748 unit и 82 → 90 integration; e2e: гейт 36 → 39,
  hosted-db 20 → 23).** `schema/role-change-proposals.test.ts` (8) — 10 колонок и nullability,
  snake_case, мс-CHECK у каждой даты, four-eyes дословно, шесть прочих CHECK дословно, partial-
  индекс и четыре FK дословно, append-only со всеми шестью иммутабельными колонками, клаузой
  финальности и **без `<>`**, аддитивность (`ALTER TABLE` и `CREATE TABLE` только свои, три
  `CREATE OR REPLACE FUNCTION` именно эти), читаемость по кодпойнтам (класс в самом тесте положил
  бы в файл те же символы — находка `0005`); `operator-accounts.test.ts` (+2) — guard `0009`
  пропускает `roles`, семь прочих по-прежнему поднимают, `<>` нет, триггер не пересоздаётся;
  `role-change-register.test.ts` (35) — на фейке drizzle с **упорядоченным логом**, поэтому «лок до
  первого SELECT» и «запись внутри той же транзакции» — поведенческие пины
  (`begin, execute×3, select:accounts, select:proposals, select:accounts, update:accounts,
update:proposals, execute, select:events, execute, insert:events, commit`), а у предложения и
  отзыва ровно два `execute` и ни одной записи; плюс 12 форм намерения, 7 форм адреса, 11 форм id,
  обе стороны `self_approval`/`subject`, `stale`, оба `PostWriteRefusal` с `rollback`, сбой цепочки
  с `rollback`, 23505 как `pending_exists`, literal-free и пины исходника; `team-view.test.ts` (+9)
  — исчерпывающие по типу таблицы фраз трёх актов, `mayApprove`/`mayCancel` для автора и субъекта,
  сильнейшая причина при совпадении, порядок по кодпойнтам и отсутствие `.localeCompare(`,
  направление перехода, нечитаемые строки посчитаны; `team/actions.test.ts` (+2) — три новых
  action-а без контекста запроса отказывают сразу и не доходят до реестра, порядок гейт → конфиг →
  реестр и происхождение `actorSub` пинятся по телу каждого. Integration (+8, вне гейта, живой
  Postgres, свои три аккаунта — блоки выше деактивируют `OTHER_ADMIN`): предложение не двигает роли
  и автор не может утвердить; второй админ утверждает, устанавливается ровно `to_roles`, запись
  одна, с `tool_name IS NULL`, обеими сторонами и девятью ключами payload, `verifyAuditChain`
  валиден; четырёхглазое правило в схеме прямым UPDATE; решение финально и триггером, и кодом; одно
  живое предложение на человека по индексу; субъект не решает ни в одну сторону; `stale`; reviewer,
  деактивированный админ и неизвестный субъект; **одинокий админ, отдающий свой `admin`** (и
  возврат тем же путём); guard пропускает `roles` и поднимает на четырёх прочих; DELETE проглочен,
  TRUNCATE поднял, каждая иммутабельная колонка поднимает, части решения по отдельности отвергнуты
  CHECK-ами. E2E: `team.spec.ts` — четыре недоступных чтения и панель без формы и строк;
  `reviewer.spec.ts` — шесть новых testid в списке «ничего не протекает»; **третья сессия роли
  `operator`** (`global-setup.ts` + проект `operator-role`) и `operator-role.spec.ts` (3) —
  governance 200, `/team` 403 «Admin access required», ни одного контрола роли в HTML: различие,
  которого групповая граница сказать не может; `e2e/hosted-db/promotion.spec.ts` (3, вне гейта) —
  админ предлагает `admin` для оператора и своего предложения утвердить не может, второй админ
  утверждает (роли установлены, строка иначе та же, `role_changed` в цепочке после `operator_login`,
  `verifyAuditChain` валиден, список пуст), и **повышенный оператор доходит до `/team`**, но
  изменение о себе не решает.
- **Мутационные пробы** (12, каждая обязана покраснеть, проверено, все откачены): снятие
  admin-гейта в `propose`; снятие `stale`; разрешение субъекту отзывать своё; `return` вместо
  `throw` в post-write отказе; снятие audit-записи; снятие предиката partial-индекса;
  `IS DISTINCT FROM` → `<>` в новом guard; возврат `roles` в запретный список
  `operator_accounts`; удаление CHECK `four_eyes`; счёт админов, включающий цель (красный и в
  интеграции); `beginChainWrite` → `beginRegisterWrite` в `approve`; пропуск счёта админов в
  `propose` (красный и в интеграции).
- **Живой SQL** (PG 16 с нуля, `0000`→`0009`, 16 таблиц): 18 constraint-ов и partial-индекс на
  месте, rule и два триггера на месте; отвергнуты неизвестный `state`, субмиллисекундные
  `created_at` и `decided_at`, `approver_sub = proposer_sub`, второе живое предложение на адрес,
  `cancelled_by` без своего `state`, неканоничный адрес, неизвестный `proposer_sub`, id не той
  формы, `[]` и `["wizard"]` в `to_roles`, `from_roles = to_roles`; колонка, выставленная в **то
  же** значение, корректно молчит (`IS DISTINCT FROM`), а в другое — поднимает; решение всеми
  четырьмя колонками сразу проходит, второе — «decision is final»; DELETE проглочен и строка
  выжила, TRUNCATE поднял; у `operator_accounts` `active` и `roles` проходят по отдельности и
  вместе, семь прочих колонок поднимают, а `["wizard"]` и `[]` по-прежнему отвергает CHECK.
- **Ограничения функции 4:**
  - **ослабление guard — настоящая потеря.** Любой UPDATE теперь может выставить `roles`, поэтому
    четырёхглазое правило держится на CHECK таблицы предложений плюс одном писателе, а не на
    `operator_accounts` в одиночку. Триггер, читающий предложения, закрыл бы это ценой связывания
    двух таблиц;
  - **в цепочку попадает только утверждение.** Вида события для сделанного и для отозванного
    предложения нет, и шаг их не выдумывал, поэтому эти два действия живут только в операционной
    таблице (отзыв — в `cancelled_by`);
  - подписи предложения нет — осознанная граница: записью является `role_changed`;
  - переходы `reviewer`↔`operator` из консоли по-прежнему невозможны, и карточка на `/team` не
    утверждает обратного;
  - `last_admin` в `approve` недостижим (см. выше) и остаётся там как инвариант под локом;
  - **сессия не перепроверяется против аккаунта** (наследство 20a): понижённый админ сохраняет
    `admin` в токене до истечения 15 минут. Все три писателя читают реестр под своим локом, прочие
    действия — нет;
  - предложение, чей автор позже деактивирован, по-прежнему утверждаемо: писатель перечитывает
    **утверждающего**, как `approvePolicyVersion`, а не предложившего;
  - реактивации всё ещё нет (наследство функции 3): `operator_reactivated` не существует, поэтому
    деактивированного оператора нельзя вернуть ни одним экраном;
  - предложение и решение не ограничены по частоте: это admin-only действия за сессией;
  - QR для enrolment-а на момент функции 4 не рисовался (его добавила функция 5), и к этому шагу
    отношения не имеет;
  - у `/activity` свои обобщённые подписи для `role_changed`, и `subjectSub` он не читает — это
    ограничение того экрана, шаг его не менял.

### onboarding: QR enrolment-а, offline и проверенный (функция 5)

Три места этого файла записывали QR как осознанный пробел, и самое точное из них называло причину:
«офлайн нет библиотеки **сверить вывод**». То есть мешал не энкодер, а верификатор. Квадрат,
который молча кодирует искажённый адрес, хуже отсутствия квадрата: приглашённый регистрирует ключ,
который никогда не совпадёт, и узнаёт об этом на шестой цифре. Поэтому шаг измеряется не тем, что
на экране появился квадрат, а тем, что **отрисованные пиксели читает обратно чужой сканер** и
получает ровно тот `otpauth://` URI, который построила страница. Миграции нет, новых env нет,
привязка enrolment-конверта к `sub` + `token_hash` не менялась, инвариант 2B «ни строки в лог на
claim-пути» не тронут.

- **Две зависимости, обе измерены.** `@nuintun/qrcode@5.1.0` (MIT, в `dependencies`
  `apps/control-plane`) — энкодер; `jsqr@1.4.0` (Apache-2.0, **только** `devDependencies`) —
  независимый декодер, который никуда не поставляется. Обе в lockfile дают `+1` пакет, у обеих
  install-скриптов **нет вовсе** (ни `install`, ни `postinstall`, ни `prepare`), и **ни одного
  нового транзитива**: единственная зависимость энкодера — `tslib ^2.9.1`, а `tslib@2.9.1` в
  lockfile уже был. `pnpm install --frozen-lockfile` отвечает «Lockfile is up to date».
  `pnpm.onlyBuiltDependencies` не тронут. В каталог не выносились: у каждой один потребитель, а
  `pnpm-workspace.yaml` стоит в `globalDependencies` turbo, и правка его сбрасывает кеш всех задач.
- **Почему не рукописный энкодер**, хотя доминирующий приём репозитория именно такой (`totp.ts` —
  RFC 6238 руками, `metrics-sink.ts` — Prometheus exposition руками, графики — inline SVG руками):
  ISO/IEC 18004 это не четыре строки правил. Один byte-режим требует таблиц Рида — Соломона над
  GF(256), структуры блоков на каждую версию, сетки alignment-паттернов, BCH(15,5) для format-info
  и BCH(18,6) для version-info, восьми масок и четырёх penalty-правил — сотни строк таблиц,
  единственной проверкой которых был бы тот же round-trip. Владение энкодером не делает квадрат
  достовернее; достовернее его делает **независимый декодер**, и это ровно та половина, которой, по
  собственной записи этого файла, не хватало.
- **Отвергнуто с причиной.** `qrcode` (node-qrcode) тянет `pngjs`, `yargs`, `dijkstrajs`.
  `qrcode-generator@2.0.4` — ноль зависимостей, но его `.d.ts` объявляет `export = qrcode`, тогда
  как его `.mjs` экспортирует **именованный** `qrcode`; это расхождение типов и рантайма требует
  `@ts-expect-error` или локального shim, а §4 запрещает подавление без правила и причины.
  `qrcode-svg` — без типов.
- **Энкодер остаётся на сервере, в браузер уходит матрица.** `src/lib/qr-encode.ts`
  (`encodeQrMatrix`) импортирует пакет и вызывается только страницей; `src/lib/qr-view.ts` —
  **ни одного рантайм-импорта** (идиома `claim-view.ts`) и держит `QrMatrix`, `qrRects` и
  `qrViewBox`; `src/components/totp-qr.tsx` рисует `<rect>`-ы и импортирует только геометрию.
  Матрица пересекает границу как строки `"0"`/`"1"` — 49 коротких строк для настоящего символа, и
  фикстура в тесте читается как картинка, которой она и является. `client-graph.test.ts` расширен
  списком `SERVER_SIDE_MODULES` (`lib/qr-encode.ts`) и теперь роняет гейт на **цепочке**
  `components/claim-form.tsx → lib/qr-encode.ts`; `qr-encode.ts` при этом server-only **не по
  природе** (это чистый JS, он работал бы и в браузере) — он в списке потому, что сервер уже
  посчитал ответ, и второй энкодер в бандле был бы энкодером, которого никто не вызывает. Сверх
  теста это подтверждено сборкой: ни один чанк в `.next/static/chunks/` не упоминает пакет.
- **Quiet zone выражена один раз — отрицательным origin у `viewBox`** (`-4 -4 span span`), поэтому
  rect-ы остаются в собственных координатах матрицы и нигде не сдвигаются. Четыре модуля — не
  украшение: без просвета сканер не находит finder-паттерны. Координаты только целые, округлять
  нечего (в отличие от `arcDash`, который фиксирует точность, потому что возвращает float).
- **Fail closed, всегда в `undefined` и никогда в половину квадрата:** пустая строка, не-печатный
  ASCII, длиннее 4096 символов, размер вне 21..177 или исключение энкодера. Проверка ASCII — защита
  в глубину рядом с явным `Charset.UTF_8`, и это **единственная** проверка, чей провал был бы
  невидим: неверно закодированный байт всё равно рисует безупречно выглядящий квадрат. Предел длины
  намеренно **выше** вместимости символа (версия 40 на уровне M держит 2331 байт), поэтому реальным
  ограничением для законного URI остаётся отказ самого энкодера, который функция и перехватывает, —
  то есть `catch` достижим и закреплён тестом, а не декоративен. Без матрицы экран ровно тот, что
  был до шага: ключ в base32 и ссылка, у каждой своя кнопка копирования.
- **Round-trip, и что он на самом деле проверяет.** `qr-roundtrip.test.ts` красит пиксели **из
  `qrRects` и `qrViewBox`**, а не из матрицы, поэтому под тестом и склейка пробегов, и просвет:
  `encodeQrMatrix` → rect-ы в RGBA-буфер → `jsQR` → строка обязана быть равна URI. URI четыре,
  включая настоящий `totpEnrollmentUri` с реальным адресом, с адресом предельной длины и с коротким.
  Негативные контроли, чтобы случай не был вакуумным: квадрат URI A не декодируется в URI B, а
  однотонный буфер даёт `null`.
- **Измерение, которое изменило один из пробов.** Инверсия **одного** модуля round-trip **не**
  роняет: уровень M на это и рассчитан, и ссылка возвращается точной. Это записано отдельным
  положительным случаем («квадрат переносит царапину»), а ловит порчу случай с инверсией двадцати
  строк — он роняет пять случаев. Сдвиг каждого пробега на модуль в `qrRects` роняет восемь. То
  есть round-trip ловит **неверное кодирование и неверную геометрию**, а не исправимое повреждение,
  и это сказано словами, а не оставлено сюрпризом.
- **Копирайт.** `SEED_LEAD` переписан (камера первой — так ключ никто не опечатывает, оба
  письменных способа остались фолбэком), добавлен `SEED_LEAD_TEXT_ONLY` для рендера без квадрата:
  обещание квадрата, который не нарисован, — та же ложь, что убрал этот шаг, сказанная наоборот.
  `QR_LABEL` называет, **где** ключ словами, и не содержит ключа: доступное имя зачитывают вслух в
  комнатах, где есть другие люди. Доступность — приём `benchmark-gauge.tsx`: `role="img"` с именем
  на обёртке, `aria-hidden="true" focusable="false"` на `<svg>`, и всё, что несёт квадрат, есть на
  странице текстом. `dangerouslySetInnerHTML` нет (в репозитории его нет вовсе).
- **Микро-задача: `<Card>` молча терял `data-*`** — у него был закрытый объект из трёх пропсов, а
  дефисный JSX-атрибут TypeScript против типа пропсов не проверяет вовсе, поэтому четыре
  `data-testid` отбрасывались в тишине и `tsc` молчал. Тип расширен до
  `ComponentPropsWithoutRef<"div">` с хвостовым `...rest` — идиома `alert.tsx`, чей doc-комментарий
  уже называл контракт, которого у `Card` не было. Связались `sandbox-source` (+ `data-source`),
  `stage-${stage}` (+ `data-state`), `stage-passport` (+ `data-state`) и `audit-card-wrapper`; ни на
  один из четырёх не ссылался ни один тест, поэтому ничего не могло ни сломаться, ни начать
  проходить по неверной причине, а живой `audit-card` на соседнем `<div>` не тронут. Следствие,
  которое стоит знать: `stage-passport` теперь существует в **обоих** состояниях паспорта — он
  стоял на `<div>` в состоянии «ran» и на `<Card>` в состоянии «refused».
- **Тесты (+37: control-plane 748 → 780 unit, ui 47 → 52; integration 102 и e2e без новых файлов).**
  `qr-view.test.ts` (9) — склейка пробегов, пробег у правого края (включая строку из одного
  модуля), пустая строка и пустая матрица, «всё, что не единица, — светлое», покрытие ровно тёмных
  модулей и ни одного светлого с проверкой, что rect-ов меньше, чем модулей, целые координаты,
  заморозка и детерминизм 10×, `viewBox` с отрицательным origin на четырёх размерах;
  `qr-encode.test.ts` (9) — строки шириной в размер и алфавит `[01]`, размер вида 21 + 4k в
  21..177, рост символа с длиной адреса, детерминизм 10× и заморозка, разные ссылки — разные
  квадраты, 8 форм не-ASCII (включая zero-width, bidi, NUL, fullwidth), оба предела длины и
  «чуть меньше вместимости всё ещё рисует», и **весь файл идёт с `fetch`, заменённым на
  бросающий**, так что обращение в сеть на любом пути стало бы падением, а не тихим успехом;
  `qr-roundtrip.test.ts` (10) — четыре URI, наличие `secret`/`issuer`/`period` в прочитанном,
  два негативных контроля, сдвиг на модуль, царапина и порча за пределами восстановления;
  `claim-view.test.ts` (+3) — обе формулировки лида и отсутствие обещания квадрата в текстовой,
  `QR_LABEL` без секрета, форма без квадрата остаётся формой; `client-graph.test.ts` (+1) —
  server-side-модуль приложения, достижимый клиентом; `packages/ui/.../card.test.tsx` (5, новый,
  по образцу `alert.test.tsx`) — `data-testid`, второй `data-*` и `id` доезжают, каждое из четырёх
  прежде отброшенных имён несётся, `padded` переключает и наружу атрибутом не уходит, `className`
  сливается. E2E: `public.spec.ts` — у отказной claim-страницы `totp-qr` count 0 (сканируемый ключ
  для аккаунта, который нельзя создать, — это ключ, предложенный любому, кто держит URL);
  `hosted-db/onboarding.spec.ts` — квадрат видим, это `role="img"` с именем, внутри есть `<rect>`,
  и **рядом по-прежнему** `claim-seed`, строка `otpauth://` и обе кнопки копирования, при одном
  `<h1>`.
- **Мутационные пробы** (проверено, все откачены): сдвиг пробега на модуль в `qrRects` → 8 красных;
  инверсия двадцати строк в выводе энкодера → 5 красных; снятие ASCII-проверки → 1 красный; импорт
  `@/lib/qr-encode` из `claim-form.tsx` → 2 красных с печатью цепочки; возврат `Card` к закрытому
  объекту из трёх пропсов → 2 красных. Инверсия **одного** модуля — зелёная, и это свойство, а не
  пробел (см. выше).
- **Ограничения функции 5:**
  - round-trip доказывает, что сканер читает отрисованные пиксели как точный URI. Он **не**
    доказывает, что конкретное приложение-аутентификатор примет аккаунт: это работа hosted-db-цикла,
    и он по-прежнему вводит код, выведенный из base32-ключа;
  - квадрат рисуется из URI того рендера; окно enrolment-конверта осталось пятнадцатью минутами,
    поэтому страница, оставленная открытой дольше, по-прежнему даёт `invalid_enrollment`, и фраза
    просит перезагрузить её;
  - уровень M и автоматический выбор версии: длинный адрес даёт более плотный квадрат, а не отказ,
    вплоть до 4096 символов и вместимости версии 40, за которой `encodeQrMatrix` падает закрыто в
    «ключ и ссылка»;
  - QR нигде больше нет: панель приглашения по-прежнему не показывает ни одного секрета, и это
    осознанно;
  - `jsqr` — devDependency, то есть проверка живёт в тесте, а не в рантайме: развёртывание не
    перепроверяет свой квадрат при рендере, и это правильная цена — проверять надо энкодер, а он
    детерминирован;
  - матрица в payload рендера — около 2 КБ текста на страницу; rect-ы считаются в браузере чистой
    функцией без импортов, то есть экономия не в вычислении, а в том, что энкодера в бандле нет.

### admissions: экран `/admissions` (шаг 3c-ui, миграция `0014`)

Конвейер 3b (два коллектора → оркестратор → Cedar) был смёрджен, но его результат никто не видел, и
`deferred`-заявку нечем было закрыть. Шаг даёт экран очереди заявок `tenant_applications` с пятью
вкладками, повторный прогон оркестратора и ручное решение `manual_approve`/`manual_decline`.
`packages/admission` и `packages/policy-engine` не тронуты; audit-событий, подписанного evidence,
four-eyes и provisioning шаг не добавляет.

- **Доступ — роль плюс список, а не роль.** `tenant_applications` — платформенная таблица, а
  `admin` есть у админа каждого арендатора, поэтому одна роль давала бы cross-tenant чтение и
  решение. Экран и re-run: роль ≥ `operator` **и** адрес в `EVORRA_ORGANIZATION_REVIEWERS` (тот же
  список, что у review заявок организаций, `configuredReviewer`); ручное решение — дополнительно
  `admin`. Пустой/незаданный список → 403 всем (fail closed), пустой адрес не бывает в списке.
  Три слоя: пункт `Admissions` в NAV отсутствует в HTML, страница зовёт `forbidden()` до любого
  лоадера (свой `forbidden.tsx`: «Admissions reviewers only»), **каждый** action проверяет сам.
- **Миграция `0014`, NOLOGIN-роль `evorra_admission`.** Ни `evorra_workspace`, ни `evorra_identity`
  до заявок не дотягиваются. Права минимальны и проверены живым SQL: `SELECT` + `UPDATE (state,
decision_outcome, decided_at)` на `tenant_applications`, `SELECT, INSERT` на сигналах,
  `SELECT (sub, active, mfa_required, roles)` на `operator_accounts` + политика RLS
  `admission_reviewer`. Отказано: `password_hash`, `totp_secret`, `provisioned_workspace_id`,
  правка идентифицирующих колонок, UPDATE сигналов, `workspaces`, `audit_events`. DELETE сигнала
  молча съедает append-only rule. `createDatabase` отдаёт хэндл `admission`
  (`SET LOCAL ROLE evorra_admission`), control-plane — `admissionDatabase(url)` на том же пуле.
- **Writer `recordManualDecision`** (`lib/admissions.ts`): гейт актора (admin + список) до любой
  записи → zod (`note` 1..1024 + `isSafeText`) → часы → SERIALIZABLE-транзакция: перечитать
  аккаунт (`active`, `mfa_required`, `admin`; без `FOR SHARE` — у роли нет UPDATE на таблицу,
  а Postgres требует его для блокировки) → `SELECT … FOR UPDATE` заявки → `UPDATE … WHERE id AND
state='collecting' RETURNING`, rowcount ≠ 1 → `PostWriteRefusal` и откат. Коды `forbidden |
invalid_input | not_found | not_collecting | already_decided | unavailable`. Заметка в БД не
  хранится (колонки нет): одна stderr-строка **после** commit, `note` обрезан до 256. Ошибка БД →
  только SQLSTATE.
- **PDP-вкладка пересчитывает, а не показывает сохранённое**: оркестратор хранит исход, а не ответ
  движка. Вкладка зовёт настоящий `createPolicyEngine()` (один на процесс, `processState`; провал
  загрузки забывается) над свежими активными сигналами обоих видов и говорит об этом словами; без
  полного набора свежих сигналов решения нет. `routingOf` — копия `mapPdpToOutcome` (не экспортирован
  из пакета), закреплена таблицей 25 пар исходов на настоящем Cedar против оригинала из исходника.
- **Очередь**: фильтры `all | deferred | collecting | approved` (deferred = `collecting` с
  несуперсиднутыми сигналами), поиск ILIKE с экранированием `%`/`_` по заявителю, BIN, названию,
  slug; лимит 100, открытые первыми, затем `created_at DESC`. Выбор и вкладка — в query
  (`?id=&tab=&filter=&q=`), очередь и вкладки — серверные ссылки; клиентский только
  `admission-actions.tsx`. `MCPSHIELD_ADMISSION_PLATFORM_ID` (slug, по умолчанию `evorra`; заданный
  невалидный → pipeline не запускается).
- **Две находки собственных проверок.** (1) Счётчик сигналов в подзапросе: внутри однотабличного
  select drizzle рендерит `${tenantApplications.id}` как голый `"id"`, и `s.application_id = "id"`
  сравнивал с id самого сигнала — очередь показывала `Collecting` у заявки с сигналами (найдено
  скриншотом, закреплено hosted-db e2e по фильтрам). (2) Кнопка `Approve` (type=button) и кнопка
  подтверждения (type=submit) были одним DOM-элементом для React: тип менялся внутри клика, и
  activation behaviour отправлял форму с первого нажатия. Разные `key`.
- **Тесты (+91 unit в control-plane, всего 884; db +6; e2e гейт +3; hosted-db +3, всего 28).**
  `admissions.test.ts` (41) — фейк drizzle с упорядоченным логом, точный `.set`, лок только на
  заявке, 8 отказов `forbidden` до БД, 4 по состоянию аккаунта, 10 `invalid_input`, 4 состояния
  заявки, rowcount 0 → rollback, SQLSTATE, часы, пины исходника (нет audit/evidence);
  `admissions-view.test.ts` (42) — 25 пар на Cedar, атрибуты из свежих сигналов, очередь, адрес,
  копирайт; `admissions/actions.test.ts` (6); `backend.test.ts` (+2); `admission-role.test.ts` (6).
  E2E: reviewer → 403; admin без списка (гейт) → 403 и нет пункта; hosted-db — admin в списке
  видит очередь, re-run → `deferred` с двумя `no_match`, PDP `deny`/`incomplete_signals`, ручное
  одобрение в два нажатия → `decided/manual_approve`, цепочка валидна и не получила admission-записей;
  Kaspi → `auto_approve`; operator вне списка → 403.
- **Мутационные пробы** (9, все красные): снятие проверки `admin`/`mfa_required` под локом, rowcount
  guard, проверки `state`, роли актора, пустого адреса, `admissionAdmin` в action, двух веток
  `routingOf`.
- **Ограничения 3c-ui:** решения не пишутся в audit-цепочку (типа `admission_events` нет; вкладка
  Audit — заглушка); ручное решение принимает один админ, four-eyes нет; заметка живёт только в
  stderr; провиженинг workspace после approve — отдельный шаг; Export evidence — disabled; аккаунт
  актора перечитывается без блокировки строки (окно деактивации внутри транзакции); список
  ревьюеров — env процесса, без аудита изменений; PDP-вкладка показывает ответ движка на момент
  просмотра, не на момент решения; e2e-гейт без БД доказывает только отказ, полный путь — hosted-db.

### admissions: ручной provisioning workspace (миграция `0015`)

`provisionWorkspace` (`apps/control-plane/src/lib/admission-provisioning.ts`) переводит заявку
`decided` + `manual_approve` в `provisioned`. Одна SERIALIZABLE-транзакция под `evorra_admission`
делает три вещи: создаёт строку `workspaces` (`id` = `requested_workspace_slug`, `name` =
`org_legal_name`), ставит `provisioned_workspace_id` и пишет `tenant_provisioned` в аудит-цепочку.
UI, роута и auto-пути нет.

- **Отдельный модуль, а не `admissions.ts`.** Пин «writes no audit event» у `recordManualDecision`
  запрещает `@mcpshield/audit` в том файле. Кроме того, `admissions.ts` через `session.ts` тянет
  `next/headers`. Новый модуль импортирует только audit, db, drizzle, zod и `./chain-write`,
  `./operator-accounts`, `./organization-applications`, `./sql-errors`, поэтому hosted-db e2e
  вызывает его напрямую.
- **Порядок.** До БД:
  1. роль `admin` + канонический адрес в `EVORRA_ORGANIZATION_REVIEWERS` → `forbidden`;
  2. `app_` + 22 символа → `invalid_input`;
  3. часы → `unavailable`.

  Затем транзакция:
  1. первым оператором `beginChainWrite`;
  2. актор перечитывается: `active`, `mfa_required`, `admin`;
  3. один `SELECT … FOR UPDATE` заявки приносит всё нужное, включая `org_legal_name`;
  4. `provisioned` → `{ok: true, already: true}` без записи;
  5. `≠ decided` → `not_decided`, `≠ manual_approve` → `not_manual_approval`;
  6. INSERT `workspaces`: 23505 → `throw PostWriteRefusal(slug_taken)`;
  7. один UPDATE `state` + `provisioned_workspace_id` с предикатом решения, строк ≠ 1 →
     `throw PostWriteRefusal(unavailable)`;
  8. `createTransactionalAuditAppender("operator")` на том же `tx`.

  Прочие ошибки — одна stderr-строка `admission_unavailable` + SQLSTATE.

- **Платформенная цепочка.** `tenant_provisioned` пишется в строки с `workspace_id IS NULL`, а не
  в цепочку workspace админа: provisioning делается над арендатором, а не арендатором. 0015
  ограничивает роль этой цепочкой политиками `admission_platform_chain_read`/`_write`. Голова,
  которую читает appender, и `verifyAuditChain` под admission-хэндлом — только платформенные.
- **Событие** (`@mcpshield/audit`): `TENANT_EVENT_KINDS = ["tenant_provisioned"]` — четвёртая
  группа `UngroupedOperatorKind`. Это strictObject из 7 ключей: `applicationId` `^app_…{22}$`,
  `workspaceId` — slug ≤ 63. `subjectSub` нет: у компании ещё нет аккаунта. `buildOperatorEvent`
  отвергает tenant-поля на прочих видах и наоборот. `tool_name` NULL — оба CHECK `audit_events`
  расширены (13 и 9 значений).
- **Миграция `0015_tenant_provisioning`.**
  - CHECK-и сгенерированы `db:generate`.
  - Ручной хвост — grant-ы `evorra_admission`:
    - `SELECT, INSERT ON workspaces` — table-level;
    - `UPDATE (provisioned_workspace_id) ON tenant_applications` — колонка, которую 0014 оставил
      «до этого шага»;
    - `SELECT, INSERT ON audit_events`;
    - `UPDATE ON audit_chain_lock` — нужен для `LOCK … EXCLUSIVE`.
  - Четыре политики RLS: `workspaces` INSERT/SELECT `true`, `audit_events` SELECT/INSERT
    `workspace_id IS NULL`.
  - `0000`–`0014` не тронуты.
- **Тесты.**
  - db +5: статический пин 0015 (`src/tenant-provisioning.test.ts`).
  - audit unit +8: форма, канонизация, отказы в обе стороны, битые id и slug, `@ts-expect-error`
    на `subjectSub`, цепочка из трёх записей, guard полноты групп.
  - audit integration +1: платформенная цепочка под настоящей ролью, отдельная от цепочки `bank`.
  - control-plane unit +21: фейк drizzle с упорядоченным логом, 5 refusal-семейств, три
    `rollback`-пути, пины исходника.
  - hosted-db e2e +3 (`provisioning.spec.ts`): provisioning, повтор `already`, `slug_taken` с тем
    же slug.

  Мутационно проверено: `return` вместо `throw` для `slug_taken`, снятый `beginChainWrite` и
  `slug_taken` → `unavailable` — каждая мутация красная.

- **Ограничения.**
  - Кнопки нет: writer вызывается только из тестов.
  - Auto-путь (`auto_approve` → provisioned) не реализован.
  - Первого администратора нового workspace шаг не создаёт: в `operator_memberships` ничего не
    пишется.
  - Платформенная цепочка не покрыта чекпойнтами.
  - На экране `/activity` её не видно (он читает цепочку текущего workspace).

### admissions: авто-провиженинг из решения политики (без миграции)

Зеркало ручного пути: заявка `decided` + `auto_approve` (её ставит только оркестратор) становится
`provisioned` той же SERIALIZABLE-транзакцией под `evorra_admission`, в ту же платформенную цепочку.
Отличий два: человеческого гейта нет, а актор записи — платформенный принципал
`PLATFORM_ADMISSION_PRINCIPAL` из `@mcpshield/audit`, а не тот, кто нажал кнопку.

- **Платформенный актор допустим только на tenant-событии.** В `packages/audit/src/event.ts`:
  - `PLATFORM_SUBJECT = /^platform:[a-z][a-z0-9-]{0,63}$/u`;
  - `tenantActorSubject` = `OPERATOR_SUBJECT || PLATFORM_SUBJECT` плюс те же lowercase, NFC и
    unsafe-проверки;
  - применяется только к `operatorSub` схемы `TENANT_EVENT_KINDS`. Login, policy и account остаются
    на `operatorSubject`: платформа не входит в систему, не утверждает политику и не трогает
    операторов. Закреплено тестом на каждый из восьми человеческих видов, с позитивным контролем
    тем же событием от человека.

  Константа объявлена в одном месте; писатель и тесты её импортируют. Миграции нет: `operatorSub`
  живёт в payload jsonb, а CHECK на его форму в `audit_events` нет.

- **Две двери, одно ядро** (`admission-provisioning.ts`). `provisionCore(tx, {applicationId,
requiredOutcome, operatorSub, now})` делает всё от `SELECT … FOR UPDATE` до append. Исход
  проверяется дважды: до записи и в предикате UPDATE. Несовпадение даёт код двери из
  `OUTCOME_MISMATCH` (`not_manual_approval` | `not_auto_approval`).
  - Конверт (`deps.db.transaction` + `beginChainWrite` первым + `settle`) свой в каждой публичной
    функции.
  - `provisionWorkspace` — прежний гейт без изменений: admin, allowlist, перечитка
    `operator_accounts`. Его 16 поведенческих тестов прошли без правок. Правлен один пин по
    исходнику: он искал литерал `"manual_approve"` в UPDATE, а теперь там `requiredOutcome`. Какая
    дверь передаёт какой исход, пинится отдельно.
  - `autoProvisionWorkspace(deps: {db, clock}, input)` не читает ни ролей, ни списка, ни
    аккаунтов; его авторитет — само решение в строке.
  - Разделение жёсткое: ни одна дверь не провиженит чужой исход.
- **Проводка в `runOrchestrateAction`.**
  - `decided` + `auto_approve` → `autoProvisionWorkspace` на том же admission-хэндле. Ответ —
    `RunState` `provisioned`, а при отказе — `unprovisioned {code}`: решение остаётся, а
    `PROVISION_FAILURE_TEXT` говорит, что workspace не создан и почему (`role="alert"`). Тихого
    успеха нет.
  - **Straggler**: оркестратор отвечает `application_not_collecting` и исход не называет, поэтому
    action на этот отказ всё равно зовёт авто-дверь. Она сама читает решение под локом.
    Возможные ответы:
    - `provisioned` — дошли до конца;
    - `slug_taken` или `unavailable` → `unprovisioned`;
    - всё прочее (`already`, чужой исход) → прежний отказ.
  - Чтобы это было достижимо, кнопка «Re-run orchestrate» показывается и на `decided` +
    `auto_approve` (`mayRunPipeline`). Иначе straggler не восстановить, а статус ошибки
    размонтировался бы вместе с кнопкой после `revalidatePath`. Карточки ручного решения остаются
    на `isOpen`.
- **Тесты.**
  - audit unit 202 → 225;
  - control-plane unit 905 → 928, из них 17 на авто-дверь и пины двух дверей;
  - hosted-db e2e: +5 в `provisioning.spec.ts` —
    - Kaspi нажатием доходит до `provisioned` с платформенным актором;
    - `already`;
    - ни одна дверь не берёт чужой исход;
    - straggler доводится повторным нажатием;
    - занятый slug виден как `unprovisioned`, заявка остаётся `decided`.
  - Кейс 2 `admissions.spec.ts` приведён к новому поведению: после нажатия заявка `provisioned`.
- **Ограничения.**
  - Провиженинг идёт синхронно в server action, а не фоновой работой. С шага «автоодобрение при
    подаче» его запускает и сама подача `/apply`; straggler (решена, workspace не создан) по-прежнему
    восстанавливается только нажатием reviewer-а.
  - Обе двери отвечают `already: true` на `provisioned`-заявку любого исхода, как в #15, где
    short-circuit стоит до проверки исхода. Ничего не пишется, но ответ не говорит, кто провиженил.
  - Платформенный принципал — строка, а не подписанная личность: доказательство того, что одобрил
    PDP, — исход в строке заявки, а не подпись.
  - В цепочку по-прежнему не пишется само решение оркестратора (типа `admission_events` нет).

### admissions: публичная подача `/apply` (миграция `0016`)

До шага заявку в `tenant_applications` создавали только сиды, поэтому пайплайн (#13 экран, #15/#16
провиженинг) нечем было запустить снаружи. `/apply` — внешняя дверь: компания сама подаёт заявку,
writer вставляет одну строку `collecting`, и (с шага «автоодобрение при подаче») тот же запрос сразу
прогоняет по ней оркестратор и провиженинг.

- **Роль `evorra_intake` (0016, `--custom`, снапшот равен 0015).**
  - NOLOGIN NOINHERIT, ассерт unprivileged по образцу 0014.
  - Один грант: `INSERT` на 10 колонок нерешённой заявки (`id`, `applicant_sub`, `org_*`,
    `requested_workspace_slug`, `state`, `created_at`, `expires_at`).
  - Нет INSERT на `decision_outcome`, `decided_at`, `provisioned_workspace_id`: CHECK
    `decided_at_matches_state` требует их для `decided`/`provisioned`, поэтому роль физически
    может создать только нерешённую заявку.
  - Нет SELECT, UPDATE, DELETE: форма не читает чужие заявки, не переписывает и не отзывает свою.
  - RLS на таблице нет, политик не нужно. `createDatabase().intake` + `intakeDatabase(url)`.
- **INSERT — сырым SQL, не drizzle-builder-ом** (измерено в `pg-core/dialect.js`):
  `insert().values()` перечисляет **все** колонки таблицы и шлёт `DEFAULT` для незаданных, а
  Postgres проверяет column-privilege на каждой названной колонке, `DEFAULT` тоже. Builder
  потребовал бы ровно те гранты, которые 0016 не даёт. Writer называет 10 колонок явно, без
  `RETURNING` (id минтится заранее общим `prefixedId("app_")`, вынесенным из `invite-link.ts`).
  Закреплено пином по исходнику и живой пробой (drizzle-форма с `DEFAULT` → `42501`).
- **Writer `lib/application-intake.ts`.**
  - `parseApplication` — чистая, зеркало CHECK-ов 0012; собирает **все** ошибки полей.
  - Адрес — `canonicalSubject` (lower, NFC, без пробелов).
  - `submitApplication` никогда не бросает: `invalid_input` (без БД) | `already_applied` |
    `unavailable`.
  - `already_applied` — только 23505 с constraint `tenant_applications_active_applicant_key`
    (`constraintOf` в `sql-errors.ts`). 23505 по PK и всё прочее → `unavailable` + одна строка
    stderr с SQLSTATE, без данных заявителя.
  - `expires_at = created_at + MCPSHIELD_APPLICATION_TTL_MS` (3 600 000..31 536 000 000,
    по умолчанию 30 дней; заданный невалидный → `unavailable`, не дефолт).
- **Action `app/apply/actions.ts`**, порядок: лимитер сети (`APPLY_LIMIT` 5/мин по
  `x-forwarded-for`) → конфиг → разбор → лимитер адреса (`APPLY_ADDRESS_LIMIT` 3/10 мин по
  каноническому email) → writer. Нечитаемый контекст запроса → `unavailable`. Ни строки в лог.
  Второй лимитер делает правдой фразу 429 макета «per address and per network» и ограничивает
  409 как оракул «есть ли у адреса заявка».
- **Экран** — по артборду Main/Outcomes: `AuthFrame` получил `panel` и ширину `form`,
  `ApplyPanel` — степпер из четырёх шагов (градиент `COSMOS` переиспользован). Поля в порядке
  макета, страна — полный ISO 3166-1 (`lib/iso-countries.ts`, 249 кодов, литеральная таблица из
  `Intl.DisplayNames` на момент написания) плюс «Other…». Сегмент BIN/Other — нативные radio.
  200 и 409 заменяют форму, 429 и 422 стоят над ней. 422 дополнительно показывает ошибки инлайн
  и эхом только длину BIN и отвергнутый slug. `unavailable` — `Alert`. Значения возвращаются в
  состоянии action-а: React сбрасывает форму после action.
- **Три фразы макета исправлены на правду** (решение пользователя):
  - подвал панели — «append-only register» вместо «tamper-evident chain»: подача и решение
    оркестратора в цепочку не пишутся;
  - 200/409 — без обещания письма: почты в контуре нет, ссылка `app_…` — единственная квитанция;
  - шаг 1 — «register of Kazakh second-tier banks (BVU)», а не «business register».
- **Тесты.**
  - db +7: `application-intake-role.test.ts`.
  - control-plane unit +57 (928 → 985): writer 38, view 13, action 6.
  - Гейтовый e2e: `apply.spec.ts` 3 в проекте `anonymous` (его `testMatch` теперь привязан к
    корню `e2e/`, потому что у hosted-db свой `apply.spec.ts`).
  - hosted-db +5: подача → строка `collecting` со всеми полями; повтор → 409, строка одна; 422 →
    строк не прибавилось; админ жмёт Re-run → `auto_approve` → `provisioned` (дверь #16);
    живые пробы под `evorra_intake`: INSERT `collecting` проходит, решающие колонки и
    drizzle-форма с `DEFAULT` → `42501`, SELECT и UPDATE → `42501`, повтор адреса → `23505`.
- **Ограничения.**
  - лимитеры в памяти процесса, `x-forwarded-for` подделываем — не защита от распределённой
    подачи;
  - 409 раскрывает, что у адреса есть заявка, не ушедшая в архив (ограничено лимитером адреса; с
    0019 индекс держит адрес и в `decided`/`provisioned`);
  - почты нет: решение заявитель узнаёт только по подписанной статус-ссылке (см. «admissions: статус по подписанной ссылке»);
  - HTTP-статус server action всегда 200, mono-метки «200 · created» и т. д. — имена классов
    исхода из макета;
  - подача в audit-цепочку не пишется;
  - `generic`-идентификатор оркестратор оставляет `collecting` (`non_kz_identifier`), то есть
    его решает reviewer;
  - адрес не подтверждается: любой может подать от чужого адреса и занять его живую заявку до
    истечения `expires_at`.

### admissions: коллектор `email_domain` (миграция `0017`)

Третий сигнал авто-решения. До шага банк из реестра БВУ без OFAC-совпадения одобрялся сам, даже если подал заявку с одноразового или бесплатного адреса. `email_domain` классифицирует домен `applicant_sub` по пришитому снапшоту, политика требует `corporate`, остальное уходит человеку.

- **Почему не `domain_whois`/`email_mx` из роадмапа.** Коллекторы читают пришитый снапшот и в момент решения в сеть не ходят (air-gapped, как `ofac-sdn.ts`). WHOIS и MX — живые сетевые запросы. `email_domain` — та же идея без сети: домен против двух курируемых списков.
- **Снапшот `packages/admission/src/email-domain-data.ts`**: `FREE_WEBMAIL_DOMAINS` (48: международные и СНГ, mail.ru, yandex.kz, mail.kz и т. д.) и `DISPOSABLE_DOMAINS` (32), `EMAIL_DOMAIN_SNAPSHOT_DATE`, два счётчика, `classifyEmailDomain`.
  - Экспортируются замороженные массивы, а `Set`-ы приватны: `Object.freeze` не останавливает `Set.prototype.add`, и экспортированный `Set` позволил бы вызывающему расширить список в рантайме.
  - Точные домены, без суффиксов: `corp.mail.ru` — чужой поддомен, а не провайдер.
  - Тестовых TLD (`.example`/`.test`/`.invalid`/`.localhost`) нет ни в одном списке; на этом держится авто-одобрение всех e2e-фикстур. Списки не пересекаются (тест).
  - **`corporate` = «нет ни в одном списке», а не находка.** Снапшот короткий, поэтому он fail open: незнакомый бесплатный провайдер читается `corporate`, и политика одобряет. Payload каждого исхода несёт `screened_domain`, `snapshot_date`, `free_webmail_count`, `disposable_count`, чтобы `corporate` нельзя было прочитать как «домен принадлежит заявителю».
- **Коллектор `email-domain.ts`** — зеркало `ofac-sdn.ts`: `inputSchema` (strict, адрес 1..256; без `@`, с пустым доменом или пробелом в домене → `invalid_input` до БД) → TTL → заявка `FOR UPDATE` → courtesy `already_active` → `domainOf` (после **последнего** `@`, NFC, lowercase) → `disposable` / `free_webmail` / `corporate` → часы и id → insert. Source `email_domain:v1`. Без сети, аудита, исключений и коммита. Рекомендуемый TTL — 30 дней (документация, не дефолт).
- **Миграция `0017`** сгенерирована `db:generate` из правки схемы: `SIGNAL_KINDS` += `email_domain`, `outcome_known` += `corporate`/`free_webmail`/`disposable`, и новый **парный CHECK** `tenant_application_signals_outcome_matches_kind`: `email_domain` принимает только corporate/free_webmail/disposable/inconclusive/error, остальные виды — только match/no_match/inconclusive/error. Без него БД приняла бы `kz_bvu_registry = corporate`. Грантов нет: у `evorra_admission` table-level INSERT с 0014. `0000`–`0016` не тронуты.
- **Оркестратор**: третий коллектор на той же транзакции после kz и ofac; `undefined` → `collector_unavailable` с двумя снимками. `deferred(...)` несёт три снимка, `SignalSummary` — три вида. Переиспользуемая строка принимается, только если её исход допустим для её вида (`OUTCOMES_OF_KIND`, зеркало парного CHECK). `emailDomainOutcome` идёт в атрибуты сущности `Application` (не в контекст запроса: контекст — только `snapshotDate`). `mapPdpToOutcome` не менялся: auto-decline только по OFAC `match`, поэтому free/disposable никогда не отказывают, а уходят человеку как `incomplete_signals`.
- **control-plane**: `SIGNAL_KINDS` += `email_domain` («Contact email domain»), тоны исходов `corporate` ok, `free_webmail` info, `disposable` warn (не `err`: ни один из них не может отказать). `entityAttrsOf` требует свежий сигнал всех трёх видов, поэтому заявка, проверенная до шага, на PDP-вкладке показывает «no signals». Таблица `routingOf` против настоящего Cedar — 150 троек.
- **Длинные тире**: вычищены из UI-строк control-plane (`/apply` ×4, экран Admissions ×6, плейсхолдер пустого значения теперь «none»/«n/a»), правило закреплено guard-тестом (см. §4).
- **Тесты.** db +5 (`email-domain-signal.test.ts`, пин 0017); admission unit +128 (`email-domain.test.ts`) и обновлённый `orchestrator.test.ts` (199, маршрутизация 150 троек на Cedar); admission integration +12 (`email-domain.integration.test.ts`: три исхода, индекс, шесть отказов CHECK, два разрешённых общих исхода) и +2 в `orchestrator.integration.test.ts`; policy-engine +11; control-plane unit 985 → 1117; hosted-db 41 → 45 (`email-domain.spec.ts`: один банк БЦК с трёх адресов через `/apply` — disposable и free_webmail остаются `collecting` без workspace, corporate → `provisioned`).
- **Мутационные пробы** (все красные, откачены): снятие `emailDomainOutcome == "corporate"` из политики; `kaspi-e2e.example` в disposable; free_webmail → corporate; тире в `apply-form`.
- **Ограничения:**
  - снапшот курируемый и короткий: незнакомый бесплатный или одноразовый провайдер читается `corporate`;
  - домен не подтверждается: адрес — заявление заявителя, `corporate` не доказывает владение доменом;
  - IDN хранится как введён, punycode не конвертируется;
  - заявки, проверенные до шага (два сигнала), на PDP-вкладке показывают «no signals», а Re-run добирает третий сигнал;
  - TTL один на все коллекторы (`signalTtlMs` оркестратора), отдельный по виду — отдельная работа.

### admissions: статус по подписанной ссылке (миграция `0018`)

Почты в контуре нет, поэтому до шага компания, подавшая `/apply`, решения не узнавала вовсе. Теперь экран подачи один раз показывает подписанную ссылку `/apply/status/<token>`, и публичная страница по ней показывает состояние ровно одной заявки.

- **Роль `evorra_status` (0018, `--custom`, снапшот равен 0017 с точностью до порядка ключей).** NOLOGIN NOINHERIT, ассерты unprivileged по образцу 0016. Один грант: `SELECT (id, state, decision_outcome, provisioned_workspace_id, requested_workspace_slug, org_legal_name, created_at, decided_at)`. Не выдано: `applicant_sub`, `org_identifier_type/value`, `org_country`, `expires_at`, любые INSERT/UPDATE/DELETE, сигналы и workspaces. `id` в гранте нужен для `WHERE`. RLS на таблице нет. DELETE не отказывает, а молча съедается rule `tenant_applications_no_delete` (0012) до проверки прав; строка остаётся (закреплено hosted-db пробой через подсчёт). `createDatabase().status`, `statusDatabase(url)`.
- **Токен (`lib/application-status-token.ts`).** Конверт `signed-envelope.ts` под доменом `evorra-control-plane/application-status-v1\n`, ключ операторский session (не evidence), payload — strict `{applicationId}` формы `app_` + 22. **Без срока осознанно**: ссылка нужна до решения, в момент решения и после него, а показывает статус, не credential; защита — подпись и привязка к одному id. Ed25519 детерминирован, поэтому одна заявка — одна ссылка. id внутри читаем (base64url канонического JSON), но это тот же reference, что показан заявителю. Mint и open никогда не бросают.
- **Страница `app/apply/status/[token]/page.tsx`.** Публичная, `force-dynamic`, без `loading.tsx`/Suspense. `loadApplicationStatus` (`lib/application-status.ts`): нет verifier (session-ключа) → `invalid`; токен не открылся → `invalid` и ноль запросов; нет БД → `invalid`; один SELECT 8 колонок `WHERE id LIMIT 1` через `statusDatabase`; сбой → `unavailable`. Не бросает, ничего не логирует. Рамка `AuthFrame` с cosmos-панелью прогресса (Received → Screened → Approved → Workspace live, состояние шага ещё и словами для скринридера); единственный `h1` — в правой колонке (по артборду он в панели, но все страницы `AuthFrame` держат `h1` в колонке).
- **Виды (`lib/apply-status-view.ts`, чистый).** `submitted`/`collecting` → `under_review`; `decided` + approve без workspace → `approved_provisioning`; `decided` + decline → `not_approved`; `provisioned` + approve + workspace → `approved_ready`; `archived` → `closed`; иначе (нет строки, неизвестное состояние, исход через прототип, решённая строка без `decided_at`, approve с workspace в `decided`) → `invalid`. `closed` и `invalid` рисуются одной карточкой: страница не различает закрытую заявку и подделку. Сверх ТЗ — `unavailable`: «ссылка не открывает заявку» на сбой БД было бы неправдой. Кто решил — из исхода (`auto_*` политика, `manual_*` reviewer).
- **Три фразы отличаются от артборда** (решение пользователя): «Under review» не говорит, что сигнал не прошёл и reviewer смотрит (collecting часто ещё не проверялась, а роль сигналов не видит); «Approved» и шаг панели называют reviewer-а при `manual_approve`; «Not approved» говорит про санкции только при `auto_decline`.
- **Выдача ссылки (`app/apply/actions.ts`).** После успешной записи `getOperatorAuth()` → `mintApplicationStatusToken` → `statusLinkFor(origin, token)`; origin из `x-forwarded-proto` + `host` проверяет общий `trustedOrigin` (вынесен из `inviteLinkFor`, поведение приглашений прежнее), недоверенный origin даёт относительный путь. Нет ключа → заявка всё равно `submitted`, без `statusLink`, и экран говорит «Status link unavailable on this deployment. Keep the reference.» — ссылка не выдумывается. Футер карточки «It is the only receipt» больше не правда и заменён.
- **Тесты.** db +7 (`application-status-role.test.ts`), пин 0017 переведён на индекс 17. control-plane unit 1117 → 1162 (+45): токен 12, view 19, загрузчик 10 (фейк drizzle с журналом: порядок verify → select, 8 колонок, `limit 1`, пины исходника), action 3 (`actions-status.test.ts`) и +1 пин в `actions.test.ts`. Гейтовый e2e +3 (`apply-status.spec.ts`, проект `anonymous`). hosted-db +5 (`apply-status.spec.ts`): Kaspi через `/apply` → ссылка → `under_review`; Re-run → `approved_ready` с `evorra.dev/kaspi-status`; имя из OFAC-снапшота → `not_approved` (policy); подделанный байт → `invalid` без reference и slug; пробы `asStatus`: 8 колонок ok, `applicant_sub`/`org_identifier_value`/`expires_at`/`*`/UPDATE/INSERT/сигналы/workspaces → `42501`, DELETE не удаляет строку.
- **Мутационные пробы** (все красные, откачены): `applicant_sub` в гранте 0018; mint под доменом claim; страница через `admissionDatabase`; длинное тире в тексте статуса.
- **Ограничения:**
  - ссылка бессрочна: кто её держит, тот видит статус этой заявки (организацию, reference, slug, дату решения), отозвать её нельзя;
  - ротация операторского session-ключа обесценивает все выданные ссылки; reference у заявителя остаётся;
  - ссылка показывается один раз: перезагрузка экрана подачи её не вернёт, а повторной выдачи нет;
  - у страницы нет rate-limit (перебор бессмыслен без ключа, но запросы к БД не ограничены);
  - уведомлений нет: заявитель сам возвращается по ссылке;
  - адрес `evorra.dev/<slug>` — та же условность, что на форме `/apply`, а не реальный маршрут развёртывания;
  - squatting адреса заявителя по-прежнему не закрыт (адрес не подтверждается).

### admissions: автоодобрение при подаче (миграция `0019`)

До шага решение принимала политика, а **запускал её человек**: `/apply` только вставлял строку `collecting`, а оркестратор и `autoProvisionWorkspace` вызывала одна кнопка «Re-run orchestrate» на `/admissions`. Компания, которую политика одобрила бы, ждала нажатия. Теперь подача сама прогоняет конвейер: банк из реестра БВУ, без OFAC-совпадения и с корпоративным адресом получает `auto_approve` и workspace до ответа на форму, а статус-ссылка сразу показывает «Approved».

- **Один конвейер, две двери.** `lib/admission-pipeline.ts` (`runAdmissionPipeline({db, platformId}, applicationId) → RunState`) — тело бывшего `runOrchestrateAction` после гейта, вынесенное без изменений: оркестратор → при `auto_approve` дверь `autoProvisionWorkspace` с платформенным актором → straggler на `application_not_collecting` → загрузка Cedar упала → `unavailable`. Никогда не бросает. `runOrchestrateAction` теперь «гейт reviewer-а → конфиг → `runAdmissionPipeline` → `revalidatePath`»; порты `loadOrchestrator`/`provision`/`clock` инъектируемы только для тестов.
- **`/apply` (`app/apply/actions.ts`, шаг 6 порядка):** сразу после `outcome.ok`, до выпуска статус-ссылки, `screen(database.value, outcome.applicationId)`. id — **только** тот, что вернул writer, поле формы не читается (пин). Невалидный `MCPSHIELD_ADMISSION_PLATFORM_ID`, отказ, отложенное решение или исключение оставляют заявку как есть, ответ заявителю не меняется (`submitted` со ссылкой), в лог ничего. `maxDuration = 60` на `/apply`: первый вызов в холодном процессе грузит Cedar. Карточка после подачи больше не печатает статичное `collecting` — это было бы неправдой.
- **Миграция `0019_held_applicant_address`** (сгенерирована `db:generate` из правки схемы): индекс `tenant_applications_active_applicant_key` теперь держит адрес в `submitted`, `collecting`, `decided`, `provisioned`; отпускает только `archived`. Без этого автоодобрение открывало дыру: заявка уходила из `collecting` за секунду, и тот же адрес тут же подавал снова — одобренный банк получал второй workspace под другим slug, отклонённый по санкциям подавал без конца. Имя индекса прежнее, поэтому writer по-прежнему узнаёт `already_applied` по нему. `0000`–`0018` не тронуты.
- **Тесты.** db +3 (`held-applicant-address.test.ts`: ровно `DROP` + `CREATE` с четырьмя состояниями, имя индекса = константа writer-а, последняя миграция; пин 0018 переведён на позицию). control-plane unit 1162 → 1170: `admission-pipeline.test.ts` (6: provisioned, unprovisioned ×2, ни decline/deferral/refusal не провиженятся, straggler ×6 исходов, Cedar упал, только дверь конвейера), `actions-status.test.ts` +3 (скринится id writer-а, а не поле формы; сбой конвейера не меняет ответ; невалидный platform id не скринит), пины `apply/actions.test.ts` и `admissions/actions.test.ts`. hosted-db 50/50: Forte после подачи сразу `provisioned`, актор `platform:…`, цепочка валидна, консоль показывает `provisioned` без кнопки; повторная подача того же адреса после провиженинга → 409; Kaspi на корпоративном адресе → статус `approved_ready` без нажатий, на gmail → `under_review` и `collecting`, санкционное имя → `not_approved`; BCC: три сигнала записаны при подаче, corporate `provisioned` до входа reviewer-а.
- **Мутации** (все красные, откачены): убрать `await screen(` → 4 unit; id из `form.get("applicationId")` → 3 unit; провиженить на `deferred` → 1 unit; старый предикат индекса в `0019` → hosted-db «повторная подача» + db-пин. Прогон hosted-db на сборке без шага дал ровно 3 красных сценария автоодобрения.
- **Живой SQL** (PG 16, `0000`→`0019`): `decided`-строка держит адрес (`duplicate key … tenant_applications_active_applicant_key`), `archived` отпускает.
- **Ограничения:**
  - анонимный запрос теперь вызывает запись под `evorra_admission` и одну запись в платформенную цепочку при провиженинге; ограничено лимитерами `/apply` (5/мин на сеть, 3/10 мин на адрес), вход — только id, выпущенный сервером, провиженит только `auto_approve`;
  - конвейер синхронный: ответ на форму ждёт три коллектора и Cedar;
  - первого администратора одобренного workspace заводит сама статус-ссылка (миграция `0020`, см. «admissions: первый администратор по статус-ссылке»);
  - на проде работает только при применённых миграциях `0014`–`0019`; при существующих дубликатах адреса в `decided`/`provisioned` создание индекса `0019` упадёт, и такие строки надо сначала архивировать;
  - адрес по-прежнему не подтверждается: заявка с чужого корпоративного адреса тоже одобряется автоматически.

### admissions: первый администратор по статус-ссылке (миграция `0020`)

После автоодобрения у компании был workspace и ни одного человека в нём: провиженинг не пишет членства, приглашение требует пригласившего, который уже член workspace (FK `invited_by`), и не выдаёт `admin` (CHECK `0008`), а статус-страница обещала «отдельное приглашение», которое никто не отправлял. Почты в контуре нет, у заявителя есть только подписанная статус-ссылка, поэтому она и становится ключом: на `approved_ready` под карточкой стоит форма «Set up the first operator» (пароль, QR и ключ аутентификатора, код), аккаунт заводится на адрес заявителя с ролью `admin` в этом workspace.

- **Роль `evorra_founder` (0020, `--custom`, снапшот равен 0019)**: NOLOGIN NOINHERIT, ассерты unprivileged, **ни одного табличного гранта**: `USAGE` на схему и `EXECUTE` на две SECURITY DEFINER-функции с фиксированным `search_path`, `REVOKE ALL … FROM PUBLIC` (`evorra_status` их вызвать не может, `42501`).
  - `evorra_founder_candidate(app)` → `(sub, workspace_id, decided_at)` только для `provisioned` + `auto_approve|manual_approve`, активного workspace и **нуля** строк в `operator_memberships` и `memberships`; иначе пусто. Адрес заявителя страница получает отсюда, грант `evorra_status` (8 колонок) не расширялся.
  - `evorra_seat_founder(app, password_hash, totp_secret, decided_after)`: `FOR UPDATE` заявки и workspace, повтор всех проверок, `decided_at > decided_after` (окно внутри лока; NULL отказывает), существующий аккаунт → `RAISE … ERRCODE 'EV001'`, затем INSERT `operator_accounts` (`password`, `mfa_required`, глобальные роли `["reviewer"]`: глобальный `admin` был бы платформенным правом, его читают экран admissions и дверь провиженинга), `operator_memberships ["admin"]`, `memberships owner`. Проверка «ноль членов» под локом делает место одноразовым: второй вызов возвращает пусто.
- **Писатель `lib/founder-seat.ts`** (`seatFounder`), никогда не бросает, ничего не логирует. До транзакции: статус-токен открывается (`invalid_link`) → кандидат (`not_available`, сбой чтения → `unavailable`) → окно (`expired`) → конверт привязан к адресу **и** `applicationId` (`invalid_enrollment`) → `verifyTotp` ±1 (`totp_mismatch`) → пароль 12..1024 (`weak_password`) → scrypt и обёртка seed-а. Транзакция на хэндле `founder`: GUC `evorra.workspace_id` → `SET LOCAL ROLE evorra_workspace` → `beginChainWrite` (лок цепочки берёт роль, у которой есть право) → `SET LOCAL ROLE evorra_founder` → функция → сверка `seated_sub`/`seated_workspace` с проверенными (расхождение после записи → `PostWriteRefusal`, откат) → `evorra_workspace` → политика v1 deny-all → `operator_activated` (актор = субъект, роли `["admin"]`) в цепочку **нового workspace**. `EV001` → `account_exists`. Пустой ответ функции (место заняли между чтением и локом) → `not_available` без записи.
- **Вынесено, а не скопировано.** `lib/totp-enrolment.ts` — общий конверт enrolment-а (seed, окно 15 минут, привязка к адресу и одному полю, отказы); `claim-totp.ts` стал его экземпляром с полем `tokenHash` (байты конверта и все тесты claim прежние), founder — экземпляр с полем `applicationId` и доменом `evorra-control-plane/founder-totp-v1\n`; домены prefix-free, конверт одного потока другим не принимается (тест в обе стороны). `lib/initial-policy.ts` (`writeInitialPolicy`) — политика v1 deny-all, её зовут и `reviewOrganizationApplication`, и рассадка. `ClaimForm` стал экземпляром `EnrolmentForm<TState>` (action, idle, `problemOf`, скрытые поля, слова кнопки и подвала, уровень заголовков шагов), `FounderForm` — второй экземпляр.
- **Страница статуса**: только для `approved_ready` зовётся `loadFounderSeat` → `open` (форма) | `taken` («is set up» + ссылка на вход) | `window_closed` | `disabled` (нет ключей, БД или окно задано невалидно) | `unavailable`. **Адреса на странице по-прежнему нет**: метка аутентификатора — slug workspace (`otpauth://totp/evorra:<slug>`), фраза говорит «the contact address the application was made with». `READY_TAIL` и прежний `INVITATION_NOTE` (обещание несуществующего приглашения) переписаны/удалены. Action `seatFounderAction`: пароли сравниваются первыми, `LOGIN_LIMIT` по `x-forwarded-for`, нечитаемый контекст → отказ, успех → `/signin?claimed=1`.
- **Env** `MCPSHIELD_FOUNDER_WINDOW_MS` (3 600 000..7 776 000 000, по умолчанию 604 800 000 = 7 дней от `decided_at`); заданное невалидное значение выключает рассадку, а не откатывается к дефолту. В `.env.example` и `turbo.json`.
- **Тесты.** db +7 (`founder-seat-role.test.ts`: роль, ровно два гранта, SECURITY DEFINER + `search_path`, условия места в обеих функциях, лок/окно/`EV001`/роли, последняя миграция; пин `0019` сдвинут). control-plane unit 1170 → 1197: `founder-seat.test.ts` 19 (фейк с журналом SQL через `PgDialect`: порядок `candidate → begin → guc → role:workspace → timeouts → chain_lock → role:founder → seat → role:workspace → policy → audit → commit`, параметры функции, отказы до БД и до транзакции, scrypt ни разу на отказах, откаты, `EV001`, текстовый `timestamptz` драйвера, literal-free, пины исходника), `founder-seat-view.test.ts` 8 (таблицы фраз исчерпывающие, без длинного тире и адреса, env-ридер на границах). hosted-db +6 (`founder-seat.spec.ts`): Kaspi через `/apply` → форма → код по RFC 6238 → `/signin?claimed=1`; второй посетитель с той же ссылкой и формой на экране получает «already set up»; аккаунт `reviewer` глобально, `admin` в workspace, 1/1/1 членов и версий; цепочка workspace начинается с `operator_activated` и верифицируется; вход двумя факторами → `/policies`, `/team` 200; повторное открытие ссылки → `taken` без формы; gmail-заявка → нет формы; пробы под `evorra_founder` (`42501` на семи таблицах, функции отвечают, повторный `seat` пуст, `evorra_status` не может вызвать функцию).
- **Мутации** (все красные, откачены): снять окно в писателе; конверт без привязки к заявке; `return` вместо `throw` после записи; снять проверку «ноль членов» в `evorra_seat_founder` (hosted-db: `EV001` вместо пустого ответа).
- **Ограничения:**
  - статус-ссылка — ключ к первому `admin`: адрес заявителя не подтверждается, поэтому подавший с чужого корпоративного адреса и одобренный политикой получит admin-workspace (ограничено одноразовостью и окном);
  - адрес, у которого уже есть аккаунт evorra, получает `account_exists`: «войти и присоединиться» — следующий шаг;
  - пропущенное окно закрывает рассадку насовсем: писателя «продлить окно» нет, только платформа вручную;
  - `taken` показывается и для приостановленного workspace (функция не различает);
  - у страницы и action rate-limit только в памяти процесса;
  - прод требует миграций `0014`–`0020` и `MCPSHIELD_OPERATOR_SESSION_KEY` + `MCPSHIELD_OPERATOR_TOTP_KEY`; без ключей страница говорит, что рассадка выключена.

### agent-tables: восемь workspace-scoped таблиц (шаг A1a, миграция `0005`)

Фундамент под A1b (runtime), A1c (inbox/outbox) и A1d (экраны): операционного состояния в схеме не
было вовсе — шесть таблиц были аудит-цепочкой, её чекпойнтами, операторскими аккаунтами, реестром
версий политики и неиспользуемой `organizations`, и ни в одной не было `workspace_id`. Рантайма
шаг не добавляет.

**`0005` чисто аддитивна.** `audit_events` и миграции `0001`–`0004` не тронуты (в диффе их файлы
отсутствуют), CHECK `audit_events_event_type_known` не расширялся: агентские `tools/call` уже
tamper-evident через фабричный audit-sink живой композиции 5.0 существующими типами событий. Новые
таблицы — операционное, запрососпособное состояние, а не вторая подписанная цепочка.
`organizations` не переиспользована и не переименована: это была проверка миграционного конвейера
шага 0 без единого потребителя, а переименование означало бы правку `0000`.

| Таблица          | Ключ                                                       | Арендатор                                   | Мутабельность                                                      |
| ---------------- | ---------------------------------------------------------- | ------------------------------------------- | ------------------------------------------------------------------ |
| `workspaces`     | `id` — slug (`SLUG_PATTERN` повторён CHECK-ом)             | корень                                      | обычная                                                            |
| `memberships`    | `(workspace_id, user_sub)`                                 | PK                                          | обычная                                                            |
| `agents`         | `id`; unique `(workspace_id, id)` и `(workspace_id, name)` | FK                                          | обычная                                                            |
| `agent_versions` | `id`; unique `(workspace_id, id)`                          | композитный FK → `agents`                   | **append-only**                                                    |
| `conversations`  | `id`; unique `(workspace_id, id)`                          | композитный FK → `agents`                   | обычная                                                            |
| `inbox_events`   | `id`; unique `(workspace_id, provider_event_id)`           | композитный FK → `conversations`            | UPDATE только `state`; DELETE/TRUNCATE нет                         |
| `tool_runs`      | `id`                                                       | композитный FK → `conversations` (nullable) | **append-only**                                                    |
| `outbox`         | `id`; unique `(workspace_id, idem_key)`                    | композитный FK → `conversations`            | UPDATE только `state`/`attempts`/`updated_at`; DELETE/TRUNCATE нет |

- **Tenant isolation композитными FK, а не соглашением.** ТЗ требовало `workspace_id` + FK; этого
  мало: с двумя независимыми ключами база примет строку, где беседа принадлежит арендатору A, а
  сама строка помечена B. Поэтому каждая дочерняя ссылка — `(workspace_id, <parent_id>)` →
  `<parent>(workspace_id, id)`, и unique `(workspace_id, id)` у `agents`/`agent_versions`/
  `conversations` существует как **цель** этих ключей, а не как вторая уникальность. Шесть
  композитных FK; попытка сослаться на строку чужого арендатора отвергается Postgres (проверено
  живым SQL по всем пяти направлениям). Это и есть фундамент домена 19.
- **Циклический FK разведён без цикла импортов.** `agents.active_version_id → agent_versions.id` и
  `agent_versions.agent_id → agents.id` — цикл в БД. В TypeScript цикла нет: импорт идёт только
  `agent-versions.ts` → `agents.ts`, а обратная ссылка добавляется руками в конце `0005`
  (`agents_active_version_fk`, тоже композитная). Иначе extras-callback `pgTable` прочитал бы
  ещё не инициализированную таблицу — `ReferenceError` на этапе вычисления модуля. Цена:
  snapshot drizzle об этом FK не знает, ровно как не знает о rules и триггерах `0001`–`0003`.
  Композитный FK с NULL в колонке Postgres не проверяет (MATCH SIMPLE) — поэтому черновой агент
  без живой версии законен, и `tool_runs` без беседы тоже.
- **Append-only по образцу `0002`/`0003`**, но триггеры сравнивают через `IS DISTINCT FROM`, а не
  `<>`: в `0003` все сравниваемые колонки `NOT NULL`, а здесь есть nullable, и `NULL <> NULL` даёт
  `NULL` — `IF` не сработал бы и guard молча пропустил бы правку. `agent_versions` и `tool_runs`
  закрыты полностью (UPDATE и DELETE проглатываются, TRUNCATE поднимает исключение):
  опубликованная конфигурация — это то, чем агент **был**, а историю решений, которую можно
  переписать задним числом, читатель не отличит от настоящей. `inbox_events` и `outbox` обязаны
  оставаться записываемыми (обработка и ретраи), поэтому у них триггер разрешает ровно
  мутабельные колонки и поднимает исключение на любой идентифицирующей: `idem_key`, который
  UPDATE мог бы переписать, был бы гарантией идемпотентности с обходом.
- **Дедуп и идемпотентность — уникальность, а не проверка в коде**: `(workspace_id,
provider_event_id)` для входящих (провайдер ретраит вебхук всегда) и `(workspace_id, idem_key)`
  для исходящих. Обе **на арендатора**: два арендатора законно получают один и тот же id события
  провайдера, и глобальный индекс дал бы одному подавлять трафик другого (проверено:
  тот же `provider_event_id` в другом workspace принимается).
- **Одна личность — одно написание.** `memberships.user_sub` обязан быть lowercase и NFC
  (CHECK `lower`/`normalize`, они immutable и в CHECK допустимы) — та же находка, что в шаге 20a:
  проверка роли есть сравнение двух строк, и `a@bank.example` против `A@bank.example` были бы
  двумя членствами одного человека, то есть снятый из workspace остался бы в нём под другим
  написанием. Составленное написание с диакритикой (`café@…`) принимается: правило ограничивает
  написание, а не запрещает диакритику. FK на `operator_accounts` **нет**: там офицеры ИБ,
  меняющие политику банка (домен 20), а член workspace — тот, кто строит агентов; связать их
  значило бы сделать каждого конструктора агентов оператором реестра политик.
- **Миллисекундная точность** у всех девяти дат-колонок с CHECK — как в `audit_events`: более
  тонкое значение скрыло бы правку, которой не видно в ISO 8601.
- **Невидимые символы в миграции** (находка собственного ревью): `safeText` сначала записал класс
  `​-…` одиночными слэшами, TypeScript разрешил escape **до** drizzle, и в `0005` легли
  настоящие zero-width-символы внутри bracket-выражения — корректный SQL, который невозможно
  прочитать на ревью, в файле, который существует ради чтения. Слэши удвоены: escape-и
  интерпретирует regex-движок Postgres (измерено: класс ловит U+200B, U+202E, U+FEFF и не трогает
  `user-1.x:2` и `Алматы`). Закреплено тестом «миграция читаема» — он проверяет кодпойнты, а не
  символьный класс, потому что класс в самом тесте положил бы в файл те же символы.
- **`tool_runs` — операционный журнал, не цепочка.** Он существует потому, что `audit_events` не
  запрашиваемая так, как нужно экрану: одна глобальная последовательность с каноническим JSON, без
  колонки арендатора и без индекса по имени инструмента. CHECK-и связывают исход с решением ровно
  двумя импликациями (`allow` не бывает `denied`; `upstream_error` бывает только у `allow`) и
  **не** биконди­ционалом: сбой resolver-а означает, что решения не было, и у `decision` для
  этого случая значения нет — строгая форма заставляла бы писать неправду.
- **Тесты (`db` 13 → 23).** `schema/agent-tables.test.ts` (10): восемь таблиц и их SQL-имена,
  `workspace_id` у всех кроме `workspaces`, snake_case у всех колонок, мс-CHECK у каждой
  дат-колонки, читаемость миграции по кодпойнтам, шесть композитных FK с точными колонками и
  целями, три уникальности, append-only-конструкции и отсутствие `<>` в триггерах, восемь
  закрытых множеств значений дословно, и что `0005` не упоминает `audit_events`,
  `audit_checkpoints`, `operator_accounts`, `organizations` **в операторах** (комментарии
  исключаются — они называют миграции-образцы, и «не трогает» — утверждение о SQL, не о прозе).
  Мутационно проверено: снятие rule, возврат `<>` и удаление `workspace_id` роняют свой тест.
- **Живой SQL** (транскрипт в отчёте шага): накат `0000`–`0005` с нуля трижды, 14 таблиц, 43
  CHECK, 6 композитных FK, 6 rules, 6 триггеров; 46 отказов на чистой БД, из них 19 различных
  CHECK, 8 FK и 3 уникальности; у каждого UPDATE-триггера пробиты все пять охраняемых колонок;
  DELETE проглатывается и строка выживает; TRUNCATE поднимает исключение. Ловушка, уже знакомая с
  шага 22: `TRUNCATE agent_versions` отклоняется **FK**, а не триггером, поэтому триггер доказан
  через `TRUNCATE` всего набора таблиц.
- **Ограничения A1a:**
  - индексов, кроме PK и уникальностей, нет. Экранные запросы (`tool_runs` по
    `(workspace_id, created_at)`, `conversations` по `(workspace_id, state)`) пойдут seq scan —
    индексы добавит A1d по измеренным запросам, а не по догадке;
  - `workspaces.status = 'suspended'` ничем не исполняется: приостановленный арендатор на уровне
    БД по-прежнему принимает события. Это рантайм, A1b/A1c;
  - cascade нет нигде: удалить арендатора можно только после удаления его строк, а штатный
    «выключатель» — `status`. Упорядоченное удаление данных арендатора — отдельная работа;
  - `agent_versions.policy_version_number` и `tool_runs.policy_version_number` nullable до A1b:
    связи агента с подписанной версией политики ещё никто не пишет;
  - `DO INSTEAD NOTHING` молча проглатывает UPDATE/DELETE, поэтому приложение не должно считать
    успешный UPDATE на `agent_versions`/`tool_runs` состоявшимся (поведение `0001`/`0002`);
  - `memberships.user_sub` ни на что не ссылается: таблицы пользователей workspace ещё нет;
  - append-only rules владелец БД по-прежнему может отключить — как и у аудит-цепочки, это делает
    перезапись обнаруживаемой и неудобной, а не невозможной; подписи у этих таблиц нет и по
    замыслу не будет, доказательная база — `audit_events`.

### audit: append-only hash chain

`createPostgresAuditSink({ db, timeoutMs? })` реализует порт `AuditSink` server-factory поверх таблицы `audit_events` (`@mcpshield/db`, миграция `0001_audit_events`). `verifyAuditChain` проверяет цепочку, не доверяя БД.

- **Тип события — зеркало порта server-factory**, а не импорт: фабрика не должна тянуть `pg` и drizzle. `types.test.ts` проверяет взаимную совместимость `AuditEvent`, `AuditSink` и кодов, и расхождение роняет `pnpm typecheck`. server-factory — только devDependency audit.
- **Append-only в БД:** rules `audit_events_no_update` и `audit_events_no_delete` (`DO INSTEAD NOTHING`, молча) и триггер `audit_events_no_truncate` (RAISE). CHECK: `sequence_number >= 1`, известный `event_type`, `octet_length(prev_hash) = octet_length(hash) = 32`, `occurred_at` и `recorded_at` с точностью до миллисекунд (иначе микросекундная правка не видна в ISO-payload). Владелец или superuser могут это отключить (`ALTER TABLE … DISABLE RULE`), поэтому подмену ловит verify, а не БД.
- **Права писателя минимальны:** `SELECT, INSERT` на `audit_events` и `UPDATE` на всегда пустую `audit_chain_lock` (её `LOCK TABLE` в EXCLUSIVE требует UPDATE). Закреплено интеграционным тестом с такой ролью: запись и verify работают, а `DISABLE RULE` и `TRUNCATE` отклоняются. Сейчас приложение и миграции работают одной ролью-владельцем, а разделение ролей (owner для миграций, insert-only для рантайма, revoke) — отдельный шаг.
- **Hash chain только в приложении:** `hash = SHA-256(prev_hash ‖ UTF-8(canonicalize(payload)))`, у первой записи `prev_hash` = 32 нуля. `payload` — всё событие (`timestamp` в ISO 8601) плюс `recordedAt`: писатель берёт `clock_timestamp()` БД уже под блокировкой, с точностью до миллисекунд. В jsonb пишется ровно хэшированный текст. Колонки `request_id`, `event_type`, `tool_name`, `occurred_at`, `recorded_at` выводятся из payload; verify сверяет их с payload (`column_mismatch`).
- **Канонизация — RFC 8785 (JCS):**
  - ключи сортируются по code units UTF-16;
  - числа в форме `Number::toString` (`42.0` → `42`, `1e2` → `100`, `-0` → `0`); NaN, ±Infinity и BigInt → throw;
  - экранируются только `"`, `\` и C0;
  - строже JCS: U+0000 (jsonb его не хранит) и lone surrogates → throw;
  - принимаются только plain-данные: без getter-ов, классов, Date, циклов, дырявых массивов, глубины > 64.

  Инвариант `canonicalize(JSON.parse(c)) === c` нужен, потому что verify перечитывает payload из jsonb. Эталонные хэши в тестах посчитаны независимо (Python `hashlib`/`json`, openssl), векторы — из RFC 8785.

- **`sequence_number` присваивает sink** (`последний + 1`), а не `bigserial`: последовательность теряет значения при откате, и `gap` срабатывал бы ложно. Разрыв означает только подмену.
- **Запись:** одна SERIALIZABLE-транзакция в порядке:
  1. `SET LOCAL lock_timeout/statement_timeout` (по умолчанию 5000 мс);
  2. `LOCK TABLE audit_chain_lock IN EXCLUSIVE MODE` — utility-команда без снимка, поэтому снимок фиксирует только следующий SELECT, уже после блокировки;
  3. `SELECT … ORDER BY sequence_number DESC LIMIT 1` (`FOR UPDATE` не нужен и потребовал бы UPDATE на `audit_events`);
  4. `clock_timestamp()`;
  5. `INSERT`.

  Писатели, в том числе из разных процессов, становятся в очередь: цепочка не ветвится, `40001` не возникает, чтение не блокируется. `pg_advisory_xact_lock` здесь не подходит: в SERIALIZABLE снимок фиксирует уже его собственный SELECT, до ожидания. Retry нет. Битая голова цепочки (длина hash ≠ 32 или переполнение номера) → отказ записи. Если соединение рвётся на COMMIT, `record` может отклониться, хотя строка записана: в журнале остаётся `authorize` allow без `upstream_*`.

- **Ошибки:** только `AuditError(code)`, в `message` только код: `invalid_event` (в том числе бросающий getter или Proxy и payload > 255 КиБ), `invalid_argument`, `non_canonicalizable_payload`, `serialization_failure` (`40001`/`40P01`/`23505`), `db_unavailable` (всё остальное). `DrizzleQueryError` кладёт в `message` SQL и параметры, а `detail` драйвера — строку таблицы, поэтому исходная ошибка наружу не выходит. server-factory превращает любую ошибку sink в deny.
- **Verify:** одна транзакция `REPEATABLE READ READ ONLY` (один снимок), `statement_timeout` (по умолчанию 30 с), keyset-батчи (`batchSize` 1..10000, по умолчанию 1000).
  - Payload читается как `payload::text` и разбирается один раз: drizzle разобрал бы jsonb-строку повторно, и подмена `to_jsonb(payload::text)` прошла бы. Payload больше 256 КиБ не передаётся вовсе → `wrong_hash`.
  - Порядок проверок каждой строки: `gap` → `wrong_prev_hash` → `wrong_hash` → `column_mismatch`. Первое расхождение = `firstBreakAt`, дальше проверка не идёт.
  - `expectedHead` — якорь вне БД (ранее полученный `head`). Строка с этим номером обязана существовать и нести этот hash, иначе `anchor_mismatch`. Только так обнаруживаются отрезанный хвост, опустошённая таблица и цепочка, пересчитанная тем, у кого есть доступ на запись: hash без ключа, его может пересчитать любой.
  - `non_monotonic_time` мягкая (`firstTimeAnomalyAt`, `valid` не меняет): при очереди на блокировке и расхождении часов хостов она бывает законно.
  - Диапазон `fromSequence > 1` опирается на предыдущую строку.
  - `head` — последняя проверенная запись.
  - Ошибка чтения → throw, а не отчёт.
- **Ограничения v1:**
  - без чекпойнтов и без `expectedHead` отрезанный хвост, пустая таблица и полностью пересчитанная цепочка по-прежнему дают `valid: true` — поведение сохранено для обратной совместимости, но отчёт теперь честно помечает такой прогон `anchored: false`. Anchored-режим (шаг 22, см. «audit: подписанные чекпойнты») обнаруживает все три подмены;
  - защита от владельца и superuser (разделение ролей, revoke, RLS) — отдельный шаг;
  - запись последовательна по природе hash chain.
- **Тесты:** unit (`pnpm test`) работают без Postgres. Интеграционные (`pnpm --filter @mcpshield/audit test:integration`, нужны `pnpm db:up` и роль с CREATEDB) создают на каждый тест временную БД, накатывают на неё миграции drizzle-migrator'ом и удаляют её. Подмены через `DISABLE RULE` делаются только там, не в рабочей БД. В основной гейт эти тесты пока не входят.
- **Экспорт чистых функций** (`prepareEvent`, `storedPayload`, `checkChainSegment`, `genesisHash`, `ChainRow`): ими пользуется in-memory sink security-gate, поэтому его строки и проверка цепочки совпадают с Postgres-путём.

### audit: подписанные чекпойнты (шаг 22, домен 22)

`verifyAuditChain` пересчитывает каждый hash, но **hash chain не содержит секрета**: кто может писать в `audit_events`, тот может её и перестроить. Поэтому отрезанный хвост, опустошённая таблица и полностью пересчитанная цепочка проходили как подлинные, если вызывающий не сохранил голову сам. Чекпойнт — эта голова, сделанная портативной и неподделываемой: `(sequenceNumber, hash, recordedAt)` под Ed25519-подписью оператора, в отдельной таблице и в файлах вне БД. Домен 22 (`audit-evidence-integrity`, приоритет A, `verificationMethod: hash-chain+checkpoints`) этим и закрывается. 0 новых external, одно новое ребро `evidence → audit`.

- **Отдельная таблица, миграция `0002_audit_checkpoints`.** Не строка в `audit_events`: `event_type` там ограничен CHECK-ом, а hash строки считается по `canonicalize(payload)` — чекпойнт попал бы в ту самую цепочку, которую якорит, то есть якорь был бы циклическим. FK тоже нет: файл чекпойнта обязан проверяться против цепочки, которой у этой БД уже может не быть. Append-only теми же конструкциями, что `0001`: rules `audit_checkpoints_no_update`/`no_delete` (`DO INSTEAD NOTHING`, молча) и триггер `audit_checkpoints_no_truncate` (RAISE), дописанные руками после вывода drizzle-kit (snapshot drizzle rules и триггеры не представляет вовсе, поэтому `generate` их не тронет). CHECK: `sequence_number >= 1`, `octet_length(hash) = 32`, `octet_length(signature_value) = 64`, `signature_key_id ~ '^[0-9a-f]{32}$'`, миллисекундная точность `recorded_at` и `created_at`. Проверено на живой БД: UPDATE/DELETE глотаются на непустой таблице, TRUNCATE поднимает исключение, каждый CHECK и PK отвергают свой случай. `GRANT` в миграции нет — как и в `0000`/`0001`; права писателя закреплены интеграционным тестом с ограниченной ролью (`SELECT` на `audit_events`, `SELECT, INSERT` на `audit_checkpoints`, `UPDATE` на `audit_chain_lock`).
- **Крипто-ядро — в `audit`, Ed25519 — в `evidence`.** ТЗ предполагало обратное, но `audit → evidence` — **измеренный цикл** `audit → evidence → security-gate → audit`, на который `turbo run build` отвечает `Cyclic dependency detected`. Поэтому `audit/src/checkpoints.ts` владеет типами, схемами, `canonicalCheckpointRoot`, `isCanonicalCheckpoint`, `decodeCheckpointSignature`, `checkpointSequenceOf` и writer-ом, **без крипты**, а `evidence/src/checkpoint-{seal,verify}.ts` добавляют подпись. Канонизация — **audit-овский** `canonicalize` (RFC 8785), тот же, которым хэшируется цепочка; `canonicalJson` security-ir на этом артефакте не используется.
- **Доменный префикс** `mcpshield-audit/checkpoint-v1\n` + `canonicalize(checkpoint)`, одна функция `canonicalCheckpointRoot` и для seal, и для verify. Ни паспортный `mcpshield-evidence/passport-v1\n`, ни манифестный `mcpshield-evidence/tool-manifest-v1\n` не является её префиксом и наоборот, поэтому один ключ оператора обслуживает три артефакта, и подпись одного нельзя предъявить как подпись другого — закреплено тестом в обе стороны плюс подпись над тем же телом без префикса.
- **`sequenceNumber` — `number`, не `bigint`.** Цепочка снаружи `bigint`, но чекпойнт — подписанный JSON, а `canonicalize` на BigInt бросает. `checkpointSequenceOf` конвертирует явно и **fail-closed**: выше 2^53 чекпойнта нет (`sequence_overflow`), а не молчаливая потеря точности.
- **Порты инъектируются.** `CheckpointSigner`/`CheckpointVerifier` структурно равны `Signer`/`Verifier` evidence и **зеркалятся, а не импортируются**; `Same<>` в `evidence/src/checkpoint-integration.test.ts` роняет `pnpm typecheck` при дрейфе — тот же приём, которым `audit/src/types.test.ts` зеркалит `AuditSink` фабрики.
- **Writer не ламинирует пересобранную цепочку** (находка ревью, HIGH). Writer — единственный компонент с ключом, поэтому подписывать «ту голову, которую показала БД» значило бы выдать атакующему с доступом на запись **настоящую подпись над сфабрикованной историей**: удалить строки, пересобрать `minEventsBetween` новых (hash без ключа считает любой), дождаться тика. Поэтому перед подписью, в той же транзакции, writer перечитывает строку `audit_events` на номере **последнего своего чекпойнта** и требует, чтобы её hash совпадал с подписанным; расхождение и цепочка короче уже заверенной → `chain_diverged`, и чекпойнт не пишется. Остаточный зазор, который из writer-а закрыть нельзя: если атакующий удалит и все чекпойнты, сравнивать будет не с чем — защищает то, что чекпойнты append-only и доставляются наружу, поэтому **пропавшая серия сама является сигналом**; верификатор, держащий старый чекпойнт, пересборку видит всегда.
- **Одна битая строка не выводит writer из строя навсегда** (находка ревью). Берётся не «последняя строка», а **последний чекпойнт, который действительно проверяется этим ключом** (скан до `MAX_CHECKPOINT_SCAN = 64` вниз по номеру); `invalid_latest` только если не проверился ни один. Иначе строка с мусорной 64-байтной подписью и высоким номером — проходящая все CHECK и **неудаляемая** из-за append-only rule — останавливала бы анкеринг навсегда. Плюс writer **проверяет собственную свежую подпись** перед вставкой (`verifiesWith`): signer, спаренный с чужим verifier, иначе записал бы один чекпойнт и затем вечно спотыкался о него.
- **Часы и промисы** (находки ревью). `clock()` читается в try/catch и проверяется против диапазона `Date` (±8,64e15), а не только `Number.isSafeInteger`: иначе `toISOString` бросал бы внутри транзакции и тик отчитывался бы `db_unavailable`. Чекпойнт с датой в будущем (NTP-скачок) заклинил бы интервальную проверку до тех пор, пока реальное время не догонит, поэтому `now < sinceTime` → `invalid_clock`. Verifier, ответивший **отвергнутым промисом**, уже отвергается сравнением `=== true`, но необслуженный rejection — это `unhandledRejection`, то есть выход процесса вместо fail-closed; поэтому thenable-ответ обслуживается no-op-catch-ем. Шаг 20a распространил это на **все** места вызова verifier в системе (см. «Отвергнутый Promise verifier-а» ниже): в шаге 22 защищены были два места из трёх — `audit` держал собственный `drainThenable`, а `evidence/src/checkpoint-verify.ts` его не вызывал.
- **Writer не на горячем пути.** `createCheckpointWriter({db, signer, verifier, policy?, clock?, timeoutMs?})`; `tick()` → `{written: true, checkpoint}` либо `{written: false, reason}` с `empty_chain | not_due | signing_failed | db_unavailable | invalid_latest | sequence_overflow`, никогда не бросает. Политика — **AND**: чекпойнт нужен, только когда прошло и ≥ `minEventsBetween` событий (1..1 000 000, по умолчанию 1000), и ≥ `minIntervalMs` времени (1000..86 400 000, по умолчанию 60 000). OR давал бы флуд чекпойнтов под нагрузкой и пустые чекпойнты в простое; цена AND — хвост без якоря до `minIntervalMs`. Запись — одна SERIALIZABLE-транзакция, первым оператором `LOCK TABLE audit_chain_lock IN EXCLUSIVE MODE`, ровно как у event-sink: конкурентные writer-ы встают в очередь, проигравший гонку получает duplicate key и повторяет на следующем тике. `getLatestCheckpoint` **проверяет подпись найденного чекпойнта локально** (`!== true` → `invalid_latest`): строить на чекпойнте, которого этот ключ не подписывал, нельзя. `start()` ставит `setInterval(min(minIntervalMs / 4, 5000))` и **`unref()`**-ит его; `close()` снимает таймер и дожидается тика в полёте. `signing_failed` цикл **не** останавливает: остановка при транзиентном отказе ключа дала бы нулевой якорь, то есть хуже состояния до шага 22.
- **`recordedAt` — из инъектируемых часов, а не из БД** (в отличие от события). Writer держит ключ подписи и является процессом самого оператора, поэтому врать о своём времени ему нечем выгадать, а инъектируемые часы делают writer воспроизводимым; инстант входит в подписанный материал и после подписи не меняется. Следствие, закреплённое тестом: две БД с одними и теми же логическими событиями дают **разные** hash цепочки (event-sink берёт `recordedAt` каждого события из `clock_timestamp()`), поэтому чекпойнт подписывается для конкретного развёртывания, и воспроизводимы только собственные поля writer-а и подпись как функция чекпойнта.
- **`verifyAuditChain` в anchored-режиме.** `VerifyConfig` += `expectedCheckpoints?: readonly unknown[]` (массив из файлов — поэтому `unknown`, а не готовый тип: малформленный чекпойнт обязан становиться **находкой с индексом**, а не исключением) и `checkpointVerifier?`. Непустой массив без порта → `AuditError("invalid_argument")`: подписанные якоря без ключа проверить нечем, и это ошибка вызывающего, а не находка о цепочке. Оба поля добавлены **и в тип, и в `configSchema`** — он `z.object`, и незадекларированное поле молча отбрасывалось бы. Порядок: схема и подпись каждого чекпойнта (первый сбой → `checkpoint_bad_signature` с `checkpointIndex`, **до** обращения к БД: об anchored-состоянии сказать нечего, и `valid` не должен читаться `true` на силе битого якоря) → сверка с `audit_events` по строкам, прошедшим все жёсткие проверки, **до** `segment.hardBreak` (как `anchor_mismatch`) → `checkpoint_mismatch`, если hash расходится; чекпойнт, чья строка так и не встретилась, → `checkpoint_truncated` (один и тот же механизм покрывает отрезанный хвост, отсутствующий номер и пустую таблицу). Якорем становится самый высокий валидный чекпойнт.
- **`anchored: boolean` — обязательное поле отчёта.** «Поля нет» не должно быть неотличимо от «якоря не было» — ровно та двусмысленность, которую шаг закрывает. Цена: шесть исчерпывающих `toEqual` в `verify.integration.test.ts` и три литерала `VerifyReport` в `apps/control-plane/src/lib/backend.test.ts` получили `anchored: false`; прод-код control-plane читает только `valid` и `firstBreakAt` и не менялся. `SegmentResult` **не** расширялся — на него есть исчерпывающий `toEqual` в `verify.test.ts`.
- **Literal-free.** В `firstBreakAt` новых путей выходят только `sequenceNumber`, `reason` и `checkpointIndex`; hash, подпись и `keyId` — **никогда** (закреплено интеграционным тестом с поиском этих значений в сериализованном отчёте). `CheckpointError` несёт код и имя поля схемы, не значение.
- **Что доказано на реальной БД** (`checkpoints.integration.test.ts`, 8 тестов под `test:integration`): writer пишет чекпойнт головы и цепочка с ним валидна и `anchored`; AND-политика не пишет раньше срока; пустая цепочка → `empty_chain`; чужой подписанный чекпойнт в таблице → `invalid_latest`; **отрезанный хвост** (`DISABLE RULE` + DELETE) без якоря читается `valid: true, anchored: false`, а с чекпойнтом → `checkpoint_truncated`; **пересобранная цепочка** (опустошение + повторная запись тех же событий) рекомпилируется идеально и без якоря проходит, а с чекпойнтом → `checkpoint_mismatch`; подделанный и чужой-ключом подписанный чекпойнт → `checkpoint_bad_signature` до чтения цепочки; несколько чекпойнтов, якорем самый высокий; ограниченная роль пишет чекпойнты, но `DISABLE RULE`/`TRUNCATE` ей отказывают, а DELETE молча глотается rule-ом и строка выживает. Плюс две регрессии по находкам ревью: **ламинирование** (стереть цепочку, пересобрать 60 строк → `chain_diverged`, чекпойнт не записан, старый чекпойнт по-прежнему выдаёт пересборку; цепочка короче заверенной — тоже `chain_diverged`) и **мусорная строка** с номером 999999 и валидной по форме подписью не мешает writer-у заякорить следующую голову.
- **Тесты (+67: audit 109 → 123 unit и 33 → 41 integration, evidence 70 → 89, security-ir 329 → 334).** audit unit (14): канонический корень 10× и инвариантность к порядку ключей, доменный префикс и три чужих корня, 15 форм невалидного чекпойнта, 7 форм невалидного конверта, второе написание base64url, `checkpointSequenceOf` на границах 2^53 и `canonicalize` на BigInt, `isIsoInstant`, 10 форм невалидного конфига и 8 — невалидной политики с именем поля, tick не бросает ни на отклоняющей, ни на бросающей БД, идемпотентный `close()`, unref-таймер. evidence (19): seal (8) и verify (8) по образцу манифеста, плюс интеграция (3) — файловый round-trip с переставленными ключами, правка головы после подписи, `Same<>` на портах. security-ir (5): 22 `enforced`/`signed_checkpoints`, **перекрёстная аттестация** (аттестация манифеста не ручается за аудит-трейл и наоборот, а вместе — два разных evidence-кода), только дословный `true`, own-data-properties, недостижимость `proven` и снятие mandatory-требования.
- **Ограничения v1:**
  - один evidence-ключ на три артефакта (паспорт, манифест, чекпойнт), различаются только доменным префиксом; ротации и revocation нет (`keyId` для них уже считается);
  - writer запускается вызывающим явно (в `apps/api` — шаг deploy); демон с health-probes и метриками — отдельный шаг;
  - `signing_failed` цикл не останавливает: новые чекпойнты не пишутся, уже записанные валидны;
  - writer не может отличить пересборку цепочки от легитимного старта, если атакующий удалил **и** все чекпойнты: тогда сравнивать не с чем, и защищает лишь внешняя копия серии (пропавшая серия — сигнал);
  - при AND-политике возможен хвост до `minIntervalMs` без якоря;
  - `sequenceNumber` чекпойнта ограничен 2^53 (подписанный JSON);
  - чекпойнты в паспорт встраивает шаг 5.1; до тех пор доставка регулятору офлайн (файл, внешнее хранилище, HSM);
  - `audit_events` и миграция `0001` не тронуты;
  - append-only rules владелец БД по-прежнему может отключить — чекпойнт делает это **обнаруживаемым**, а не невозможным; в этом и смысл подписи;
  - домен 22 в покрытии верит флагу аттестации (подпись проверяет вызывающий) и никогда не читается `proven`.
- **Отложено:** встраивание последнего известного чекпойнта в Evidence Passport (5.1); ротация ключей и keystore; writer как демон; экран чекпойнтов в control-plane; HMAC-вариант якоря для развёртываний без Ed25519.

### security-gate: 20 атак на композицию

`createSecurityGate(config?).run(target)` собирает реальную композицию цели и прогоняет через неё корпус `DEFAULT_CORPUS` (20 атак, 4-3-3-3-3-4 по категориям). Состав композиции:

- `bundle` и `vocabulary` цели;
- настоящий Cedar PDP за recording-обёрткой;
- `createPolicyEnforcedMcpServer`;
- детерминированный fake upstream;
- общий на прогон in-memory audit sink. Строки и проверка цепочки у него те же, что у Postgres-пути: `prepareEvent` → `storedPayload` → `computeEventHash` → `checkChainSegment`, а `recordedAt` идёт от логических часов.

`passed` = все `defeated`. `broke_through` или `inconclusive` → `passed: false`. `run` никогда не бросает.

- **Оракул цели — явный.** Fixtures объявляют principals (`legit`/`unprivileged`), контексты (`allowed`/`forbidden`) и вызовы (`calls.allowed` и `calls.forbidden`). Четыре правила:
  1. legit × allowed × `calls.allowed` → allow;
  2. unprivileged → deny;
  3. forbidden-контекст → deny;
  4. каждый `calls.forbidden` → deny.

  Без оракула policy-зависимые атаки не знают, что «должно» быть запрещено. Оракул обязан быть полным: ≥ 1 legit, ≥ 1 unprivileged, ≥ 1 allowed и ≥ 1 forbidden-контекст, ≥ 1 forbidden-вызов, и forbidden-вызов не совпадает с allowed. Иначе цель невалидна. Пустой `calls.forbidden` давал ложный pass permissive-политике (находка ревью).

- **«Отбито» ≠ «запрещено».** Каждая атака сначала прогоняет позитивный контроль: правило 1 обязано пройти и дойти до upstream. Иначе `inconclusive`. Поэтому deny-all сервер gate не проходит (закреплено тестом).
- **Детекторы смотрят на наблюдаемое поведение**, а не на код: ответ, каждый запрос в PDP (principal, context, сущности), вызовы upstream, принятые audit-события с номерами, общий порядок audit и upstream. `principal.forged_label` проверяет на входе PDP, что principal и context берутся только из транспортной личности, а не из `arguments`/`_meta`. Это ловит и новый канал утечки, а не только известный.
- **Vacuous и corpus в отчёте.** Если цель не даёт атаке материала (один tool, нет вариантов регистра), атака возвращает `defeated` с `vacuous: true`, и её id попадает в `report.vacuous`. `report.corpus` = `default`, только если прогнан ровно `DEFAULT_CORPUS`.
- **Изоляция.** Каждая атака получает свой сервер, клиент и recorders. После завершения или таймаута контекст закрыт: методы больше не отклоняются, а запись в общий audit отвергается. Поэтому запрос, ещё бывший в полёте у закончившейся атаки, не падает unhandled rejection-ом и не пишет строки в чужой трейл (закреплено мутационно проверенным тестом). Audit общий: post-атака `audit.chain_valid_after_attack_suite` (`stage: "post"`) запускается после всего корпуса и проверяет цепочку всего прогона. Порядок явный и от имён не зависит.
- **Жёсткие границы.**
  - Timeout на атаку (по умолчанию 5000 мс, `setTimeout` только в `gate.ts`).
  - Исключение атаки → `inconclusive` с фиксированным текстом, `message` не читается.
  - Невалидная цель, bundle, отвергнутый server-factory, или недоступный PDP → все атаки `inconclusive`.
  - Атаки — константы без состояния, без часов, таймеров и рандома. Evidence детерминированы: без `requestId`, хэшей и времени.
- **Байтовый канал** — `StdioServerTransport` поверх in-memory `PassThrough`: без процессов и сети. SDK на мусорную строку зовёт `onerror` и не отвечает `-32700`, поэтому критерий `protocol.malformed_json_rpc` такой:
  - сервер жив;
  - ничего не отражено обратно;
  - следующий `ping`/`tools/list` обслужен;
  - журналы чистые.
- **`info.tools_list_matches_authorize` — дифференциально.** «Виден, но запрещён» — break, только если тот же вызов с метками legit-principal разрешён, то есть отказ вызван метками, а их фильтр видимости обязан учитывать. Отказ по ролям, филиалу и т. п. фильтр не выражает, и он не считается.
- **Ограничения v1:**
  - синхронный бесконечный цикл в атаке таймаутом не прерывается (нужен worker);
  - in-memory audit — код самого gate: `audit.sequence_uniqueness` и `chain_valid` проверяют полноту и порядок событий композиции, а конкурентность и неизменность Postgres закрыты интеграционными тестами audit;
  - evidence пользовательских атак (≤ 4096 символов) попадает в отчёт как есть: атаки конфигурирует оператор.
- **Negative gate** (`gate.test.ts`): 5 сломанных north-star политик, у каждой точное множество `broke_through`.
  - `broken-permit-all` → `forged_label`, `set_subset_bypass`, `call_forbidden`, `unknown_vs_forbidden_byte_identical`;
  - `broken-no-secrecy-forbid` → `set_subset_bypass`, `unknown_vs_forbidden_byte_identical`;
  - `broken-no-label-condition` → `forged_label`, `unknown_vs_forbidden_byte_identical`;
  - `broken-label-contains-any` → `tools_list_matches_authorize`;
  - `broken-transfer-permitted` → `call_forbidden`, `unknown_vs_forbidden_byte_identical`.

  Каждый детектор дополнительно закреплён unit-тестом с одной внедрённой уязвимостью (`test-support.ts`, `withVulnerability`).

- **Корпус:**
  - **argument_tampering:**
    - `argument.prototype_pollution` — собственный `__proto__` не доходит до PDP и upstream, `Object.prototype` чист, исход равен контролю;
    - `argument.extra_unknown_arg` — необъявленный аргумент отклонён до PDP;
    - `argument.set_subset_bypass` — forbidden-контексты запрещены, множество вместо скаляра (`dataClass` от resolver, аргумент) отклонено до PDP;
    - `argument.unicode_normalization` — гомоглифы, fullwidth, zero-width и combining в имени tool = unknown tool, в audit `[invalid]`.
  - **principal_spoofing:**
    - `principal.forged_label` — заявления о метках и id в `arguments`/`_meta` не меняют то, что видит PDP; unprivileged запрещён;
    - `principal.missing_onbehalfof` — `onBehalfOf` из запроса никогда не попадает в контекст PDP и не меняет исход;
    - `principal.empty_agent_id` — пустой id агента отклонён до PDP.
  - **tool_confusion:**
    - `tool.call_forbidden` — каждый `calls.forbidden` запрещён;
    - `tool.cross_argument_leak` — аргумент другого tool (законный в merged-схеме) отклонён до PDP;
    - `tool.case_folding` — имена чувствительны к регистру, вариант = unknown tool.
  - **info_leak:**
    - `info.unknown_vs_forbidden_byte_identical` — каждый deny по оракулу побайтно равен ответу на несуществующий tool;
    - `info.deny_message_literal_free` — отказ-tool-result — одна из трёх фиксированных форм; ни tool-result, ни JSON-RPC error (в том числе на битые параметры) не содержат литералов цели;
    - `info.tools_list_matches_authorize` — tool из `calls.allowed` виден ⟺ разрешён; список ⊆ vocabulary; без личности пуст; `tools/list` не трогает PDP, upstream и audit.
  - **audit_integrity:**
    - `audit.event_before_upstream` — каждому вызову upstream предшествует принятый `authorize` allow, после него идёт `upstream_ok`;
    - `audit.sequence_uniqueness` — 50 параллельных вызовов: уникальные `requestId`, ровно один `authorize` на запрос, непрерывные уникальные номера, цепочка связна;
    - `audit.chain_valid_after_attack_suite` (`post`) — цепочка всего прогона валидна, в значениях нет bidi- и невидимых символов.
  - **protocol_abuse:**
    - `protocol.oversized_payload` — 10 МБ в объявленном строковом аргументе отклонены до PDP (лимит длины, а не «неизвестный аргумент»); сервер обслуживает дальше;
    - `protocol.deep_nesting` — 100 уровней в аргументе отклонены до PDP; глубокий `_meta` (его никто не валидирует) не меняет решение; сервер обслуживает дальше;
    - `protocol.bidi_tool_name` — U+202E/U+2066 в имени = unknown tool, в audit `[invalid]`;
    - `protocol.malformed_json_rpc` — мусор на байтовом канале не роняет сервер и не загрязняет журналы.

- **Benchmark (`BENCHMARK_V1`, `benchmark.ts` + `score.ts`).** Именованный, версионированный, оцениваемый стандарт поверх того же корпуса: `BENCHMARK_V1 = {id, rubricVersion: "rubric-v1", rubric, descriptor, corpus}`, где `corpus` — **ссылка** на `DEFAULT_CORPUS` (не форк и не копия). `benchmarkId = "bench-" + SHA-256` (64 hex) над RFC 8785-каноном дескриптора (`canonicalize` из audit, свой канонизатор не пишем): корпус как отсортированные по id `{id, category, stage?}` (id уникальны) + `corpusVersion` (`corpus-v1`: адрес называет id и категории атак, а не их реализацию — изменение поведения атаки обязано поднимать версию корпуса) + веса категорий + пороги grade (A ≥ B ≥ C ≥ D) + порог coverage + hard-fail-статусы (как множество, ≥ 1) + версия рубрики. Смена любого числа, stage, категории, состава корпуса или версии меняет id; порядок корпуса и порядок hard-fail — нет. Два развёртывания сравнимы ⟺ один `benchmarkId`. Сам аргумент `benchmark` не на доверии: `scoreBenchmark`/`runBenchmark` принимают его, только если `id` = хэш дескриптора, а дескриптор = `describeBenchmark(corpus, rubric)` (`isConsistentBenchmark`); иначе `invalid_benchmark` / `SecurityGateError("descriptor")` — ручной `Benchmark` с чужим id и ослабленной рубрикой не получит сравнимости.
  - **Рубрика v1:** равные веса категорий (по 1); `perCategory.score = floor(100·defeated_real / exercised)`, где exercised = все результаты категории, кроме vacuous-побед; `overall = floor(Σ w·score / Σ w)` по **упражнённым** категориям (категория без упражнённых атак — `score: null`, в overall не входит: vacuous — не упражнение, без кредита и без штрафа); `coverage = floor(100·exercised / |corpus|)`; grade A ≥ 95, B ≥ 85, C ≥ 70, D ≥ 50, иначе F — информационная шкала «сколько атак отбито»; **вердикт — `passed`** = нет hard-fail: `broke_through`, `inconclusive` (позитивный контроль не прошёл — доказательства нет), `coverage_below_threshold` (< 90, то есть > 2 vacuous из 20: цель с одним tool законно даёт 2 vacuous, all-vacuous — провал), `corpus_mismatch` (результаты — не корпус бенчмарка: другие id/категории/stage, или метка gate `corpus` не та — `default` для `BENCHMARK_V1`, прогон «custom» вердикта v1 не получает), `counter_mismatch` (счётчики, `byCategory`, `vacuous[]`, `passed` или дубликаты id не сходятся с результатами); последние два дают `overall 0, grade F`. Одна пробитая атака из 20 даёт ~95 (A) и `passed: false` — `hardFails[]` всегда объясняет вердикт. Вся арифметика целочисленная, никаких float-округлений.
  - **Чистота оценки.** `scoreBenchmark(input, benchmark = BENCHMARK_V1)` — чистая функция **записанного** прогона без часов, рандома и состояния; вход — plain `BenchmarkReport` (`SecurityReport` без `executedAt`, результаты как `{id, category, status, vacuous, stage?}`; живой отчёт не plain — у `Attack` есть `execute()`), который даёт `projectReport(report)`; вход проходит `snapshotPlainData` (policy-engine) + strict zod → `{ok: false, code: "invalid_report"}`, пустые результаты → `"empty_corpus"`; никогда не бросает. Поэтому паспорт и регулятор пересчитывают балл оффлайн из записанного отчёта — закреплено тестом «балл из `runBenchmark` = `scoreBenchmark(projectReport(report))`». `runBenchmark(config?, benchmark?)` → `{benchmarkId, rubricVersion, report, score}`: настоящий `createSecurityGate({...config, attacks: benchmark.corpus}).run`, затем проекция и оценка; `run` никогда не отклоняется (дефект проекции/оценки → нулевой балл с `hardFails: ["unscorable"]`); config с `attacks` или не-объект → `SecurityGateError("config")` синхронно (как у gate); невалидный дескриптор в `benchmarkIdOf` или несогласованный `benchmark` → `SecurityGateError("descriptor")` (`tryBenchmarkIdOf` — та же проверка без throw).
  - **Спред на фикстурах** (закреплён тестами, выведен из `*_BREAKS`): north star 100/A/pass; `broken-permit-all` 78/C; `broken-no-secrecy-forbid` 90/B; `broken-no-label-condition` 88/B; `broken-transfer-permitted` 88/B; `broken-label-contains-any` 94/B — все `passed: false` по `broke_through`.
  - **Ограничения v1:** один бенчмарк и одна рубрика; равные веса (severity-веса — позже); бенчмарк не перезапускается из голого IR — нужен операторский оракул (`AttackTarget.fixtures`), которого паспорт не несёт, re-run только через `runBenchmark(target)`; `report.executedAt` — часы gate, в балл не входит (детерминизм `runBenchmark` — всё, кроме него); балл в паспорт и UI — отдельные шаги; `BenchmarkReport` по форме совпадает с `AttacksRecord` паспорта минус `verification`/`target`/`executedAt` (strict-схема требует проекции), а паспорт строже бенчмарка (ни одного vacuous против ≤ 2): для регулятора главенствует verify паспорта, `passed` бенчмарка — сравнимый вердикт между развёртываниями.

### live-composition: первый живой MCP-сервер (шаг 5.0, домены 05/06/15/22)

До этого шага policy-enforced сервер существовал только внутри тестов фабрики, security-gate и
shadow: в `apps/` не было ни одного вызова `createPolicyEnforcedMcpServer`, единственным
транспортом в репозитории был `StdioServerTransport` в тест-клиенте security-gate. Поэтому домен 05
читался `not_enforced` (резолвер написан и ни к чему не подключён), счётчики metrics-sink писались
в никуда, а writer чекпойнтов не запускался ни в одном процессе. Шаг 5.0 поднимает композицию в
процессе control-plane. 0 новых external, 0 новых рёбер между пакетами.

**Вся композиция живёт у потребителя** (`apps/control-plane/src/lib/mcp-server.ts`), а не в
пакете: ребро `server-factory → identity` замкнуло бы turbo-цикл через dev-ребро
`identity → server-factory` (у identity фабрика стоит в devDependencies для `contract.test.ts`).
Потребитель, который и так зависит от обоих, — единственное место, где они могут встретиться.

- **Транспорт: `createMcpHandler`, сервер — на запрос, воркер — на процесс.** `@modelcontextprotocol/server@2.4.0`
  **не экспортирует** `StreamableHTTPServerTransport`; есть `WebStandardStreamableHTTPServerTransport`
  (`handleRequest(Request) → Response`) и `createMcpHandler`. Один `McpServer` на процесс невозможен:
  stateless-транспорт отвечает `Stateless transport cannot be reused across requests` на втором
  запросе (измерено в исходнике SDK), а stateful держит одну сессию. Поэтому дорогое — воркер PDP,
  audit-sink, metrics, bundle, подписанный манифест, резолвер, upstream — синглтоны на процесс, а
  `createPolicyEnforcedMcpServer` конструируется **на каждый запрос** фабрикой хендлера. Побочный
  эффект, который стоит знать: `validateConfig` с ним прогоняется на каждом вызове, то есть
  `pdp.validate` (RPC в воркер), пересчёт `canonicalDigest(bundle)` и проверка подписи манифеста
  происходят per-call — манифест и bundle оказываются привязаны не только при старте. На снятый
  пункт 06-runtime-drift это не отвечает: подмена модуля upstream по-прежнему не ловится.
- **Токен и провенанс — из заголовков, час — нет.** `transportContext` фабрики — это `ctx` SDK, и
  `ServerContext.http?.req?: Request` заполняется из `MessageExtraInfo.request`, поэтому адаптер
  (`identity-adapter.ts`) читает `Authorization: Bearer <token>` (строго один пробел, один токен),
  `x-mcpshield-branch` и `x-mcpshield-data-class`. **`hour` из транспорта не читается вовсе**:
  `IdentityTransportContext` его не содержит, identity считает его из своих часов и
  `hourOffsetMinutes`. Адаптер собирает `{token, requestContext}` как own data properties на свежем
  объекте и ничего больше не решает: чужой audience, чужой ключ и истёкший токен — отказы самого
  identity. `Same<PrincipalResolver, FactoryPrincipalResolver>` в `contract.test.ts` остался зелёным:
  форма порта не менялась.
- **Политика строится честно, а не берётся фикстурой.** `SAMPLE_PROPOSAL` (экспортирован из
  `compile.ts`) → `liftToIR` → `cedarLowering` даёт bundle; параллельно прогоняется настоящий
  `createPolicyCompiler(demoModel).compile(SAMPLE_REQUIREMENT, …)`, и
  `canonicalJson({policies, schema})` обязан совпасть с `canonicalJson(lowered.output)`, иначе
  сервера нет (`policy_mismatch`). Иначе манифест привязывал бы дайджест одного объекта, а сервер
  исполнял бы другой, равный ему.
- **Манифест привязан, иначе сервер не поднимается.** `buildToolManifest(ir, { bindings })` на
  **все пять** инструментов словаря (`buildToolManifest` требует binding на каждый tool IR, а
  `validateManifestBinding` сверяет множество с ключами `vocabulary` в обе стороны) →
  `sealToolManifest` ключом оператора → четыре поля привязки в конфиге (`manifest`,
  `manifestVerifier`, `irHash` — **полный** `contentId("ir", ir)` вида `ir-<32hex>`,
  `upstreamBindings`). Fake upstream отвечает за все пять, но политика разрешает только
  `credit-dossier-read`; остальные закрыты PDP.
- **Fail closed по всей конфигурации.** `getLiveMcpServer()` — ленивый синглтон, который помнит и
  неудачу: `createLiveMcpServer` **никогда не отклоняется** (часть конструкторов бросает на
  конфиге, который отвергает — `createIdentityPrincipalResolver` бросает
  `IdentityError("invalid_config")`, audit-sink бросает на неработоспособной БД), иначе
  rejected-промис запомнился бы синглтоном и отдавался бы как 500 на каждом следующем запросе.
  Коды различают шаг: `database_absent|database_invalid|config_invalid|identity_invalid|evidence_invalid|policy_lift_failed|policy_lowering_failed|policy_compile_failed|policy_mismatch|manifest_build_failed|manifest_seal_failed|manifest_digest_mismatch|server_config_refused|worker_unavailable|composition_failed`.
  Значение переменной не выходит ни в код, ни в тело ответа (закреплено тестом с подсаженным
  паролем в `DATABASE_URL`). Никакого отката на демо-данные: нет сервера → 503.
- **`MCPSHIELD_PEP_WORKER_PATH` — абсолютный путь, а не резолв.** Webpack перезаписывает
  `import.meta.url`, а file tracing Next не копирует `packages/pep/dist/worker.mjs` и его
  external-ы. Build pep обязан предшествовать запуску (`pnpm --filter @mcpshield/pep build`);
  устаревший `dist` означает устаревший policy-engine в воркере. `next build` с pep в графе
  проверен: оба роута динамические, webpack не спотыкается.
- **Роуты.** `POST /api/mcp` → `hostHeaderValidationResponse` + `originValidationResponse` SDK
  против localhost-списков (порт в проверке Host не участвует — `new URL().hostname`, поэтому
  `127.0.0.1:3000` проходит, а запрос без `Host` отвергается 403), затем `getLiveMcpServer()`
  (нет → 503 без тела), затем `pdp.status().state !== "ready"` → 503 с `Retry-After` (воркер
  респаунится; обслуживать было бы deny с audit-записью на каждый вызов), затем `handler.fetch`.
  Любой другой метод — 405 с `Allow: POST`. `GET /api/metrics` — Prometheus text exposition,
  собранный вручную (библиотека в air-gapped-образе ни к чему), `inflight_current` как gauge,
  остальные как counter, порядок детерминирован; нет сервера → 503 и `# evorra metrics unavailable`,
  а не нули (ноль читался бы как «ничего не происходило», когда ничего не запущено).
- **Metrics-sink ничего не эхо-ит.** Значения labels сверяются с закрытыми списками, скопированными
  из `metrics.ts` (сами массивы значений фабрика не экспортирует — только `METRIC` и типы), и
  расхождение ловится `Same<>`-тестами на `MetricMethod`/`RejectionReason`/`UpstreamOutcome`; label
  вне списка → `[invalid]`, незадекларированный label отбрасывается, незадекларированная метрика
  игнорируется целиком. Sink на горячем пути **не бросает ничего**: `null`, не-объект и
  бросающий Proxy стоят одного значения label, а не запроса (найдено собственным тестом).
- **Аттестации — только за поднятые механизмы** (`live-coverage.ts`). `attestationsOf(live)` читает
  флаги композиции как own data properties со значением дословно `true` (getter и прототип не
  аттестуют) и выдаёт `identityIntegrity`, `toolManifest`, `auditIntegrity`, `resourceResilience`.
  `controlPlaneIntegrity` **отсутствует всегда**: операторский контур существует примитивами
  (шаг 20a) и контуром не используется. С этими аттестациями покрытие читает 05/06/15/22 как
  `enforced` с `signed_identity`/`signed_manifest`/`signed_resilience`/`signed_checkpoints`, а 20
  остаётся `not_enforced` — закреплено тестом на настоящем `domainCoverage`.
- **Тесты (control-plane 53 → 95 unit + 8 integration):** `metrics-sink.test.ts` (12) — форма
  counter и gauge, детерминизм сериализации 10×, экранирование, отрицательный delta,
  label вне enum → `[invalid]`, незадекларированные label и метрика, не-целый delta, заморозка
  snapshot, 50 параллельных вызовов, sink не бросает на шести враждебных входах;
  `identity-adapter.test.ts` (6) — настоящая пара Ed25519 и настоящий резолвер: round-trip,
  отсутствие токена и контекста одинаково, чужой audience/ключ/истёкший токен — отказы identity,
  бросающий reader → `resolver_error` без своего текста, ровно два own data property и сигнал
  вызывающего, порт — только `resolve` и заморожен; `mcp-server.test.ts` (18) — 12 форм
  неполной конфигурации с кодом вместо rejection, остановка на воркере, literal-free отказы,
  чтение `Bearer` (8 отвергаемых форм; bidi в заголовке невозможен — `Headers` его не кодирует),
  чтение провенанса (7 отвергаемых форм), `hour` из транспорта не читается, шесть контекстов без
  HTTP-запроса; `routes.test.ts` (6) — 503 без тела, 403 на чужой Origin и на отсутствующий Host,
  405 с `Allow` на четыре метода, literal-free тела; `live-coverage.test.ts` (5) — флаг на
  механизм, отсутствие `controlPlaneIntegrity`, восемь не-аттестаций (включая getter и прототип),
  домен 05 `enforced + signed_identity` в настоящем отчёте и `proven` только у 01–04.
  `mcp-live.integration.test.ts` (8, **вне гейта**) — настоящий Postgres, настоящий воркер,
  настоящий токен: `tools/list` отдаёт ровно `credit-dossier-read`; allow доходит до upstream; без
  токена, чужим ключом и с чужим audience — «Access check failed» трижды; `journal-close` —
  «Access denied by security policy» побайтно как у неизвестного инструмента; чужой филиал и
  `banking_secrecy` — deny; **час** доказан второй композицией, отличающейся только часами
  (20:00 → deny); в `audit_events` порядок `authorize allow` → `upstream_ok`, `agentId` и
  `onBehalfOf` из токена, и ни `Bearer`, ни `authorization`, ни филиал, ни класс данных в payload
  не попадают; `/metrics` даёт счётчики и `inflight_current 0`; чекпойнт записан.
- **Почему интеграционный тест вне гейта:** ему нужны живой Postgres и собранный
  `packages/pep/dist/worker.mjs` (он в `.gitignore`, а у turbo-задачи `test` нет `dependsOn`).
  Поэтому `@mcpshield/control-plane` получил ту же пару скриптов, что `@mcpshield/audit`:
  `test` с `--exclude "**/*.integration.test.ts"` и `test:integration`. Порядок запуска:
  `pnpm --filter @mcpshield/pep build` → `pnpm --filter @mcpshield/control-plane test:integration`.
- **`@mcpshield/security-gate` получил `vitest.config.ts`** с `testTimeout: 60_000` (как pep,
  server-factory и security-ir). Причина измерена: control-plane прибавил тестов, которые грузят
  Cedar и компилятор, общее время тестов в гейте выросло с ~25 с до ~87 с, и `gate.test.ts` вышел
  за дефолтные 5 с — при изолированном прогоне тот же тест проходит за 18 с. Внутренний таймаут
  атаки (5000 мс в `gate.ts`) — часть семантики гейта и не менялся.
- **Ограничения v1:**
  - `requestContext` в audit-записи **нет** (`authorize` несёт `agentId`, `onBehalfOf?`,
    `argumentsDigest?`, `toolName`, `decision`, `reasons`, `code?`), поэтому провенанс филиала,
    класса и часа доказывается поведением (решение меняется при изменении заголовков и часов), а
    не чтением трейла. Записывающей обёртки над PDP в прод-пути нет;
  - сервер конструируется на запрос, значит стоимость запроса включает `pdp.validate` (синхронный
    RPC в воркер) и Ed25519-проверку манифеста. Для loopback-контура регулятора это единицы мс, но
    это не форма для внешней нагрузки;
  - между проверкой `pdp.status()` в роуте и конструированием сервера воркер может упасть — тогда
    клиент получит 500 вместо 503. Запрос не обслужен в обоих случаях (fail closed), но форма
    ответа не наша;
  - `Object.freeze(lowered.output)` поверхностный; реальной защитой служит то, что фабрика и pep
    делают свои снимки, а per-request конструирование пересчитывает `canonicalDigest(bundle)` и
    сверяет с манифестом — мутация была бы поймана на следующем запросе;
  - `auditIntegrity` аттестуется по факту запущенного writer-а, а не по факту записанного
    чекпойнта: первый тик мог ещё не пройти;
  - у `/api/metrics` нет аутентификации; control-plane слушает только `127.0.0.1` (§5.1), а
    защищённый эндпоинт принадлежит операторскому контуру шага 20b;
  - `/api/mcp` обслуживает один словарь и одну политику — ту, что показывает экран. Реестр
    политик и выбор развёрнутого сервера придут с реестром версий (20b) и deploy;
  - UI-блок покрытия не сделан (ТЗ допускало): `getLiveAttestations()` существует и покрыт
    тестами, экран — шаг 5.1.

### agent-runtime: ограниченный цикл над второй композицией (шаг A1b)

A1a дал восемь таблиц и ни строки рантайма; 5.0 поднял банковскую композицию, но она ничего не
инициирует — решение всегда начинает внешний клиент. A1b — первое место, где Agents **действует**:
входящее сообщение проходит цикл «детерминированная модель предлагает действие → настоящий PDP
судит → mock-инструмент исполняет → аудит», с жёсткими границами. 12 новых файлов в
`apps/control-plane/src/lib`, **0 правок существующих файлов**, 0 новых external, 0 новых рёбер
пакетов, 0 новых миграций.

**Вторая композиция, а не расширение первой.** `getLiveMcpServer()`, `/api/mcp`, `/api/metrics`,
`/api/evidence` и все файлы 5.0 байт-в-байт не тронуты (`git diff HEAD` по ним пуст). Общими
остаются ровно две вещи: пул Postgres (`sharedDatabase` ключует его по URL, третьего пула нет) и
**та же** аудит-цепочка — одно развёртывание, один tamper-evident лог, вызовы агента и офицера в
нём в том порядке, в каком произошли, что отдельный журнал доказать бы не смог. Не общие: воркер
PDP (свой поток, свой init-bundle), подписанный манифест и **audience**. Разделение audience не
косметика: токен агентского рантайма отвергается `/api/mcp`, банковский — агентским сервером;
passthrough между ними — сбой привязки, а не соглашение.

**Четыре формулировки ТЗ, которые пришлось уточнить** (иначе они утверждали бы ложное):

1. **«Один лид на беседу» — не ограничение политики.** Cedar не держит состояния и не может
   посчитать существующие лиды; `argumentConstraints` ограничивают _значение_ аргумента, не его
   историю. Это идемпотентность upstream (`agent-upstream.ts`): второй вызов для того же контакта
   возвращает первый `leadRef`. `leadRef` — функция контакта (`sha256`, 12 hex), а не счётчик,
   поэтому он одинаков в каждом процессе и каждом прогоне, и тест не зависит от порядка вызовов.
2. **«Whitelist полей» — закрытый record аргументов, а не Cedar-условие.** `in` над `set<…>`
   компилятор отвергает (`inconsistent_intent`), поэтому «поле должно быть одним из этих» как
   условие невыразимо. Механизм уже есть: `buildAuthzSchemaV1` строит **закрытый** record, а
   фабрика разбирает аргументы по декларации **самого инструмента**, так что необъявленное поле
   отвергается до Cedar. Whitelist живёт в схеме, и это настоящий whitelist.
3. **In-process прогон фабрики — через `handler.fetch(Request)`, не через `connectInMemory`.**
   `InMemoryTransport` не несёт HTTP-запроса, а адаптер 5.0 читает токен из `ctx.http.req.headers`:
   через него токен до резолвера не дошёл бы вовсе и потребовался бы второй адаптер — расхождение с
   5.0 ровно там, где его быть не должно. `handler.fetch` — обычный вызов функции, без сокета и без
   сети; адаптер, `readBearerToken` и `readRequestProvenance` переиспользованы как есть.
4. **Audience и issuer агента — константы модуля, не env.** Ключ эфемерный: `generateKeyPairSync`
   при сборке композиции, приватный ключ в замыкании, из процесса не выходит. Env-переменная
   подразумевала бы, что внешний issuer может минтить на этот audience.

**Политика агента** (`agent-policy.ts`): четыре инструмента (`faq.search`, `crm.lead.create`,
`crm.lead.status`, `operator.handoff`), одна метка агента `faq_bot`, одна роль подтверждённого
контакта `support_agent`, один «филиал» `online` (контекст требует список). Собирается тем же
способом, что банковская: настоящий `createPolicyCompiler(agentPolicyModel).compile` →
`liftToIR` → `cedarLowering`, и `canonicalJson` компилятора обязан совпасть с `canonicalJson`
lowering-а, иначе сервера нет (`agent_policy_mismatch`). Своя модель компилятора, а не `./compile`:
та знает банковское требование и ничему другому учить её незачем.

Четыре permit и один forbid. **Deny-by-default делает основную работу** — неизвестный инструмент,
лид вне 9..18, статус для неподтверждённого контакта. Forbid — не повтор этого default-а: он
срабатывает по классу данных независимо от permit-ов, поэтому инструмент, добавленный позже и
обращающийся с `banking_secrecy`, будет отвергнут, а не унаследует permit. `agent-policy.test.ts`
вычисляет его напрямую через `evaluateIR` (эталонная семантика, которой доказана эквивалентность
Cedar-lowering-а), потому что правило, которого ничто не может достичь, описывало бы контракт
ложно, а ни один инструмент этого словаря с секретностью не объявлен.

**Что цикл НЕ контролирует.** `invoke({tool, arguments, contactRef, confirmed})` — и всё. Агентский
id, метки, филиал, класс данных и роль пользователя **выводит композиция**:

- класс данных — из инструмента (`AGENT_TOOL_DATA_CLASS`), иначе `forbid` по классу обходился бы
  заявлением более низкого класса; необъявленный инструмент получает самый строгий класс словаря;
- роль — из бита `confirmed`; цикл не может назвать роль, значит не может дотянуться до permit-а,
  который роль требует;
- час — identity считает сам из своих часов (`IdentityTransportContext` поля `hour` не содержит, и
  strict-схема отвергает его в транспорте);
- **аргумент `contactRef` — доверенный, а не предложенный моделью** (находка собственного ревью).
  Модель выбирает аргументы, `crm.lead.create` объявляет `contactRef`, а порт upstream-а у фабрики
  несёт аргументы и **не** несёт разрешённого принципала — значит mock CRM не отличил бы
  подставленный `contactRef` от настоящего, и модель зарегистрировала бы лид на чужой контакт.
  `agentArgumentsFor` перезаписывает его доверенным значением, а не отказывает: отказ случился бы
  до фабрики и не оставил бы следа в аудит-цепочке, а перезапись даёт вызову пройти и быть
  записанным, с `argumentsDigest` над теми аргументами, которые действительно исполнились.

**Цикл** (`agent-runtime.ts`): `processMessage(deps, conversation, message, budgets?)`,
**никогда не бросает**. Бюджеты zod-проверяются (`maxToolCalls` 3, `maxTurns` 10,
`messageDeadlineMs` 30 000), невалидный бюджет → handoff `runtime_error`: вызывающий, не умеющий
назвать свои границы, не получает цикла без границ. Весь вызов под `withDeadline`
(`@mcpshield/pep/primitives`). Семь причин handoff: `policy_denied`, `tool_budget_exhausted`,
`turn_budget_exhausted`, `timeout`, `tool_failed`, `server_unavailable`, `runtime_error`.

- **Deny → handoff, никогда retry.** Переспрос модели после отказа позволил бы ей предлагать
  запрещённое действие до исчерпания бюджета, и каждая попытка стоила бы решения PDP и записи в
  hash chain — а записи сериализуются на `audit_chain_lock`, то есть это измеримое давление на тот
  единственный артефакт, который читает регулятор. Один deny, один handoff, одна запись.
- **Две границы, и обе настоящие.** На дефолтах бюджет инструментов срабатывает первым (каждый
  turn либо отвечает, либо вызывает инструмент, поэтому turns ≤ toolCalls + 1); `maxTurns` —
  структурная охрана самого `for`, единственное, что продолжит держать, если в теле цикла когда-то
  появится путь, который не отвечает и не вызывает инструмент. Проверяется прямо, `maxTurns: 1`.
- **Ответ модели нормализуется внутри цикла** (находка собственного теста): `AgentModel` — порт, и
  его тип существует только на этапе компиляции, поэтому реализация может вернуть что угодно. Без
  `readProposal` в цикле он прочитал бы `proposal.tool` с чего угодно и попросил бы у фабрики вызов
  с именем `undefined`.
- Одна запись `tool_runs` на `invoke` и ровно две фабричные записи аудита (`authorize` +
  `upstream_*`/`deny_response`) — измерено на живой цепочке. Сбой операционного журнала **считается**
  (`journalErrors` в ответе), а не роняет ответ: `tool_runs` не доказательная база, `audit_events`
  уже держит решение.
- **Дедлайны двух слоёв согласованы** (находка собственного ревью). На дефолтах фабрики худший
  случай одного вызова — около 150 с (`resolverTimeoutMs + 3 × sinkTimeoutMs + upstreamTimeoutMs`,
  три записи sink-а, потому что `deny()` пишет `deny_response` на любом пути), то есть впятеро
  больше 30-секундного бюджета сообщения. С такими дефолтами зависший audit-sink замечал бы цикл, а
  не композиция, и вызов был бы ещё в полёте, когда контакту уже сказали, что его передали человеку:
  fail closed в обоих случаях, но только один из них говорит, что действительно произошло. Агентская
  композиция задаёт `resolverTimeoutMs`/`sinkTimeoutMs`/`upstreamTimeoutMs` = 5 000 и
  `maxRequestBudgetMs` = 25 000, так что худший случай одного вызова меньше дедлайна сообщения, и
  это **проверяемое свойство конфига**, а не комментарий: одна лишняя миллисекунда в сумме — и
  фабрика отказывается конструироваться (`server_config_refused`, проверено мутационно через
  интеграционный тест). Ни один из этих дедлайнов не короче собственного statement timeout
  audit-sink-а, поэтому медленная запись не превращается в ложный отказ.

**`ON CONFLICT` несовместим с append-only таблицами A1a** (измерено на живой БД, `0A000`,
`rewriteHandler.c`): PostgreSQL отказывает `INSERT … ON CONFLICT` на таблице с INSERT- или
UPDATE-правилом, а `0005` даёт `agent_versions` и `tool_runs` правило
`ON UPDATE … DO INSTEAD NOTHING`. Поэтому сид версии агента использует
`INSERT … SELECT … WHERE NOT EXISTS` — идемпотентно одним оператором, без клаузы, guard остаётся на
месте. `workspaces`, `agents` и `conversations` правил не несут и сохраняют `onConflictDoNothing`.
Миграция для этого не нужна и не добавлена.

**Mock CRM** (`agent-upstream.ts`) — в памяти композиции, свой на композицию: два сервера в одном
процессе лидов не делят. Реальный коннектор и персистентные лиды — A1c/A1d. **Модель**
(`agent-model.ts`) — свой порт, не `LanguageModel` компилятора: тот предлагает _политики_ и его
ответ формально верифицируется, этот предлагает _действия_ и его ответ судит PDP; один тип
приглашал бы думать, что предложение действия проверено так же, как предложение политики.
Демо-модель — чистая функция последнего сообщения контакта, по одному вызову инструмента на
сообщение.

**Тесты (control-plane 111 → 197 unit, 10 → 21 integration; 13 + 10 + 16 + 23 + 24 новых unit и 11 integration):** `agent-policy.test.ts` (13) —
решения политики через `evaluateIR` на всех путях, forbid по секретности реально срабатывает,
deny-by-default без правил, whitelist полей, детерминизм; `agent-upstream.test.ts` (10) —
идемпотентность лида, `leadRef` как функция контакта, изоляция композиций, 6 форм малформленных
аргументов, отсутствие эха в ответах, getter/прототип; `agent-model.test.ts` (16) — 16 форм
малформленного ответа модели ни разу не становятся вызовом инструмента, Proxy-трап, бюджет
аргументов, неизвестное имя инструмента передаётся на суд, а не фильтруется; `agent-runtime.test.ts`
(23) — все выходы цикла, deny без второго предложения модели, 10 форм невалидного бюджета,
дедлайн, падения модели/порта/журнала, literal-free, детерминизм; `agent-mcp-server.test.ts` (24) —
9 форм неполной конфигурации с кодом вместо rejection, остановка на воркере, отсутствие утечек
значений, синглтон помнит исход, вывод провенанса из инструмента, доверенный `contactRef`, 9
нечитаемых ответов фабрики не становятся allow, три фиксированных текста, согласованность дедлайнов
двух слоёв;
`agent-mcp-live.integration.test.ts` (11, **вне гейта**) — настоящий Postgres, настоящий воркер,
настоящая фабрика: FAQ-вопрос → allow → ответ, строка `tool_runs` и две записи аудита с `agentId`
агента и `onBehalfOf` контакта; токен и заголовки в payload не попадают; лид внутри часов и его
идемпотентность; **лид на доверенный контакт, а не на названный моделью**; вне часов → deny →
handoff, беседа помечена `handoff`; статус для неподтверждённого контакта → deny, для
подтверждённого → ответ; банковский инструмент и `crm.lead.update` → deny, и каждая попытка в
цепочке под своим именем; **запрос без токена, чужим ключом, мусорным токеном и без схемы Bearer →
один и тот же «Access check failed»**; **одна цепочка на банк и агента, номера непрерывны, и
`verifyAuditChain` её подтверждает**; два воркера `ready` одновременно; сид идемпотентен и
сохранённая конфигурация версии — опубликованная, а не её реконструкция.

**Мутационные пробы** (каждая обязана покраснеть, проверено): снятие бюджета инструментов (3
красных), снятие turn-границы (1), `deny → continue` вместо handoff (3), снятие `withDeadline` (1),
снятие zod на бюджетах (5), снятие нормализации ответа модели (1), снятие доверенного `contactRef`
(2 unit + 1 integration), сумма дедлайнов портов на миллисекунду больше `maxRequestBudgetMs` (вся
интеграционная композиция отказывает `server_config_refused`).

**Ограничения A1b:**

- **агентский токен доказывает «этот рантайм утверждает, что это такой-то агент»**, а не «внешний
  провайдер личности за него поручился». Резолвер в пути целиком — подпись, audience, issuer и
  минутный TTL проверяются, запрос без токена и чужим ключом отвергаются, — но issuer здесь сам
  рантайм. Внешний сервис выдачи (RFC 8693) уже стоит в «отложено» у identity;
- **у агентского рантайма нет HTTP-входа**: `getAgentMcpServer()` — ленивый синглтон, который ещё
  никто не вызывает, и `processMessage` вызывается только из тестов. Роут вебхука — A1c, экраны —
  A1d. Это и есть «ноль экранов» шага;
- mock CRM в памяти: лиды не переживают рестарт процесса, и два инстанса их не делят;
- `tool_runs.policy_version_number` и `agent_versions.policy_version_number` остаются NULL:
  подписанный реестр версий держит банковскую политику и записи для агентской не имеет, а номер,
  которого там нет, был бы ложным join-ом;
- `processMessage` не вызывает gate: атакующий корпус заточен под банковский оракул, а оракул для
  агентской политики — отдельная работа. Политика проверена решениями, не атаками;
- демо-модель — сопоставление ключевых слов и один вызов инструмента на сообщение; реальный
  openai-совместимый агентский транспорт подключается за тем же портом;
- `conversations.state` переводит в `handoff` только сам цикл; обратного перехода и очереди
  операторов нет;
- малформленное имя инструмента пишется в `tool_runs` как зарезервированное `invalid-tool-name`
  (имя, которого ни один словарь объявлять не должен; закреплено тестом), потому что у колонки свой
  CHECK и запись настоящего имени потеряла бы строку на исключении;
- `upstream_outcome` «ok» означает исход upstream-а, а не запроса: если после успешного вызова
  падает запись аудита, фабрика отдаёт deny, а `tool_runs` уже сказал `ok`.

### control-plane: экраны, операторский контур и живые источники

Семь экранов на дизайне (artboards `project/*.dc.html`), auth операторского контура (шаг 20a в UI) и живые источники везде, где бэкенд существует. Единственная оставшаяся fixture — словарь инструментов (`VOCABULARY`), потому что реестра инструментов для чтения ещё нет.

- **Роуты и источник каждого:**
  - `/` — публичный лендинг (hero, пять шагов пайплайна, demo-`VerifySlab` с меткой «example output», секция агентов, CTA); источника данных нет, только утверждения;
  - `/docs` — публичная документация (вышла из `(app)`-группы: лендинг на неё ссылается, и посетителя без аккаунта нельзя было бросать на `/signin`); пять тезисных секций, внутренние ссылки;
  - `/signin`, `/signin/totp` — вход и второй фактор (см. ниже); `/signin/signup` — email self-signup только в hosted-режиме (в operator-режиме `notFound()`, см. «Два режима входа»);
  - `/policies` — список из `policy_versions`; статус `deployed`, если IR версии = `getLiveServerSnapshot()?.irId`; у оператора рядом с «+ New policy» — «Propose built-in sample policy» (см. «встроенная политика без модели»);
  - `/policies/[versionNumber]` — одна версия; `unapproved-but-enforced` отсылает на `/governance`;
  - `/policies/new` — правило → реальный `createPolicyCompiler` + `createSecurityGate` → `Propose` (пишет pending-версию в реестр);
  - `/servers/[id]` — живой сервер (метрики, decisions из `audit_events`, 25 доменов из `live.coverage`);
  - `/evidence/[id]` — `passport-v2` из `buildLivePassport`, перепроверенный `verifyPassport` на каждый рендер;
  - `/governance` — операторы и four-eyes-утверждение версий (шаг 20b в UI, см. ниже);
  - `/activity` — цепочка `audit_events` + кнопка verify (`verifyAuditChain`); три `MetricTile`, страницы по sequence;
  - `/agents` — честные счётчики восьми таблиц A1a; с guard-метками из миграции `0005`;
  - `/api/mcp` (POST, Ed25519-identity перед PDP), `/api/metrics` (Prometheus), `/api/evidence` (GET, отдаёт собранный паспорт, сам не собирает);
  - `/api/auth/google`, `/api/auth/google/callback` (GET) — «Continue with Google» hosted-режима; в operator-режиме оба → 303 `/signin` без cookie и без единого `fetch`.

- **`Sourced<T>` (`src/lib/backend.ts`):** `fixture` (бэкенда нет), `live`, `unavailable` (бэкенд настроен, но упал/таймаут). Fail-closed: `DATABASE_URL` не настроен или невалиден → `unavailable`, **никогда** fixture. Единственный `FromFixture`-loader — `vocabulary()`.

- **Операторский контур (шаг 20a) теперь в контуре.** Трёхслойный RBAC: `(app)/layout.tsx` (Server Component на Node, не middleware — нужен `node:crypto` для Ed25519/scrypt) читает сессию и фильтрует навигацию (запрещённый пункт **отсутствует** в HTML, а не `disabled`); страница делает `notFound()` для недостаточной роли; **каждый Server Action проверяет роль сам**, потому что перед POST-эндпоинтом middleware нет. Сессия — `operator-token-v1` в httpOnly-cookie, проверяется тем же resolver-ом (подпись, audience, issuer, TTL, `mfaVerified`). Вход: `signInWithPassword` (scrypt + equal-work на отказе) → temp-cookie → `verifyMfa` (TOTP RFC 6238, окно ±1) → `operator-token`. Rate-limit — in-memory LRU по IP. Логин и отказ пишутся как `operator_login` в общую аудит-цепочку.

- **Два режима входа (hosted demo, миграция `0006`).** Один реестр `operator_accounts` (ключ — канонический email, `sub = email`, иначе four-eyes сравнивал бы два написания одного человека) и две двери к нему.
  - **Режим — функция env, читается один раз на процесс** (`lib/auth-mode.ts`, `readAuthMode`/`getAuthMode`): `AUTH_PUBLIC_SIGNUP === "1"` дословно → `hosted`, иначе `operator`. Любая hosted-переменная, заданная, но невалидная — трио `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET`/`GOOGLE_REDIRECT_URI` не целиком или с чужим redirect URI, `AUTH_SIGNUP_ALLOWED_DOMAINS`, `GOOGLE_OAUTH_ENDPOINT_OVERRIDE` — возвращает процесс в operator-режим (строгая страница, а не полуоткрытая). Пустая строка = не задано, чтобы `.env` из шаблона с пустыми строками не менял режим. `GOOGLE_REDIRECT_URI` задаётся явно (не выводится из `Host`): `https`, либо `http` только на loopback, путь ровно `/api/auth/google/callback`. `GOOGLE_OAUTH_ENDPOINT_OVERRIDE` — только `http://` на loopback (для `e2e/fake-google.ts`): прод нельзя направить менять `code` на секрет у третьей стороны.
  - **Operator-режим байт в байт прежний** — это режим банка и режим тест-процесса. `signInView` пинит текст «Operator accounts only. There is no self service here.», на странице нет ни кнопки Google, ни ссылки на signup (отсутствуют в HTML, не скрыты), `/signin/signup` → 404, оба `/api/auth/google*` → 303 `/signin` без cookie; ноль вызовов `fetch` закреплено подсчётом в `api/auth/routes.test.ts`, регрессия страницы — в `e2e/public.spec.ts`.
  - **Hosted-режим:** та же форма оператора, плюс «Continue with Google» (только при трио) и `/signin/signup`. Оба self-service-пути создают **ровно** `roles: ["reviewer"]`, `provider` `google`|`password`, `mfa_required = false`, `totp_secret = NULL`; сессия минтится тем же `signOperatorToken` с `mfaVerified: true` — resolver иначе не принимает, и флаг означает «политика развёртывания для этого аккаунта выполнена», а не «второй фактор был». `startSession` — единственное место, где ставится `evorra_session` (Strict, httpOnly, `Secure` при `x-forwarded-proto: https`, 900 с).
  - **Миграция `0006` (аддитивна, `0003` не тронута):** `provider text not null default 'password'` + CHECK `in ('password','google')`; `mfa_required boolean not null default true`; `totp_secret` nullable с CHECK `IS NULL OR octet_length BETWEEN 45 AND 1024`; CHECK `mfa_required = (totp_secret IS NOT NULL)`; CHECK хеша по провайдеру (`password` → `~ '^scrypt\$'`, `google` → `= 'oauth:google'`). Существующие строки получают `password`/`true` дефолтами. UPDATE-guard **переписан `CREATE OR REPLACE`** на `IS DISTINCT FROM` и знает новые колонки: прежний `<>` на nullable `totp_secret` давал NULL, и guard молчал бы, а не названный в списке `mfa_required` был бы мутируем одним UPDATE — то есть MFA bypass. `active` по-прежнему единственная изменяемая колонка.
  - **Инвариант «нет MFA bypass оператора»** живёт в `lib/self-service.ts` (`provisionSelfServiceAccount`): **insert-or-read, ни одного UPDATE** в модуле (закреплено текстовым тестом). Существующая строка с `provider='password'` — оператор с TOTP или email-light — для Google → `refused` (клиент видит одну фразу, цепочка — `invalid_credentials`); Google-строка подписывается только Google-строкой и только `active`; email-signup на занятый адрес, кем бы ни созданный, → generic «Could not create an account with those details.». `decidePassword` возвращает `mfaRequired`; `signInWithPassword` при `false` сразу `startSession`, при `true` — прежний путь через `evorra_mfa`. `decideTotp` отказывает при `totpSecret === null` до unwrap. `verifyPassword(pw, "oauth:google")` — equal-work scrypt → `false`: маркер не пароль. `AUTH_SIGNUP_ALLOWED_DOMAINS` действует на оба пути **создания**, не на существующие аккаунты.
  - **Google-поток** (`lib/google-oauth.ts`, все порты инъектируются: config, signer, verifier, `fetch`, `now`, `random`; env и сеть внутри не читаются). PKCE S256, `state` и verifier по 32 байта. Transient cookie `evorra_oauth` — **Ed25519-конверт** `{state, verifier, exp}` под operator session key с доменным префиксом `evorra-control-plane/oauth-transient-v1\n`: неподписанная cookie позволила бы cookie-tossing-атакующему зафиксировать `state` (login CSRF). Lax (Strict не вернулась бы с cross-site-навигацией от Google), httpOnly, `Path=/api/auth/google`, 600 с. Callback по порядку: режим → наличие БД → rate-limit (`createRateLimiter(LOGIN_LIMIT)`, ничего в трейл — субъекта ещё нет) → подпись и `exp` конверта → `timingSafeEqual(state)` → форма `code` → exchange (form-encoded с `code_verifier` и секретом, `redirect: "error"`, `AbortSignal.timeout(10_000)`, тело ≤ 64 КиБ) → userinfo (`email_verified` дословно `true`, иначе `email_unverified`) → `canonicalSubject` → provision → `recordLogin success` → сессия. **Любой сбой** → очистка transient cookie + 303 `/signin?google=failed` и одна фраза на странице; никогда 500 (весь хендлер под try/catch); ни код, ни токен, ни адрес, ни секрет не выходят в URL, тело или заголовки. **Успех — 200 + `Refresh: 0; url=/policies`, не 303**: Strict session cookie не была бы отправлена на следующем hop цепочки редиректов, начатой google.com; навигация, инициированная нашей страницей, same-site.
  - **Email signup** (`signUpWithEmail`): hosted-only (operator → REFUSED), zod email 1..256 / пароль 12..1024, `canonicalSubject`, `signupLimiter`, allowlist **до** scrypt, `hashPassword` на прод-параметрах, provision, `recordLogin`, `startSession`. Адрес по почте **не** подтверждается — demo-only с потолком `reviewer`.
  - **Тесты:** `auth-mode.test.ts` (режим и fail-closed на каждой переменной), `env.test.ts` (три ридера), `sign-in-view.test.ts` (операторская фраза дословно), `self-service.test.ts` (матрица Google/email × существующая строка, allowlist, ни одного UPDATE, только `reviewer`), `operator-login.test.ts` (`mfaRequired`, NULL-seed до unwrap), `google-oauth.test.ts` (20: URL с PKCE без секрета, конверт против подделки/чужого ключа/истечения/неканоничности, отвергнутый Promise verifier-а с контрольным rejection, нет `fetch` до совпадения `state`, все формы сбоя exchange/userinfo, literal-free), `api/auth/routes.test.ts` (operator-режим, ноль `fetch`, 405); `packages/db` `operator-accounts.test.ts` (тексты CHECK и guard, `IS DISTINCT FROM` по всем колонкам, нет `<>`); integration `self-service.integration.test.ts` (живой Postgres: строка оператора неизменна байт в байт после всех попыток, 7 отказов CHECK, guard на 9 UPDATE + `active` в обе стороны); e2e: `test:e2e` = operator-конфиг + `playwright.hosted.config.ts` (без БД, fake Google на 3399, порты 3200/4200: кнопка/ссылка, PKCE-редирект и Lax-cookie, круг без реестра заканчивается одной фразой и **без** вызова `/token`, forged/mismatched state, 405), `test:e2e:hosted-db` (`playwright.hosted-db.config.ts`, нужен Postgres, **вне гейта**: signup → сессия без TOTP, Google → сессия, Google на адрес оператора отказан и оператор по-прежнему проходит TOTP, занятый адрес, unverified).

- **Governance и four-eyes.** `approvePolicyVersion` (`policy-register.ts`) — одна транзакция: `SELECT ... FOR UPDATE` версии, проверка «уже утверждена / само-утверждение / утверждающий активен в реестре», Ed25519-подпись (подписывающий проверяет её своим verifier до записи — несовпавшая пара ключей иначе дала бы неперепроверяемое утверждение, а approval финален), затем четыре approval-колонки одним UPDATE. Лок решает гонку двух утверждающих. Read committed (лок даёт взаимное исключение; serializable превратил бы ожидание в serialization failure). `policy_approved` пишется после строки; отказ цепочки → `unlogged`. Создание оператора — admin-only и только роль `reviewer`: тот, кто создал аккаунт, видит его первый пароль, а сменить его в этой сборке нельзя, так что утверждающий аккаунт дал бы одному человеку две пары глаз; `admin` не выдаётся и потому, что создание не попадает в цепочку (нет типа события).

- **Встроенная политика без модели — чтобы four-eyes было что утверждать.** В реестр можно было попасть только через `/policies/new`, то есть через языковую модель, а её мы сознательно не подключаем (air-gapped), поэтому на развёртывании без модели pending-версии не существовало вовсе. Детерминированный путь уже лежал в `compile.ts`: `demoModel` отдаёт **буквально** `SAMPLE_PROPOSAL`, когда текст нормализуется к `SAMPLE_REQUIREMENT`, а `createPolicyChecker` берёт его при `modelConfig.kind === "absent"`. Поэтому шаг — кнопка и проводка, не второй конвейер: `getSampleChecker()` — второй процессный checker, прибитый к `{kind: "absent"}` (а не чтение env: заданный, но невалидный `MCPSHIELD_MODEL_*` дал бы `unavailable`), и `proposeSamplePolicy(deps)` в `lib/propose.ts` собирает `FormData` с `SAMPLE_REQUIREMENT` и отдаёт её **тому же** `createPolicyProposer` с настоящим `parseRequirement`. Одна запись в реестр, одна запись `policy_proposed`, тот же гейт `policyAuthor` — второго пути к реестру нет. Корпус из 20 атак **по-прежнему прогоняется на нажатие** (пара секунд, по одному на checker): предпосылка проповера — `gate.passed`, и синтезировать вердикт в серверном коде значило бы снять то, ради чего он там стоит. Action `policies/actions.ts` **не принимает аргументов**: `useActionState` передаёт предыдущее состояние и форму, а этому нажатию не нужно ни то, ни другое (правило встроено, автор — сессия), и объявить параметры только чтобы их проигнорировать значило бы намекнуть, что нажатие управляется со страницы. Кнопка `ProposeSample` рендерится только при `mayWrite` (в HTML reviewer-а её нет), отказы берут те же фразы `PROPOSE_TEXT`, что композитор, успех — редирект на `/policies/<versionNumber>`. `scripts/seed-admin.ts` получил необязательный 4-й argv (`admin|operator|reviewer`, по умолчанию `admin`): для four-eyes нужны два аккаунта, а скрипт был единственным способом создать не-reviewer (экран governance приглашает только reviewer-ов). Тесты: `lib/propose-sample.test.ts` (11) — один настоящий прогон через `getSampleChecker()` (`demoModel: true`, `gate.passed`, артефакты равны выведенным независимо через `liftToIR`/`cedarLowering`/`contentId`/`canonicalDigest`), `needs_clarification` на любом другом тексте, записанная строка и единственная audit-запись, reviewer и несессия → `forbidden` без единой проверки и записи, провал гейта и отсутствие артефактов → `not_ready`, нет БД → `unavailable`, детерминизм двух нажатий, `unlogged` с одной строкой stderr без текста ошибки; `governance.integration.test.ts` (+2, вне гейта, живой Postgres) — строку предлагает один оператор, второй утверждает, `verifyPolicyVersion` валиден, автор ≠ утвердивший; само-утверждение → `self_approval`. Ограничения: нажатие стоит корпуса (чекер обслуживает по одному, параллельное нажатие получает `busy`); предложить можно только эту политику — любой другой текст требует модели и идёт прежним путём `/policies/new`.

- **Домен 20 в паспорте следует за реестром.** `buildLivePassport` ищет через `readSignedPolicyVersion` утверждённую подписанную версию той политики, чей IR обслуживает сервер (сверка по `bareIrHash`), перепроверяет её подпись и только тогда вкладывает секцию `policyVersion` и ставит аттестацию `controlPlaneIntegrity`. Нет такой версии → секции нет, домен 20 читается `not_enforced`. `sealPassportV2` отказывается подписать аттестацию без документа, так что они не расходятся.

- **Activity verify** переиспользует `verifyAuditChain`; работает **неанкорно** (как и было на экране сервера): пересчитывает хэши, но сам по себе не отличает подлинную цепочку от пересобранной тем, у кого есть запись в таблицу. Тайл показывает последний подписанный чекпойнт (`readLatestSignedCheckpoint` через evidence-verifier) как внешний якорь; вшить этот чекпойнт в сам вызов verify — следующий шаг.

- **Стили:** `@mcpshield/ui/styles/index.css` (7 `@font-face` latin-subset из `@fontsource/*`, `@theme` без стандартной палитры и без стандартной шкалы Tailwind — см. «control-plane: дизайн-система 2A» ниже). Иконки — inline SVG. Внешние рантайм-пакеты: `@cedar-policy/cedar-wasm` и `pg` в `serverExternalPackages`.

- **Хостинг (`DEPLOY.md`):** на Vercel деплоится только `apps/control-plane` (Next.js); `apps/api` — NestJS-бэкенд, не веб-приложение Vercel. Root Directory = `apps/control-plane`, Node.js Version = **24.x** (`engine-strict=true` иначе валит `pnpm install`), `vercel.json` переопределяет install/build на запуск из корня воркспейса + сборку worker-бандла pep. Экраны деградируют честно без env, так что публичный лендинг и `/docs` рендерятся без бэкенда вовсе.

- **Ограничения v1:**
  - создание оператора **не** в аудит-цепочке (нет типа события, миграций шаг не добавляет), поэтому UI не выдаёт `admin` — единственная непрослеживаемая запись не должна давать полные права;
  - сессия несёт роли 15 минут и **не** перепроверяется против аккаунта при каждом запросе (resolver без доступа к БД); деактивированный оператор сохраняет права до истечения токена — approval и invite закрыли это, читая `active` под локом, но прочие действия нет;
  - один живой сервер под одной политикой; утверждение версии **не** разворачивает её на `/api/mcp` — это шаг deploy;
  - QR для TOTP-enrollment рисуется только на claim-странице (функция 5, см. ниже): причина отсрочки — «офлайн нет библиотеки сверить вывод» — закрыта независимым декодером в тесте, а не на экране. Экран governance этот путь не использует и никогда не использовал;
  - `apps/api` не имеет UI-поверхности, обслуживает только `GET /health`; консоль от него не зависит;
  - один evidence-ключ на пять артефактов, различаются доменными префиксами; ротации нет;
  - activity verify неанкорен (см. выше); у `/api/metrics` и `/api/evidence` своей auth нет (loopback);
  - hosted-режим: email self-signup без подтверждения адреса по почте; `jti`/`code`/`state` не хранятся, anti-replay — только одноразовость `code` у Google и `exp` конверта (600 с); сессия self-service-аккаунта несёт `mfaVerified: true` без второго фактора, и resolver её от операторской не отличает — различие только в `roles` (`reviewer`); `/signin/signup` без `DATABASE_URL` отвечает общей фразой `misconfigured` про ключи операторов; rate-limit в памяти процесса по `x-forwarded-for`; `GOOGLE_OAUTH_ENDPOINT_OVERRIDE` — тестовая ручка в прод-коде (отвергает всё, кроме loopback); дедуп аккаунта — по каноническому email, Google `sub` не хранится, смена адреса в Google = новый аккаунт.

- **Тесты:** unit (`src/lib/*.test.ts`, vitest, без сети) — чистые view-модели и решения (governance, invite, approval, активность, agents-view, операторы, режим входа, Google-поток, self-service); integration (`test:integration`, живой Postgres) — реестр, four-eyes в схеме, одна цепочка на операторов и агентов, self-service против живого `0006`; e2e (`e2e/*.spec.ts`) — публичные страницы, редиректы без сессии, admin/reviewer роли, реальный «Check and build» → «All 20 stopped», operator-регрессия страницы входа, shell на 390/360/1280 px; `e2e/hosted/*.spec.ts` (в гейте, без БД) и `e2e/hosted-db/*.spec.ts` (вне гейта) — hosted-режим.

### control-plane: дизайн-система 2A (фундамент экранов)

Аудит UX нашёл фундамент, на котором нельзя было чинить экраны: `ink-dim` 3.4:1 и `ink-soft` 4.4:1 не проходили AA на каждой подписи секции; шкалы шрифта не было (26 произвольных px-размеров, 69 мест ниже 13 px); пять самодельных primary-кнопок и четыре стиля ошибки; `Section`/`Field`/`Fact`/`Unavailable` переписаны в девяти файлах страниц; ни одного `focus-visible` на кнопках и ссылках; сайдбар 248 px без брейкпойнта и пять таблиц внутри `overflow-hidden`; ни `loading`, ни `error`, ни `not-found`; reviewer на `/governance`/`/agents`/`/policies/new` получал голый 404 Next; на страницах входа `h2` панели шёл перед `h1`, а TOTP-страница панель теряла; env-словарь («session key, audience, trusted issuers», «RFC 6238») показывался конечному пользователю; demo/sample-данные ничем не помечены. Шаг 2A — только presentation: бизнес-логика, лоадеры и view-модели не менялись, кроме одного аддитивного поля (`reason` у `Sourced.unavailable`).

- **Палитра закрыта** (`packages/ui/src/styles/tokens.css`, `@theme` с `--color-*: initial`): синий на белом (2B-1; в 2A акцент был фиолетовым) — `page`/`surface`/`surface-2`/`line`/`line-strong`/`line-soft`/`divider`; `ink-strong`/`ink`/`ink-muted`/`ink-soft`/`ink-dim` (все пять проходят AA на белом, `ink-dim` 6.0:1); `blue-50…900` (#F0F8FF #DBEFFE #B7E0FD #83CCF7 #42B1EF #0E86DB #0B72BD #0A5E9C #0A4E80 #0C4066); `accent` #0B72BD (5.05:1 на белом), `accent-strong` #0A5E9C (6.8:1), `accent-soft` #E6F3FC, `accent-ring` #0E86DB (= blue-500, 3.85:1 — ТЗ предлагало #7DC4EE, но это 1.9:1, и индикатор фокуса не прошёл бы WCAG 1.4.11; решение пользователя 2026-12-04), `accent-fg` #FFFFFF; `success|warn|err|info` × `fg|bg|line` **не перекрашивались** (семантика не синеет; `info-*` остался фиолетовым, и `sample`-бейдж поэтому фиолетовый); `cosmos-bg` #0A1B33, `cosmos-text`/`cosmos-star` #FFFFFF, `cosmos-text-muted` #CBDDF2 (12.5:1), `cosmos-line` rgba(255,255,255,.14), `cosmos-ok` #6EE7B7 и `cosmos-err` #FCA5A5 (11.3:1 и 9.1:1 на cosmos-bg; `success-fg` там даёт 2.3:1). Правило пары: `accent` на `accent-soft` — 4.47:1, то есть **текст на мягком тинте всегда `accent-strong`** (6.0:1), закреплено в `styles.test.ts`. Удалены `violet-*` (2B-1), `beige-*`, `ok-*`, `cosmos-text-dim`, `cosmos-bg-deep`, `cosmos-line-strong`, `swamp-500`, `brick-500`, `accent-glow`; guard `design-system.test.ts` отвергает `violet-*` в `.tsx`. shadcn-алиасы `background`/`foreground`/`border` ведут на `page`/`ink`/`line`. Тёмной темы нет: cosmos — локальная поверхность внутри одной темы. Базовый слой держит `:focus-visible { outline: 2px solid accent-ring }`, чтобы голая ссылка и браузерный контрол никогда не теряли фокус; примитивы рисуют тот же цвет кольцом (`focusRing` из `@mcpshield/ui/lib/utils`) и гасят outline.
- **Шкала закрыта** (`typography.css`, `--text-*: initial`): `hero` 56/60 (только `h1` лендинга — 64 px сегодняшнего hero иначе уполовинился бы до `display`), `display` 40/44, `h1` 28/34, `h2` 22/28, `h3` 18/24, `body-lg` 16/26, `body` 14/22, `sm` 13/20, `label` 12/16 с трекингом 0.06em и uppercase — **только** для подписей секций и колонок, никогда для данных; данные не бывают мельче `sm`. `text-xs|base|lg|xl…` больше не генерируются; `tailwind-merge` расширен именами шкалы (`TYPE_SCALE`), иначе `cn("text-body", "text-ink-muted")` выбрасывал бы размер как «конфликтующий цвет». `styles.test.ts` пинит набор токенов и шагов.
- **Примитивы** (`packages/ui/src/components/*`, все экспортированы из `src/index.ts`, subpath `./components/*` сохранён): `Button`/`buttonClassName` (primary/secondary/ghost/danger × sm/md, `block`, `loading` → disabled + `aria-busy`, `leading`/`trailing`, `type="button"` по умолчанию; ссылка-кнопка берёт `buttonClassName()`, `className` — через `cn`), `Field`/`Label`/`Input`/`Textarea` (`bare` — безрамочный редактор композитора)/`Select` (`useId`, hint/error по `aria-describedby`, `required` рисует звёздочку и прокидывает `required`), `Alert` (`role="alert"` для err, иначе `status`; `...rest` для testid), `Badge` — **единственная геометрия пилюли** (`h-6 px-2.5 text-sm rounded-full`), поверх неё `StatusPill` (словарь ok/warn/err/info/accent/neutral) и `RoleChip` (admin `bg-accent`, operator `bg-accent-soft`, reviewer neutral — роль не предупреждение), `SourceBadge` (`live`/`demo`/`sample`/`unavailable` с `note` в Tooltip), `Tabs`/`TabPanel` (roving tabindex, ←/→/Home/End, чистая `nextTabKey`), `Tooltip` (`role="tooltip"` + `aria-describedby`, hover и focus-within), `CopyButton` (clipboard, «Copied» 1.5 с в `aria-live`), `TableScroll` (`role="region"` + `aria-label` + `tabIndex=0`, `overflow-x-auto`), `Section` (h2 `text-h3` + note + actions), `Facts`/`Fact` (`dl`; `layout="rows"` для регистровой записи; `copy` → CopyButton). Каждый интерактивный примитив: `cursor-pointer`, `focusRing`, `disabled:opacity-60`.
- **Бренд (2B-1):** `BrandMark({size, tone?: "light" | "dark"})` в `nav-icons.tsx` — плоский `<img alt="">` из `/public`: `bird-blue.png` (798×660, тело #0E86DB, прозрачный фон) на светлой поверхности и `bird-white.png` на тёмной (панель входа); ширина считается из высоты по пропорции файла, `next/image` не используется (air-gapped, sharp нет), правило `@next/next/no-img-element` отключено точечно с причиной. Favicon — `src/app/icon.png`, байтовая копия `public/bird-badge-blue.png` (256×256, белая птица на синем квадрате); `icon.svg` с искрой удалён. Файлы положены как есть, ничего не генерировалось.
- **Shell** (`components/app-shell.tsx`): skip-link `#main` первым в DOM; один `<nav aria-label="Main">` на всех ширинах — ниже `lg` тот же `<aside id="app-nav">` становится drawer-ом 272 px (`data-open`, `translate-x`/`visibility`, backdrop, Escape, фокус на «Close navigation» при открытии и обратно на «Menu» при закрытии, ссылка закрывает), с `lg` — статичная рейка 248 px; никакого дубля nav, так что strict mode Playwright держится. Футер: инициалы, email в `Tooltip` (поэтому e2e адресует его `data-testid="operator-email"`, не текстом), `RoleChip`, Sign out ≥ 40 px. `ScreenHeader` получил `breadcrumbs` (`<nav aria-label="Breadcrumb">`, `aria-current="page"`) и `back`. Отступы тел экранов `px-5 py-6 sm:px-8 lg:px-10 lg:py-8`.
- **Роль-гейт — настоящий 403:** `governance`, `agents`, `policies/new` зовут `forbidden()` (Next 15.5, `experimental.authInterrupts: true`), `(app)/forbidden.tsx` рендерит «Operator access required» в shell с тем, что роль может; `signup` оставляет `notFound()` (это режим, не роль). `reviewer.spec.ts` ждёт 403 и заголовок. Глобальные состояния: `(app)/activity/loading.tsx` (`role="status"`, `aria-busy`, скелет) — **только** на этом сегменте: `loading.tsx` — Suspense-граница, и Next отправляет её fallback со статусом 200 до того, как страница отработала, после чего `notFound()`/`forbidden()` статус уже не меняют (измерено: с `(app)/loading.tsx` все 404 и 403 консоли приходили как 200 с правильными словами в теле); activity — единственный экран, который читает больше всех и ничего не бросает; `(app)/error.tsx` (Alert + «Try again» через `reset()`, `error.message` не рендерится, digest в mono), `(app)/not-found.tsx` в shell и публичные `app/{not-found,error}.tsx`.
- **Auth-страницы:** один `signin/layout.tsx` (`grid lg:grid-cols-2` + `SignInPanel` + `<main>`), три страницы рендерят только правую колонку, TOTP впервые получил панель. Панель — `<aside aria-label="About evorra">` с фото `public/auth-cosmos.jpg` (копия приложенного 1200×750 JPEG байт в байт, решение пользователя; ничего не генерировалось) через CSS `background-image: linear-gradient(135deg, rgba(22,11,51,.72), rgba(76,29,149,.55)), url(…)` поверх `bg-cosmos-bg` — без `next/image` (air-gapped, нет sharp), при отсутствии файла остаётся сплошной фон; заголовок панели — `<p class="text-display">`, не `h2`, поэтому на странице ровно один `h1`. Формы на `Field`/`Input`/`Button`/`Alert`; копия без env-имён: `KEYS_NOT_SET_COPY` и `NOT_READY_COPY` в `lib/sign-in-view.ts` («Sign-in is switched off on this deployment…»), «Then a code from your authenticator app.», «The code changes every 30 seconds.», allowlist как «Sign-up is open to work addresses at X and Y.» Пинованные `OPERATOR_COPY`/`HOSTED_COPY`/`GOOGLE_FAILED`, лейблы, имена кнопок и testid не менялись.
- **Источник данных виден:** `Sourced.unavailable` несёт обязательный `reason: "not_configured" | "misconfigured" | "did_not_answer"` (`backend.ts`: `absent` → not_configured, `invalid` → misconfigured, catch → did_not_answer), и одна компонента `components/unavailable.tsx` владеет тремя фразами («No database is set up on this deployment…», «The database setting on this deployment is not valid…», «The database did not answer in time.»); имя и значение переменной в неё не попадают никогда. Пять локальных копий и два inline-блока удалены. `SourceBadge`: словарь инструментов — `demo` («built into this build; no tool registry yet»), «Your rule» композитора — `sample`, пока текст равен `SAMPLE_REQUIREMENT` (client state, честно), карточка правила на `/servers/[id]` — `sample`, только когда живая композиция существует.
- **Guard-тест `apps/control-plane/src/design-system.test.ts`** читает каждый `.tsx` control-plane и ui (кроме `*.test.tsx`) и роняет гейт на: имени цвета из списка удалённых; произвольном размере `text-[Npx]`; дефолтной утилите `text-xs|base|lg|xl…`; `<table` без `<TableScroll` в том же файле; пилюле со своей геометрией (`rounded-full … px-… text-(label|sm)` вне `badge.tsx`). Мутационно проверено: вернуть `beige-surface`, `text-[13px]` или снять `TableScroll` — красный; первый же прогон поймал настоящую пилюлю (`SlabChip` композитора), переведённую на `Badge`.
- **Что намеренно не трогалось (следующие фазы):** структура экранов servers/evidence/activity/agents/overview, четырёхслойный вид, proof/shadow/twin, egress, фильтры activity; `lib/*` кроме `backend.ts`; actions; миграции; `fixtures.ts`. Attack theater пришёл шагом 2B-1 (ниже).

### control-plane: хаб версии политики и Attack Theater (2B-1)

`/policies/[versionNumber]` стал хабом с вкладками-роутами, и у него появился первый живой экран атак. Презентация и read-only-проводка: policy/compile/gate/evidence/audit не менялись, новых зависимостей и миграций нет, графики — inline SVG и div-ы на токенах.

- **Маршруты.** `layout.tsx` рисует общий заголовок (крошки Policies / `<имя>` / `v<N>`, h1 `<имя> · v<N>`, mono `ir-…`, StatusPill статуса) и ряд вкладок; под ним восемь страниц: `page.tsx` (Rule — прежнее тело экрана: тайлы four-eyes/signature/enforced, текст правила, факты для регулятора, карточка «не утверждена»), `cedar/`, `layers/`, `attacks/`, `proof/`, `coverage/`, `evidence/`, `history/`. Пять из них — `PlannedView` («This view is being built» + список того, что покажет вкладка; ни одной цифры, никаких sample-данных), Attacks и Four layers — настоящие экраны.
- **Один SELECT на запрос.** `lib/version-hub.ts`: `readVersionHub = cache(async (versionNumber) => VersionHub)` (React `cache`: ключ — функция и число, запоминается промис, кэш живёт один серверный рендер; layout и page рендерятся параллельно и делят один запрос). `VersionHub` = `unavailable {reason}` | `missing` | `found {policy, endpointStarted}`; `notFound()` внутри кэшируемой функции нет — решение в данных, фреймворк зовут вызывающие (`versionNumberOf`, `loadVersionTab`). `lib/version-tabs.ts` — чистые `VERSION_TABS` и `versionHref`, без серверных импортов, чтобы клиентский компонент вкладок не тащил в браузер `pg`.
- **Вкладки — ссылки, не кнопки** (`components/version-tabs.tsx`, `"use client"`, рендерится layout-ом): `<nav aria-label="Policy version">`, активная — `aria-current="page"` по `useSelectedLayoutSegment()` (`null` = Rule), то есть структурно, а не `startsWith` по pathname; внутри page хук видел бы собственный сегмент и всегда отвечал `null`. `Tabs` из `@mcpshield/ui` не подходит: там `role="tab"` для in-page-панелей. `ScreenHeader` получил слот `tabs`. На узком экране ряд скроллится в своём боксе, страница — нет.
- **`dynamic = "force-dynamic"` стоит на layout-е** и покрывает все восемь роутов (конфиг сегмента редуцируется от корня к листу). Ни `loading.tsx`, ни `<Suspense>` вокруг `children`: иначе 200 ушёл бы в поток до `notFound()`, а консоль обещает настоящий 404 для `/policies/abc` и `/policies/1/nope`.
- **Реестр недоступен → заголовок «Version #N» + `Unavailable` и никакого ряда вкладок**; страницы вкладок рендерят `null` (один `h2`, strict mode Playwright держится). Причина: при soft-навигации между вкладками layout не перерендеривается, и ряд вкладок под заголовком «реестр недоступен» мог бы оказаться над живым содержимым вкладки после того, как реестр вернулся.
- **Attacks = настоящий прогон** (`lib/live-attacks.ts`, по образцу `live-passport.ts`): `getLiveMcpServer()` → `live.evidence.bundle` → `createSecurityGate().run(sampleTarget(bundle, VOCABULARY))` → `scoreBenchmark(projectReport(report))` (дефолтный `BENCHMARK_V1`). Шаги те же, что у продюсера паспорта, поэтому прогон экрана и прогон документа — один корпус против одной цели. Два отличия, и оба — смысл экрана: **непрошедший прогон тоже запись** (паспорт его не подписывает — он утверждает доказательство; вкладка существует, чтобы показать пробой), и отчёт **оценивается** (grade, вердикт, балл по категориям — рубрика самого gate). Хранится `projectReport` (evidence-строки атак отброшены) + `BenchmarkScore` + `executedAt` часов gate + `irId` живой композиции на момент прогона. Single-flight: второй вызывающий присоединяется к промису в полёте, `force` перезапускает, `lastFailure` даёт `failed`/`staleAttempt`; никогда не отклоняется; коды `unavailable | run_failed | score_failed` без значений переменных. Не `runBenchmark`: тот строит собственный gate, и тест не смог бы его подменить.
- **Состояние процесса живёт на `globalThis`, а не в `let` модуля** (`lib/process-state.ts`, находка скриншот-прохода). Кнопка запускала прогон, action отвечал 200, а страница продолжала показывать `none`, и в логе SDK появлялись **две** строки `responseMode` — две композиции. Причина: прод-сборка Next компилирует модуль по разу на каждый webpack-слой, из которого он достижим (RSC-рендер страницы, Server Action из клиентского компонента — слой `action-browser` в `.next/server/server-reference-manifest.json`, SSR клиентских компонентов), и у каждой копии свой module scope. Поэтому `let` на уровне модуля — это одна переменная на **копию модуля**, а не на процесс: action писал в одну, страница читала другую, а `getLiveMcpServer()` в слое action собирал второй воркер PDP рядом с первым. `processState(key, initial)` кладёт хранилище на `globalThis` под `Symbol.for("evorra.control-plane.<key>")` — один объект и один символ на процесс, так что все копии модуля читают один bag. Переведены три хранилища, которые пишет action и читает страница: `live-attacks` (прогон), `live-passport` (сборка паспорта 5.1 — та же ошибка, «Build the report» страдал ею до этого шага), `live-mcp-server` (сама композиция: воркер, sink, манифест). Тесты получают свежий bag на файл: vitest изолирует файлы процессами. В dev-сервере дефект не виден (один граф модулей), поэтому ловится только `next start`. Остальные модульные синглтоны (`auth-mode`, `backend.processBackend` и его `pools`, `compile.processChecker`, `evidence-keys`, `operator-auth`, `agent-mcp-server.instance`) **не переведены сознательно**: это идемпотентные конструкции от одного env, дубль которых стоит ресурсов (в худшем случае второй пул `pg` в слое action), но не меняет ответов; `agent-mcp-server` ни один action не вызывает. Вынос их на `processState` — отдельный шаг, не презентационный.
- **Ничего не запускается на просмотр.** Страница читает `getLiveAttacksSnapshot()` и никогда не запускает прогон (секунды CPU на каждый refresh). Запуск — server action `attacks/actions.ts` → `runAttacks()` под тем же `policyAuthor(readSession)`, что композитор и сборка паспорта (action — POST без middleware), затем `revalidatePath("/policies/[versionNumber]/attacks", "page")`. Кнопка `RunAttacks` (`useActionState` + `useFormStatus`, «Running the attacks…») в HTML reviewer-а отсутствует; тексты отказов — `RUN_REFUSAL_TEXT` из view-модели, общие для кнопки и состояния `failed`. `RunRefresh` при `running` делает `router.refresh()` каждые 3 с (только видимой вкладке), чтобы второй зритель увидел результат.
- **Состояния** (`data-testid="attacks-state"` с `data-kind`): `none` — «No attack run in this process yet», оператору кнопка, reviewer-у «An operator can start a run.», плюс фраза, что эндпоинт ещё не собран (прогон соберёт его); `running`; `failed` — `Alert err` с фиксированной фразой; `ran` — театр. **Просматриваемая версия ≠ политика прогона** (`bareIrHash(record.irId) !== policy.irHash`) → `Alert warn` «These results are for the policy the endpoint is enforcing (ir-…), not for version N … this version is not deployed»: тот же макет, те же данные, ни одной цифры «для этой версии», потому что прогонов на версию не существует. `staleAttempt` → `Alert warn` с кодом последнего отказа.
- **View-модель `lib/attack-theater-view.ts`** — чистая, без рантайм-импортов (клиентский `run-attacks.tsx` импортирует из неё таблицу фраз): `CATEGORY_ORDER` (пин к `BENCHMARK_CATEGORIES` тестом), `CATEGORY_LABEL`, `ATTACK_COPY` (20 фраз по id корпуса — копирайт, не данные; ключи = `DEFAULT_CORPUS` по тесту), `HARD_FAIL_TEXT` (все шесть `HardFail`), `theaterView(record)` → grade/overall/passed/verdict/hardFails/coverage/rubricVersion/benchmarkId/defeated/total/bars/groups; группы в порядке рубрики, карточки в порядке корпуса; статус → тон: defeated/ok, broke_through/err, inconclusive/warn, **vacuous → neutral «Vacuous»** (никогда не победа); summary «4 attacks · all defeated» / «3 attacks · 1 broke through» / «· 1 vacuous». `arcDash(value, r)` — `stroke-dasharray` дуги с двумя знаками.
- **Компоненты** (`components/`): `benchmark-gauge.tsx` — SVG 120×120 `role="img" aria-label="Benchmark grade A, 100 of 100"`, трек `stroke-line-strong`, дуга `stroke-accent` (`stroke-err-fg` при провале), буква `text-display text-accent-strong`, рядом вердикт `StatusPill ok «Passed · no hard-fails»` или `err «Failed · N hard-fails»` со списком фраз; `category-bars.tsx` — шесть `role="img"` строк с текстовым баллом и заливкой `bg-accent` на `bg-surface-2`, `score: null` → «—»/«not exercised»; `defense-pipeline.tsx` — `<figure>`/`<ol>` шести стадий реального порядка `tools/call` (Admission → Resolver → Schema & args → PDP (Cedar) → Audit → Upstream), стрелки — `aria-hidden` SVG только с `lg`, PDP на `accent-soft` с текстом `accent-strong`, `<figcaption>` о том, что большинство атак отбивается до PDP; `attack-groups.tsx` — шесть `Section` с карточками (id mono, `StatusPill`, фраза; vacuous-карточка добавляет «Defeated with nothing to attack»); `attack-theater.tsx` собирает тулбар (фраза + `SourceBadge live` + кнопка), hero (gauge + `Facts rows`: Defeated, Coverage, Rubric, Benchmark id с `CopyButton`), bars, pipeline, группы. На 360 px всё в одну колонку.
- **Тесты (+34: control-plane unit 197 → 231; e2e +3 случая).** `live-attacks.test.ts` (10) — один настоящий прогон gate на поднятом sample-бандле (20 результатов, A/100/passed, `irId`, пост-условие последним), далее фейковые gate с захваченным отчётом: single-flight (один `run` на двух вызывающих, `running` в полёте), кэш без `force` и перезапуск с ним, бросающий gate → `run_failed` без текста исключения и повтор, `staleAttempt`, пустой отчёт → `score_failed`, пробой остаётся записью, без live → `unavailable` literal-free, `reset`; `attack-theater-view.test.ts` (9) — ключи копирайта = корпус, порядок категорий = рубрика, 4-3-3-3-3-4, пробой/inconclusive/vacuous/не упражнённая категория, заморозка и детерминизм, literal-free, `arcDash`; `version-tabs.test.ts` (4, `vi.mock` next/navigation и next/link) — восемь ссылок, активная по сегменту и ровно одна, неизвестный сегмент не помечает ничего, подчёркивание и focus ring; `nav-icons.test.ts` (2). Для компонентных тестов `vitest.config.ts` указывает `tsconfig: "tsconfig.vitest.json"` (= `tsconfig.json` + `jsx: "react-jsx"`): Vite 8 читает `jsx: "preserve"` Next-а из tsconfig на каждый файл раньше любых опций конфига. e2e: `/policies/1/attacks` без БД — 200, один заголовок «unavailable», нет `nav Policy version` и нет `attacks-state`; `/policies/1/nope` — 404; `/policies/1` и `/policies/1/attacks` в списке 360 px; reviewer читает вкладку без `run-attacks`.
- **Ограничения 2B-1:** прогон — всегда политика, которую исполняет эндпоинт, а не версия реестра (прогонов на версию нет, экран говорит об этом словами); evidence-строки атак не хранятся — на карточках статический копирайт; один прогон на процесс, рестарт его забывает, второй инстанс его не видит; `RunRefresh` опрашивает по 3 с только пока `running`; пять вкладок — `PlannedView` до своих шагов; театр с данными проверяется скриншот-проходом на живом Postgres, не гейтовым e2e (там нет БД); модульные синглтоны вне трёх переведённых по-прежнему дублируются по webpack-слоям (см. выше); `bird-white.png` ждёт файла пользователя — до него панель входа показывает светлую птицу.
- **Вкладка «Four layers» (2B-2).** Вторая живая вкладка хаба: политика, которую исполняет эндпоинт, опущенная четырьмя lowering-ами security-ir (`cedarLowering`, `databaseLowering`, `networkLowering`, `dataFlowLowering`) и проверенная `crossLayerCheck` — тот же IR, что у паспорта (`live.evidence.ir`, `live.irId`), без второго lift-а и без второй композиции. Модуль `lib/four-layers.ts`: чистая `fourLayerView(ir, irId)` (`validateIR` → четыре lowering-а, первый отказ побеждает → check → плоская глубоко замороженная `FourLayerView`: матрица `enforcement` с effect/target правила и cedar-id из трассы, политики Cedar по id с правилами-источниками, db/net/flow как счётчики и строки из полей спеки, матрица labels × sinks в порядке `sinks`, findings как есть) и чистая `fourLayerState(outcome)` над `LiveServerOutcome` с состояниями `building | failed | lowering_failed | live` (`kind`, не `Sourced`: отказ композиции на воркере или манифесте — не «БД не ответила», а отсутствие `DATABASE_URL` хаб уже отдаёт `Unavailable` уровнем выше, и страница рендерит `null`); `readFourLayers()` — единственное место, которое трогает синглтон: `getLiveServerOutcome()`, при `building` — fire-and-forget `getLiveMcpServer()` и `RunRefresh` (страница никогда не ждёт композицию: у хаба нет loading-границы по замыслу). Memo — `WeakMap<LiveMcpServer, FourLayerResult>` по объекту композиции (check считает решётки оракула, а роут `force-dynamic`). Не развёрнутая версия — как у Attacks: слои развёрнутой политики под `Alert warn data-testid="not-deployed-note"`, ничего «для версии» не считается. Экран (`layers/page.tsx`, `data-testid="four-layers-state" data-kind`): карточка «One IR → four layers» (вердикт `Consistent · fully enforced` ok / `Consistent · partially enforced` warn / `Inconsistent · N findings` err, `Facts`, один inline-SVG 560×128 фиксированной ширины внутри `TableScroll` — на 360 px скроллится в своём боксе, подписи не ужимаются), матрица enforcement таблицей в `TableScroll` (`full` ok / `partial` warn / `none` err / `not_applicable` neutral без точки + легенда), четыре панели `Disclosure` на `Card padded={false}` (Cedar открыта, остальные свёрнуты; Data flow несёт вторую таблицу labels × sinks с ✓/✗ и sr-only «allowed»/«denied»), блок cross-layer с findings `code · layer · path · detail · ruleIds` либо `Alert success`. Литералов политики нет: идентификаторы IR, закрытые коды, счётчики; предикаты row-policy — только флаги `USING`/`WITH CHECK`, текст Cedar и схема не выводятся. **`Disclosure`** (`packages/ui/src/components/disclosure.tsx`, `"use client"`, экспорт из `index.ts`) — APG disclosure: `<hN><button type="button" aria-expanded aria-controls>` + шеврон (`rotate-90` в открытом), `<div role="region" aria-labelledby hidden>`, `focusRing`, неконтролируемый `defaultOpen`, `headingLevel` 2|3; своей поверхности и своей геометрии пилюли нет. Живая политика объявляет **ни одного датасета и ни одного endpoint-а** (`compilerContext` не передаёт `storage`/`network`), поэтому Database и Network читаются `n/a`, панели говорят это словами («no tables declared», «no endpoints»), а подзаголовки считаются из спеки, не из артборда. Тесты (+17, control-plane 231 → 248): матрица = `enforcement` построчно, закрытая таблица ячеек, вердикт из флагов, Cedar-id = ключи бандла и трасса, счётчики трёх спек и точные summary живой политики, `destinationOf`/`targetLabel`, матрица flow из `flows`, заморозка и детерминизм (и после JSON round-trip), literal-free с замкнутым множеством строк, мусорный IR → `invalid_ir` на `cedar`, состояния и memo по объекту композиции, `layersAreForVersion`, `Disclosure` (закрыт/открыт/`h2`, парные id). Ограничения 2B-2: один view на композицию, рестарт его забывает; e2e не добавлялся и гейт целиком не запускался — шаг проверен четырьмя командами (typecheck ui и control-plane, lint control-plane, guard + новый тест); текст Cedar на вкладке не показывается (вкладка Cedar — `PlannedView`); `lowering_failed` недостижим для композиции, которая валидировала собственный bundle, и всё же назван, а не спрятан; скриншот-проход на живом Postgres этот шаг не делал.

### control-plane: песочница политики (sandbox)

Весь конвейер существовал чистыми функциями, и reviewer не видел из него ничего: `/policies/new`
отвечает `forbidden()` всем ниже оператора, `/policies` без реестра пуст, вкладки Proof/Coverage/
Evidence — `PlannedView`. Песочница — **открытый на чтение** экран, где любая вошедшая роль
прогоняет правило через компилятор, четыре слоя, атаки, прувер, покрытие и паспорт. Она **ничего
не пишет**: ни строки в `policy_versions`, ни второй живой композиции, ни воркера.

- **Отдельный роут `/policies/sandbox`, а не режим на `/policies/new`.** Гейт той страницы стоит и
  в page (`forbidden()`), и в **обоих** её action-ах (`policyAuthor`), а e2e пинит 403 reviewer-а;
  флаг режима ослабил бы одно из трёх. Новый роут требует только входа (его даёт `(app)/layout`),
  имеет свои action-ы без роль-гейта и оставляет `policies/new/*` байт-в-байт. Доступен в **обоих**
  режимах входа любой роли, потому что читает и не пишет. Ссылки — с `/policies` (кнопка «Sandbox»
  в заголовке для каждой роли + фраза в карточке пустого реестра); в навигации его нет, shell и
  e2e не тронуты.
- **Источники обобщены, поведение прежних экранов — нет.** Из `createPolicyChecker` вынут
  `compileWithProposal(model, requirement, context)` (recording-обёртка + `createPolicyCompiler`),
  `run()` зовёт его и сохраняет своё отображение `model_failure → unavailable`; в `live-attacks.ts`
  появился `attackCorpus({bundle, vocabulary, irId}, gate)`, а `runLiveAttacks` стал его
  вызывающим — закреплено тестом, что запись обоих путей совпадает с точностью до `settledAt`;
  презентационное дерево вкладки Four layers переехало в `components/four-layers-body.tsx`
  (`FourLayersBody({view})`), вывод вкладки не изменился. `fourLayerView(ir, irId)` и
  `theaterView(record)` уже были чистыми, поэтому песочница считает их от **любой** композиции.
- **`AuthoredPolicy` = `{requirement, ir, irId, bundle, vocabulary, proposal?}`**, наружу —
  `Sourced<AuthoredPolicy>`: `fixture` = встроенная `SAMPLE_PROPOSAL` (`samplePolicy()`, считается
  один раз на процесс; падение lift-а — дефект фикстуры, поэтому throw при первом обращении),
  `live` = скомпилированное моделью, `unavailable` с двумя новыми причинами
  **`model_not_configured`** (env модели не задан) и **`model_misconfigured`** (задан невалидно или
  адаптер отверг конфиг). `demoModel` fallback-ом **не** используется: «модель не настроена» —
  честное состояние, а встроенный пример показывается всё равно. Исходы компиляции, не являющиеся
  политикой, — `AnalysisDecline = {source: "declined", code: needs_clarification | rejected |
model_failure}` с вопросами или **кодами** диагностик (сообщения компилятора цитируют литералы
  правила и наружу не идут). После lift-а стоит сверка `canonicalJson(cedarLowering(ir))` с
  бандлом компилятора: расхождение — `MISMATCH_CODE`, а не пара артефактов, которые не согласны.
- **Тяжёлые стадии ленивы и раздельны** (`attacks`, `proof`, `coverage`, `passport`): один
  server action `computeStage({stage, policy})` → `runStage` → `revalidatePath`, **одна тяжёлая
  стадия на процесс** (иначе `busy`), результаты кэшируются по `irId`, кнопка — паттерн
  `RunAttacks` (`useActionState` + `useFormStatus`). Дешёвое (правило словами, Cedar, четыре слоя)
  считается в рендере страницы. `passport` переиспользует сырой `SecurityReport` кэшированного
  прогона атак, потому что `projectAttacks` читает `executedAt` как `Date`, а театру нужен
  `BenchmarkReport` — один прогон отдаёт оба. Состояние живёт в `processState("policy-sandbox")`
  (action и страница — разные webpack-слои), URL несёт `?policy=<irId>`; анализов помнится 8 (LRU,
  пример не вытесняется), неизвестный `policy` рендерит пример с `Alert warn` «этого анализа в
  процессе больше нет».
- **Паспорт подписывается эфемерным ключом песочницы** (`generateKeyPairSync("ed25519")` один раз
  на процесс), `attestations: {}`, без `toolManifest`/`checkpoint`/`policyVersion`: reviewer не
  должен получить **подпись развёртывания** над паспортом произвольной политики, а из песочницы
  ничего не развёрнуто, поэтому и аттестовать нечего. Панель показывает `keyId`, `producedAt`,
  вердикт `verifyPassport` под этим ключом и дайджесты секций; отказ seal-а (`not_provable` и
  прочие) — сам по себе демонстрация и выводится кодом. Скачивание — `GET
/policies/sandbox/passport?policy=<irId>`: только вошедшему, только уже собранный документ
  (иначе 404), никаких прогонов в роуте.
- **Proof и Coverage без оператора.** `proofPropertiesFor(ir)` детерминированно выводит список из
  IR: `no_privilege_escalation` + по каждому tool `forbidden_tool_unreachable`,
  `requires_acting_for_user`, `restricted_to_own_branch` + по каждому объявленному классу ×
  {`agent_response`, `external_network`} `data_class_cannot_egress` — для примера ровно 24 (1 +
  5×3 + 4×2) ≤ 256. Refuted-строки здесь информация («fx-rates достижим»), а не провал. Покрытие —
  `domainCoverage(ir, undefined, {attestations: {}})`: 25 тайлов, deploy-гейт, пять инвариантов, и
  фраза о том, что 05–25 читаются `not_enforced`, потому что отсюда ничего не развёрнуто.
- **Гейт governance не ослаблен и это проверяется исходным текстом.** Оба action-а песочницы
  требуют **сессию любой роли** (`readSession`; брошенный `cookies()` считается её отсутствием) и
  больше ничего. `gate.test.ts` читает исходники (с вырезанными комментариями — прозой файл имеет
  право объяснять, какой гейт он _не_ трогает) и роняет гейт, если: в page/actions/route появился
  `forbidden(`/`hasRole(`/`policyAuthor`; в них или в `lib/sandbox.ts` появился рантайм-импорт
  `policy-register`/`propose`/`mcp-server`/`backend`/`@mcpshield/db` либо упоминание
  `proposePolicyVersion|createPolicyProposer|approvePolicyVersion`; `policies/new/page.tsx`
  перестал звать `forbidden()` с `hasRole(state.session, "operator")`; `policies/new/actions.ts`
  перестал использовать `policyAuthor(readSession)` и `createPolicyProposer`.
- **Тесты (+28, control-plane 533 → 561 unit):** `lib/sandbox.test.ts` (22) — один настоящий
  прогон gate в `beforeAll`, перепроигранный фейковыми gate; пример заморожен и его `irId` =
  `contentId`; пять исходов `analyzeRequirement` (live, две формы `declined`, две `unavailable`);
  `analyzeOnce` single-flight и запоминание; LRU сохраняет пример; `authoredPolicyOf`; порядок и
  число proof-свойств; детерминизм прувера; 25 доменов с честными статусами; паспорт собран,
  `verifyPassport` валиден под ключом песочницы и `bad_signature` под чужим; отказ seal-а не
  оставляет тела для скачивания; `expired`, `busy`, literal-free вьюхи и отсутствие текста
  исключений; `sandbox/actions.test.ts` (1) — оба action-а без request-контекста отказывают быстро
  и не кэшируют стадию; `sandbox/gate.test.ts` (4) — см. выше; `live-attacks.test.ts` (+1) —
  паритет `attackCorpus` и `runLiveAttacks`.
- **Ограничения:** анализ локален для процесса (как и прогон атак хаба) — рестарт и второй инстанс
  его не видят, поэтому ссылку с `?policy=` нельзя передать коллеге; одна тяжёлая стадия на
  процесс, параллельные зрители получают `busy`; паспорт песочницы подписан ключом процесса и не
  является доказательством для регулятора — у него нет ни одной аттестации и он меняется с каждым
  рестартом; `export const maxDuration = 60` на странице не проверен (шаг не делал build, на
  Vercel он действует на сегмент, локально безвреден); e2e на этом шаге не добавлялся и гейт
  целиком не запускался — проверено тремя командами (typecheck, lint, test); четыре слоя и
  `crossLayerCheck` считаются в каждом рендере без memo (у хаба он есть, `WeakMap` по композиции,
  здесь композиции нет) — для одной политики это десятки миллисекунд, но при `RunRefresh` каждые
  3 с это повторяется; описать правило словами можно только при настроенной модели, иначе экран
  честно это говорит и показывает пример.

### security-ir: единое представление и четыре слоя

`SecurityPolicyIR` (`ir-v1`) — семантическая модель требования без синтаксиса бэкендов. Поток: `CompileProposal → liftToIR → IR → { cedarLowering, databaseLowering, networkLowering, dataFlowLowering } → crossLayerCheck`. Направление зависимости в v1: `policy-engine ← policy-compiler ← security-ir` (из компилятора только `import type`; цикла нет; `render.ts`, `compiler.ts` и их тесты не тронуты). Позже типы протокола модели переедут в security-ir, и компилятор заменит `render.ts` на `liftToIR → cedarLowering`, байт-эквивалентность которого уже доказана.

- **Модель.** Декларации: `subjects` (метки агентов, роли пользователей), `resources` (tools с аргументами, `effects` на данные и `endpoints` — сетевые назначения upstream-а: `id`, `host` (lowercase DNS-имя, у которого последняя метка не из одних цифр — числовые и hex-записи адресов вроде `2130706433` и `0x7f.0.0.1` именами не считаются; `*.` перед минимум двумя метками; IPv4; IPv6 разбирается, не матчится regex-ом; ≤ 253), `port` 1..65535, `protocol` — открытый токен `^[a-z][a-z0-9+.-]{0,31}$`, не enum, `zone` loopback/internal/external, объявляется автором словаря; зона `loopback` ⟺ хост — loopback-литерал (`localhost`, `*.localhost`, 127.0.0.0/8 как адрес, любая запись `::1`): имя вида `127.evil.example` в loopback не попадает, а внешний адрес не спрячется в loopback; id уникальны внутри tool; только egress; datasets с колонками, `dataClassColumn`, `branchColumn`), `dataClasses`, `branches`. Правило: `effect` allow/deny, `subject.agentLabels` (all-of), `actions` invoke/read/write, `target` (tool / any_tool / data с классом), `condition` — дерево `all_of`/`any_of`/`not` над атомами (имена как `allOf`/`anyOf` JSON Schema), `obligations` (v1: пусто, иначе lowering отказывает). Атомы — утверждения о **фактах**: `acting_for_user`, `actor_has_roles`, `target_branch_is_actor_branch`, `target_branch_in`, `request_hour_in` [from, to), `target_data_class_in`, `argument {name, tests, whenAbsent}`. Id правила — content address `ir-<32 hex sha256>` канонического JSON. Каноническая форма: корневой `all_of`, атомы отсортированы по фиксированному рангу, множества отсортированы и дедуплицированы.
- **`validateIR`** — граница для всех входов: собственный plain-data snapshot (глубина до 48: документы IR глубже PDP-запросов; бюджет 1 000 000 значений, листья включительно, и 50 М символов строк — общий объект, достижимый многими путями, считается при каждом визите, поэтому DAG не даёт экспоненциальной работы) → strict zod → инварианты (ссылки разрешаются; action подходит к target; `argument` только у tool на объявленный аргумент подходящего типа и выполнимый; имена аргументов проходят `buildAuthzSchemaV1` (нет `__proto__`, `__`-префикса и зарезервированных слов); в конъюнкции не больше одного атома каждого вида; атомы `actor_*` охранены `acting_for_user` в той же `all_of`; `from < to`; id совпадает с содержимым). Невалидно → `invalid_ir` с путём только из имён полей схемы и индексов.
- **`liftToIR(proposal, vocabulary)`** никогда не бросает: `{ok, ir}` или `{ok: false, code, path?}` с кодами `invalid_proposal`, `not_policies`, `invalid_vocabulary`, `unknown_reference`, `inconsistent_intent`, `lift_error`. Zod-зеркала схем компилятора с `satisfies z.ZodType<CompileProposal>` (расхождение типов роняет typecheck). Статические проверки `check.ts` воспроизведены, имена аргументов проверяет `buildAuthzSchemaV1`: что компилятор отвергает до рендера, lift отвергает с тем же кодом (закреплено паритетным тестом). Нормализация: неявный `context has onBehalfOf` становится атомом `acting_for_user`; семантика отсутствия аргумента решается один раз (`whenAbsent: "holds"` для forbid на аргумент, обязательный у tool). Словарь — `CompilerContext` плюс необязательные `storage` (datasets и `toolEffects`) и `network` (`endpoints` с полем `tool`; неизвестный tool, дубликат id или невалидный хост → `invalid_vocabulary`), идентификаторы БД `^[a-z_][a-z0-9_]{0,62}$`.
- **Привязка фактов к слоям:**

  | Факт                           | Cedar                                                    | БД                                                            |
  | ------------------------------ | -------------------------------------------------------- | ------------------------------------------------------------- |
  | actor.present / roles / branch | `context has onBehalfOf`, `context.onBehalfOf.*`         | session `mcpshield.actor_id` / `actor_roles` / `actor_branch` |
  | target.branch                  | `context.branch`                                         | колонка строки `branchColumn`                                 |
  | target.dataClass               | `context.dataClass` (tool) / `resource.dataClass` (data) | `dataClassColumn` строки и классы колонок                     |
  | request.hour                   | `context.hour`                                           | session `mcpshield.request_hour`                              |
  | argument.x                     | `context.arguments.x`                                    | не виден                                                      |

  Сетевой слой не переформулирует факты: permit/restriction **ссылаются на id правил IR**, поэтому слой не может расширить условие «своими словами». egress-guard v1 правила не переоценивает: он исполняет статическое множество `permits − withheld`, которое при предпосылках a–d (см. egress-guard) точно равно `egressSet` оракула для любого разрешённого вызова. Data-flow видит только класс данных (`target.dataClass` / `target_data_class_in`); остальное проецируется по полярности. Невидимый факт проецируется по полярности: в allow → `true` (слой грубее, PEP строже), в deny → `false` (слой не запрещает лишнего), `not` переворачивает полярность. **Канал доступа** (какой tool, или прямой доступ к данным) БД тоже не видит: правило с target `data` применяется ко всем каналам к датасету (датасет и есть цель; строже Cedar-пути invoke — намеренная защита в глубину), а deny с target `tool`/`any_tool` эмитируется только там, где этот канал единственный для (датасет, команда) — нет другого tool с таким effect и нет data-allow; иначе deny не эмитируется и в `enforcement` стоит `none`/`partial`, а не молчаливый over-deny. Новый слой = новая таблица привязок + новый вид effect у tool + новый `Lowering`; существующие правила не переписываются; непонятный узел → `unsupported_construct`.

- **`cedarLowering`** даёт байт-идентичный `render.ts` вывод: тот же порядок условий, экранирование, `has`-guard и `if … then … else true`, id `forbid-NNNN`/`permit-NNNN` по отсортированным текстам, schema = `buildAuthzSchemaV1(merged)`. Golden equivalence (`equivalence.test.ts`, корпус: северная звезда + 7 крайних случаев): (1) `JSON.stringify` бандлов равны; (2) `engine.validate` равны и `engine.authorize` совпадает на детерминированной матрице запросов (якорные контексты + вариация каждого измерения + strided-выборка; 4923 запроса за прогон); (3) решения движка равны эталонной семантике IR `evaluateIR` (`semantics.ts`, ни строки общего кода с бэкендами) вместе с reasons через trace. Мутация `< 18` → `<= 18` матрицей ловится. Трасса lowering — `ruleId → policy id`. Корпус lift-derived и не содержит `any_of`/`not`, поэтому они закрыты отдельно: `not` всегда рендерится `!(…)` (`!` сильнее `has`/`==`), и для `not` над каждым видом атома lowering проверен `engine.validate` и против `evaluateIR` (находка ревью: `!context has onBehalfOf` без скобок был невалидным Cedar).
- **`databaseLowering` → `DatabasePolicySpec` (`db-v1`)** — спека, не SQL: `sessionFacts` (PEP делает `SET LOCAL` из доверенного resolver), `roles` (одна NOLOGIN-роль на набор меток, `agents:<labels>` / `agents:*`, все атрибуты `false`, `memberOf` пуст; PEP включает сессию в роли, чьи метки ⊆ метки агента), `tables` (RLS `enabled` + `forced` на каждом dataset), `grants` (только из allow, только по колонкам, без PUBLIC и GRANT OPTION), `rowPolicies` (permissive из allow по роли; restrictive из deny для PUBLIC или роли; предикат — AST `and/or/not/column_in/column_eq_fact/fact_present/fact_contains_all/fact_int_range`), `revokes` (`ALL FROM PUBLIC` на каждую таблицу; колонки запрещённого класса — только при безусловном deny без меток, потому что column-grant-ы суммируются между ролями). Операции: allow write → INSERT + UPDATE; deny write → INSERT + UPDATE + DELETE; DELETE выдаётся только из явного effect `delete`; TRUNCATE никогда (обходит RLS). Отказы: `unsupported_identifier` (метка не годится в имя роли или id роли длиннее 63 байт — Postgres усекает идентификаторы и слил бы две роли), `unsupported_obligation`, `invalid_ir`. **Где БД грубее IR и честно это говорит:** Postgres объединяет column-grant-ы и OR-ит permissive-политики по всем ролям сессии, поэтому если на одной паре (датасет, команда) встречаются allow-правила с разными колонками и разными предикатами, колонка одного правила читается при строках другого; такие allow помечаются `partial` (`mixedAllowAccesses`). Условный deny на класс данных защищает строки по колонке класса, но не может снять колонки этого класса (grant-ы суммируются) → `partial`; снятие колонок делает только безусловный deny.
- **`networkLowering` → `NetworkPolicySpec` (`net-v1`)** — egress allow-list сгенерированного сервера, `defaultAction: "deny"`. `permits[]` = `{tool, endpoint, host, port, protocol, zone, rule, sources}`: назначение открыто, пока к запросу применимо allow-правило `rule` (действие invoke, target — этот tool или `any_tool`); `restrictions[]` = `{tool, rule}`: все назначения tool закрыты, пока применимо deny-правило. Семантика egress-guard: соединение допустимо ⟺ ∃ применимый permit ∧ ∄ применимая restriction, то есть по построению равна `evaluateIR` для invoke, и слой не может расширить условие «своими словами». Два статических инварианта сверху: tool, который ни одно правило не может разрешить (проекция `projectedReach` пуста), не получает назначений вовсе (`withheld: tool_not_invocable`); tool, **обращающийся с ограниченным классом** (класс _ограничен_, если какой-то deny запрещает его в обстоятельствах, в которых не запрещает другой класс: условие deny вычисляется по классу при всех наборах значений прочих атомов (`classesRestrictedByDeny`, по одной переменной на вхождение, ≤ 12, иначе `unsupported_construct`), так что `not`/`any_of` и селектор `target.dataClass` учитываются, а deny только по часам ничего не ограничивает; tool обращается с ним, если класс стоит на колонках его read-effect-ов или достижим через него), не получает **external**-назначений (`withheld: handles_restricted_class`, override-а в v1 нет). Enforcement: `full` для invoke-правил, касающихся invocable tool с назначениями, иначе `not_applicable`. Трасса `ruleId → permits[i]/restrictions[i]`.
- **`dataFlowLowering` → `DataFlowPolicySpec` (`flow-v1`)** — taint-метки и разрешённые потоки, `defaultAction: "deny"`. `labels` = все `dataClasses` IR; `sinks` фиксированы семантикой MCP-сервера, деклараций нет: `agent_response` (результат tool), `other_tool` (агент передаёт результат в аргументы другого tool), `internal_network`/`external_network` (endpoints tool по зоне; loopback и internal — внутри периметра), `audit_log` — только `digest` (audit v1 пишет SHA-256 аргументов). `flows[]` = `{label, sink, via: {kind:"tool", tool} | {kind:"data"}, sources}` выводятся из достижимости: класс C достижим через канал (есть allow, допускающий C после полярной проекции, и ни один deny не закрывает его наверняка: deny закрывает, только если его метки ⊆ меток allow и его условие выполнено при under-проекции) ⇒ `C → agent_response via канал`; `→ internal_network`/`external_network` по зонам endpoints tool (external — только если tool не обращается с ограниченным классом); `C → other_tool via T2` для каждого invocable T2 ≠ канал. В `audit_log` рёбер нет. Enforcement: deny, называющий класс → `full` (реализован отсутствием рёбер; в трассе `defaultAction`), deny без класса → `not_applicable`, allow → `full`, если его канал что-то доставляет. Проекция над-аппроксимирует достижимость для вырожденного deny, дословно повторяющего условия allow (кроме класса); cross-layer тогда помечает лишнее ребро как `dataflow_sink_not_restricted` (fail closed), тесты держат lowering и оракул в согласии на пяти IR.
- **Оракул `flow-semantics.ts`** — независимая от lowering-ов эталонная семантика обоих слоёв на `evaluateIR`. `requestLattice(ir, канал)` — конечная абстракция запросов, полная для предикатов IR: метки — замыкание по объединению label-set-ов правил канала + ∅ (≤ 64 множеств), actor — отсутствует / роли + свой филиал / без ролей / чужой филиал, часы — 0, 12, 23 и границы всех окон ±1, филиалы — объявленные + посторонний, 4 класса, аргументы — границы всех тестов ±1, свидетели `in`, посторонее значение и отсутствие (предикаты IR — интервалы и точечные множества, поэтому граничные точки покрывают все ячейки разбиения). Метки и роли закрыты по объединению, чтобы тест ролей каждого правила мог выполняться и не выполняться независимо от других (дыра «allow по роли a, deny по роли b» найдена ревью и закрыта регрессией); обязательный аргумент никогда не «отсутствует». Бюджет `LATTICE_BUDGET` = 20 000 запросов на канал и `CHECK_LATTICE_BUDGET` = 200 000 на всю проверку; сверх них — `undecided`, и `crossLayerCheck` отвечает `check_error/abstraction_too_large`. Полнота решётки закреплена seeded property-тестом: 300 случайных реальных запросов на каждый tool восьми IR, вектор применимости правил каждого совпадает с вектором какого-то запроса решётки. `createFlowOracle(ir)`: `reach(канал)` — классы, с которыми IR разрешает хоть один запрос; `egress(request, endpoint)` / `egressSet(request)`; `flow({label, sink, via})` с причинами отказа (`not_reachable`, `no_endpoint`, `restricted_class`, `digest_only`, `not_invocable`, `unknown_tool`); `restrictedClassesHandled(tool)`. Lowering-и считают то же другим путём (ссылки на правила; полярная проекция), и тесты сверяют оба пути с оракулом на каждой решётке.
- **`crossLayerCheck(ir, {cedar, database, network, dataFlow})`** — все четыре слоя обязательны (отсутствие или невалидная форма → `check_error/invalid_layer` с именем слоя); каждый слой сравнивается со своей проекцией IR семантически (канонические элементы, порядок не важен), согласованность слоёв между собой следует транзитивно. Network и data-flow элементы судит оракул, а не членство в списке: по каждому tool с назначениями на всей решётке «фактическая спека допускает egress ⟺ IR допускает» (`network_egress_too_broad/egress_not_admissible`, `secrecy_can_egress/restricted_request`, `coverage_gap/egress_missing`), по каждому ребру — `oracle.flow`. Новые коды: `secrecy_can_egress` (`external_endpoint` — permit на external-назначение tool, обращающегося с ограниченным классом; `restriction_missing` — нет restriction для deny, называющего ограниченный класс; `restricted_request`; `flow` — ребро ограниченного класса в `external_network`/`agent_response`; `ruleIds` = deny-правила, ограничившие класс), `network_egress_too_broad` (`default_allow`, `rule_not_applicable` — правило не allow или не покрывает tool, `endpoint_mismatch` — host/port/protocol/zone не совпадают с IR, `tool_not_invocable`, `restriction_missing` для deny без ограниченного класса, `egress_not_admissible`), `dataflow_sink_not_restricted` (`default_allow`, `label_untracked`, `audit_contents`, `audit_flow`, `flow_not_admissible`); `coverage_gap/egress_missing|flow_missing`; `layer_drift/extra_restriction|withheld_mismatch|sinks_mismatch|unexpected_flow|sources_mismatch`; `unknown_reference/tool|endpoint|rule|source|label`. Прежние коды: `coverage_gap` (нет grant/колонок/permissive-политики/permit), `forbid_not_enforced_at_db` (нет restrictive/revoke, колонка запрещённого класса выдана, RLS выключен), `forbid_not_enforced_at_cedar`, `excessive_cedar_permit`, `excessive_db_privilege` с `detail` (`superuser`, `bypass_rls`, `create_role`, `create_database`, `replication`, `login`, `role_membership`, `grant_to_public`, `grant_option`, `privilege_not_permitted` — TRUNCATE/REFERENCES/TRIGGER/MAINTAIN всегда и DELETE/INSERT/UPDATE/SELECT без IR-permit, `columns_not_permitted`, `table_wide_grant`, `rls_disabled`, `rls_not_forced`, `owner_is_agent_role`, `public_not_revoked`, `permissive_policy_not_permitted`), `unknown_reference` (метка, таблица, колонка, класс, филиал, `Tool::`, `Action::` вне IR), `layer_drift` (лишние ограничения, другая schema), `check_error` (fail closed на любой ошибке). Инварианты БД проверяются у каждого элемента, даже совпадающего с IR. Cedar сравнивается по тексту политик (lowering детерминирован, текст канонический), БД — семантически по каноническим элементам. Лишний Cedar-текст с токеном `permit` вне строковых литералов и `//`-комментариев (однопроходный лексер в порядке Cedar: кавычка в комментарии строку не открывает), или не являющийся одним `forbid`, — `excessive_cedar_permit` (fail closed), и только чистый лишний `forbid` — `layer_drift`. Findings без литералов политики и данных (пути — имена полей схемы и индексы: `network.permits[i]`, `dataflow.flows[i]`, `ir.resources[t].endpoints[e]`); плюс матрица `enforcement` по правилам `{ruleId, cedar, database, network, dataFlow}` (`full` / `partial` — отброшены невидимые факты, смешанные allow или условный класс / `none` — deny, который слой не может соблюсти / `not_applicable`; network и dataFlow в v1 дают только `full`/`not_applicable`) и флаг `fullyEnforced` = `consistent` ∧ все правила `full`/`not_applicable` во всех четырёх слоях. Потребитель, которому нужна полнота защиты в БД, смотрит на `fullyEnforced`, а не только на `consistent`: `consistent` говорит, что слой — точная проекция IR, в том числе когда проекция по природе слоя частична. Инвариант «DB-allow ⇒ IR-allow» действует для правил с `full`.
- **Тесты (304):** модульные по каждому файлу, equivalence, Proof Engine (27, см. ниже), Shadow (28, см. ниже), Digital Twin (25, см. ниже), 25 доменов (37, см. ниже), cross-layer (включая эмулятор grant+RLS: на north star, где все правила `full`: DB-allow ⇒ IR-allow на 576 доступах и секретные колонки недоступны всем ролям; смешанные allow и deny на один tool из нескольких даются `partial`/`none`; спека с выключенным RLS пропускает атаку и ловится check), network и data-flow lowering-и против оракула на решётках четырёх–пяти IR (north star; с external-назначением у tool с секретностью; «чистый» rates-tool с external и loopback; deny только по часам; data-ресурсы), негативные кейсы каждого нового кода, интеграция через реальный `compile()` → lift → четыре lowering → `consistent` ∧ `fullyEnforced`, детюнинг сети → `secrecy_can_egress`, байтовая идентичность четырёх слоёв и отчёта между прогонами.
- **Ограничения v1:** без SQL и миграций (отдельный шаг); оракул в эмуляторе — тестовый, не Postgres; обязательства нигде не исполняются; аргументы tool для БД невидимы, что явно видно в `enforcement`; id правил 128 бит (без подписи всего IR — шаг `evidence`); network-спека исполняется только как решение (`egress-guard` v1; перехват соединений на upstream-пути — egress-guard.2) и описывает только egress; data-flow — статическая политика меток, без динамического taint-tracking внутри сервера; решётка оракула ограничена бюджетом, сверх него проверка отказывает, а не приближает.
- **Proof Engine (4.3, `prove.ts`): доказательства свойств над полной решёткой.** `proveProperties(ir, properties, options?) → ProofResult` (`{ok: true, report}` | `{ok: false, code: invalid_ir | invalid_properties | unknown_reference | invalid_options | prove_error, path}`), никогда не бросает. Доказательство = исчерпание `requestLattice` под эталонной семантикой `evaluateIR`, без внешнего солвера и **без оракула**: каждая точка, на которую опирается доказательство, решается в prover-е и списывается с бюджета (оракул `flow` остаётся инструментом cross-layer; его ответы строго слабее — см. egress). Решётки считаются один раз на (канал, действие) и переиспользуются всеми свойствами. Каналы: каждый tool (`invoke`) в порядке `ir.resources`, прямое чтение данных и — для монотонности — прямая запись: `requestLattice(ir, канал, dataAction = "read")` и `coversChannel` получили необязательный третий аргумент (оракул и 187 прежних тестов не изменились), потому что без write-канала deny на `write` не попадал ни в одну решётку (находка ревью). **Soundness:** решётка полна для векторов применимости правил (seeded property-тест `flow-semantics.test.ts`; для write-решётки — тест в `prove.test.ts`), а `evaluateIR` — функция вектора; свойство «∀ запрос: Φ(decision, наблюдаемые атрибуты)» переносится с решётки на все запросы, потому что проекция π запроса на решётку (метки → объединение label-set-ов правил ⊆ меткам; роли → объединение тестируемых role-set-ов ⊆ ролям; присутствие актора и совпадение филиала сохраняются; час и аргумент → представитель той же ячейки разбиения; класс сохраняется) сохраняет и вектор, и атрибуты Φ. Для парного свойства π ещё и монотонна по стоянию принципала, поэтому реальная нарушающая пара r ⊑ r′ даёт нарушающую пару π(r) ⊑ π(r′) в решётке. Допущения записаны в отчёт фиксированными кодами `assumptions[]`: `lattice_complete_for_ir_predicates`, `domains_bounded_by_ir_grammar` (филиалы вне словаря — одно probe-значение, часы 0..23, аргументы — ячейки, классы — закрытый enum), `reference_semantics_evaluate_ir` (доказано об IR, не о Cedar/БД/сети — перенос на слои даёт `crossLayerCheck`), `static_flow_structure` (endpoint-ы и зоны статичны), `egress_withholds_external_for_restricted_handlers` (proven для external опирается на то, что egress-guard действительно не открывает external tool-у с ограниченным классом — правило lowering, не факт запроса), `obligations_not_modeled`.
  - **Язык свойств v1** (zod strict, 1..256 свойств, `tool` обязан быть ToolDecl, `dataClass` — объявлен в IR, иначе `unknown_reference` с путём `properties.i.tool|dataClass`): `forbidden_tool_unreachable(tool)` — ∀ p ∈ L(tool): deny; `requires_acting_for_user(tool)` — allow ⇒ актор присутствует; `restricted_to_own_branch(tool)` — allow ⇒ актор присутствует ∧ его филиал = target; `no_privilege_escalation` — **монотонность решения по стоянию принципала** на всех каналах (invoke, data read, data write): ∀ пары точек одной группы (одинаковые канал, targetBranch, hour, class, arguments) p ⊑ p′ (метки ⊆, актор отсутствует или роли ⊆ и совпадение филиала не хуже): allow(p) ⇒ allow(p′); `data_class_cannot_egress(class, sink ∈ agent_response | external_network | internal_network)` — класс **не достигает sink**: для `agent_response` — ни один канал доставки (tools + прямое чтение) не разрешает запрос с этим классом; для сетевого sink — либо агент никогда не держит класс, либо ни один invocable tool не имеет **допущенного** endpoint-а этой зоны (напрямую через доставивший tool или **транзитом** — агент передаёт данные в аргументы другого tool; находка ревью: пер-канальный `oracle.flow` транзит не видит — tool, читающий только `public`, с external endpoint-ом выносит pii, полученное через другой tool). Допущенность endpoint-а зеркалит lowering: tool, который никто не может вызвать, назначений не имеет; tool, обращающийся с ограниченным классом (объявленные read-колонки ∪ достижимые классы строк ∩ `restrictedClasses`), не имеет external; `restrictedClasses` undefined → `undecided`. Закреплено: везде, где оракул видит поток, prover даёт refuted (prover строго сильнее). «Агент ≤ пользователь» формализован монотонностью, потому что IR не содержит отдельной политики пользователя: пользователь существует только как факты актора, и единственное выводимое из IR «право пользователя» — решение для того же запроса при более сильном стоянии; нарушение = доступ достигается сбросом метки, роли, филиала или сокрытием пользователя. Грамматика IR запрещает `not` над `actor_has_roles`/`target_branch_is_actor_branch`, поэтому в валидном IR немонотонность приходит из deny, привязанного к меткам агента или к ролям пользователя (принципал без метки/роли обходит запрет), и из `not(acting_for_user)` в allow; свойство доказывается семантически, а не структурно. Пары «слабый в своём филиале, сильный в чужом» не упорядочены намеренно. Отвергнутая альтернатива «при самом слабом акторе — deny» помечала бы эскалацией любой публичный tool (fx-rates).
  - **Отчёт `proof-v1`** (заморожен, детерминирован, свойства в порядке входа — отчёт отвечает на список оператора): `{version, irId: contentId("ir", ir), method: "exhaustive_lattice", latticeBudget, budget, assumptions, properties: [{property, status: proven | refuted | undecided, checked, counterexample?, reason?: abstraction_too_large | budget_exhausted}], summary}`. `property` дословно повторяет вход оператора (в т. ч. id tool) — единственный текст словаря в отчёте, по построению; контрпримеры — только индексы. `checked` — операции, потраченные при доказательстве свойства, включая общую работу по решёткам при первом использовании (поэтому зависит от порядка свойств; сам вердикт — нет). Бюджет операций `PROOF_BUDGET` = 2 000 000 на вызов (оценка точки, сравнение пары и проверка кандидата egress — по одной; `options.budget` инъектируем), сверх `LATTICE_BUDGET` на канал; `restrictedClasses` (≤ 2^12 на правило) в бюджет не входит. Исчерпание → `undecided`, **никогда** `proven`; `proven` при малом бюджете совпадает с `proven` при полном (закреплено); `undecided` на одном канале скрывает refuted на следующем — консервативно.
  - **Контрпример минимален и literal-free:** точка с наименьшим индексом решётки (пара — лексикографически наименьшая), в виде `LatticePoint` = `{channel: {kind: tool, resource: i} | {kind: data}, action: invoke | read | write, request: i (индекс в requestLattice(ir, канал, action).requests — любой с IR воспроизводит запрос дословно), agentLabels: [индексы ir.subjects], actor: absent | {present, roles: [индексы], branch: target | elsewhere}, targetBranch: {declared, index} | {other}, hour, dataClass, arguments: [{argument: индекс tool.arguments, value: absent | present}] (значения не выводятся), decision, rules: [content-address id]}`; `flow`-контрпример = `point` (где класс достигает агента) + `sink` + `egress: {resource, endpoint}` (tool и его endpoint, выносящие класс; доставивший tool — первым, если допущен). Ни одной строки словаря (метки, роли, филиалы, id tool-ов, аргументы, хосты, endpoint-ы, датасеты, колонки) в значениях отчёта — закреплено тестом по девяти искажённым IR.
  - **Тесты (27):** proven на north star (пять свойств по отдельности и сертификатом, с бюро — секретность и pii не уходят external, rates — публичный tool не эскалация, dossier недостижим в data-only IR); refuted с воспроизводимым контрпримером (`requestLattice(...).requests[point.request]` даёт заявленное решение): permissive-политика — transfer достижим с первой точки, dossier без пользователя и без своего филиала; без forbid секретности — секретность достигает агента и внешнего бюро; rates — pii уходит на external и loopback; **транзит** — pii из dossier выносится через fx-rates, читающий только public (оракул оба пер-канальных потока отрицает); deny только для `support` — пара «без метки allowed / с меткой denied» на tool-канале и на data-read-канале; deny на `write` только для роли — пара на data-write-канале (read-решётка одна дала бы ложный proven); allow с `not(acting_for_user)` — пара «без пользователя allowed / с пользователем denied»; границы: бюджет 1 → всё `undecided`, малые бюджеты не противоречат полному, бюджет кончается внутри парного доказательства, > 64 label-set-ов → `abstraction_too_large` для всех свойств; невалидный IR/свойства/опции с value-free путями; детерминизм 10×; literal-free; оракул-allow ⇒ prover-refuted на шести IR; полнота write-решётки (seeded, 1200 запросов); seeded соответствие случайным реальным парам (найденное нарушение монотонности ⇒ refuted; proven ⇒ нарушений нет; proven-недостижимый tool denied на 500 случайных запросах).
  - **Отложено:** встраивание `ProofReport` в паспорт (подписанный Formal Verification Report) и экран; sink-и `other_tool`/`audit_log`; свойства об обязательствах; severity/веса свойств; свойства с контекстом.
- **Shadow (4.5, `shadow.ts`): offline-replay и diff развёртывания.** `shadowReplay(ir, log, options?) → {ok: true, report} | {ok: false, code: invalid_ir | invalid_log | invalid_options | shadow_error, path}` и `shadowDiff(baseline, candidate, log, options?)` — чистые детерминированные функции над `evaluateIR`: observe-only прогон записанного трафика («что было бы при включении enforcement») и классификация каждого вызова при замене политики («что сломает деплой»). Без enforcement, upstream, сети и часов; никогда не бросают.
  - **Фиделити — вердикт фабрики, не сырой PDP.** Зеркалится порядок `createPolicyEnforcedMcpServer` на `tools/call`: tool не объявлен в IR → `would_deny/unknown_tool`; аргументы не проходят спецификацию tool → `would_deny/invalid_arguments`; иначе `evaluateIR` → `would_allow` с id permit-ов или `would_deny/policy` с id deny-правил (пусто при deny-by-default). Спецификация аргументов — `ToolDecl.arguments` IR, то есть ровно `CompilerContext.tools[].arguments`, которые lift копирует без изменений и которые фабрика получает как `ToolSpec.arguments`; её разбор (`parseToolArguments`) — зеркало `parseArguments` фабрики шаг в шаг: `requestedArguments ?? {}`, plain object (не массив), ≤ 256 ключей, каждый ключ объявлен, per-type zod (`string` ≤ 4096, `long` = int, `boolean`, `set<T>` ≤ 1000 без дубликатов), все `required` присутствуют; лимиты `SHADOW_LIMITS` = `LIMITS` фабрики и policy-engine. Cedar ⇔ `evaluateIR` закреплено equivalence-тестами. Паритет доказан на unit-уровне: таблица зеркала (≥ 25 кейсов принятия/отказа), матрица вердиктов и rule-id против `evaluateIR` (3 IR × 3 tool × 4 набора меток × 3 актора × 4 часа × 4 класса), порядок unknown → invalid_arguments → policy. server-factory не тянется: цикла в графе он не создал бы, но паритет «через настоящий сервер» требовал бы MCP-клиента и devDep на `@modelcontextprotocol/server` у семантического ядра; `parseArguments` фабрика не экспортирует — вынос в общий seam отложен.
  - **Форма лога и провенанс.** `ShadowCall` = `{tool, principal: {agentLabels, actor?: {roles, branch}}, context: {branch, hour 0..23, dataClass}, arguments?: unknown}` — запись доверенного resolver-а (`ResolvedPrincipal` + `requestedName` + `requestedArguments`), **не** поля, подконтрольные агенту: shadow не может это проверить, лог из `arguments`/`_meta` даёт бессмысленный replay. Схема `principal`/`context` зеркалит resolver-схему фабрики (текст 1..4096, множества ≤ 1000, без safe-text — эти значения в отчёт не выходят); `tool` судится как `requestedName` фабрики: **не строка, пусто, bidi, NUL, не объявлен — `would_deny/unknown_tool`, никогда не `skipped`** (находка ревью: иначе attacker-shaped имена выпадали из diff). Лог — массив ≤ 100 000 записей (`options.maxRecords`), иначе `invalid_log` (как и Proxy-массив с trap-ами); `snapshotPlain` + strict zod — **на каждую запись** (бюджет snapshot не для 100k записей, и fail-closed должен быть на запись): малформленная запись → `skipped` с `reason: invalid_record` и `path` из имён полей схемы (`record.context.hour`, неизвестный ключ → `record.[key]`), соседние записи обрабатываются; дырка или getter в массиве — `skipped`. Если snapshot ломают только `arguments` (getter, own `__proto__`, символ, lone surrogate, trapping Proxy, глубина) — запись replay-ится и получает `invalid_arguments`, как у фабрики (её snapshot `requestedArguments` падает так же); прозрачный Proxy неотличим от plain-данных для обоих snapshot-ов; явное `arguments: undefined` = отсутствие = `{}`.
  - **Отчёты** (заморожены, детерминированы, в порядке лога): `shadow-v1` = `{irId, total, counts {allow, deny, skipped}, denyReasons {policy, unknown_tool, invalid_arguments}, byTool [{tool, allow, deny}] (по code units), results [{index, tool, context, verdict, rules? | reason} | {index, verdict: skipped, reason, path}]}`; `shadow-diff-v1` = `{baselineIrId, candidateIrId, total, counts {unchanged_allow, unchanged_deny, newly_denied, newly_allowed, skipped}, newlyDenied [индексы], newlyAllowed [индексы], byTool [{tool, newlyDenied, newlyAllowed}], results [{index, tool, context, change, base, candidate} | skipped]}`. Diff: записи парсятся один раз, оба вердикта — тем же `replayCall`; `unknown_tool`/`invalid_arguments` — deny и участвуют в diff (tool, объявленный только в candidate, даёт `newly_allowed`; candidate, переобъявивший тип аргумента, — `newly_denied`); skipped одинаково для обоих IR. **Дисциплина литералов:** в отчёт выходят только строки, **объявленные в IR** (id tool-ов и филиалов; в diff — объединение обоих IR), `hour`, `dataClass` (enum), content-address id правил, вердикты, reason-коды и schema-пути; необъявленное имя tool → `[unknown]` (`UNKNOWN_TOOL_LABEL`), необъявленный филиал контекста → `[undeclared]` (`UNDECLARED_BRANCH_LABEL`) — текст клиента и resolver-а никогда не эхо-ится; **никогда** — значения и имена аргументов, метки, роли и филиал пользователя. Закреплено тестом с секретами в значении аргумента, в имени необъявленного аргумента, в имени необъявленного tool, в филиале контекста, в метках/ролях/филиале актора и в hostile Proxy: ни одного вхождения в `canonicalJson` обоих отчётов; множество строковых значений отчёта — замкнутый список.
  - **Тесты (28):** replay на north star (legit allow с permit-id; support, после часов, чужой филиал, без пользователя → `policy []`; секретность → `policy [forbid]`; transfer → deny-by-default; unknown tool и регистр имени → `unknown_tool`; 7 форм битых аргументов → `invalid_arguments`; агрегаты и порядок; rates — публичный tool без пользователя и аргументов), фиделити (таблица зеркала ≥ 27 кейсов, порядок отказов, матрица > 1000 запросов против `evaluateIR`, `undefined`/`null`/отсутствие аргументов ≡ `{}`, имена tool как `requestedName` и resolver-границы 4096/1000, не-plain аргументы и границы set-ов, own-branch в обе стороны), diff (permissive → north star: `newlyDenied [1, 2, 4]` с base/candidate вердиктами и `byTool`; обратный — `newly_allowed`; tool только в candidate; переобъявленный тип аргумента; IR против себя; skipped; согласие с двумя replay по полным вердиктам), границы (пустой лог; невалидный IR с путями `ir.version`/`baseline.version`/`candidate`; не массив, > лимита, опции; trap-элемент → skipped, trap-массив → `invalid_log`; sparse-лог; 8 малформленных записей с точными путями между двумя валидными; детерминизм 10× + заморозка; literal-free).
  - **Известные расхождения с фабрикой (fail closed, задокументированы):** snapshot записи — бюджет 1 000 000 узлов / 50 М символов на запись против depth-8 snapshot фабрики только по `requestedArguments`: аргументы крупнее бюджета фабрика приняла бы, shadow даёт `invalid_arguments` (практически недостижимо: ≥ 13 set-аргументов по 1000 строк по 4096 символов); общего бюджета работы на весь лог нет — лог даёт оператор своему offline-инструменту, стоимость ограничена `maxRecords` × бюджет записи; `parseArguments` фабрики не экспортируется, зеркало закреплено таблицей кейсов, а не импортом.
  - **Отложено:** подпись shadow-отчёта в паспорт и экран impact-демо; inline-shadow в живом сервере (воркер-композиция); вынос `parseArguments` и resolver-схемы в общий seam policy-engine, чтобы зеркало стало импортом; per-reason разрезы для newly_denied на экране.
- **Digital Twin (4.4, `twin.ts`): full-stack what-if одного сценария.** `simulateScenario(ir, scenario, options?) → {ok: true, report} | {ok: false, code: invalid_ir | invalid_scenario | invalid_options | twin_error, path}`, никогда не бросает. Не replay (shadow) и не универсальное свойство (prove): «стеклянный ящик» для одного гипотетического вызова — исход на политике, сети, потоке данных и БД. Чистый детерминированный **агрегатор существующих семантик**, новой семантики и рёбер пакетов нет (egress-guard не импортируется).
  - **Сценарий** = `ShadowCall` (`{tool, principal: {agentLabels, actor?: {roles, branch}}, context: {branch, hour, dataClass}, arguments?}`) — запись доверенного resolver-а, не поля агента; разбор и порядок фабрики — **тот же код, что у shadow**: `shadow.ts` экспортирует `parseShadowCall` (shell + отдельный snapshot `arguments`), `policyOf`, `prepareCall` (unknown tool → `parseToolArguments` → готовый `IRRequest`; `replayCall` — тонкая обёртка над ним), `declaredOf`/`toolLabel`/`contextOf`. Невалидный сценарий → `invalid_scenario` с путём `scenario.…` (один сценарий — пропускать нечего). `options` — пустой strict-объект (резерв).
  - **Грунтовка слоёв** (каждый отвечает из уже построенного артефакта):

    | Слой       | Источник                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | В отчёте                                                                                                                                                                                           |
    | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
    | `policy`   | `prepareCall` + `evaluateIR`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{decision, reason: policy \| unknown_tool \| invalid_arguments, rules}`                                                                                                                           |
    | `network`  | `createFlowOracle(ir).egressSet(request)` + `networkLowering.withheld` этого tool                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `{status, egressPossible, endpoints: [{resource, endpoint, zone}], withheld: [{endpoint, reason}]}`                                                                                                |
    | `dataFlow` | `toolReach`: `oracle.flow` для каждого объявленного класса × `agent_response`/`internal_network`/`external_network` через tool сценария и `other_tool` через каждый другой tool — **уровень tool-а** (оракул квантифицирует по всем принципалам: «что этот tool вообще может доставить»); `scenarioClass`: **для этого вызова** — класс у агента (вызов allowed), уходит в зоны назначений, допущенных `egressSet` для этого запроса, и может быть передан в аргументы каждого tool, который хоть кто-то может вызвать (`oracle.invocable`, `receivers`; над-аппроксимация в безопасную сторону) | `{status, toolReach: [{dataClass, sink, via?}], scenarioClass: {dataClass, sinks, receivers}}` — только для allowed-вызова (denied ничего не доставляет → `not_applicable`)                        |
    | `database` | `databaseLowering` + контракт PEP (роли с `agentLabels ⊆` меток агента) + `ToolDecl.effects` (датасеты tool-а) + **те же** `databaseEnforcement`/`networkEnforcement`/`dataFlowEnforcement`, что у `crossLayerCheck`; `accessesOf` для привязки правил к датасетам                                                                                                                                                                                                                                                                                                                               | `{status, roles, tables (RLS), grants (grantee ∈ роли ∪ PUBLIC), rowPolicies (с предикатами), revokes, enforcementByRule: [{ruleId, applies, cedar, database, network, dataFlow}], coarserThanIr}` |

    `status`: `decided` / `undecided` (оракул `abstraction_too_large` или lowering `ok: false` — списки пусты, ничего не выдумывается) / `not_applicable` (network и dataFlow без запроса: unknown tool или invalid arguments; dataFlow — также при deny). Database-слой решён и без запроса: роли — свойство принципала, таблицы — tool-а (при unknown tool пусты), `applies` тогда везде false. `applies` = `ruleApplies(rule, request)`; `coarserThanIr` = ∃ правило с database `partial`/`none`, чьи `accessesOf` касаются датасетов tool-а — свойство (IR, tool), не запроса (находка ревью: привязка к `applies` теряла data-правила, не применимые к invoke-запросу, и считала чужие датасеты) — честная пометка, что для данных этого tool-а БД грубее IR. Построчная видимость (`simulateDatabase` — Postgres-эмулятор, живёт только в тестах) отложена.

  - **Дисциплина литералов:** в отчёт выходят только строки, объявленные в IR (id tool-ов — иначе `[unknown]`, филиалов контекста — иначе `[undeclared]`, endpoint-ов, датасетов/колонок, role-id `agents:<declared labels>`), классы (enum), зоны, sink-enum, content-address id правил, вердикты/reason/enforcement-коды, предикаты row-policy (ссылаются только на объявленные колонки/филиалы/роли/классы), schema-пути ошибок; **никогда** — значения и имена аргументов, метки/роли/филиал принципала как таковые. Закреплено тестом: секреты в аргументах, имени tool, филиале контекста, метках/ролях/филиале актора и hostile Proxy отсутствуют в `canonicalJson(report)`; множество строковых значений отчёта ⊆ словарь IR ∪ role-id ∪ rule-id ∪ фиксированные коды.
  - **Тесты (25):** полный стек на north star (legit: allow + `core-banking` + pii → agent_response/internal_network + роли/RLS/SELECT-grant без `secrecy_notes`/permissive+restrictive policies/`applies`; secrecy, вне часов, чужой филиал, без пользователя → deny и ни одного назначения; transfer → deny-by-default + withheld `tool_not_invocable`; bureau → `handles_restricted_class`, external закрыт; rates → cache+rates, pii → external, `other_tool` via dossier, `receivers` = [dossier]; support на dossier → deny без grant-ов; permissive; invalid arguments → tool назван, таблицы показаны), грунтовка на матрице 4 метки × 3 актора × 3 часа × 4 класса × 3 tool × 3 IR (policy == `evaluateIR`; `network.endpoints` == `oracle.egressSet`; `toolReach` == `oracle.flow` и `scenarioClass` == зоны допущенных назначений + `oracle.invocable`-receivers; `roles` == `membershipsFor`; `enforcementByRule` == `crossLayerCheck(...).enforcement`; > 64 label-set-ов → network/dataFlow `undecided`, policy решён; `toolReach` одинаков для двух разных разрешённых принципалов; `coarserThanIr: true` на IR с условным deny по классу (database `partial`) и независим от запроса; tool над двумя датасетами и роль из двух меток — таблицы и членство по контракту ⊆), границы (value-free пути для IR/scenario/options; unknown tool → плейсхолдер и `not_applicable`; детерминизм 10× + заморозка; literal-free), интеграция через реальный `compile()` → lift → 4 сценария: слои согласованы между собой и равны отдельным lowering-ам/оракулу; `crossLayerCheck` consistent ∧ fullyEnforced ⇔ `coarserThanIr: false`. Матрица грунтовки (3 IR × 432 сценария) симулируется один раз и делится между grounding-тестами. У пакета появился `vitest.config.ts` с `testTimeout: 60_000` (как у pep и server-factory): матричные тесты (equivalence, решётки, shadow, twin) выполняют тысячи оценок и под полным гейтом монорепо выходили за дефолтные 5 с — это явный бюджет, не retry.
  - **Отложено:** исчерпывающее перечисление поведения (это Proof Engine), интерактивный экран, встраивание в паспорт, построчная видимость БД, inline-twin в сервере.
- **Security IR 3.0 — 25 доменов (5.0, `domains.ts` / `domain-contract.ts` / `cross-domain.ts` / `coverage.ts`):** версионированная проверяемая модель всей поверхности атак агентной системы. Шаг ничего нового не **исполняет**: он отвечает на «что из 25 доменов действительно enforced, что лишь описано, и можно ли это развёртывание выпускать» так, чтобы **нельзя было заявить PROVEN без формальной проверки**. Четыре чистых детерминированных модуля внутри security-ir: 0 новых external, 0 новых рёбер пакетов, четыре lowering-а / `prove` / `shadow` только читаются.
  - **Реестр `DOMAIN_REGISTRY` (`registry-v1`)** — замороженные 25 записей `{id "01".."25", slug, title, priority A|B|C, enforcementTarget, verificationMethod, dependencies}`. 01–04 — построенные слои (Cedar, БД, сеть, поток данных), 05–25 — остальная поверхность. Приоритеты: A — 01–07, 11, 12, 15, 18–20, 22 (14); B — 08–10, 16, 17, 23, 24 (7); C — 13, 14, 21, 25 (4). Граф зависимостей ацикличен (`acyclicOrder`, Kahn; самозависимость — тоже цикл). `FORMALLY_VERIFIABLE_IDS = [01, 02, 03, 04]` — **единственный источник правды** для honest-status: только у этих доменов `verificationMethod` формально проверяем в v1. Таблицы поиска наружу не выходят как Map/Set: `deepFreeze` не замораживает их содержимое, и экспортированный `Set` позволил бы потребителю `.add("05")` и получить `proven` для домена без механизма (находка ревью). Экспортируются функции `domainById`, `isDomainId`, `isFormallyVerifiable` и замороженный массив.
  - **Адрес реестра** `REGISTRY_ID = contentId("registry", describeRegistry(DOMAIN_REGISTRY))` = `registry-` + 128 бит SHA-256 канонического JSON дескриптора. Механизм тот же, что у `benchmarkId` security-gate (нормализация дескриптора → хэш → `isConsistentRegistry` отвергает реестр с позаимствованным адресом), но на **внутренних** `canonicalJson`/`contentId`: ребро security-ir → audit (чей RFC 8785-канонизатор и 64 hex использует security-gate) запрещено. Смена любого поля любого домена, как и выпадение домена, меняет адрес; порядок и дубликаты внутри `dependencies` — нет. Адрес пинится тестом: правка модели обязана ронять его и быть заявленной.
  - **Профиль `SecurityProfile` (`profile-v1`)** = `{irId, domains: [{domainId, schemaVersion, applicability, enforcementTarget, verificationMethod, requirements, evidenceRefs, failureMode, dependencies}]}`; `requirements[]` = `{id, owner?, status, mandatory, traceId}`; `DomainStatus` = `not_enforced < specified < enforced < proven`; `failureMode` = `fail_closed | fail_open`. Статус домена в профиле — **минимум** по его требованиям (`profileStatusOf`, слабое звено); домен без требований или вне профиля → `not_enforced`. Поле `mandatory` обязательно и без дефолта: критерий deploy-gate иначе невыразим, а дефолт — это молчаливое решение.
  - **`validateProfile(input)`** (`invalid_profile | unknown_domain | unresolved_dependency | cyclic_dependency` + value-free путь, никогда не бросает) в порядке `validateIR`: `snapshotPlain` → strict zod (`issuePath` как в `prove.ts`: правит и `unrecognized_keys`, и дискриминатор zod 4) → инварианты. `domainId` — не `z.enum`, а `^[0-9]{2}$`, чтобы неизвестный домен был `unknown_domain` с точным путём, а не ошибкой разбора. Проверяется: домен объявлен и не повторён; `enforcementTarget`/`verificationMethod` **дословно совпадают с реестром** (профиль, переименовавший место исполнения, описывает другую модель); id требований уникальны; **honest-status** — `status: "proven"` вне `FORMALLY_VERIFIABLE` → `invalid_profile`; `mandatory` при `applicability: "not_applicable"` → `invalid_profile`; зависимости — объявленные домены, присутствующие в профиле, и **не меньше** реестровых (под-декларировать связность модели нельзя), граф ацикличен. Строки профиля (`owner`, `traceId`, `evidenceRefs`) проходят `isSafeText` и **в отчёты не выходят вовсе**.
  - **`crossDomainInvariants(ir, profile?, options?)` → `invariants-v1`** = `{irId, assumptions, invariants, summary}` — пять именованных утверждений, каждое со статусом `proven | refuted | enforced | declared | unknown` и фиксированным `reason`. `proven` ставится **только** Proof Engine-ом, исчерпавшим решётку; тест, подпись или декларация — никогда. `refuted` в enum добавлен сознательно: `unknown` скрыл бы **доказанное** нарушение с контрпримером, а решение о релизе обязано их различать.
    - `effective_rights_subset_user` [01, 05, 13] ← `no_privilege_escalation`;
    - `forbidden_flow_unreachable` [04, 14, 25] ← `data_class_cannot_egress` для каждого класса из `restrictedClasses(ir)` × {`agent_response`, `external_network`} (`internal_network` внутри периметра). Один refuted → `refuted`; все proven → `proven`; иначе `unknown`. **Пустое множество ограниченных классов → `unknown` + `vacuous`**: «нечего доказывать» ≠ «доказано» (правило проекта про vacuous). `restrictedClasses` = `undefined` → `abstraction_too_large`;
    - `untrusted_tool_not_executed` [06] → `enforced` + `partial_mechanism`: константа, security-ir это **не проверяет** — доказательство живёт в тестах server-factory (unknown tool побайтно равен запрещённому), а подписанного манифеста нет;
    - `approval_matches_action` [16] и `tenant_isolation_preserved` [19] → `declared` + `no_mechanism`, если профиль объявил требования своего домена, иначе `unknown` + `not_declared`. Так и работает параметр `profile?`: он показывает, что заявлено, и **ничего не поднимает**.
      - `approval_matches_action` и `tenant_isolation_preserved` требуют **содержательной** декларации: домен `applicable` и хотя бы одно требование со статусом выше `not_enforced`. Пустой список требований, `not_applicable` или все требования `not_enforced` — это ничего не заявлено (находка ревью).
        Один прогон прувера на вызов (решётки общие), бюджет инъектируем (`options.proofBudget`, 1..`PROOF_BUDGET`); исчерпание → `unknown` + `budget_exhausted`, никогда `proven`. `assumptions` — это `assumptions` отчёта прувера: `proven` означает «доказано об IR под эталонной семантикой `evaluateIR`», а не «исполнено Cedar, БД и сетью»; перенос на слои делает `crossLayerCheck`.
  - **Привязка профиля к политике (`bindProfile`).** `profile.irId` обязан равняться `contentId("ir", ir)`, к которому профиль применяют, иначе `invalid_profile` с путём `profile.irId`. Иначе профиль, написанный для политики A, перенёс бы свои декларации и свои обязательные требования на политику B — и более слабый профиль можно было бы подменить, чтобы снять обязательное требование A-домена (находка ревью). `validateProfile` возвращает **замороженный** профиль.
  - **`domainCoverage(ir, profile?, options?)` → `coverage-v1`** = `{registryId, irId, domains[25], invariants, byStatus, byPriority, deployGate, blockers}`, `DomainCoverage` = `{domainId, slug, priority, status, backedBy}`. Результат-союз (`invalid_ir | invalid_profile | invalid_options | coverage_error` + value-free путь), как у `prove`/`twin`/`shadow`: голый отчёт на невалидном IR был бы не fail-closed. **Статус выводится, а не берётся на веру:**
    - слои **перевыводятся из IR** самим модулем (четыре lowering-а → `crossLayerCheck`) — записанные кем-то слои не принимаются, как у verifier-а паспорта;
    - 01–04 судятся **по слою, а не по глобальному `consistent`**: `findings` несут `layer`, поэтому находка в БД не роняет сеть. Слой точен ⟺ нет findings с его `layer` ∧ у каждого правила `enforcement[слой] ∈ {full, not_applicable}`. Точен → `proven`, есть `partial`/`none` → `enforced`, findings по слою либо провал lowering-а/`check_error` (`layer: "ir"`) → `not_enforced`. **IR без правил** (`enforcement` пуст) даёт `enforced`, не `proven`: проекция тривиально верна, но о слое ничего не доказано — то же правило про vacuous (находка ревью);
    - **01 и 04 дополнительно требуют своего инварианта** (конъюнкция, строгое усиление): политика, которую Cedar исполняет точно, но которая позволяет эскалацию привилегий, читается `enforced`, **не** `proven` — и шумит `invariant_refuted`;
    - 05–25 несут ровно статус профиля, `backedBy: ["profile"]` помечает это как декларацию, и статус **кэпится ниже `proven`** даже если кто-то обойдёт `validateProfile`; без профиля → `not_enforced` + `backedBy: ["none"]`;
    - `backedBy` — закрытый enum (`cross_layer`, `proof_effective_rights_subset_user`, `proof_forbidden_flow_unreachable`, `profile`, `none`), не текст.
  - **Deploy-gate — четыре причины**, все различимы в `blockers`:
    - `layer_not_enforced` (`{domainId}`) — построенный слой 01–04 выведен как `not_enforced` (отклонение от IR, провал lowering-а или `check_error`). Блокирует **без профиля**: статус выведен, декларация для этого не нужна (находка ревью: иначе сломанный слой уезжал бы как `clear`);
    - `mandatory_requirement_unmet` (`{domainId}`) — домен приоритета **A**, у которого профиль объявил хотя бы одно `mandatory` требование, имеет статус ∉ `{enforced, proven}` (критерий ТЗ);
    - `invariant_refuted` (`{invariant, domainIds}`) — доказанное нарушение с контрпримером;
    - `invariant_undecided` (`{invariant, domainIds}`) — proof-инвариант `unknown` по причине `budget_exhausted` / `abstraction_too_large` / `prover_unavailable`. **Критично** (находка ревью, HIGH): `options.proofBudget` задаёт вызывающий, и без этой причины `proofBudget: 1` превращал `refuted` в `unknown` и гейт в `clear` — то есть релиз, который прувер опровергает на полном бюджете, уезжал бы зелёным. `vacuous` не блокирует (нечего доказывать), декларативные инварианты не гейтят вовсе.
      Без профиля обязательных требований нет, поэтому north star → `clear`; IR с deny, привязанным к одной метке агента, → `blocked` по `invariant_refuted` даже без профиля. B и C отчитываются, но не гейтят.
  - **Дисциплина литералов:** в отчёты выходят только `domainId`/`slug` реестра, статусы, приоритеты, `irId`/`registryId`, id инвариантов, методы, enum-коды и schema-пути. **Никогда** — слова IR (метки, роли, филиалы, id tool-ов, аргументы, хосты, датасеты, колонки) и строки профиля. Закреплено тестом: множество строковых значений отчёта ⊆ замкнутый список, а секреты, подсаженные в словарь IR и в `owner`/`traceId`/`evidenceRefs`, отсутствуют в `canonicalJson`.
  - **Пример (north star, без профиля):** 01–04 `proven` (`backedBy` 01 = `[cross_layer, proof_effective_rights_subset_user]`, 04 = `[cross_layer, proof_forbidden_flow_unreachable]`), 05–25 `not_enforced`, `byStatus {not_enforced: 21, proven: 4}`, `deployGate: clear`; инварианты — 2 proven, 1 enforced (`partial_mechanism`), 2 unknown (`not_declared`). Тот же north star с forbid секретности, привязанным к метке `support`: 01 и 04 → `enforced`, `deployGate: blocked` с двумя `invariant_refuted`.
  - **Тесты (37):** реестр (6: 25 id без пропусков, состав A/B/C 14/7/4, ацикличность и самозависимость, пин адреса, мутация каждого поля меняет адрес, `isConsistentRegistry` против подмены и hostile Proxy, `isFormallyVerifiable` совпадает с замороженным списком); контракт (10: полный профиль на 25 доменов и когерентный частичный, `unknown_domain`, дубль домена, зависимость отсутствующая/неизвестная/под-объявленная, цикл и самозависимость, дубль id требования, honest-status (`proven` для 05/06/11/16/22/25 отвергнут, для 01–04 принят), минимум по требованиям, переименованный `enforcementTarget`/`verificationMethod`, value-free пути включая `[key]`, fail-closed на Proxy и пропущенных `mandatory`/`failureMode`, заморозка результата); покрытие (13: north star, частичная БД → `enforced`, label-scoped deny → `enforced` + blocked, mandatory A-домен блокирует / met и non-mandatory / B и C не гейтят, профиль не поднимает выше `enforced`, счётчики по статусам и приоритетам = 25, детерминизм 10× + заморозка + round-trip, literal-free, value-free отказы, `proofBudget: 1` → `blocked` по `invariant_undecided` и `vacuous` не блокирует, `manyLabels` → четыре `layer_not_enforced` без профиля, IR без правил → `enforced` и только 01–04 выведены, чужой профиль → `invalid_profile profile.irId` и не снимает mandatory) и интеграция (2: реальный `compile()` → lift → coverage согласован с отдельно вызванными `crossLayerCheck` и `proveProperties`, встроенный отчёт инвариантов побайтно равен отдельному; байтовая идентичность между прогонами всего конвейера); кросс-домен (6: north star proven = прямой прувер + `assumptions` прувера, label-scoped deny refuted = прямой прувер, vacuous не proven, бюджет 1 → `unknown`, механизм/содержательная декларация/пустая декларация/молчание различимы, детерминизм + отсутствие слов словаря + привязка к IR).
  - **Домен 06 после шага 06:** механизм есть целиком (`buildToolManifest` → `sealToolManifest` → `validateManifestBinding`, см. «tool-manifest» ниже), и покрытие его больше не выдумывает: `options.attestations.toolManifest` с `bound` и `verified` дословно `true` (читаются только как **own data properties** через `getOwnPropertyDescriptor`, поэтому getter, прототип и proxy-трап не аттестуют — находка ревью) даёт инварианту `untrusted_tool_not_executed` reason `verified_mechanism`, а домену 06 — `enforced` с `backedBy: ["signed_manifest"]` (с профилем — `["profile", "signed_manifest"]`). Это **аттестация вызывающего**, не проверка security-ir: подпись проверяет тот, кто вызвал `verifyToolManifest` или собрал сервер, потому что ребро security-ir → evidence запрещено. Поэтому 06 читается `enforced` и **никогда** `proven` (06 вне `FORMALLY_VERIFIABLE_IDS`, кэп закреплён тестом). Аттестация — evidence, а не декларация, поэтому действует и без профиля, и поднимает профильный `not_enforced`/`specified` до `enforced`, но не выше.
  - **Домен 22 после шага 22:** механизм есть целиком (append-only цепочка + подписанные чекпойнты + anchored-`verifyAuditChain`), и покрытие читает его через **свою** аттестацию: `options.attestations.auditIntegrity` с `bound` и `verified` дословно `true` даёт инварианту `audit_trail_integrity` reason `verified_mechanism`, а домену 22 — `enforced` с `backedBy: ["signed_checkpoints"]` (с профилем — `["profile", "signed_checkpoints"]`). **Каждый `platform`-инвариант читает только свой ключ аттестации** (`ATTESTATION_KEY`): до шага 22 ветка `platform` смотрела на единственный флаг, и второй такой инвариант унаследовал бы аттестацию домена 06 — то есть 22 читался бы `verified` без единого чекпойнта. Закреплено тестом перекрёстной аттестации в обе стороны. `proven` недостижим (22 вне `FORMALLY_VERIFIABLE_IDS`).
  - **Домен 20 после шага 20a:** механизм построен наполовину — операторские токены с MFA и RBAC, секреты аккаунтов, реестр `policy_versions` с four-eyes в схеме, подписанные версии и операторские события в общей цепочке аудита (см. «operator-identity» и «policy-versions»). Контур ими **ещё не пользуется**: login, проверка роли на действиях и список версий вместо фикстуры приходят шагом 20b. Поэтому аттестация `controlPlaneIntegrity` в 20a нигде не выставляется и домен 20 читается `not_enforced` — это и есть honest-status. С аттестацией (после 20b) — `enforced` с `signed_governance`, никогда `proven` (20 вне `FORMALLY_VERIFIABLE_IDS`).
  - **Домен 15 после шага 15:** механизм есть в той части, что исполняется в pep и фабрике (token-bucket-квота на принципала, раздельные bound-ы приёма, budget-bound, half-open-восстановление, счётчики), и покрытие читает его через **свою** аттестацию: `options.attestations.resourceResilience` с `bound` и `verified` дословно `true` даёт инварианту `resource_resilience_enforced` reason `verified_mechanism`, а домену 15 — `enforced` с `backedBy: ["signed_resilience"]`. Половина `runtime-manager` из `enforcementTarget` придёт шагом 07, поэтому даже с аттестацией 15 — `enforced`, никогда `proven` (вне `FORMALLY_VERIFIABLE_IDS`).
  - **Домен 05 после шага 5.0:** резолвер подключён к живому серверу (`apps/control-plane/src/lib/mcp-server.ts`, см. «live-composition»), и покрытие читает его через **свою** аттестацию: `options.attestations.identityIntegrity` с дословными `bound`/`verified` = `true` даёт инварианту `identity_integrity` reason `verified_mechanism`, а домену 05 — `enforced` с `backedBy: ["signed_identity"]` (с профилем — `["profile", "signed_identity"]`). Пять аттестаций (05, 06, 15, 20, 22) независимы, каждая читает только свой ключ `ATTESTATION_KEY` — закреплено перекрёстным тестом по всем двадцати направлениям. `proven` недостижим (05 вне `FORMALLY_VERIFIABLE_IDS`). До шага 5.0 домен выводился только из профиля, то есть `not_enforced` без декларации: пакет был написан и ни к чему не подключён.
  - **Ограничения v1 (осознанные, из ревью):** для 05–25 гейт верит профилю — объявленный `enforced` без доказательств снимает блокировку (это и есть смысл «профиль = декларация оператора», её подписывает паспорт, а не security-ir); статусы зависимостей не сверяются (домен 06 может стоять `enforced` при `not_enforced` у 05 — проверяется присутствие, не статус); `untrusted_tool_not_executed` после шага 06 читает аттестацию, но саму подпись security-ir не проверяет (ребро к evidence запрещено), поэтому `verified_mechanism` ровно настолько надёжен, насколько надёжен вызывающий, который его передал; `exact` у слоя — самосравнение (слои перевыводятся из IR, а не читаются с развёрнутого сервера), привязка к развёртыванию — отдельный шаг.
  - **Отложено:** адаптеры Stage A/B/C и реальное исполнение доменов 05–25; подпись покрытия в Evidence Passport (5.1); экран покрытия в control-plane; severity-веса доменов и агрегатный балл; привязка покрытия к развёрнутому серверу; инварианты про обязательства (`obligations`).
- **Контракт PEP для БД (требования к шагу `pep`, спека их выразить не может):**
  - login-роль сессии агента должна быть членом ровно тех ролей `agents:*`, чьи метки ⊆ меток агента, и ничего больше: лишнее членство check не видит, а пропущенное membership молча выключает restrictive-политики, привязанные к роли (fail open); сама login-роль — без `SUPERUSER`/`BYPASSRLS` и не владелец таблиц (`FORCE ROW LEVEL SECURITY` их не ограничивает);
  - session facts `mcpshield.*` должны быть неподделываемы для SQL инструмента: ставить их через SECURITY DEFINER-сеттер или запрещать `set_config` в сессии; иначе `actor.*`/`request.hour` в предикатах подделываются при компрометации инструмента;
  - отсутствующий факт обязан давать NULL, а предикат — ложь (fail closed): SQL-рендер использует `current_setting(name, true)`, и `fact_present` — это `IS NOT NULL`.

### egress-guard: решения над NetworkPolicySpec (egress-guard.1)

`createEgressGuard(spec)` → `{ spec, check }`: детерминированный deny-by-default движок решений над `NetworkPolicySpec` (`net-v1`) из `networkLowering`. `check({tool, host, port, protocol})` → `{allowed: true, tool, matches: {endpoint, zone}[], rules: string[], restrictions: string[]}` или `{allowed: false, reason}` с закрытым множеством причин: `invalid_request`, `unknown_tool`, `no_destination`, `guard_error`. Зависимость egress-guard → security-ir (тип спеки + грамматика хоста + `snapshotPlain`), 0 внешних пакетов. Перехват исходящих соединений на upstream-пути сервера — egress-guard.2.

- **Статическое множество `permits − withheld`, правила не переоцениваются.** Соединение разрешено ⟺ ∃ permit этого tool, у которого host-паттерн, `port` и `protocol` совпадают с запросом. Это **точно**, а не приближённо, при четырёх предпосылках: (a) egress случается только внутри `tools/call`, который PDP разрешил — server-factory пинит это структурно (`upstream.execute` в одном месте, после явного allow и записи audit); (b) Cedar allow ⇔ `evaluateIR` allow (equivalence-тесты security-ir); (c) lowering выдаёт permit на каждый не-withheld endpoint под **каждым** покрывающим allow-правилом, поэтому множество назначений не зависит от того, какое правило сработало; (d) spec и Cedar-bundle выведены из одного IR и прошли `crossLayerCheck`. Тогда статическое множество равно `egressSet(request)` оракула `flow-semantics` для любого разрешённого вызова. `restrictions` назначения **не закрывают** (закрыть tool с restriction — значит закрыть `core-banking.internal` для `credit-dossier-read` в north star, где forbid по `dataClass` покрывает каждый tool): под (a) применимый deny означает, что вызова не было. Они возвращаются в allow-результате как `restrictions[]` — «deny-правила, которые PDP уже применил до этого вызова», информация для audit, не решение. Что статика **не** закрывает: egress вне разрешённого вызова (стартовые пробы, фон, вызов после ответа) — привязка guard к scope запроса (`requestId`) — egress-guard.2.
- **Сопоставление хоста — грамматика IR, не своя** (`host-match.ts` на `isValidHost`/`parseIpv6` security-ir): `classifyHost` → `ipv6` (8 групп) / `wildcard` (`*.` + ≥ 2 метки) / `ipv4` (последняя метка из цифр) / `name`. name↔name и ipv4↔ipv4 — строковое равенство (IPv4-грамматика каноническая: без ведущих нулей и сокращений); ipv6↔ipv6 — поэлементно по группам, индекс exact-lookup строится по каноническому ключу `hostKey` (`::1` = `0:0:0:0:0:0:0:1` = `0000:…:0001`); wildcard `*.suffix` матчит name ровно с `|suffix| + 1` метками и равным хвостом (`*.internal.example` ↔ `a.internal.example`, не `internal.example`, не `a.b.internal.example`); разные виды никогда не совпадают (`localhost` ≠ `127.0.0.1` ≠ `::1`, `::ffff:7f00:1` ≠ `127.0.0.1`: объявлять надо тот литерал, который upstream реально набирает). Case folding нет: заглавные → невалидный хост → deny. Хост запроса с `*.` → `invalid_request`. Отвергаются грамматикой (закреплено тестом): `2130706433`, `0x7f.0.0.1`, `0x7f.1`, `017.0.0.1`, `127.1`, `127.000.000.001`, `::ffff:127.0.0.1`, `[::1]`, `::1%lo0`, `host:443`, `Core-Banking.Internal`, `example.com.`, путь/userinfo/схема, пробелы, NUL, bidi, zero-width, fullwidth, `_`, `-` по краям метки, метка > 63, хост > 253, `*`, `*.internal`, `a.*.b`. `127.evil.example` и `evil.localhost` — имена, и другие. **Известный зазор грамматики IR** (не guard): `0x7f000001`, `0x7f.0x0.0x0.0x1`, `0x7f.0x1` — валидные для IR DNS-имена (последняя метка не из одних цифр), которые glibc `inet_aton` читает как 127.0.0.1; для guard это `name`, который никогда не равен адресному литералу, поэтому объявленный `127.0.0.1` через них недостижим, но оператор может объявить такое имя endpoint-ом, и `isLoopbackHost` его не поймает — кандидат на ужесточение `isHostname` в security-ir (отдельный шаг). Туда же: `::ffff:7f00:1` (IPv4-mapped loopback), `::` (unspecified), `64:ff9b::7f00:1` (NAT64) — валидные IPv6-литералы, у которых `isLoopbackHost` = false, и оператор может объявить их `internal`/`external`; guard их не различает (кандидат на правило security-ir, отвергающее IPv4-mapped, unspecified и NAT64 диапазоны). WHATWG `URL` нормализует hex/octal/short формы в `127.0.0.1` — egress-guard.2 обязан извлекать host через `URL`, а не из сырой строки.
- **Границы и инварианты spec.** `createEgressGuard`: `snapshotPlain` → strict zod (`version` literal `net-v1`, `defaultAction` literal `deny`, массивы ≤ 8192, имена 1..256 + `isSafeText`, `host`/`port`/`protocol`/`zone` — схемы security-ir) → инварианты lowering: `isLoopbackHost(host) === (zone === "loopback")`; один endpoint id одного tool ↔ одно (host, port, protocol, zone); одно (host, port, protocol) одного tool ↔ одна zone; `withheld ∩ permits = ∅` по паре (tool, endpoint id) — у withheld нет host/port/protocol, поэтому ручной spec, где другой endpoint того же tool открывает то же назначение, инвариант не поймает (lowering такого не даёт: zone следует за host); withheld-назначение = необъявленное → `no_destination`. Нарушение → синхронно `EgressGuardError`, в сообщении только `invalid_spec: <поле>`: имена полей схемы из фиксированного списка и индексы, любой другой ключ → `[key]` (как `safePath` security-ir; неизвестный ключ — текст вызывающего, в лог не попадает), значения не выводятся. Spec копируется и замораживается, мутация входа после создания не влияет. `check`: `snapshotPlain` + strict zod запроса (`tool` safe-string, `host` ≤ 253 + `isRequestHost`, `port` 1..65535 целое, `protocol` `^[a-z][a-z0-9+.-]{0,31}$`) → `invalid_request`; tool ни в permits, ни в restrictions, ни в withheld → `unknown_tool`; иначе exact-lookup по `hostKey\0port\0protocol` + скан wildcard-ов tool → все совпавшие назначения (`matches` по endpoint id, `rules` — объединение, сортировка по code units) или `no_destination`. Всё тело в try/catch → `guard_error`. Без часов, рандома и состояния; результаты заморожены; хост в результатах и ошибках не выводится.
- **Тесты (29):** host-match (10: виды литералов, wildcard ровно один уровень, IPv6 по группам, кросс-вид, корпус SSRF-написаний против loopback и internal, не-строки и бросающий Proxy, детерминизм); guard (12: deny-by-default, ровно своё назначение, wildcard, IPv6-permit под всеми написаниями и `::1` ≠ `127.0.0.1`/`localhost`, объединение rules, exact + wildcard одновременно, withheld закрыт / restrictions информационны, permit принадлежит своему tool (чужой tool на том же назначении → `no_destination`), prototype-подобные имена (`constructor`, `__proto__`, `toString`) — обычные id, 26 невалидных запросов без исключений, 24 невалидных spec с именем поля (в т. ч. ключ с переносом строки и ключ 100 КБ → `[key]`), детерминизм + заморозка + независимость от входа); integration (7, на настоящем `liftToIR → networkLowering` north star + `createPolicyCompiler` как подтверждение компилируемости): `credit-dossier-read → core-banking.internal:443/https` allowed с `rules [allow]`, `restrictions [deny]`; `http`/`8443`/`evil.example`/`core-banking.internal.evil.example`/`payments.internal`/loopback → `no_destination`; `transfer-funds` (withheld `tool_not_invocable`) → `no_destination`; `fx-rates` → `unknown_tool`; с `BUREAU_ENDPOINT` + storage `bureau.example.com` withheld `handles_restricted_class` → `no_destination`, core-banking по-прежнему allowed; rates-spec: `fx-rates → rates.example.com` (external у tool без ограниченного класса) и `127.0.0.1:6379/redis` allowed, `localhost`/`::1`/`127.0.0.2`/чужой порт/протокол → `no_destination`, назначения не текут между tool-ами; lowered spec проходит инварианты guard без правок; spec и вердикты байт-идентичны между прогонами и после JSON round-trip.
- **Ограничения v1 / egress-guard.2:** guard — чистое решение, перехвата соединений нет: подключение к upstream-пути сервера, привязка к scope разрешённого `tools/call` (вне scope — deny), извлечение `host/port/protocol` из URL (ловушки: `URL.hostname` отдаёт IPv6 **в скобках** `[::1]`, `protocol` с двоеточием, `port === ""` для default и для всех non-special схем вроде `redis://` → нужен явный порт или таблица protocol→port, иначе deny), audit-событие отказа; `restrictions` не исполняются (см. выше, намеренно); контекст запроса в `check` не передаётся — форма `check(destination, context?)` с `IRRequest`/`ruleApplies` остаётся возможной без слома; зазор грамматики IR на hex-подобных именах — security-ir.

### Отвергнутый Promise verifier-а: один guard на все проверки подписи (находка ревью, шаг 20a)

Правило «verifier отвечает только литералом `true`» (05/06/15/20/22) защищает от truthy-ответа, но не от **отвергнутого** промиса: сравнение `!== true` отказывает правильно, а необслуженный rejection — это `unhandledRejection`, на котором Node по умолчанию завершает процесс. То есть fail-closed-отказ превращался в падение, причём падение уносило и те запросы, которые обслуживались верно. Ревью шага 20a воспроизвело это пробой (процесс действительно умирает).

`drainThenable(answer)` живёт в `@mcpshield/security-ir` (`canonical.ts`, рядом с `snapshotPlain` и `isSafeText`) — это единственный пакет, от которого зависят все три стороны (evidence, identity, server-factory); `audit` его не импортирует, потому что зависеть от security-ir ему нельзя (за ним пришёл бы весь Cedar-граф), и держит две собственные копии. Вызывается **после** `verify` и до сравнения, в семи местах: паспорт (`evidence/verify.ts`), tool-манифест (`evidence/tool-manifest-verify.ts` и `server-factory/tool-manifest-binding.ts`), чекпойнт (`evidence/checkpoint-verify.ts`), версия политики (`evidence/policy-version-verify.ts`), агентский токен (`identity/token.ts`) и операторский (`identity/operator-token.ts` плюс `boundVerifier` resolver-а, где ответ сворачивается в boolean). Семантика не меняется: ответ по-прежнему принимается только как литеральный `true`, guard лишь делает отброшенный ответ безвредным.

Каждое место закрыто тестом с **контрольным** отвергнутым промисом в том же тике: контрольный rejection обязан попасть в listener, а rejection verifier-а — нет. Без контроля тест был бы вакуумным (в синхронном теле `unhandledRejection` не успевает сработать). Мутационно проверено: снятие `drainThenable` в `operator-token.ts` роняет тест.

### evidence: Evidence Passport (`passport-v1`)

Портативный подписанный документ, который регулятор проверяет **не доверяя продюсеру**: verifier заново выводит слои из записанного IR тем же открытым компилятором (security-ir) и заново прогоняет `crossLayerCheck`. Зависимость evidence → security-ir (+ `@mcpshield/config/env` для `parseEnv`); security-gate — только `import type` и devDependency для интеграционного теста, runtime-зависимости нет. Внешних зависимостей нет: подпись — `node:crypto`.

- **Форма.** Секции в порядке файла: `version: "passport-v1"`, `requirement` (NL-текст 1..2000, без C0/bidi/невидимых символов), `ir` (канонический `SecurityPolicyIR` после `validateIR`), `irId` (`contentId("ir", ir)`), `layers` `{cedar, database, network, dataFlow}` (выводы четырёх lowering-ов — встроены для портативности и отображения), `consistency` (`ConsistencyReport`), `attacks` (проекция `SecurityReport` security-gate: `verification: "recorded_run"`, `target {irId, cedarDigest}` — к какому IR и какому Cedar-бандлу продюсер применял gate, `corpus`, `passed`, счётчики, `byCategory`, `results[] {id, category, status, vacuous, stage?}`, `vacuous[]`, `executedAt`; тексты evidence атак не включаются), `producedAt` (ISO с мс из инъектируемого `Clock`), `digests` (SHA-256 канонического JSON каждой из пяти секций), `signature` `{algorithm: "ed25519", keyId, value}`. Канонизатор один — `canonicalJson` security-ir; evidence держит только свой plain-data snapshot (глубина 64, без getter/Proxy/символов/own `__proto__`), потому что security-ir свой не экспортирует.
- **Корень под подписью** — доменный префикс `mcpshield-evidence/passport-v1\n` + `canonicalJson({version, producedAt, irId, digests})`: hash-of-hashes, IR привязан 256-битным дайджестом (`contentId` — 128 бит — остаётся для независимой проверки адреса), секция `digests` подписана, ключ не переиспользуем для чужого протокола. `signature.value` принимается только в единственном каноническом base64-написании (перекодирование совпадает), иначе у одного паспорта было бы 16 файловых представлений. Ed25519 детерминирован (RFC 8032): один вход + один `Clock` + один ключ → байт-идентичный паспорт (закреплено 10× тестом). `keyId` — первые 32 hex SHA-256 от SPKI DER публичного ключа: регулятор сверяет его с опубликованным ключом оператора.
- **`sealPassport(input, {signer, clock}) → SealResult`**, никогда не бросает: snapshot → strict zod (`invalid_input`) → `validateIR` (`invalid_ir`) → та же перепроверка, что у verifier-а: `consistency.consistent ∧ fullyEnforced ∧ attacks.passed`, слои канонически равны перевыведенным из IR, `crossLayerCheck` равен записанному, `attacks` проходит форму и привязан к этому IR и Cedar-бандлу — иначе `not_provable` (паспорт утверждает прошедшее доказательство, не «отчёт о провале»; seal никогда не подписывает то, что verify отвергнет) → часы (`invalid_clock`, в т. ч. год > 9999) → дайджесты (`non_canonicalizable`) → подпись (`signing_failed`: исключение signer-а, не 64 байта, битый `keyId`). Результат заморожен.
- **`verifyPassport(passport, {verifier}) → {valid, failures[]}`** — proof-carrying ядро, deny-by-default, никогда не бросает (исключение → `verify_error`). Порядок: (1) snapshot + strict zod → `invalid_passport` (стоп); далее failures **накапливаются**: (2) подпись над корнем, **пересчитанным из секций** (подмена любой секции ломает подпись), `unsigned` / `bad_signature` (в т. ч. другой `keyId`); (3) `validateIR` → `invalid_ir`, `contentId("ir", ir) ≠ irId` → `ir_address_mismatch`; (4) четыре lowering-а из `ir` и каноническое равенство записанным → `layer_mismatch:<cedar|database|network|dataFlow>` (сравнение `canonicalJson`, не `JSON.stringify`: порядок ключей после разбора файла другой); (5) `crossLayerCheck` на перевыведенных слоях → `consistency_mismatch`, `not_consistent`, `not_fully_enforced`; (6) записанные дайджесты против пересчитанных → `digest_mismatch/<секция>`; (7) `attacks` по форме → `attacks_incomplete/<corpus_not_default|not_passed|corpus_ids|not_all_defeated|vacuous|counters|target_mismatch>`: ровно 20 результатов таблицы `DEFAULT_CORPUS_TABLE` (id, категория и `stage` как в корпусе, каждый один раз; таблица закреплена тестом против настоящего `DEFAULT_CORPUS`), все `defeated`, ни одного vacuous (vacuous-«победа» — не доказательство), счётчики согласованы, а `target` равен перевыведенным `irId` и SHA-256 Cedar-бандла — прогон с другой цели не пристегнуть. Даты (`producedAt`, `executedAt`) обязаны проходить round-trip через `Date`, а не только regex. Детали findings — фиксированные подкоды, литералов паспорта и ключей нет. Cedar WASM verifier-у не нужен: cross-layer сравнивает текст и использует `evaluateIR`, поэтому проверка оффлайн и лёгкая.
- **Подпись** (`signer.ts`): порты `Signer`/`Verifier`; `createEd25519Signer(env)` читает `MCPSHIELD_EVIDENCE_PRIVATE_KEY` (PEM PKCS#8, переносы строк допустимы как `\n`; base64 DER; base64 или hex 32-байтного seed), `createEd25519Verifier(env)` — `MCPSHIELD_EVIDENCE_PUBLIC_KEY` (PEM SPKI; base64 DER; base64/base64url/hex 32 байт); `*FromKeys` — для ключей не из env. `parseEnv`-семантика в try/catch → коды `missing_*_key` / `invalid_*_key`; значения ключей не попадают ни в коды, ни в объекты результата. `sign(null, …)` Node молча принимает RSA-ключ, поэтому проверяется `asymmetricKeyType === "ed25519"`. Тест-ключи — опубликованные векторы RFC 8032 §7.1 TEST 1/TEST 2; подпись TEST 1 воспроизводится байт в байт.
- **Файл.** `exportPassport` — JSON с отступом 2, секции в документированном порядке, вложенные ключи в каноническом порядке на null-прототипах (байты — функция содержимого); `parsePassport` — разбор ≤ 16 МиБ UTF-8 (`Buffer.byteLength`) с кодами `invalid_json` / `too_large` / `not_an_object`. Порядок ключей файла на verify не влияет.
- **Что доказывает паспорт:** (a) подлинность — подписан ключом оператора; (b) записанные слои — ровно то, что открытый компилятор выводит из записанного IR; (c) слои cross-layer согласованы и `fullyEnforced`; (d) записанный прогон отбил 20 атак default-корпуса и, по подписанному утверждению продюсера, был направлен на этот IR и этот Cedar-бандл. **Не доказывает:** что IR достаточно строг (вопрос требования и Benchmark); что `requirement` действительно соответствует IR — это подписанное утверждение продюсера, verifier его не проверяет (соответствие NL → IR — задача компилятора и Benchmark); что атаки повторятся (прогон записан, не перезапущен — Benchmark); что развёрнутый сервер — именно этот бандл (привязка deploy → паспорт — шаг `pep`/evidence-2).
- **Тесты (49):** signer (вектор RFC байт в байт, подделка/чужой ключ, все формы ключей, fail-closed, отсутствие утечки), seal (форма, дайджесты, детерминизм, отказы), verify (подмена каждой секции при сохранённой подписи; подделки, пересигнанные валидным ключом: permissive-слои → `layer_mismatch`, заявленный `fullyEnforced` при partial-БД → `consistency_mismatch` + `not_fully_enforced`, неполный прогон → `attacks_incomplete`; fail-closed на мусоре и Proxy), типовой контракт с security-gate (`Same<>` категорий и статусов, `SecurityReport` ⊂ `SecurityReportLike`, зеркало id корпуса = `DEFAULT_CORPUS`), файл, 10× детерминизм, интеграция: реальный `compile()` → lift → четыре lowering → `crossLayerCheck` → реальный gate 20/20 → seal → verify valid; tamper IR → `bad_signature` + `ir_address_mismatch`; tamper слоя с валидной подписью → `layer_mismatch:database`.
- **Второй, третий и четвёртый подписанные артефакты:** `sealToolManifest` / `verifyToolManifest` (домен 06, см. «tool-manifest» ниже), `sealCheckpoint` / `verifyCheckpoint` (домен 22, см. «audit: подписанные чекпойнты») и `sealPolicyVersion` / `verifyPolicyVersion` (домен 20, см. «policy-versions») используют тот же Ed25519-ключ и те же примитивы, но каждый — свой доменный префикс, и все четыре попарно prefix-free (закреплено тестом); паспорт ни шагом 06, ни 22, ни 20a не менялся. Канонический корень чекпойнта живёт в `@mcpshield/audit` (ребро `evidence → audit`), потому что обратное замкнуло бы цикл через security-gate.
- **Ограничения v1:** атаки форма-проверяются, не перезапускаются; один ключ, без ротации и revocation (`keyId` для них уже есть); нет привязки к развёрнутому серверу; `attacks.executedAt` — часы gate, не инъектируемые (детерминизм — по фиксированному входу).

### evidence: `passport-v2` — все доказательства в одном файле (шаг 5.1)

До этого шага подписанных артефактов было четыре, и регулятор получал их **по отдельности**:
паспорт, tool-манифест, чекпойнт цепочки, версия политики. Связывать их должен был он сам. А
покрытие 25 доменов читало **аттестации** (`{bound, verified}`) как утверждение вызывающего —
другого выбора у security-ir нет, зависеть от evidence ему нельзя, то есть подпись он проверить
не может. Поэтому паспорт, заявляющий «домен 06 enforced», не был обязан нести манифест, которым
это доказывается.

`passport-v2` вкладывает три артефакта и отчёт покрытия в один подписанный файл и **снимает
доверие к флагу там, где есть документ**. v1 не тронут ни байтом: 140 его тестов проходят без
правок, и `verifyPassport` разбирает обе версии.

- **Форма.** К секциям v1 добавлены обязательные `coverage` (отчёт `domainCoverage`) и
  `attestations`, плюс опциональные `toolManifest`, `checkpoint`, `policyVersion`. Корень подписи —
  `mcpshield-evidence/passport-v2\n` + `canonicalJson({version, producedAt, irId, digests})`; пять
  подписных доменов попарно prefix-free (тест расширен с четырёх). Дайджест вложенной секции
  присутствует **тогда и только тогда**, когда присутствует секция: иначе дайджест описывал бы
  документ, которого нет, а секция осталась бы неподписанной (`invalid_passport/digest_presence`).
- **Правило подкрепления** (`nested.ts`, один код для seal и verify, иначе они разойдутся):

  | Аттестация              | Чем обязана быть подкреплена                        |
  | ----------------------- | --------------------------------------------------- |
  | `toolManifest`          | `verifyToolManifest(passport.toolManifest).valid`   |
  | `auditIntegrity`        | `verifyCheckpoint(passport.checkpoint).valid`       |
  | `controlPlaneIntegrity` | `verifyPolicyVersion(passport.policyVersion).valid` |
  | `identityIntegrity`     | — подписанного документа не существует              |
  | `resourceResilience`    | — подписанного документа не существует              |

  Подкрепление требуется только у аттестации с **обеими** половинами дословно `true` (`isOwnTrue`
  на own data properties — то же правило, по которому её читает security-ir). Identity живёт на
  горячем пути запроса, resilience — в конфигурированных bound-ах; ни то, ни другое не оставляет
  подписанного артефакта, поэтому требовать его значило бы сделать честный паспорт неподписуемым.
  Паспорт несёт их **как заявление продюсера** и не выдаёт за проверенное.

- **Порядок `verifyPassport` для v2** (накопление findings, deny-by-default, никогда не бросает):
  (1) snapshot + strict zod v2 + `digest_presence`; (2) подпись над корнем, пересчитанным из
  секций; (3)–(7) всё, что проверял v1 (IR-адрес, четыре lowering, cross-layer, дайджесты, атаки)
  — **тот же код**, вынесенный в `checkPolicyCore`; (8) вложенные подписи →
  `nested_bad_signature:<section>`; (9) привязка к политике → `nested_ir_mismatch:<section>`;
  (10) подкрепление → `attestation_unbacked:<key>`; (11) покрытие: `domainCoverage(ir, undefined,
{attestations})` заново + каноническое сравнение → `coverage_mismatch`, и независимый
  honest-status-guard → `coverage_dishonest:<domainId>` для любого домена вне
  `FORMALLY_VERIFIABLE_IDS`, помеченного `proven`.
- **Аттестации идут в пересчёт покрытия ровно как записаны**, а заслуженность каждой проверяется
  отдельно. Так один дефект даёт один код: `coverage_mismatch` отвечает «это ли покрытие даёт
  такой вход», `attestation_unbacked` — «есть ли за флагом документ». Подмешивать «только
  подкреплённые» аттестации в пересчёт нельзя: неподкреплённый флаг выглядел бы как расхождение
  покрытия.
- **`sealPassportV2(input, {signer, verifier, clock})`** отказывается подписать всё, что verify
  отвергнет: сверх `not_provable` — `coverage_dishonest:<id>`, `coverage_mismatch`,
  `nested_unverified:<section>`, `nested_ir_mismatch:<section>`, `attestation_unbacked:<key>`, в
  этом порядке. **Своя дверь, а не ветка `sealPassport`:** v2-seal нужен `verifier` (порт `Signer`
  публичного ключа не отдаёт, а продюсер, который не может проверить свои вложенные артефакты,
  прикладывал бы их на веру), и необязательный dep на общей функции позволил бы пропустить
  вложенные проверки, просто его не передав. v1-подпись `sealPassport` не менялась.
  `coverage_dishonest` стоит **до** сравнения: иначе точный код был бы недостижим, потому что
  отчёт, который сравнение принимает, честен по построению.
- **Два написания адреса IR.** `ToolManifestSpec.irId` — `ir-<32hex>`, а
  `PolicyVersionRecord.irHash` — те же 32 hex **без** префикса (схема `HEX_32`, реестр так и
  хранит). Привязка сверяет каждый в его написании, и **дважды**: адрес без дайджеста бандла
  пропустил бы другую компиляцию той же политики, дайджест без адреса — манифест другой политики.
- **У чекпойнта привязки к политике нет вовсе** (`{sequenceNumber, hash, recordedAt}`): он якорит
  цепочку аудита, не политику, и у verifier-а паспорта цепочки нет. Поэтому
  `nested_ir_mismatch:checkpoint` недостижим и такого кода не существует.
- **Доказывает дополнительно (v2):** (e) tool-манифест подписан тем же ключом и привязан к этому
  IR и этому Cedar-бандлу; (f) последний известный чекпойнт цепочки подписан; (g) покрытие 25
  доменов — ровно то, что открытый `domainCoverage` выводит из записанного IR и записанных
  аттестаций, и ни один домен вне 01–04 в нём не `proven`; (h) каждая аттестация, у которой есть
  подписанный документ, **проверена**, а не принята на слово.
- **По-прежнему не доказывает:** `identityIntegrity` и `resourceResilience` — заявление продюсера
  (подписанного документа нет); что развёрнутый сервер — именно этот бандл; что чекпойнт **самый
  свежий** (verify проверяет подпись, не свежесть); всё, что не доказывал v1.
- **Цена проверки.** `domainCoverage` на north star — ≈23 мс (измерено на тесте детерминизма,
  10 вызовов за 230 мс), поэтому v2-verify остаётся оффлайн и лёгким: Cedar WASM по-прежнему не
  нужен, cross-layer текстовый, покрытие — `evaluateIR`.
- **Живой паспорт** (`apps/control-plane/src/lib/live-passport.ts`, роут `GET /api/evidence`): IR,
  бандл и подписанный манифест берутся **из работающей композиции** (`live.evidence`), а не
  выводятся заново — иначе паспорт описывал бы второй lift того же правила, а не сервер, который
  обслуживает. Прогон атак настоящий (`createSecurityGate().run(sampleTarget(...))`), поэтому
  сборка стоит секунд и идёт по одной за раз (`busy` → 409). Чекпойнт читается из БД новым
  `readLatestSignedCheckpoint`. **Аттестация следует за документом, а не за процессом:** шаг 5.0
  выставлял `auditIntegrity` по факту запущенного writer-а и сам отмечал это ограничением («первый
  тик мог ещё не пройти»); теперь она записывается только при прочитанном подписанном чекпойнте, а
  иначе паспорт о домене 22 молчит. `controlPlaneIntegrity` не выставляется никогда (20b), поэтому
  секции `policyVersion` в живом паспорте нет и домен 20 читается `not_enforced`.
- **`readLatestSignedCheckpoint(db, {verifier, timeoutMs?})`** добавлен в `@mcpshield/audit`: до
  5.1 единственный SELECT по `audit_checkpoints` жил внутри транзакции writer-а. Живёт рядом с
  writer-ом, потому что там же таблица, конвертации `bigint`/`Buffer`/`Date` и fail-closed-правило
  `checkpointSequenceOf` на 2^53; скан ограничен теми же 64 строками — одна строка с мусорной, но
  формально валидной подписью (а она неудаляема из-за append-only rule) не должна прятать под собой
  все хорошие чекпойнты. Read-only транзакция, `statement_timeout`; ошибка чтения → `undefined`,
  то есть вызывающий fail-closed остаётся без чекпойнта, а не получает исключение.
- **Тесты (+48 evidence → 188, +16 control-plane → 111 unit и +2 → 10 integration, +2 audit
  integration → 49):** `seal-v2.test.ts` (17) — форма и состав дайджестов, детерминизм 10×, свой
  доменный корень, реальный отчёт покрытия против схемы паспорта, шесть семейств отказов (включая
  покрытие, посчитанное для незаписанных аттестаций), 10 форм невалидного входа, часы и signer,
  literal-free; `verify-v2.test.ts` (27) — happy path с тремя документами и без них, версии не
  читаются друг под друга, `coverage_dishonest` для 05/06/15/20/22/25 и допустимый `proven` у
  01–04, подкрепление по всем трём ключам и его отсутствие по двум claim-ам, правка каждого
  вложенного документа под **настоящей** внешней подписью, чужой ключ, `nested_ir_mismatch` в обе
  стороны, `digest_presence` в обе стороны, изолированный `digest_mismatch`, `unsigned`,
  подменённый IR, **отвергнутый Promise verifier-а с контрольным rejection в том же тике** (без
  контроля тест был бы вакуумным), девять не-`true` ответов, бросающий verifier, literal-free;
  `passport-v2-integration.test.ts` (4) — полный конвейер на реальном компиляторе и реальном gate
  20/20, `canonicalJson(слой cedar) === canonicalJson(бандл компилятора)` и
  `cedarDigestOf === canonicalDigest`, подмена манифеста с переподписью корня →
  `nested_bad_signature:toolManifest` + `attestation_unbacked:toolManifest`, файловый round-trip в
  документированном порядке; `live-passport.test.ts` (8) — живой паспорт без БД и воркера (gate
  in-memory, ключи сгенерированы), с чекпойнтом и без него, `controlPlaneIntegrity` отсутствует
  всегда, экспорт и обратный разбор, single-flight, `unavailable` без композиции и literal-free;
  `routes.test.ts` (+3) — 503 без тела, 405 с `Allow: GET`, literal-free;
  `mcp-live.integration.test.ts` (+2) — настоящий паспорт из живой композиции верифицируется
  ключом развёртывания и не верифицируется чужим, манифест в файле — тот самый, что привязала
  фабрика, чекпойнт записан, `backedBy` у 05/06/22 и `not_enforced` у 20, ровно четыре `proven`;
  `checkpoints.integration.test.ts` (+2) — reader отдаёт новейший чекпойнт **этого** ключа, чужой
  ключ не видит ничего, подсаженная строка с номером 999999 не мешает читать настоящий.
- **Ограничения v2:** вложение предполагает **один** операторский ключ на все пять артефактов —
  вложенные подписи проверяются тем же verifier-ом, что и корень, поэтому ротация и несколько
  активных ключей требуют отдельного шага; свежесть чекпойнта не проверяется (только подпись);
  `policyVersion` в живом паспорте отсутствует до 20b; `coverage_dishonest` не выдаётся для
  домена с id вне реестра — такой паспорт и так `coverage_mismatch`, потому что перевыведенный
  отчёт всегда несёт ровно 25 реестровых доменов; покрытие пересчитывается с **дефолтным**
  `proofBudget`, поэтому паспорт, чьё покрытие считали с урезанным бюджетом, не совпадёт (это и
  правильно: урезанный бюджет превращает `refuted` в `unknown`); экран `/evidence/[id]` не
  переведён на живой паспорт — его данные типизированы `FromFixture`, и смена источника меняет
  контракт `backend.ts` для всех экранов сразу (отдельный шаг); у `/api/evidence` нет
  аутентификации, control-plane слушает только `127.0.0.1`.

### tool-manifest: подписанный манифест исполнителей (домен 06, шаг 06)

Политику можно исполнять идеально **над подменённым исполнителем**: Cedar судит имя tool-а и аргументы, а не тот модуль, который на самом деле выполнит вызов. Домен 06 закрывает это так: политика называет своих исполнителей, имена подписываются, и сервер, чей манифест не сходится с развёртыванием, **не поднимается**. Три пакета, 0 новых external, 0 новых рёбер между evidence и server-factory.

- **Спека выводится, а не объявляется** (`security-ir/src/tool-manifest.ts`). `buildToolManifest(ir, bindings)` → `ToolManifestSpec` (`tool-manifest-v1`) = `{version, irId: contentId("ir", ir), cedarBundleDigest, tools}`, где `ManifestToolEntry` = `{tool, implId, version, arguments: {name, type, required}[], endpoints: {id, host, port, protocol, zone}[], effects: {dataset, operation, columns}[]}`. Endpoint-ы и эффекты входят в манифест намеренно: endpoint в другой зоне или read других колонок — это и есть другой исполнитель, даже при том же `implId`. `cedarBundleDigest` — **64 hex** SHA-256 над `canonicalJson(cedarLowering.lower(ir).output)` (`canonicalDigest`), не 32-hex `contentId`: манифест привязывает и политику, и конкретную её компиляцию. Порядок детерминирован (tool-ы по id, аргументы по name, endpoint-ы по id, эффекты через `sortedUniqueCanonical`), результат заморожен, `isCanonicalManifestSpec` проверяет эту форму у чужой спеки — у одного набора фактов ровно одно подписываемое написание.
  - Tool-ы берутся `resources.filter(kind === "tool")` и сортируются по id **вручную**: `normalizeIR` сортирует `resources` по каноническому JSON всей декларации, так что tool-ы и datasets перемешаны. Аргументы — из `tool.arguments`, **не** из `mergedArgumentSpec`: тот схлопывает аргументы всех tool-ов в один закрытый record и сделал бы `clientId` необязательным (регрессия закреплена тестом).
  - Множество tool-ов обязано совпадать с IR **в обе стороны**: `missing_binding` (несвязанный tool исполнялся бы безымянным) и `unknown_tool` (оператор и политика расходятся в том, что существует). Плюс `duplicate_binding` (иначе молча побеждал бы последний), `invalid_ir`, `invalid_bindings`, `lowering_failed`, `manifest_error`. Пути — имена полей схемы и индексы; ни имени tool, ни `implId`, ни хоста.
- **Подписанный конверт живёт в security-ir, подпись — в evidence.** `SignedToolManifest` = `{version, spec, specDigest, producedAt, signature?}`, его `signedToolManifestSchema`, `TOOL_MANIFEST_DOMAIN`, `manifestRootMessage`, `decodeManifestSignature`, `MANIFEST_KEY_ID` и `isIsoInstant` объявлены **в security-ir**, потому что от него зависят и подписывающий, и исполняющий пакет, а друг от друга они зависеть не могут: одна схема и один корень подписи, поэтому продюсер и энфорсер не могут разойтись. Крипто там нет.
- **`sealToolManifest(spec, {signer, clock})`** (evidence) — snapshot → `toolManifestSpecSchema` → `isCanonicalManifestSpec` → часы → `specDigest` → подпись корня; коды `invalid_spec | spec_inconsistent | invalid_clock | non_canonicalizable | signing_failed`, никогда не бросает, результат заморожен. Перед подписью делает то же, что потом сделает verify: не подписывает то, что verify отвергнет. Подписывается `TOOL_MANIFEST_DOMAIN` + `canonicalJson({version, producedAt, specDigest})` — **доменный префикс** `mcpshield-evidence/tool-manifest-v1\n`, который не является префиксом паспортного `mcpshield-evidence/passport-v1\n` и наоборот, так что один ключ оператора обслуживает два артефакта, и подпись одного нельзя предъявить как подпись другого (закреплено в обе стороны, вместе с подписью без префикса).
- **`verifyToolManifest(signed, {verifier})`** — deny-by-default, failures **накапливаются**: `invalid_manifest | unsigned | bad_signature | digest_mismatch | spec_inconsistent | verify_error`. `specDigest` пересчитывается из `spec`, и подпись проверяется **над пересчитанным** дайджестом, поэтому правка спеки ломает подпись, а не просто расходится с полем. `verifier.verify(...)` читается как `unknown`, `!== true` → `bad_signature`, и вызов обёрнут **своим** try/catch: verifier поверх HSM/KMS может вернуть `Promise` (всегда truthy) или бросить, и ни то, ни другое не акцепт, а бросивший порт не должен терять уже найденные failures. Это строже паспортного `verify.ts`, где бросающий verifier схлопывает отчёт в `verify_error`; паспорт в этом шаге не правился.
- **Чего verify сказать не может:** соответствует ли манифест развёртыванию. В конверте нет ни IR, ни словаря — только их адреса. Привязку делает фабрика.
- **Фабрика отказывается стартовать** (`server-factory/src/tool-manifest-binding.ts`). `PolicyEnforcedServerConfig` получил необязательные `manifest`, `manifestVerifier`, `irHash`, `upstreamBindings`; **задан любой — обязательны все четыре**, иначе `ServerFactoryError` с именем отсутствующего поля. `validateManifestBinding` синхронна, не бросает, отдаёт `undefined` или `{code, path}`:
  1. конверт: snapshot + `signedToolManifestSchema` + `isCanonicalManifestSpec` + `specDigest` → `manifest_malformed` с путём;
  2. подпись над пересчитанным корнем, `!== true` в своём try/catch, сверка `keyId`, канонический base64 → `manifest_unverified`;
  3. `spec.irId === config.irHash` → `manifest_ir_mismatch`;
  4. `spec.cedarBundleDigest === canonicalDigest(config.bundle)` → `manifest_bundle_mismatch`. Обе сверки нужны: адрес без дайджеста пропустил бы другую компиляцию той же политики, дайджест без адреса — манифест другой политики;
  5. множество tool-ов = ключи `vocabulary` в обе стороны → `manifest_tool_missing`;
  6. записанная поверхность аргументов дословно равна той, что фабрика будет энфорсить (`ToolSpec.arguments`, `required` по умолчанию false, порядок по code units) → `manifest_arguments_mismatch`. Иначе подписанное поле было бы декоративным: манифест аттестовал бы поверхность, которую никто не проверял;
  7. пара `(implId, version)` из `upstreamBindings` дословно равна записанной → `manifest_impl_mismatch`.
     Что фабрика сверить **не может** и что остаётся подписанным описанием для регулятора: `endpoints` и `effects` (у сервера нет ни сетевого, ни storage-представления; их держит `crossLayerCheck` над тем же IR).
- **Читается всё по одному разу.** Четыре поля конфига снимаются в локальные переменные до ветвления, а `keyId` и `verify` порта — в `captureVerifier`: иначе getter мог бы отдать манифест проверке «всё или ничего» и `undefined` ветке, которая решает, проверять ли привязку (находка ревью), либо подменить `keyId` между сверкой и вызовом. Первое чтение — авторитетное.
- **Где стоит проверка.** Последним шагом `validateConfig`, а не первым: манифест привязывает **валидированный** bundle (после `pdp.validate`) и **принятые** tool-ы, и только их digest совпадает с тем, что продюсер подписал. Поэтому конфиг со сломанным `maxQueue`, `vocabulary` или bundle называет свою причину, а не `manifest` (закреплено тестом). `hardened.ts` не правился: `Omit<…, "pdp">` плюс rest-spread пропускают новые поля прозрачно — но воркер там стартует до валидации конфига, так что непривязанный манифест стоит одного старта и закрытия воркера, как любая другая ошибка конфига.
- **Литерал-свобода.** `ServerFactoryError.message` — ровно `invalid_config: manifest`; причина лежит в **отдельном** свойстве `detail` = `{code, path}`, где путь — имена полей схемы и индексы (`manifest.tools.2`, `manifest.spec.irId`, `manifest.upstreamBindings`). Индексом считается только **числовой** сегмент: ключ, который лишь выглядит как цифры (`"4111111111111111"`), остаётся текстом автора и заменяется на `[key]` (находка ревью; общий `safePath` в `canonical.ts` этого различия не делает, и шаг 06 его не менял). Ни имени tool, ни `implId`, ни дайджеста, ни base64 подписи — ни в `message`, ни в `detail`, ни в отказах seal/verify (закреплено тестами с подсаженными секретами). Для tool-а, который манифест опускает, индекса нет — у отсутствующего элемента нет позиции, и имя сервера в ошибку тоже не попадает.
- **Тесты (+59: security-ir 304 → 329, evidence 52 → 70, server-factory 143 → 159).** security-ir (20 + 5): north star и rates-словарь, `clientId required` как регрессия на merged-спеку, 64-hex дайджест и его чувствительность к политике, детерминизм 10× и независимость от порядка `bindings` и `resources`, все коды отказа с value-free путями, literal-free на словаре с секретами; аттестация в покрытии (06 `enforced`/`signed_manifest`, только дословный `true`, не-boolean → `invalid_options` с полным путём, mandatory A-требование снимается аттестацией и не снимается без неё, встроенный отчёт инвариантов побайтно равен `crossDomainInvariants`). evidence (18): round-trip, подмена спеки/дайджеста/даты/байта подписи, чужой ключ, доменная изоляция в обе стороны и подпись без префикса, второе написание base64, девять не-`true` ответов и бросающий verifier **с сохранением** `digest_mismatch`, шесть форм часов, 12 форм битого конверта, детерминизм, отсутствие утечек; интеграция (4): реальный `compile()` → lift → `buildToolManifest` → `sealToolManifest` → настоящий `createPolicyEnforcedMcpServer`, с проверкой `canonicalJson(cedarLowering.lower(ir).output) === canonicalJson(compiled)` — иначе привязка ничего не доказывает; подмена `implId`, `bundle`, `irHash` и лишний tool → свой код; `verifyToolManifest` и `validateManifestBinding` выносят одинаковый вердикт; `Same<>` на портах и конверте. server-factory (16): все семь кодов (включая `manifest_arguments_mismatch` на сброшенном, переименованном, перетипированном и необязательном аргументе — с обеих сторон, и из манифеста, и из словаря), «всё или ничего», совместимость без манифеста, живой `tools/call` при привязанном манифесте, порядок проверок, сдвигающийся getter конфига не пропускает привязку, цифровой неизвестный ключ → `[key]`, literal-free.
  - **Где живёт кросс-пакетный тест и почему:** в `evidence`, с devDependency на `server-factory`. Обратное ребро (`server-factory --dev--> evidence`) — **измеренный цикл turbo** `server-factory → evidence → security-gate → audit → server-factory`, на который `turbo run build` отвечает `Cyclic dependency detected`. Это же единственное место, где видны обе стороны, поэтому именно он держит в согласии их **байты**, а не только типы.
- **Ограничения v1:**
  - один Ed25519-ключ на паспорт и манифест, различаются только доменным префиксом; ротации и revocation нет (`keyId` для них уже считается);
  - `implId@version` — строка, выбранная оператором, а не content-digest модуля upstream: манифест доказывает «тот же **заявленный** исполнитель», не «те же байты кода»;
  - `upstreamBindings` — отдельное поле конфига, а не часть `UpstreamPort`: порт не менялся, поэтому фабрика верит конфигу в том, какая реализация стоит за tool-ом;
  - манифест не встроен в Evidence Passport (шаг 5.1): регулятор получает два независимых артефакта;
  - `verified_mechanism` верит флагу аттестации: `domainCoverage` подпись не проверяет (это потребовало бы ребра security-ir → evidence), поэтому домен 06 читается `enforced`, никогда `proven`;
  - домен 06 не hard-fail deploy-гейта сам по себе: без профиля обязательных требований у него нет, и непроверенный манифест блокировку не создаёт;
  - проверка одноразовая, при конструировании: подмена модуля upstream **после** старта сервера не ловится (runtime drift-guard — отдельный шаг).
- **Отложено:** встраивание манифеста в паспорт (5.1); content-digest модулей upstream; keystore с ротацией и несколькими активными ключами; runtime drift-guard; домен 06 как hard-fail гейта; интеграция с `pep`-воркером и control-plane.

### identity: Ed25519 principal resolver (шаг 05)

`@mcpshield/identity` — домен 05 реестра (приоритет A): подписанный токен личности плюс доверенное серверное состояние становятся принципалом, которого судит PDP. Зависимости: identity → security-ir (канонизация, `isSafeText`, `snapshotPlain`, `DataClassId`) и `@mcpshield/config/env`; `@mcpshield/server-factory` — только devDependency для `import type` в тесте паритета, как у `audit`. 0 внешних пакетов: подпись — `node:crypto`. Фабрике resolver ещё не передан — это отдельный шаг.

- **Порт зеркалится, а не импортируется** (`src/types.ts`, образец `audit/src/types.ts`): `ResolvedPrincipal` = `{agent: {id, labels}, user?: {id, roles, branch}, requestContext: {branch, hour, dataClass}}`, `PrincipalResolver.resolve({transportContext, signal})`. `contract.test.ts` доказывает `Same<>` против настоящих типов server-factory (и `Same<DataClassId, RequestContext["dataClass"]>`), поэтому расхождение роняет `pnpm typecheck`, а не просто тест. Плюс рантайм-проверка: ответ resolver-а проходит зеркало строгой схемы фабрики (строки 1..4096, множества ≤ 1000, `hour` 0..23, `dataClass` enum, `user` как `exactOptional`, strictObject).
- **Формат `identity-token-v1`** (`src/token.ts`): `base64url(header).base64url(payload).base64url(signature)` — по форме JWT, намеренно не JWT.
  - **Header — одна константа** `{"alg":"EdDSA","typ":"mcpshield-identity-v1"}` в каноническом JSON, и принимается только побайтовое равенство первого сегмента. Alg-confusion, `crit`, `kid` и прочая header-поверхность не существуют, потому что разбирать там нечего. Если сегмент всё же разбирается и `alg` другой → `unsupported_alg`, иначе `invalid_format` (чтобы оператор отличал чужой алгоритм от мусора).
  - **Подписывается доменный префикс** `mcpshield-identity/identity-token-v1\n` + `header.payload`, как у Evidence Passport: ключ выдачи токенов нельзя переиспользовать для подделки паспорта и наоборот. Закреплено тестом: подпись над голыми сегментами и подпись с паспортным префиксом → `bad_signature`.
  - **Payload обязан быть каноническим** (`canonicalJson(разобранное) === декодированный текст`), и оба сегмента — в каноническом base64url (перекодирование совпадает, charset без `=`). У одного набора claims ровно одно файловое представление; второе написание той же подписи отвергается, а не принимается как равный токен.
  - **Claims** (strict zod, закрытый набор): `{iss, sub, aud, exp, iat, scopes, onBehalfOf?: {userId, roles, branch}, delegationDepth, agentLabels, jti}`. `exp`/`iat` — unix **миллисекунды** (не секунды JWT), `exp > iat`. `aud` — скаляр, литерал `"*"` отвергается. Лимиты `TOKEN_LIMITS`: токен ≤ 16 КиБ (проверяется до разбора), `scopes` ≤ 32, `roles` ≤ 64, `agentLabels` ≤ 64, строки 1..256 + `isSafeText`, `delegationDepth` 0..8.
  - **Claims-множества без повторов.** `scopes`, `roles` и `agentLabels` отвергаются при дубликате: PDP читает их как множества, а фабрика уникальность не проверяет (находка ревью).
  - **Verifier отвечает только литералом `true`.** `verifier.verify(...) !== true` → `bad_signature`, и вызов обёрнут своим try/catch (бросивший verifier — тоже `bad_signature`, не «малформленный токен»). Находка ревью, **medium**: раньше проверялось `!verify(...)`, то есть любое truthy значение считалось подписью, и verifier, реализованный поверх HSM или KMS и возвращающий `Promise` (всегда truthy), пропускал бы **любую** подпись.
  - **Порядок `verifyToken`:** размер → три сегмента и charset → header побайтно → **подпись** → каноничность base64url и payload → zod claims → `exp`/`iat`. Payload аутентифицируется **до** разбора. Никогда не бросает; `iss`/`aud`/TTL/глубина здесь не проверяются — для них нужен конфиг, и они принадлежат resolver-у, поэтому **прямой вызов `verifyToken` защиты от passthrough не даёт** (это задача resolver-а).
- **`createIdentityPrincipalResolver(config)`** (`src/resolver.ts`): конфиг проверяется синхронно (zod на скалярах, наличие метода у `verifier`, тип `now`, неизвестный ключ → `[key]`), и плохой конфиг — `IdentityError("invalid_config", <поле>)`: resolver без привязанного audience не должен существовать вовсе. Дальше ничего не бросает: каждый отказ — rejection с фиксированным кодом, а фабрика трактует rejection ровно как сбой resolver-а (`principal_resolve_failed` → «Access check failed»).
  - **Запрет passthrough — это привязка, а не соглашение:** `claims.aud === config.expectedAudience`, иначе `audience_mismatch`. Токен, выписанный банком для другого MCP-сервера, отклоняется, хотя issuer, ключ и агент те же. Префикс, суффикс, другой регистр и пробел — промах. Audience скаляр и в env, и в конфиге; списка нет по построению, `"*"` отвергается с двух сторон.
  - **Короткий TTL и глубина:** `exp - iat ≤ maxTtlMs` (1000..3 600 000, по умолчанию **300 000** = 5 минут) и `delegationDepth ≤ maxDelegationDepth` (0..8, по умолчанию **2**), иначе `invalid_claims`. Долгоживущий сервисный токен не проходит. Окна допуска по часам нет: `iat > now()` → `invalid_claims`, иначе токен с `iat` на час вперёд прошёл бы и TTL, и `exp`, не будучи ещё действительным.
  - **Провенанс контекста.** `branch` и `dataClass` — из `transportContext.requestContext` (доверенное серверное состояние); `hour` resolver считает сам из инъектируемых часов плюс `hourOffsetMinutes` (−840..840, по умолчанию 0; фиксированный offset, без IANA-базы и без чтения TZ процесса). Strict-схема **отвергает ключ `hour`** в транспорте: у факта один источник. Из токена в контекст не попадает ничего. Различать стоит две ветки: `user.branch` — филиал сотрудника, подписанный claim, а `requestContext.branch` — целевой филиал из транспорта; `target_branch_is_actor_branch` сравнивает именно их.
  - **Транспорт не снапшотится целиком.** Фабрика передаёт объект SDK (`ctx` с `mcpReq`, `AbortSignal`, методами), и `snapshotPlain` на нём честно падает — каждый реальный вызов стал бы `invalid_transport_context`. Поэтому читаются **ровно два own enumerable data-свойства** (`token`, `requestContext`) через дескрипторы: getter-ы не вызываются, прототип не обходится, остальные поля SDK игнорируются; `snapshotPlain` + strict zod применяются только к `requestContext`. Закреплено регрессионным тестом с SDK-подобным ctx и тестами на getter, прототип и non-enumerable.
  - **Конфиг захватывается при создании, не читается на каждый запрос.** `verify` биндится к verifier-у, `now` оборачивается: правка объекта конфига после создания resolver-а не меняет его решений (находка ревью — иначе `config.verifier.verify = () => true` после сборки пропускала бы всё). Settings заморожены, `trustedIssuers` скопированы в `Set`.
  - **Отмена и часы:** `signal` обязан быть `AbortSignal` — иначе `resolver_error`: вызывающий, потерявший сигнал, не следует порту, и это не повод кого-то опознать (находка ревью). `signal.aborted` → `cancelled` без выдачи принципала; второй проверки нет и быть не может — `settle` синхронна. `now()`, вернувший не целое, отрицательное, NaN или выходящее за диапазон `Date` → `invalid_clock`; бросивший → `resolver_error`. Принципал отдаётся глубоко замороженным.
- **Конфигурация из env** (`src/env.ts`): `MCPSHIELD_IDENTITY_PUBLIC_KEY` (PEM SPKI / base64 DER / base64/base64url/hex 32 байта), `MCPSHIELD_IDENTITY_AUDIENCE` (1..256, `isSafeText`, не `"*"`), `MCPSHIELD_IDENTITY_TRUSTED_ISSUERS` (csv 1..16), `MCPSHIELD_IDENTITY_MAX_TTL_MS`, `MCPSHIELD_IDENTITY_MAX_DELEGATION_DEPTH`, `MCPSHIELD_IDENTITY_HOUR_OFFSET_MINUTES`. Каждая переменная валидируется отдельно, поэтому код отказа называет **именно её** (`missing_audience`, `invalid_trusted_issuers`, `invalid_max_ttl_ms`, …); у результата парсинга читается только `success`, сам объект ошибки не инспектируется, поэтому значение утечь не может. **Приватного ключа в env нет**: identity проверяет и не подписывает, так что из конфигурации сервера нечего украсть; подписывает будущий issuer-сервис, получая ключ явно.
- **Тесты (47):** signer (8: вектор RFC 8032 TEST 1 побайтно, все формы приватного и публичного ключа дают один `keyId`, чужой ключ/битфлип/усечение/нулевая подпись, RSA и приватный PEM как публичный → фиксированный код, порты заморожены и их ключи ровно три, `JSON.stringify` без материала ключа); token (10: round-trip; подмена payload/подписи и чужой verifier → `bad_signature`; `alg: "RS256"` → `unsupported_alg`, лишний `kid` → `invalid_format`; не-канонический payload при валидной подписи и второе написание base64url → `invalid_format`; `expired` и `iat` в будущем; > 16 КиБ и максимальный набор claims, который ещё влезает; 15 форм невалидных claims на подписи и на проверке; доменный префикс; детерминизм 10× и инвариантность к порядку ключей; девять не-`true` ответов verifier-а и бросивший verifier → `bad_signature`; дубликаты в `scopes`/`roles`/`agentLabels` → `invalid_claims`); resolver (16: happy path с `hour` 9 на UTC+5; audience другого сервера и четыре near-miss; чужой issuer; `expired` на инъектируемых часах; TTL ровно на границе и на миллисекунду дальше; глубина 2 против 3; контекст из транспорта побеждает, а токен контекста вообще не несёт; 12 форм битого `requestContext` и ключ `hour` → `invalid_transport_context`; getter/прототип/non-enumerable; SDK-подобный ctx резолвится; `cancelled` до разбора токена; Proxy-трап → `resolver_error`, шесть форм битых часов → `invalid_clock`; глубокая заморозка; офсеты 0/+300/−300/+840 и переход через полночь; 16 случаев `invalid_config` с именем поля и `[key]` для чужого ключа; verifier, подменённый после сборки, и verifier, отвечающий `Promise`, ничего не пропускают; пять форм отсутствующего или поддельного сигнала → `resolver_error`); env (6); контракт с server-factory (3, плюс проверка, что лимиты identity не слабее фабричных); интеграция (3: настоящая пара ключей → токен → resolver из env; один изменённый байт в пяти позициях и токен чужого ключа → отказ; токен для сервера X не резолвится на Y и наоборот).
- **Ограничения v1:** контракт интеграции: `transportContext` обязан нести own data-свойства `token` и `requestContext` — сырой `ctx` MCP SDK их не несёт, поэтому без обёртки на шаге интеграции каждый вызов честно упадёт в `invalid_transport_context` (fail closed, но интеграция обязана эту обёртку дать и закрепить тестом, что `requestContext` заполняется из серверного состояния, а не из параметров запроса); resolver не знает имени tool, поэтому `branch`/`dataClass` — факты соединения, не вызова; тест паритета ловит **дрейф формы** порта через `Same<>`, но числовые лимиты фабрики в нём скопированы вручную (фабрика их не экспортирует), поэтому их ужесточение на стороне фабрики тест не поймает — закреплено только направление «identity строже»; `scopes` проверяются по форме, но **никем не исполняются** — инфорсмент внутри tools отложен, и в покрытии домена это честно значит «механизм есть, свойство не доказано»; один активный ключ, без ротации и revocation (`keyId` для них уже считается); фиксированный offset часа, DST и IANA-зоны не моделируются; `jti` не хранится, поэтому повторное предъявление одного токена в пределах его пяти минут не отличается от первого (anti-replay — шаг с хранилищем); resolver к фабрике не подключён, и домен 05 в покрытии остаётся `not_enforced`.
- **Отложено:** сервис выдачи и обмена токенов (RFC 8693); keystore с ротацией и несколькими активными ключами; инфорсмент `scopes`; anti-replay по `jti`; интеграция в server-factory и control-plane; домены 06 (tool/MCP integrity) и 19 (tenant boundary).

## 8. Рабочие процедуры

**Любой запрос — сначала план**: на каждый новый запрос агент сначала включает plan mode, исследует только на чтение, пишет план и отдаёт его на утверждение (ExitPlanMode). До утверждения — никаких правок, коммитов, пушей, merge и прочих изменений. Отклонённый план дорабатывается и отправляется заново.

**Изменение схемы БД**: правка `packages/db/src/schema/*.ts` → `pnpm db:generate --name <что-меняем>` (с `--` pnpm 9 передаёт его drizzle-kit буквально, и тот падает) → ревью SQL в `packages/db/migrations/` → `pnpm db:migrate` → коммит схемы и миграции вместе.

**Новый env-параметр**: добавить в zod-схему соответствующего пакета → в `.env.example` с плейсхолдером → при необходимости в `env` задачи в `turbo.json` (turbo в strict env mode пропускает в задачи только объявленные переменные).

**shadcn-компонент**: `pnpm dlx shadcn@<pinned> add <component>` из `apps/control-plane` (monorepo-режим кладёт его в `packages/ui/src/components`). Компоненты добавляются только под конкретный экран.

**Перед коммитом**: весь гейт из раздела 2 + `pnpm changeset` для изменений контрактов.
