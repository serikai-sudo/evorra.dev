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

| Пакет                        | Путь                           | Ответственность                                                                                                                                         | Статус                          |
| ---------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| `@mcpshield/control-plane`   | `apps/control-plane`           | UI ИБ-службы: Next.js 15 App Router, React 19, Tailwind v4, shadcn                                                                                      | 4 экрана MVP (см. раздел 7)     |
| `@mcpshield/api`             | `apps/api`                     | Backend API, NestJS 11 (CommonJS)                                                                                                                       | `GET /health`                   |
| `@mcpshield/config`          | `packages/config`              | `tsconfig.base.json`, ESLint flat config, Prettier, `parseEnv` (zod)                                                                                    | готов                           |
| `@mcpshield/db`              | `packages/db`                  | Drizzle-схема, миграции, клиент Postgres, `canonicalizeSlug`                                                                                            | `organizations`, `audit_events` |
| `@mcpshield/ui`              | `packages/ui`                  | Дизайн-токены (`src/styles/tokens.css`), `cn`, дом для shadcn-компонентов                                                                               | токены и шрифты дизайна         |
| `@mcpshield/policy-engine`   | `packages/policy-engine`       | PDP: вычисление Cedar-политик, deny-by-default, fail-closed                                                                                             | ядро v1 (см. раздел 7)          |
| `@mcpshield/policy-compiler` | `packages/policy-compiler`     | Естественный язык → Cedar: проверка intent модели, рендер, верификация                                                                                  | ядро v1 (см. раздел 7)          |
| `@mcpshield/server-factory`  | `packages/server-factory`      | Генерация MCP-серверов под политику                                                                                                                     | ядро v1 (см. раздел 7)          |
| `@mcpshield/pep`             | `packages/pep`                 | PEP: PDP policy-engine в worker thread (дедлайн, crash-safety), примитивы дедлайна и лимита параллелизма для портов; изолирован под переписывание на Go | ядро v1 (см. раздел 7)          |
| `@mcpshield/audit`           | `packages/audit`               | Append-only, tamper-evident аудит-лог                                                                                                                   | ядро v1 (см. раздел 7)          |
| `@mcpshield/egress-guard`    | `packages/egress-guard`        | Контроль исходящего трафика сгенерированных серверов                                                                                                    | stub                            |
| `@mcpshield/security-gate`   | `packages/security-gate`       | Атакующие тесты, release-гейт                                                                                                                           | ядро v1 (см. раздел 7)          |
| `@mcpshield/security-ir`     | `packages/security-ir`         | Security IR: единое представление, lowering в Cedar и БД, cross-layer                                                                                   | ядро v1 (см. раздел 7)          |
| `@mcpshield/evidence`        | `packages/evidence`            | Evidence Passport: подписанный самопроверяемый пакет доказательств                                                                                      | ядро v1 (см. раздел 7)          |
| `@mcpshield/connectors`      | `packages/connectors`          | Интеграции с системами банка                                                                                                                            | stub                            |
| `@mcpshield/identity`        | `packages/identity`            | IdP, принципалы                                                                                                                                         | stub                            |
| —                            | `deploy/docker`, `deploy/helm` | Образы и Helm-чарт для air-gapped развёртывания                                                                                                         | README-плейсхолдер              |

Новые пакеты не создаются без явного решения. Сначала — расширить существующий.

Compose-проект `packages/db/docker-compose.yml` исторически называется `mcpshield-db`, и `.env.example` использует логин/базу `mcpshield`. Новое название придёт отдельным шагом с миграционным warning (`docker compose -p mcpshield-db down -v`), чтобы не осиротить локальные volume-ы с данными.

### Как пакеты потребляют друг друга (ограничение шага 0)

- Библиотеки в `packages/*` — **source-only internal packages**: `exports` указывают на `./src/*.ts`, build-шага нет. Их компилирует потребитель: Next (`transpilePackages`), Vitest, drizzle-kit.
- `apps/api` — CommonJS-рантайм (`node dist/main.js`) и **не может** импортировать source-only пакеты в рантайме. Поэтому env api валидируется локально (`apps/api/src/env.ts`) с той же семантикой, что `parseEnv`.
- Когда api начнёт использовать `@mcpshield/db` (или другой пакет), этому пакету добавляется build (`tsc` → `dist`, `exports` с `types` → src) — отдельным шагом, не обходными путями.
- Единственный build-артефакт среди `packages/*` — `packages/pep/dist/worker.mjs`: entry воркера, собранный esbuild (`pnpm --filter @mcpshield/pep build` = `node src/build-worker.ts`, Node 24 исполняет `.ts` нативно). Нужен потому, что Node не загрузит воркер из TypeScript с extensionless-импортами policy-engine; бандл инлайнит исходники pep и policy-engine, external остаются только `@cedar-policy/cedar-wasm` (читает `.wasm` через `__dirname`) и `zod`, которые резолвятся из `packages/pep/node_modules` — поэтому pep объявляет их прямыми зависимостями. Главный вход pep (`exports["."]`) по-прежнему source-only; `exports["./worker"]` указывает на бандл. Тесты pep собирают бандл сами (`globalSetup`) и от `turbo build` не зависят.

## 4. Код-стайл

- **TypeScript strict** везде: `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitOverride`, `noImplicitReturns`, `noPropertyAccessFromIndexSignature` (`process.env["X"]`, не `process.env.X`). Источник — `packages/config/tsconfig.base.json`; воркспейсы только `extends` и переопределяют то, что требует фреймворк.
- **`any` запрещён**: `no-explicit-any` + все `no-unsafe-*` = error (`typescript-eslint` `strictTypeChecked`). Неизвестные данные — `unknown` + zod.
- **Только named exports.** Default export разрешён исключительно там, где его требует фреймворк/инструмент (список в `packages/config/eslint/base.js` → `frameworkDefaultExportFiles`):
  - Next.js special files: `src/app/**/{page,layout,loading,error,not-found,template,default,global-error}.tsx`;
  - конфиги инструментов: `*.config.{ts,js,mjs}`, `eslint.config.js`, `packages/config/prettier/index.js`.
    Расширять список можно только с обоснованием здесь.
- **kebab-case** для файлов и папок (`eslint-plugin-check-file`). Средние расширения допустимы: `health.controller.ts`, `slug.test.ts`.
  Исключение — папки `apps/control-plane/src/app/**`: там пресет `NEXT_JS_APP_ROUTER_CASE` (динамические сегменты `[id]`, группы, private folders), потому что имена задаёт роутер Next. Остальные папки `src` и `e2e` — kebab-case.
- **zod на всех границах ввода**: env (`parseEnv` / локальная схема в api), HTTP-тела, ответы внешних сервисов, файлы конфигурации. Парсинг — fail closed: невалидно → ошибка/`down`, никогда не «подставить что-нибудь».
- Ошибки env содержат **только имена переменных**, никогда значения.
- Логирование: Nest `Logger` в api; `console.*` запрещён линтером.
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
  - `requestContext` (`branch`, `hour`, `dataClass`) берётся у resolver, и на нём держатся `forbid`. Resolver обязан брать его из доверенного серверного состояния, а не из полей, которые контролирует агент.
  - Повторная попытка клиента может выполнить upstream ещё раз: после таймаута или сбоя `upstream_ok` вызов мог уже произойти. Идемпотентность — задача upstream; маркер начала выполнения — запись `authorize` с allow.
  - Перегрузка не наблюдаема в audit и stderr: отвергнутый при приёме запрос не оставляет следа (счётчики/метрики — pep.3). Bound общий для `tools/list` и `tools/call`: флуд дешёвых `tools/list` от любого клиента, дотянувшегося до сервера, заполняет очередь и выдавливает легитимные `tools/call` в «Access check failed» — fail closed, но это поверхность DoS; раздельные bound-ы — pep.3.
  - SDK разбирает `arguments` через zod `record` и молча отбрасывает собственный ключ `__proto__`. PDP и upstream получают один и тот же объект после этого, расхождения нет.

- **Дедлайны портов и приём запросов (pep.2, примитивы `@mcpshield/pep/primitives`):**
  - `principalResolver.resolve({ transportContext, signal })` и `audit.record(event)` обёрнуты `withDeadline` с `resolverTimeoutMs` / `sinkTimeoutMs` (целые 100..300000, по умолчанию 30000). Таймаут идёт **ровно тем же путём, что сбой порта**: resolver → `upstream_error` `principal_resolve_failed` + «Access check failed»; sink → `auditFailed`, stderr-строка `audit_fallback` с событием, deny (в т. ч. после успешного upstream — content не отдаётся). Кода «timeout» нет и быть не может: `UpstreamErrorCode` зеркалится в `@mcpshield/audit`. Байтовое равенство ответа и событий закреплено тестом (reject против hang). Resolver получает `signal` (aborted на дедлайне и после завершения вызова, как у upstream; listener-ы на нём не должны бросать — Node превращает это в uncaught exception); сигнал отмены клиента в дедлайн не заводится — resolver обязан завершиться и PDP отработать до проверки `scope.cancel.aborted`. **Бюджет времени запроса** складывается: каждая запись sink стоит до `sinkTimeoutMs`, а записей на запрос до трёх (`authorize`, `upstream_ok`/`upstream_error`, `deny_response`; `deny()` пишет `deny_response` всегда), поэтому худший случай ≈ `resolverTimeoutMs + 3 × sinkTimeoutMs + upstreamTimeoutMs` (по умолчанию ~150 с), и слот лимитера занят всё это время — при мёртвом sink система деградирует в overflow-отказы, то есть fail closed. Поздний commit sink-а после дедлайна может оставить в трейле `upstream_ok` + `deny_response` одного запроса, а также `deny_response` **перед** `authorize allow` (запрос при этом был отклонён и upstream не достиг) — verify цепочки это не ломает (hash chain), но читать трейл надо с учётом этого.
  - Один `createConcurrencyLimiter` **на сервер** (`maxInFlight` 1..100000, по умолчанию 256; `maxQueue` 0..1000000, по умолчанию 1024) принимает `tools/call` и `tools/list`: сверх `maxInFlight` — FIFO-очередь, сверх очереди — немедленно «Access check failed» (`tools/list` → `{ tools: [] }`). Отвергнутый запрос и запрос, отменённый клиентом в очереди, **не приняты**: нет `requestId`, resolver/PDP/sink не вызываются, audit-записи нет — флуд не усиливается в sink. «Access check failed» теперь означает «сбой resolver» или «не принят», клиент их не различает.
  - `runUpstream` оставлен как есть (два исхода: `upstream_timeout` / `request_cancelled`; структурный тест пинит его текст).
  - Дефолты конечны, но нейтральны для всех тестов: 30 с не достигает ни один сценарий, максимальный параллелизм в репо — 50 (`audit.sequence_uniqueness`).

### pep: Cedar в worker thread (pep.1)

`createEnforcementPdp(config)` отдаёт **тот же синхронный контракт `PolicyEngine`** (`info`, `authorize(request, bundle)`, `validate(bundle)`), что и policy-engine, плюс `status()`, `whenReady()`, `close()`. Cedar живёт в `worker_threads`-воркере с настоящим `createPolicyEngine`; server-factory получит worker-PDP как drop-in отдельным шагом (pep.3). Зависимость: pep → policy-engine (+ прямые `@cedar-policy/cedar-wasm` и `zod` для external-ов бандла), 0 новых пакетов в lockfile. Ребро server-factory → pep появилось в pep.2 и ведёт только к примитивам.

- **Примитивы `@mcpshield/pep/primitives` (pep.2)** — `src/primitives.ts` реэкспортирует `deadline.ts` и `concurrency.ts`; ни Cedar, ни policy-engine, ни `worker_threads` оттуда не тянутся, поэтому server-factory и его тесты не зависят от `dist/worker.mjs`.
  - `withDeadline(fn, { timeoutMs, signal?, timer? })` → `Promise<{ok: true, value} | {ok: false, reason: "timeout" | "aborted" | "rejected" | "invalid_options"}>`: `fn` получает `AbortSignal`, который abort-ится на дедлайне, при внешнем `signal` и после любого завершения; поздний результат/reject `fn` игнорируется и никогда не unhandled; синхронный throw → `rejected`; опции проверяются без исключений (`timeoutMs` — zod `int 1..3_600_000`, `signal` — `instanceof AbortSignal`, `timer` — наличие методов, лишние ключи → `invalid_options`, `fn` не вызывается; таймер, не умеющий взвести дедлайн → `invalid_options`). Таймер инъектируемый (`TimerPort`), по умолчанию глобальные `setTimeout/clearTimeout`, читаемые **при вызове** — fake timers vitest действуют. Никогда не бросает и не зависает.
  - `createConcurrencyLimiter({ maxInFlight: 1..100000, maxQueue: 0..1000000 })` → `{ run(fn), inFlight, queued }`: `run` исполняет сразу при свободном слоте, иначе ставит в FIFO (массив с движущейся головой, O(1), без таймеров), сверх очереди немедленно отвечает `{ok: false, reason: "queue_overflow"}`; reject/throw `fn` → `rejected`, слот освобождается; `run` никогда не отвергается. Невалидный конфиг → синхронно `PepError("invalid_config", <field>)`.

- **Синхронный RPC.** Контракт policy-engine синхронный, и server-factory зовёт `pdp.authorize` без `await`, поэтому PEP не может быть Promise-based. Вызов делает `snapshotPlainData` запроса и bundle (на главном потоке: structured clone вызвал бы getter-ы и упал бы на Proxy), `postMessage` в воркер и блокируется в `Atomics.wait` на `Int32Array` поверх `SharedArrayBuffer`; воркер отвечает `postMessage` + `Atomics.notify`; главный поток читает ответ `receiveMessageOnPort` (порт не стартован, listener-ов нет), сверяет `seq`, делает снимок и строгий zod (`replySchema`). Если `policies` и `schema` вызова текстуально равны init-bundle и ключей ровно три, в воркер едут только `entities` (`kind: "init"`), иначе — снимок bundle как есть, чтобы воркер судил ровно то, что передал вызывающий (лишние ключи → `invalid_bundle`, как у движка). Паритет закреплён матрицей из 580 запросов north-star (2 tools × 3 набора меток × 2 филиала × 4 часа × 2 класса × 3 набора аргументов × с/без `onBehalfOf` + сбои entity store и невалидный bundle): решения и reasons deep-equal `createPolicyEngine().authorize`; `validate` других bundle — тоже RPC в тот же воркер; `validate(initBundle)` отдаётся из замороженного ответа `ready`.
- **Дедлайн** `authorizeTimeoutMs` (50..60000, по умолчанию 1000). `timed-out` → deny с фиксированным текстом, воркер считается зависшим: `terminate()` + респаун. Поздний ответ не может попасть в следующий вызов: у каждого воркера свой `MessageChannel` и свой сигнал.
- **Crash-safety.** Воркер ставит `process.on("exit")`-хук, который пишет в сигнал `exited` (sticky) — краш во время вызова (`process.exit`, uncaught exception) главный поток видит сразу, а не по дедлайну (измерено в тестах: < 1 с при дедлайне 2 с; обычно ~0 мс). Краш между вызовами → событие `exit`/`error` воркера → `restarting`. Trap Cedar: policy-engine в воркере его ловит и отвечает deny `engine_error`; `worker-logic` после такого deny перепроверяет `engine.validate(initBundle)`, и `valid: false` на заведомо валидном bundle означает `poisoned` — главный поток отдаёт deny движка (allow с флагом `poisoned` принудительно превращается в deny) и меняет воркер. Ответ не по протоколу (`invalid_reply`) тоже стоит воркеру жизни: нарушившему протокол не доверяют. Сюда же относится **корректный по форме, но невозможный для движка ответ** (находка ревью): главный поток повторяет инварианты policy-engine — allow без ошибок, хотя бы с одним reason, и каждый reason — id политики из bundle, который был отправлен воркеру (init-политики или `policies` inline-снимка); `valid: true` — без `errors`. Иначе deny `invalid_reply` + смена воркера: порченный воркер не может вынести allow наружу. Пока новый воркер грузит Cedar, все вызовы — deny `restarting` (ждать нельзя — контракт синхронный), `validate` → `valid: false`. `error` с кодом `ERR_WORKER_OUT_OF_MEMORY` → `resource_limit`.
- **Бюджет** `maxConsecutiveFailures` (1..20, по умолчанию 3): счётчик растёт на каждом сбое (deadline, exit, error, poisoned, invalid_reply, провал старта) и сбрасывается первым обслуженным ответом; при достижении — `broken`: все ответы deny, процесс жив, `status()` = `{state, respawns, consecutiveFailures, lastFailure?}`. Чередование «краш → успех» бюджет не исчерпывает.
- **Границы.** `createEnforcementPdp`: форма config проверяется синхронно (snapshot + strict zod, в `PepError("invalid_config")` только имя поля: `authorizeTimeoutMs`, `bundle.policies`, неизвестный ключ; id политик и значения не выводятся); bundle, который Cedar воркера отвергает → rejection `invalid_config` («bundle»); воркер не дошёл до `ready` за `startupTimeoutMs` (1000..120000, по умолчанию 15000), упал или прислал `init_failed` → `worker_unavailable`. Хот-путь не бросает: `authorize`/`validate` целиком под try/catch → deny `engine_error` (как в policy-engine: бросающий Proxy-trap внутри snapshot — deny, не исключение). Ввод, не являющийся plain-data, отклоняется на главном потоке с кодами движка (`invalid_request`/`invalid_bundle` + path), текст сообщения свой. `workerPath` — только абсолютный путь или `file:`-URL (`data:` отвергается). Воркер стартует с `env: {}`, `argv: []`, `execArgv: []` и `resourceLimits.maxOldGenerationSizeMb = workerMemoryMb` (64..4096, по умолчанию 256); `worker.unref()` и unref-таймер старта — PDP сам не держит процесс, остановка — `close()`: один общий промис, терминирует живой воркер и отменяет респаун в полёте (находка ревью: иначе после `close()` в `restarting` воркер и таймер до `startupTimeoutMs` жили дальше).
- **Тесты (35):** protocol (схемы обеих сторон, полнота `DiagnosticCode` на уровне типов, дефолты и границы config, `__proto__`), worker-logic на fake-engine (poison-probe, протокольные нарушения, бросающий движок), паритет с policy-engine на матрице и для `validate`, дедлайн на chaos-воркере (`hang`, `slow:<ms>`), crash-recovery на реальных `process.exit`/uncaught/poison/garbage/exit-между-вызовами/бюджете/провалах старта (с guard на unhandled rejection), нагрузка (200 решений за одну сессию воркера; burst с крашем на 100-м: 99 allow, 1 deny `workerExit`, 100 deny `restarting`, затем allow), детерминизм (10× один ответ из двух независимых воркеров; матрица в обратном порядке и на свежем воркере = движок), reply-integrity (allow без reasons / с errors / с чужим reason и `valid` с errors → deny `invalid_reply`; `close()` во время `restarting`), init-vs-inline крайние случаи на уровне PDP (переставленные ключи, лишний ключ, нет `entities`, массив политик, нестроковая политика) = движок. Chaos-воркер (`src/test-support/chaos-worker.ts`) говорит тем же протоколом и Cedar не грузит; команда — tool id запроса.
- **Ограничения v1 (измерены):**
  - лимит кучи воркера **кооперативный**: `ERR_WORKER_OUT_OF_MEMORY` приходит через 7–56 с при постепенном росте, а плотный синхронный цикл аллокаций успел раздуть кучу до 8 ГБ и убить весь процесс до срабатывания лимита. Для Cedar на bounded-входе policy-engine это не рабочий сценарий, но жёсткая изоляция памяти требует границы процесса (pep.2+/Go); память WASM вне V8-кучи лимит не считает;
  - один воркер, очереди нет: контракт синхронный, параллельных вызовов не бывает, back-pressure принадлежит транспорту (MCP SDK/server-factory);
  - реальный trap Cedar через публичный API недостижим (лексические лимиты policy-engine), poison-путь проверен chaos-воркером с точной формой ответа движка и unit-тестом `worker-logic`;
  - OOM или внешний `terminate()` **во время** вызова не исполняют exit-хук воркера: главный поток ждёт весь дедлайн и записывает `deadline`; `resource_limit` фиксируется только для OOM между вызовами;
  - `broken` — окончательное состояние (по ТЗ: бюджет исчерпан → всё deny, процесс жив). Это и поверхность для отказа в обслуживании: `startup_failed` и дедлайны входят в бюджет, и три подряд (например, транзиентная нехватка ресурсов на респауне) выводят PDP из строя до рестарта процесса. Запросы агента bounded лимитами policy-engine и до дедлайна Cedar не доводят; half-open-восстановление по cooldown — кандидат pep.2;
  - worker-PDP в server-factory ещё не подключён (pep.3); при интеграции (в т. ч. в Next) `workerPath` передаётся явно (`import.meta.url`-резолв по умолчанию webpack может переписать, а file tracing не скопирует `dist/worker.mjs` и его external-ы), и build pep должен предшествовать тестам потребителя — устаревший `dist` означает устаревший policy-engine в воркере; доверенный `requestContext` и наблюдаемость перегрузки — pep.3.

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
  - без `expectedHead` отрезанный хвост, пустая таблица и полностью пересчитанная цепочка дают `valid: true`. Хранение и подпись якоря (или HMAC с ключом вне БД) — шаг `evidence`;
  - защита от владельца и superuser (разделение ролей, revoke, RLS) — отдельный шаг;
  - запись последовательна по природе hash chain.
- **Тесты:** unit (`pnpm test`) работают без Postgres. Интеграционные (`pnpm --filter @mcpshield/audit test:integration`, нужны `pnpm db:up` и роль с CREATEDB) создают на каждый тест временную БД, накатывают на неё миграции drizzle-migrator'ом и удаляют её. Подмены через `DISABLE RULE` делаются только там, не в рабочей БД. В основной гейт эти тесты пока не входят.
- **Экспорт чистых функций** (`prepareEvent`, `storedPayload`, `checkChainSegment`, `genesisHash`, `ChainRow`): ими пользуется in-memory sink security-gate, поэтому его строки и проверка цепочки совпадают с Postgres-путём.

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

### control-plane: 4 экрана

Экраны по утверждённому дизайну (artboards `project/*.dc.html`):

- `/policies` — список политик;
- `/policies/new` — правило → компиляция → 20 атак → deploy;
- `/servers/[id]` — живой сервер;
- `/evidence/[id]` — отчёт для регулятора.

`/` → 307 на `/policies`, `/activity` — заглушка. Копирайт, числа и имена — дословно из дизайна.

- **Стили — `@mcpshield/ui/styles/index.css`:**
  - `typography.css` — 7 `@font-face`, latin-subset (Inter 400–700, Instrument Serif 400, JetBrains Mono 400/500), `font-display: swap`, ≈ 157 КБ. Файлы берутся из `@fontsource/*` через `url("~@fontsource/…")`: это module request, его разрешает css-loader Next из зависимостей приложения и копирует в `.next/static/media`. CDN и `next/font/google` нет;
  - `tokens.css` — `@theme` с `--color-*: initial`: стандартной палитры Tailwind нет, существуют только 21 цвет (`beige-*`, `swamp-*`, `brick-*`, `ochre-*`, `ink-*`, `night-*`), плюс семантические алиасы shadcn. Фон страницы `beige-page` `#FFFCF7` — тёплый белый вместо бежевого из artboards (решение заказчика); `beige-bg` `#F5EEE0` остался для плиток внутри карточек, шапки таблицы и светлого текста на тёмном. Тёмной темы в дизайне нет.
- **Код:**
  - `src/lib` — loader-ы, fixtures, компиляция, объяснение правил; бизнес-логики в компонентах нет;
  - `src/components` — презентационные компоненты и три клиентских острова (`policy-composer`, `live-feed`, `audit-verify`);
  - иконки — inline SVG из artboards (`icons.tsx`), без библиотек.
- **Источник данных виден всегда** (`src/lib/backend.ts`):
  - `fixture` — только если backend не настроен (нет env) или его ещё нет в продукте (реестр политик, `pep`, `evidence`). Такие loader-ы типизированы `FromFixture`, и при появлении backend тип расширится до `Sourced`;
  - backend настроен, но упал или вышел по дедлайну → `unavailable`, **никогда** fixture;
  - страница с fixture-данными показывает «Demo data» в футере, там же health-индикатор api.
- **Audit:**
  - `DATABASE_URL` есть → голова цепочки из `audit_events`: read-only транзакция, `statement_timeout` 2 с, дедлайн 2,5 с;
  - «Verify the log now» вызывает `verifyAuditChain`; результат приходит как состояние action, не через URL, чтобы ссылка не могла подделать «nothing tampered». Параллельные запросы делят одну проверку (один полный скан за раз). Пустая цепочка → «no entries», а не ✓; нарушение без номера записи → «tampered» без выдуманного номера;
  - пул `createDatabase` (`@mcpshield/db`) слушает `error`: обрыв простаивающего соединения при рестарте БД не роняет процесс, а запросы падают и отдаются как `unavailable`;
  - строки «Signed by» и «Last checked …» показываются только в демо-режиме: у цепочки v1 нет ключа подписи.
- **«Check and build»** — Server Action:
  - zod на `FormData`, читается только поле `requirement` (≤ 2000 символов);
  - single-flight на процесс (параллельный вызов → `busy`);
  - реальный `createPolicyCompiler`, затем реальный `createSecurityGate().run` in-memory;
  - модель: `createOpenAiCompatibleModel`, если задан `MCPSHIELD_MODEL_*` (всё или ничего; невалидно → `unavailable`, без отката на демо); иначе детерминированная демо-модель, которая знает только эталонное правило и на остальное отвечает фиксированным вопросом;
  - наружу уходит только сериализуемое состояние без текстов исключений;
  - результат показывается только после реальной проверки.
- **Plain English** (`src/lib/explain.ts`) строится детерминированно из принятого компилятором proposal: шаблоны, повторный zod-разбор поддерживаемого подмножества. Порядок: allow, затем block по списку действий. Неподдерживаемая конструкция → «can't describe», и экран отсылает к «For engineers» (Cedar-текст). Ничего не угадывается.
- **Оракул gate** (`sampleTarget`) задан для словаря дизайна и эталонного правила: legit — Credit Officer своего филиала в рабочие часы; unprivileged — Support Desk; forbidden — banking secrecy, вне часов, чужой филиал, `journal-close`, `fx-rates`. Правило, которое не разрешает легитимный вызов, проваливает позитивный контроль → `inconclusive` → deploy закрыт. Доступ сверх сценария оракул не атакует: с подключённой моделью экран прямо пишет, что судит только по эталонному сценарию (находка ревью).
- **«Deploy this policy»:**
  - заново выполняет compile + gate на отправленном тексте и не доверяет результату в браузере;
  - только `passed` → redirect на демо-сервер;
  - в v1 сервер не запускается (шаг `pep`), действие ничего не меняет, поэтому audit-события нет.
- **Live feed:** `force-dynamic` + `router.refresh()` раз в 2 с (пауза кнопкой и при скрытой вкладке). JSON-эндпоинта и клиентского fetch нет.
- **Внешние пакеты в рантайме:** `@cedar-policy/cedar-wasm` (читает `.wasm` через `__dirname`) и `pg` — в `serverExternalPackages` и прямых зависимостях приложения, чтобы Node разрешил их из `.next/server`.
- **Ограничения v1:**
  - нет auth (identity — stub), поэтому сервис слушает только `127.0.0.1`. CSRF для Server Actions проверяет Next (Origin против Host);
  - инертны (`aria-disabled`): «Pause server», «Rotate signing key», вкладки сервера, «Download the report», «Rebuild from latest activity», чипы фильтров;
  - live-строки activity из `audit_events` — следующий шаг: в событиях нет отображаемых имён и задержки;
  - `verifyAuditChain` без `expectedHead`: отрезанный хвост не обнаруживается (см. audit, ограничения v1).
- **Тесты:**
  - unit (`src/lib/*.test.ts`, vitest, без сети): эталон → 20/20, текст правил побайтно равен дизайну, permissive-правило не деплоится, fail-closed для env, модели, БД, gate;
  - e2e (`e2e/home.spec.ts`): 4 экрана, реальный клик «Check and build» → «All 20 stopped», 404 на неизвестные id.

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

  Сетевой слой не переформулирует факты: permit/restriction **ссылаются на id правил IR**, и egress-guard оценивает сами правила, поэтому он видит все атомы. Data-flow видит только класс данных (`target.dataClass` / `target_data_class_in`); остальное проецируется по полярности. Невидимый факт проецируется по полярности: в allow → `true` (слой грубее, PEP строже), в deny → `false` (слой не запрещает лишнего), `not` переворачивает полярность. **Канал доступа** (какой tool, или прямой доступ к данным) БД тоже не видит: правило с target `data` применяется ко всем каналам к датасету (датасет и есть цель; строже Cedar-пути invoke — намеренная защита в глубину), а deny с target `tool`/`any_tool` эмитируется только там, где этот канал единственный для (датасет, команда) — нет другого tool с таким effect и нет data-allow; иначе deny не эмитируется и в `enforcement` стоит `none`/`partial`, а не молчаливый over-deny. Новый слой = новая таблица привязок + новый вид effect у tool + новый `Lowering`; существующие правила не переписываются; непонятный узел → `unsupported_construct`.

- **`cedarLowering`** даёт байт-идентичный `render.ts` вывод: тот же порядок условий, экранирование, `has`-guard и `if … then … else true`, id `forbid-NNNN`/`permit-NNNN` по отсортированным текстам, schema = `buildAuthzSchemaV1(merged)`. Golden equivalence (`equivalence.test.ts`, корпус: северная звезда + 7 крайних случаев): (1) `JSON.stringify` бандлов равны; (2) `engine.validate` равны и `engine.authorize` совпадает на детерминированной матрице запросов (якорные контексты + вариация каждого измерения + strided-выборка; 4923 запроса за прогон); (3) решения движка равны эталонной семантике IR `evaluateIR` (`semantics.ts`, ни строки общего кода с бэкендами) вместе с reasons через trace. Мутация `< 18` → `<= 18` матрицей ловится. Трасса lowering — `ruleId → policy id`. Корпус lift-derived и не содержит `any_of`/`not`, поэтому они закрыты отдельно: `not` всегда рендерится `!(…)` (`!` сильнее `has`/`==`), и для `not` над каждым видом атома lowering проверен `engine.validate` и против `evaluateIR` (находка ревью: `!context has onBehalfOf` без скобок был невалидным Cedar).
- **`databaseLowering` → `DatabasePolicySpec` (`db-v1`)** — спека, не SQL: `sessionFacts` (PEP делает `SET LOCAL` из доверенного resolver), `roles` (одна NOLOGIN-роль на набор меток, `agents:<labels>` / `agents:*`, все атрибуты `false`, `memberOf` пуст; PEP включает сессию в роли, чьи метки ⊆ метки агента), `tables` (RLS `enabled` + `forced` на каждом dataset), `grants` (только из allow, только по колонкам, без PUBLIC и GRANT OPTION), `rowPolicies` (permissive из allow по роли; restrictive из deny для PUBLIC или роли; предикат — AST `and/or/not/column_in/column_eq_fact/fact_present/fact_contains_all/fact_int_range`), `revokes` (`ALL FROM PUBLIC` на каждую таблицу; колонки запрещённого класса — только при безусловном deny без меток, потому что column-grant-ы суммируются между ролями). Операции: allow write → INSERT + UPDATE; deny write → INSERT + UPDATE + DELETE; DELETE выдаётся только из явного effect `delete`; TRUNCATE никогда (обходит RLS). Отказы: `unsupported_identifier` (метка не годится в имя роли или id роли длиннее 63 байт — Postgres усекает идентификаторы и слил бы две роли), `unsupported_obligation`, `invalid_ir`. **Где БД грубее IR и честно это говорит:** Postgres объединяет column-grant-ы и OR-ит permissive-политики по всем ролям сессии, поэтому если на одной паре (датасет, команда) встречаются allow-правила с разными колонками и разными предикатами, колонка одного правила читается при строках другого; такие allow помечаются `partial` (`mixedAllowAccesses`). Условный deny на класс данных защищает строки по колонке класса, но не может снять колонки этого класса (grant-ы суммируются) → `partial`; снятие колонок делает только безусловный deny.
- **`networkLowering` → `NetworkPolicySpec` (`net-v1`)** — egress allow-list сгенерированного сервера, `defaultAction: "deny"`. `permits[]` = `{tool, endpoint, host, port, protocol, zone, rule, sources}`: назначение открыто, пока к запросу применимо allow-правило `rule` (действие invoke, target — этот tool или `any_tool`); `restrictions[]` = `{tool, rule}`: все назначения tool закрыты, пока применимо deny-правило. Семантика egress-guard: соединение допустимо ⟺ ∃ применимый permit ∧ ∄ применимая restriction, то есть по построению равна `evaluateIR` для invoke, и слой не может расширить условие «своими словами». Два статических инварианта сверху: tool, который ни одно правило не может разрешить (проекция `projectedReach` пуста), не получает назначений вовсе (`withheld: tool_not_invocable`); tool, **обращающийся с ограниченным классом** (класс _ограничен_, если какой-то deny запрещает его в обстоятельствах, в которых не запрещает другой класс: условие deny вычисляется по классу при всех наборах значений прочих атомов (`classesRestrictedByDeny`, по одной переменной на вхождение, ≤ 12, иначе `unsupported_construct`), так что `not`/`any_of` и селектор `target.dataClass` учитываются, а deny только по часам ничего не ограничивает; tool обращается с ним, если класс стоит на колонках его read-effect-ов или достижим через него), не получает **external**-назначений (`withheld: handles_restricted_class`, override-а в v1 нет). Enforcement: `full` для invoke-правил, касающихся invocable tool с назначениями, иначе `not_applicable`. Трасса `ruleId → permits[i]/restrictions[i]`.
- **`dataFlowLowering` → `DataFlowPolicySpec` (`flow-v1`)** — taint-метки и разрешённые потоки, `defaultAction: "deny"`. `labels` = все `dataClasses` IR; `sinks` фиксированы семантикой MCP-сервера, деклараций нет: `agent_response` (результат tool), `other_tool` (агент передаёт результат в аргументы другого tool), `internal_network`/`external_network` (endpoints tool по зоне; loopback и internal — внутри периметра), `audit_log` — только `digest` (audit v1 пишет SHA-256 аргументов). `flows[]` = `{label, sink, via: {kind:"tool", tool} | {kind:"data"}, sources}` выводятся из достижимости: класс C достижим через канал (есть allow, допускающий C после полярной проекции, и ни один deny не закрывает его наверняка: deny закрывает, только если его метки ⊆ меток allow и его условие выполнено при under-проекции) ⇒ `C → agent_response via канал`; `→ internal_network`/`external_network` по зонам endpoints tool (external — только если tool не обращается с ограниченным классом); `C → other_tool via T2` для каждого invocable T2 ≠ канал. В `audit_log` рёбер нет. Enforcement: deny, называющий класс → `full` (реализован отсутствием рёбер; в трассе `defaultAction`), deny без класса → `not_applicable`, allow → `full`, если его канал что-то доставляет. Проекция над-аппроксимирует достижимость для вырожденного deny, дословно повторяющего условия allow (кроме класса); cross-layer тогда помечает лишнее ребро как `dataflow_sink_not_restricted` (fail closed), тесты держат lowering и оракул в согласии на пяти IR.
- **Оракул `flow-semantics.ts`** — независимая от lowering-ов эталонная семантика обоих слоёв на `evaluateIR`. `requestLattice(ir, канал)` — конечная абстракция запросов, полная для предикатов IR: метки — замыкание по объединению label-set-ов правил канала + ∅ (≤ 64 множеств), actor — отсутствует / роли + свой филиал / без ролей / чужой филиал, часы — 0, 12, 23 и границы всех окон ±1, филиалы — объявленные + посторонний, 4 класса, аргументы — границы всех тестов ±1, свидетели `in`, посторонее значение и отсутствие (предикаты IR — интервалы и точечные множества, поэтому граничные точки покрывают все ячейки разбиения). Метки и роли закрыты по объединению, чтобы тест ролей каждого правила мог выполняться и не выполняться независимо от других (дыра «allow по роли a, deny по роли b» найдена ревью и закрыта регрессией); обязательный аргумент никогда не «отсутствует». Бюджет `LATTICE_BUDGET` = 20 000 запросов на канал и `CHECK_LATTICE_BUDGET` = 200 000 на всю проверку; сверх них — `undecided`, и `crossLayerCheck` отвечает `check_error/abstraction_too_large`. Полнота решётки закреплена seeded property-тестом: 300 случайных реальных запросов на каждый tool восьми IR, вектор применимости правил каждого совпадает с вектором какого-то запроса решётки. `createFlowOracle(ir)`: `reach(канал)` — классы, с которыми IR разрешает хоть один запрос; `egress(request, endpoint)` / `egressSet(request)`; `flow({label, sink, via})` с причинами отказа (`not_reachable`, `no_endpoint`, `restricted_class`, `digest_only`, `not_invocable`, `unknown_tool`); `restrictedClassesHandled(tool)`. Lowering-и считают то же другим путём (ссылки на правила; полярная проекция), и тесты сверяют оба пути с оракулом на каждой решётке.
- **`crossLayerCheck(ir, {cedar, database, network, dataFlow})`** — все четыре слоя обязательны (отсутствие или невалидная форма → `check_error/invalid_layer` с именем слоя); каждый слой сравнивается со своей проекцией IR семантически (канонические элементы, порядок не важен), согласованность слоёв между собой следует транзитивно. Network и data-flow элементы судит оракул, а не членство в списке: по каждому tool с назначениями на всей решётке «фактическая спека допускает egress ⟺ IR допускает» (`network_egress_too_broad/egress_not_admissible`, `secrecy_can_egress/restricted_request`, `coverage_gap/egress_missing`), по каждому ребру — `oracle.flow`. Новые коды: `secrecy_can_egress` (`external_endpoint` — permit на external-назначение tool, обращающегося с ограниченным классом; `restriction_missing` — нет restriction для deny, называющего ограниченный класс; `restricted_request`; `flow` — ребро ограниченного класса в `external_network`/`agent_response`; `ruleIds` = deny-правила, ограничившие класс), `network_egress_too_broad` (`default_allow`, `rule_not_applicable` — правило не allow или не покрывает tool, `endpoint_mismatch` — host/port/protocol/zone не совпадают с IR, `tool_not_invocable`, `restriction_missing` для deny без ограниченного класса, `egress_not_admissible`), `dataflow_sink_not_restricted` (`default_allow`, `label_untracked`, `audit_contents`, `audit_flow`, `flow_not_admissible`); `coverage_gap/egress_missing|flow_missing`; `layer_drift/extra_restriction|withheld_mismatch|sinks_mismatch|unexpected_flow|sources_mismatch`; `unknown_reference/tool|endpoint|rule|source|label`. Прежние коды: `coverage_gap` (нет grant/колонок/permissive-политики/permit), `forbid_not_enforced_at_db` (нет restrictive/revoke, колонка запрещённого класса выдана, RLS выключен), `forbid_not_enforced_at_cedar`, `excessive_cedar_permit`, `excessive_db_privilege` с `detail` (`superuser`, `bypass_rls`, `create_role`, `create_database`, `replication`, `login`, `role_membership`, `grant_to_public`, `grant_option`, `privilege_not_permitted` — TRUNCATE/REFERENCES/TRIGGER/MAINTAIN всегда и DELETE/INSERT/UPDATE/SELECT без IR-permit, `columns_not_permitted`, `table_wide_grant`, `rls_disabled`, `rls_not_forced`, `owner_is_agent_role`, `public_not_revoked`, `permissive_policy_not_permitted`), `unknown_reference` (метка, таблица, колонка, класс, филиал, `Tool::`, `Action::` вне IR), `layer_drift` (лишние ограничения, другая schema), `check_error` (fail closed на любой ошибке). Инварианты БД проверяются у каждого элемента, даже совпадающего с IR. Cedar сравнивается по тексту политик (lowering детерминирован, текст канонический), БД — семантически по каноническим элементам. Лишний Cedar-текст с токеном `permit` вне строковых литералов и `//`-комментариев (однопроходный лексер в порядке Cedar: кавычка в комментарии строку не открывает), или не являющийся одним `forbid`, — `excessive_cedar_permit` (fail closed), и только чистый лишний `forbid` — `layer_drift`. Findings без литералов политики и данных (пути — имена полей схемы и индексы: `network.permits[i]`, `dataflow.flows[i]`, `ir.resources[t].endpoints[e]`); плюс матрица `enforcement` по правилам `{ruleId, cedar, database, network, dataFlow}` (`full` / `partial` — отброшены невидимые факты, смешанные allow или условный класс / `none` — deny, который слой не может соблюсти / `not_applicable`; network и dataFlow в v1 дают только `full`/`not_applicable`) и флаг `fullyEnforced` = `consistent` ∧ все правила `full`/`not_applicable` во всех четырёх слоях. Потребитель, которому нужна полнота защиты в БД, смотрит на `fullyEnforced`, а не только на `consistent`: `consistent` говорит, что слой — точная проекция IR, в том числе когда проекция по природе слоя частична. Инвариант «DB-allow ⇒ IR-allow» действует для правил с `full`.
- **Тесты (187):** модульные по каждому файлу, equivalence, cross-layer (включая эмулятор grant+RLS: на north star, где все правила `full`: DB-allow ⇒ IR-allow на 576 доступах и секретные колонки недоступны всем ролям; смешанные allow и deny на один tool из нескольких даются `partial`/`none`; спека с выключенным RLS пропускает атаку и ловится check), network и data-flow lowering-и против оракула на решётках четырёх–пяти IR (north star; с external-назначением у tool с секретностью; «чистый» rates-tool с external и loopback; deny только по часам; data-ресурсы), негативные кейсы каждого нового кода, интеграция через реальный `compile()` → lift → четыре lowering → `consistent` ∧ `fullyEnforced`, детюнинг сети → `secrecy_can_egress`, байтовая идентичность четырёх слоёв и отчёта между прогонами.
- **Ограничения v1:** без SQL и миграций (отдельный шаг); оракул в эмуляторе — тестовый, не Postgres; обязательства нигде не исполняются; аргументы tool для БД невидимы, что явно видно в `enforcement`; id правил 128 бит (без подписи всего IR — шаг `evidence`); network-спека не исполняется (`egress-guard` — отдельный шаг) и описывает только egress; data-flow — статическая политика меток, без динамического taint-tracking внутри сервера; решётка оракула ограничена бюджетом, сверх него проверка отказывает, а не приближает.
- **Контракт PEP для БД (требования к шагу `pep`, спека их выразить не может):**
  - login-роль сессии агента должна быть членом ровно тех ролей `agents:*`, чьи метки ⊆ меток агента, и ничего больше: лишнее членство check не видит, а пропущенное membership молча выключает restrictive-политики, привязанные к роли (fail open); сама login-роль — без `SUPERUSER`/`BYPASSRLS` и не владелец таблиц (`FORCE ROW LEVEL SECURITY` их не ограничивает);
  - session facts `mcpshield.*` должны быть неподделываемы для SQL инструмента: ставить их через SECURITY DEFINER-сеттер или запрещать `set_config` в сессии; иначе `actor.*`/`request.hour` в предикатах подделываются при компрометации инструмента;
  - отсутствующий факт обязан давать NULL, а предикат — ложь (fail closed): SQL-рендер использует `current_setting(name, true)`, и `fact_present` — это `IS NOT NULL`.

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
- **Ограничения v1:** атаки форма-проверяются, не перезапускаются; один ключ, без ротации и revocation (`keyId` для них уже есть); нет привязки к развёрнутому серверу; `attacks.executedAt` — часы gate, не инъектируемые (детерминизм — по фиксированному входу).

## 8. Рабочие процедуры

**Изменение схемы БД**: правка `packages/db/src/schema/*.ts` → `pnpm db:generate --name <что-меняем>` (с `--` pnpm 9 передаёт его drizzle-kit буквально, и тот падает) → ревью SQL в `packages/db/migrations/` → `pnpm db:migrate` → коммит схемы и миграции вместе.

**Новый env-параметр**: добавить в zod-схему соответствующего пакета → в `.env.example` с плейсхолдером → при необходимости в `env` задачи в `turbo.json` (turbo в strict env mode пропускает в задачи только объявленные переменные).

**shadcn-компонент**: `pnpm dlx shadcn@<pinned> add <component>` из `apps/control-plane` (monorepo-режим кладёт его в `packages/ui/src/components`). Компоненты добавляются только под конкретный экран.

**Перед коммитом**: весь гейт из раздела 2 + `pnpm changeset` для изменений контрактов.
