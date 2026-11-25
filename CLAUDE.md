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
| `pnpm db:generate`                  | `drizzle-kit generate` — SQL-миграция из схемы (`-- --name <name>`)                                      |
| `pnpm db:migrate`                   | `drizzle-kit migrate` — применить миграции к `DATABASE_URL`                                              |
| `pnpm changeset`                    | описать изменение для версии/CHANGELOG                                                                   |

Фильтр по пакету: `pnpm --filter @mcpshield/<name> <script>` или `pnpm turbo run <task> --filter=<name>`.

**Гейт (= CI, `.github/workflows/ci.yml`)**: `pnpm install --frozen-lockfile` → `typecheck` → `lint` → `format:check` → `test` → `build` → `test:e2e`. Работа считается сделанной, только когда весь гейт зелёный локально.

## 3. Карта воркспейсов

| Пакет                        | Путь                           | Ответственность                                                           | Статус                         |
| ---------------------------- | ------------------------------ | ------------------------------------------------------------------------- | ------------------------------ |
| `@mcpshield/control-plane`   | `apps/control-plane`           | UI ИБ-службы: Next.js 15 App Router, React 19, Tailwind v4, shadcn        | скелет: `/` + health-индикатор |
| `@mcpshield/api`             | `apps/api`                     | Backend API, NestJS 11 (CommonJS)                                         | `GET /health`                  |
| `@mcpshield/config`          | `packages/config`              | `tsconfig.base.json`, ESLint flat config, Prettier, `parseEnv` (zod)      | готов                          |
| `@mcpshield/db`              | `packages/db`                  | Drizzle-схема, миграции, клиент Postgres, `canonicalizeSlug`              | таблица `organizations`        |
| `@mcpshield/ui`              | `packages/ui`                  | Дизайн-токены (`src/styles/tokens.css`), `cn`, дом для shadcn-компонентов | скелет                         |
| `@mcpshield/policy-engine`   | `packages/policy-engine`       | PDP: вычисление Cedar-политик, deny-by-default, fail-closed               | ядро v1 (см. раздел 7)         |
| `@mcpshield/policy-compiler` | `packages/policy-compiler`     | Естественный язык → Cedar: проверка intent модели, рендер, верификация    | ядро v1 (см. раздел 7)         |
| `@mcpshield/server-factory`  | `packages/server-factory`      | Генерация MCP-серверов под политику                                       | ядро v1 (см. раздел 7)         |
| `@mcpshield/pep`             | `packages/pep`                 | Policy Enforcement Point; изолирован под переписывание на Go              | stub                           |
| `@mcpshield/audit`           | `packages/audit`               | Append-only, tamper-evident аудит-лог                                     | stub                           |
| `@mcpshield/egress-guard`    | `packages/egress-guard`        | Контроль исходящего трафика сгенерированных серверов                      | stub                           |
| `@mcpshield/security-gate`   | `packages/security-gate`       | Атакующие тесты, release-гейт                                             | stub                           |
| `@mcpshield/evidence`        | `packages/evidence`            | Пакет доказательств для регулятора                                        | stub                           |
| `@mcpshield/connectors`      | `packages/connectors`          | Интеграции с системами банка                                              | stub                           |
| `@mcpshield/identity`        | `packages/identity`            | IdP, принципалы                                                           | stub                           |
| —                            | `deploy/docker`, `deploy/helm` | Образы и Helm-чарт для air-gapped развёртывания                           | README-плейсхолдер             |

Новые пакеты не создаются без явного решения. Сначала — расширить существующий.

Compose-проект `packages/db/docker-compose.yml` исторически называется `mcpshield-db`, и `.env.example` использует логин/базу `mcpshield`. Новое название придёт отдельным шагом с миграционным warning (`docker compose -p mcpshield-db down -v`), чтобы не осиротить локальные volume-ы с данными.

### Как пакеты потребляют друг друга (ограничение шага 0)

- Библиотеки в `packages/*` — **source-only internal packages**: `exports` указывают на `./src/*.ts`, build-шага нет. Их компилирует потребитель: Next (`transpilePackages`), Vitest, drizzle-kit.
- `apps/api` — CommonJS-рантайм (`node dist/main.js`) и **не может** импортировать source-only пакеты в рантайме. Поэтому env api валидируется локально (`apps/api/src/env.ts`) с той же семантикой, что `parseEnv`.
- Когда api начнёт использовать `@mcpshield/db` (или другой пакет), этому пакету добавляется build (`tsc` → `dist`, `exports` с `types` → src) — отдельным шагом, не обходными путями.

## 4. Код-стайл

- **TypeScript strict** везде: `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitOverride`, `noImplicitReturns`, `noPropertyAccessFromIndexSignature` (`process.env["X"]`, не `process.env.X`). Источник — `packages/config/tsconfig.base.json`; воркспейсы только `extends` и переопределяют то, что требует фреймворк.
- **`any` запрещён**: `no-explicit-any` + все `no-unsafe-*` = error (`typescript-eslint` `strictTypeChecked`). Неизвестные данные — `unknown` + zod.
- **Только named exports.** Default export разрешён исключительно там, где его требует фреймворк/инструмент (список в `packages/config/eslint/base.js` → `frameworkDefaultExportFiles`):
  - Next.js special files: `src/app/**/{page,layout,loading,error,not-found,template,default,global-error}.tsx`;
  - конфиги инструментов: `*.config.{ts,js,mjs}`, `eslint.config.js`, `packages/config/prettier/index.js`.
    Расширять список можно только с обоснованием здесь.
- **kebab-case** для файлов и папок (`eslint-plugin-check-file`). Средние расширения допустимы: `health.controller.ts`, `slug.test.ts`.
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
- WASM-сборка Cedar рекурсивна по глубине выражения и при переполнении стека делает **trap**, после которого экземпляр в процессе испорчен. Порог — от ~109 вложенных скобок или ~307 звеньев цепочки `+`/`.`/`if`, то есть уже ~300 байт. Поэтому до любого вызова Cedar действуют лексические лимиты: вложенность ≤ 16, цепных операторов ≤ 128 на политику, вложенность схемы ≤ 16 (`policy_too_complex`). Запас до порога ≥ 1,5×, подтверждён тестом `policy-limits.test.ts`. Если trap всё же случится (`RuntimeError`/`RangeError`), бэкенд помечается как сломанный: все движки отвечают deny, `createPolicyEngine()` отклоняется, восстановление — только рестарт процесса. Изоляция Cedar в worker — задача шага `pep`.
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
  - «Access check failed» (resolver);
  - «Tool execution failed» (upstream).

  Ответ на неизвестный tool побайтно совпадает с ответом на запрещённый. Reasons, id политик, метки, аргументы и `message` upstream наружу не выходят.

- **Сбой audit в любой точке** → deny, в том числе после успешного upstream: content не отдаётся. Плюс одна JSON-строка в `process.stderr` (`audit_fallback: true`) без текста ошибки sink. Имя tool в audit пишется только если проходит `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`, иначе `[invalid]`.
- **`tools/list`** — не граница безопасности. Видимость определяется строгим разбором только головы `permit`-политик (`src/visibility.ts`), условия `when` игнорируются. Нераспознанная форма → tool скрыт. PDP не вызывается, audit не пишется. Без успешного resolve список пуст.
- **Не обслуживаются** `resources/*`, `prompts/*`, `completion/*`: SDK отвечает «Method not found». capabilities ровно `{ tools: {} }`.
- **Известные ограничения v1:**
  - `requestContext` (`branch`, `hour`, `dataClass`) берётся у resolver, и на нём держатся `forbid`. Resolver обязан брать его из доверенного серверного состояния, а не из полей, которые контролирует агент.
  - Повторная попытка клиента может выполнить upstream ещё раз: после таймаута или сбоя `upstream_ok` вызов мог уже произойти. Идемпотентность — задача upstream; маркер начала выполнения — запись `authorize` с allow.
  - У resolver и sink нет дедлайна: зависание держит запрос, но до upstream он не доходит. Дедлайны портов и лимит параллелизма — шаг `pep`.
  - SDK разбирает `arguments` через zod `record` и молча отбрасывает собственный ключ `__proto__`. PDP и upstream получают один и тот же объект после этого, расхождения нет.

## 8. Рабочие процедуры

**Изменение схемы БД**: правка `packages/db/src/schema/*.ts` → `pnpm db:generate -- --name <что-меняем>` → ревью SQL в `packages/db/migrations/` → `pnpm db:migrate` → коммит схемы и миграции вместе.

**Новый env-параметр**: добавить в zod-схему соответствующего пакета → в `.env.example` с плейсхолдером → при необходимости в `env` задачи в `turbo.json` (turbo в strict env mode пропускает в задачи только объявленные переменные).

**shadcn-компонент**: `pnpm dlx shadcn@<pinned> add <component>` из `apps/control-plane` (monorepo-режим кладёт его в `packages/ui/src/components`). Компоненты добавляются только под конкретный экран.

**Перед коммитом**: весь гейт из раздела 2 + `pnpm changeset` для изменений контрактов.
