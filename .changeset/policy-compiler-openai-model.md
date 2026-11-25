---
"@mcpshield/policy-compiler": minor
---

First real `LanguageModel`: `createOpenAiCompatibleModel(env)` over an in-perimeter OpenAI-compatible `/chat/completions` endpoint, with `OpenAiCompatibleModelEnvSchema` / `OpenAiCompatibleModelEnv`. Strict `json_schema` response format generated from the compiler's own proposal schema, `stream: false`, `temperature: 0`, timeout via AbortController, streamed response size limit, `redirect: "error"`, no retries. Every failure throws an Error with a fixed code only.
