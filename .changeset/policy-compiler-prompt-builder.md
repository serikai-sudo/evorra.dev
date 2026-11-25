---
"@mcpshield/policy-compiler": minor
---

Prompt building moves out of the HTTP adapter into a pure module: `buildModelPrompt({ requirement, context })` and the `CanonicalVocabulary` type. Output is byte-identical for permuted vocabularies; the system message holds only instructions, the user message only data (vocabulary, now including data classes, and the requirement as one JSON line each, with bidi and invisible characters escaped). `createOpenAiCompatibleModel` is now a pure transport over it. End-to-end tests cover env -> prompt -> HTTP -> compile -> engine.validate.
