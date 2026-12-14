# ITOps AI Demo

A runnable Spring Boot application with twelve AI use cases for IT operations.
It runs offline by default: no API key, no network, no cost.

| | Use case 1 | Use case 2 | Use case 3 |
|---|---|---|---|
| **Generative AI** | Incident summary and triage | Runbook assistant (RAG) | Plain language to workflow |
| **Agentic AI** | Root-cause agent | Remediation with human approval | Multi-agent war room |
| **AI Security** | Prompt-injection defence | Sensitive-data protection | Tool governance and audit |
| **RAG** | Similar-incident advisor | Live knowledge sync | Retrieval evaluation |

The three security use cases also protect the other nine: every model call passes `GuardedSession`
and every tool call passes `ToolGuard`.

## Run

Needs JDK 21. From a browser on the same machine:

```bash
./gradlew bootRun                              # then http://localhost:8095
SERVER_ADDRESS=0.0.0.0 ./gradlew bootRun       # WSL2 with a Windows browser: http://localhost:8095
./gradlew test                                 # 54 tests
./gradlew javadoc                              # build/docs/javadoc/index.html
```

The default binding is loopback only because the demo users share a known password. With `0.0.0.0`,
set `DEMO_PASSWORD` if others can reach the machine (the demo page itself always sends `demo`, so use
Swagger UI then). Swagger UI: `/swagger-ui.html`.

| User | Tenant | Roles |
|---|---|---|
| vera | acme | VIEWER |
| oscar | acme | VIEWER, OPERATOR |
| anna | acme | VIEWER, OPERATOR, APPROVER |
| gina | globex | VIEWER, OPERATOR, APPROVER |

### Choosing a model

| `LLM_PROVIDER` | Needs | Verified |
|---|---|---|
| `offline` (default) | nothing | all use cases, by tests and by hand |
| `ollama` | `ollama pull qwen2.5:7b`; `OLLAMA_URL` if not local | client and tool calls against a stub server |
| `anthropic` | `ANTHROPIC_API_KEY` | application start only |
| `gemini` | `GEMINI_API_KEY` | application start only |

`LLM_MODEL` overrides the model name. **`offline` is not a language model**: it is a rule-based
stand-in (`OfflineChatModel`). Retrieval, embeddings, validation, agent loop, approvals and security
controls are real in every mode.

## Architecture

```text
Browser / Swagger
      |  HTTP Basic -> Caller(user, tenant, roles)
      v
REST controllers (api)
      |
      +-- genai:    summary | knowledge | workflow
      +-- agentic:  rca | remediation | warroom
      +-- rag:      similar incidents | knowledge sync | evaluation  (share RunbookIndex with genai)
      |        |                         |
      |        v                         v
      |   LlmGateway                 ToolGuard  --- needs Approval for writes
      |   GuardedSession                 |
      |    in:  injection scan,          v
      |         quarantine, redaction,  ToolCatalog -> OperationsStore (tenant-scoped, simulated)
      |         fencing
      |    out: canary, secret scrub, link removal
      |        |
      |        v
      |   ChatModel (LangChain4j): offline | Ollama | Anthropic | Gemini
      +-- AuditTrail (HMAC chain), Micrometer metrics (ai.llm.latency, ai.llm.tokens)
```

## Tools, technologies and libraries

| Area | Choice | Version | Why |
|---|---|---|---|
| Language | Java (records, pattern matching, virtual threads) | 21 | virtual threads fit slow model calls |
| Framework | Spring Boot / Spring Framework | 4.0.7 / 7.0.8 | REST, dependency injection, configuration |
| Security | Spring Security | 7.0.6 | authentication, roles, tenant identity |
| LLM abstraction | LangChain4j | 1.24.1 | one `ChatModel` API for all providers, tool specifications |
| LLM providers | langchain4j-ollama, -anthropic, -google-ai-gemini | 1.24.1 | provider is a configuration choice |
| Embeddings | all-MiniLM-L6-v2, quantised (384 dimensions) | 1.24.1-beta34 | runs in the JVM, documents stay local |
| Inference runtime | ONNX Runtime; DJL Hugging Face tokenizers | 1.23.2; 0.33.0 | native inference; 0.33.0 pinned because newer needs glibc 2.34 |
| Vector store | LangChain4j `InMemoryEmbeddingStore` | 1.24.1 | no infrastructure; production: OpenSearch or pgvector |
| Keyword search | BM25 with reciprocal rank fusion, own code | - | exact terms such as error codes |
| JSON | Jackson 3 (`tools.jackson`) | 3.1.4 | parsing and checking of model output |
| Validation | Hibernate Validator | 9.0.1 | request limits |
| Metrics | Micrometer, Spring Actuator | 1.16.6 | latency and tokens per use case |
| API docs | springdoc-openapi | 3.0.0 | Swagger UI |
| Cryptography | JDK `Mac` (HMAC-SHA-256) | 21 | tamper-evident audit |
| Build and test | Gradle, JUnit, AssertJ | 8.14.3 | unit, HTTP and wire-level tests |

Standards: OWASP Top 10 for LLM Applications (LLM01 prompt injection, LLM02 sensitive information
disclosure, LLM06 excessive agency, LLM10 unbounded consumption), RFC 9457 problem details.

## Documents

- [docs/USE-CASES.md](docs/USE-CASES.md): flow, techniques and code references of each use case

## Known limits

- All operations data is invented and kept in memory; tools are simulated.
- Plans, audit and vectors are not shared between instances.
- Injection detection is rule based; see the measured gaps in `USE-CASES.md`.
- The citation check proves that a source exists, not that every sentence follows from it.
- The relevance gate of the runbook search uses the vector score only, so a pure exact-phrase query can be
  refused although BM25 finds it; the retrieval evaluation shows this case.
- The golden set and the incident history were written together with the code; real numbers will be lower.
