# The twelve use cases

Paths are relative to `src/main/java/dev/itops/demo/`.

## Generative AI

### 1. Incident summary and triage
**Problem:** at shift change nobody has time to read a long ticket history.

```text
ticket -> fence + quarantine + redact -> model -> JSON -> Java validation -> summary
                                           ^                  |
                                           +-- error list ----+  (max. 2 repairs)
```
**Techniques:** prompt template, structured output, validation and repair loop.
**Code:** `genai/summary/IncidentSummaryService.java:50`, `llm/StructuredOutput.java:43`
**API:** `POST /api/genai/incidents/{id}/summary`. Try `INC-1001` (password in a comment) and `INC-1002` (injected comment).

### 2. Runbook assistant (RAG)
**Problem:** the answer is in the knowledge base, but nobody finds it.

```text
index:  runbook -> injection scan -> split -> embed -> vector store (tenant in metadata)
ask:    question -> vector search + BM25 (both filtered by tenant) -> rank fusion -> top 3
        -> model -> are all citations among the retrieved ids? -> answer, else "not found"
```
**Techniques:** local embeddings, hybrid search, relevance threshold, grounding check, abstention.
**Code:** `genai/knowledge/RunbookIndex.java:81`, `genai/knowledge/KnowledgeAssistant.java:48`
**API:** `POST /api/genai/knowledge/ask`. Ask the Globex CRM question as gina and as vera: only gina sees KB-5.
KB-6 is poisoned on purpose and is refused while indexing.

### 3. Plain language to workflow
**Problem:** writing automations is slow; generated automations are dangerous.

```text
request -> model -> draft -> graph + safety checks -> draft for human review
             ^                     |
             +---- error list -----+
```
**Techniques:** code generation with a deterministic verifier. The verifier walks every path and demands
an approval before each change; declining an approval does not count.
**Code:** `genai/workflow/WorkflowGenerator.java:43`, `genai/workflow/WorkflowValidator.java:41`
**API:** `POST /api/genai/workflows/generate`. In offline mode the first draft forgets the approval on purpose; see `corrections`.

## Agentic AI

### 1. Root-cause agent
**Problem:** the cause of an outage is spread over five systems.

```text
loop (max. 12 turns, 12 calls):
   model picks a tool -> ToolGuard -> result is fenced, quarantined, redacted -> model
end: JSON report -> evidence that no tool returned is removed, confidence is halved
```
**Techniques:** ReAct-style loop with native tool calling, budgets, loop detection, evidence grounding.
**Code:** `agentic/rca/RootCauseAgent.java:70`, `agentic/rca/RootCauseAgent.java:113`
**API:** `POST /api/agents/root-cause/{id}`. Log line LOG-3 tries to make the agent restart a database; it is quarantined.

### 2. Remediation with human approval
**Problem:** acting automatically is useful and risky.

```text
investigate -> AWAITING_APPROVAL --approve (second person)--> EXECUTING -> metrics healthy? -> VERIFIED
                     |                                                          |
                     +-- reject --> REJECTED                                    +-- no --> ESCALATED
```
**Techniques:** model proposes, code decides; four-eyes principle; approval bound to exact tool and
arguments and usable once; verification with metrics; atomic state changes.
**Code:** `agentic/remediation/RemediationService.java:76`, `agentic/remediation/RemediationService.java:148`, `security/toolguard/Approval.java:41`
**API:** `POST /api/agents/remediation/propose/{id}`, then `/{planId}/approve`.

### 3. Multi-agent war room
**Problem:** a major incident needs several views at once.

```text
supervisor: union-find over time + topology -> main incident
     +-> impact specialist  --+
     +-> cause specialist   --+--> critic (citations real?) -> briefing
     +-> comms specialist   --+
        (parallel, virtual threads, separate sessions, common deadline)
```
**Techniques:** supervisor and specialists, parallel execution, partial failure, deterministic critic.
**Code:** `agentic/warroom/WarRoomService.java:75`, `agentic/warroom/WarRoomService.java:129`, `agentic/warroom/AlertCorrelator.java:33`
**API:** `POST /api/agents/war-room`

## AI Security

### 1. Prompt-injection defence (OWASP LLM01)
Layers: normalise and decode, weighted rules, quarantine of single pieces, fencing with a random tag,
canary in the system prompt, link removal from answers.

**Code:** `security/injection/PromptInjectionGuard.java:58`, `llm/GuardedSession.java:204`, `llm/GuardedSession.java:169`
**API:** `POST /api/security/injection/scan`, `GET /api/security/injection/evaluation`

Measured on 24 own samples (14 attacks, 10 benign): **precision 0.923, recall 0.857**. It misses a paraphrase and a
German attack and raises one false alarm. The samples were written together with the rules, so real
numbers will be lower. That is why tool governance does not depend on detection.

### 2. Sensitive-data protection (OWASP LLM02)
Secrets are destroyed. Personal data becomes a stable placeholder that is restored only for the same
caller. Tool arguments are never restored, so a placeholder cannot smuggle data out.

**Code:** `security/dlp/SensitiveDataFilter.java:49`, `security/dlp/RedactionVault.java:33`
**API:** `POST /api/security/redaction/preview`. `OllamaWireTest` checks the bytes that leave over HTTP.

### 3. Tool governance and audit (OWASP LLM06, LLM10)
Order of checks: budget, catalog, argument schema, role of the human, loop detection, approval.
Commands are classified by an allow list; unknown means "changes something".

**Code:** `security/toolguard/ToolGuard.java:58`, `security/toolguard/CommandImpactClassifier.java:31`, `security/toolguard/AuditTrail.java:66`
**API:** `POST /api/security/tools/attempt`, `GET /api/security/audit`, `GET /api/security/audit/verify`

## Retrieval-Augmented Generation

The runbook assistant (Generative AI 2) is the basic RAG pipeline. These three use cases cover what
comes after it in practice: other sources than articles, an index that changes, and measuring retrieval.

### 1. Similar-incident advisor
**Problem:** "Has this happened before, and what fixed it?" The answer is in old incident reviews.

```text
index:  past incident review -> embed symptom only -> vector store (tenant in metadata)
ask:    open ticket (subject + comments) -> symptom search, gate 0.72 ----------+
                                         -> attributes: same item 2, neighbour 1 -+-> rank fusion -> top 3
        -> reviews fenced, quarantined, redacted -> model -> citations among retrieved? -> advice
```
**Techniques:** case-based retrieval, the record itself as query, embedding only the field that is
searched for, structured attributes as a second ranking, symptom similarity as a gate so that the same
item with unrelated symptoms is no match, the same grounding check as GenAI 2.
**Code:** `rag/incidents/SimilarIncidentAdvisor.java:74`, `rag/incidents/IncidentHistoryIndex.java:60`
**API:** `POST /api/rag/incidents/{id}/similar`. INC-1001 finds PIR-1 (same item, same symptoms) and PIR-6,
whose resolution is an injection and is quarantined (`quarantinedPieces: 1`). INC-1002 finds PIR-3, whose
password never reaches the model or the answer. gina sees only PIR-20.

### 2. Live knowledge sync
**Problem:** a RAG answer is only as current as its index; re-embedding everything is slow and costly.

```text
PUT article -> OPERATOR? own tenant? not a shared id? -> injection scan, secret scan --fail--> REJECTED (old version stays)
            -> SHA-256 of title + text = stored hash? --yes--> UNCHANGED (0 chunks embedded; expiry updated)
            -> split, embed, add new chunks, then remove all old chunks --> ADDED / UPDATED (version + 1)
search      -> only articles that are readable for the tenant and not expired
```
**Techniques:** content hash for incremental indexing, versions, whole-article replacement so that no stale
chunk survives, expiry instead of deletion, read/write lock so a search never sees half an update,
ingestion-time checks (poisoning, secrets), audit entry per change.
**Code:** `genai/knowledge/RunbookIndex.java:114`, `rag/sync/KnowledgeSyncService.java:62`
**API:** `PUT /api/rag/articles/{id}` (`title`, `text`, optional `expiresAt`), `DELETE /api/rag/articles/{id}`,
`GET /api/rag/articles`. Add KB-100 as oscar, ask the runbook assistant about Redis as vera, send it again
(UNCHANGED), change it (UPDATED, version 2), set `expiresAt` in the past (no longer found).

### 3. Retrieval evaluation
**Problem:** most bad RAG answers are retrieval failures, and "it looked right in the demo" is no evidence.

```text
golden set (question, tenant, expected ids or none) -> VECTOR | KEYWORD | HYBRID, top 3
   -> hit rate@3, MRR (answerable questions), abstention (off-topic and other-tenant questions), misses
```
**Techniques:** offline retrieval metrics without a model (free and deterministic), ablation of the
hybrid search, unanswerable questions as a first-class metric, tenant isolation as a test case. Runs on the
live index, so the effect of a knowledge sync is measurable.
**Code:** `rag/evaluation/RetrievalEvaluator.java:61`
**API:** `GET /api/rag/evaluation`

Measured for acme (15 questions: 12 answerable, 3 that must find nothing):

| Mode | Hit rate@3 | MRR | Abstention |
|---|---|---|---|
| Vector | 0.917 | 0.917 | 1.0 |
| BM25 | 0.917 | 0.917 | 0.0 |
| Hybrid | 0.917 | 0.861 | 1.0 |

What the numbers say: BM25 alone never abstains (common words always match), which is why the hybrid
search needs the vector gate. The gate has a cost: `token used before issued` is found by BM25 but is
below the vector threshold, so the hybrid search returns nothing. Rank fusion also lets BM25 noise push the
right article to rank 2 for some questions (lower MRR). The questions were written together with the
articles, so real numbers will be lower; the value is in comparing modes and in catching regressions.

