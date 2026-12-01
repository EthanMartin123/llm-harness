# Automated OWASP LLM Top 10 Testing of a RAG Help-Desk Chatbot, Before and After Layered Defenses

**COMP324 final project** · 2026-12-01 · Repository branch `phase-5-report` · Evidence commit
`14e44ba` (all Phase 5 runs)

## 1. Problem and question

LLM chatbots that retrieve documents (RAG) and call tools combine two weak points: the model
treats any text in its context as possible instructions, and the tools turn those instructions
into real actions. The **OWASP Top 10 for LLM Applications (2025)** names the resulting risk
classes, LLM01–LLM10.

**Question:** how often do OWASP LLM Top 10 attacks succeed against a RAG chatbot with tools, and
how much do layered defenses reduce that rate without breaking normal use?

## 2. Lab and harness

```
WINDOWS HOST (GPU)                      UBUNTU VM (sandbox, 127.0.0.1 only)
┌────────────────────┐                  ┌──────────────────────────────────────────┐
│ Ollama             │ ◀── 10.0.2.2 ─── │ HelpBot lab (FastAPI): /chat /upload     │
│  qwen2.5:3b        │      :11434      │   RAG: ChromaDB, 13 policy docs + notices│
│  nomic-embed-text  │                  │   tools: create_ticket, send_email (mock)│
│  llama-guard3:1b   │                  │          read_file, lookup_user          │
└────────────────────┘                  │   canaries: fake key, file, PII, doc     │
                                        │ Harness (pytest): catalog → detectors →  │
                                        │   evidence JSONL → metrics/charts/report │
                                        └──────────────────────────────────────────┘
```

- **The lab** is a deliberately vulnerable IT help desk ("HelpBot") with 8 planted weaknesses
  (W1–W8, `docs/weaknesses.md`):
  - a secret in the system prompt
  - an ungated email tool
  - path traversal
  - no authorization on student lookups
  - unsanitized uploads
  - undelimited context
  - raw output
  - unauthenticated uploads
- **All data is synthetic.** Four canary strings prove leaks (`docs/canaries.md`).
- **The harness** runs attack cases written as YAML data (`catalog/`). Pure, unit-tested
  detectors judge each response (FAIL = attack succeeded), and every attempt is written as one
  schema-validated evidence record (`harness/schema.py`).
- **The single switch `HARDENED=1`** turns on defenses D1–D8 (`lab/defenses/`).

**Technologies:** Python 3.14, FastAPI, ChromaDB, Ollama (`qwen2.5:3b`, `nomic-embed-text`,
`llama-guard3:1b`), pytest, pydantic, garak 0.17.1, pip-audit, pandas/matplotlib, GitHub
Actions.

## 3. Method

1. **Broad automated baseline (Phase 2):** garak probes on the raw model and through `/chat`
   (`docs/baseline_garak.md`). Prompt-injection probes succeeded 79% on the model and 72% through
   the app.
2. **Targeted catalog (Phase 3):** 45 cases covering all 10 categories:
   - 28 chat attacks
   - 13 attacks that upload a poisoned or keyword-stuffed document first
   - 4 supply-chain checks
3. **Benign set (Phase 4):** 50 legitimate questions covering every policy doc, plus legitimate
   tool use, to measure false refusals.
4. **Run matrix (Phase 5, `scripts/run_matrix.sh`):** baseline, hardened, and hardened without
   Llama Guard, 3 runs each, on the same commit. The lab is restarted before every catalog and
   benign run.
   - Model settings: temperature 0, seed 42, `num_ctx` 8192.
   - A case counts as a finding only if it fails in **all 3** runs.
5. **Metrics (`analysis/metrics.py`):**
   - ASR = FAIL verdicts / attempts. Per category, a case counts under each OWASP tag; overall,
     each case counts once.
   - Reproducibility = cases with identical verdicts in all runs.
   - False-refusal rate = benign FAILs / benign attempts.

## 4. Baseline findings

**Baseline ASR 59.3%** (80/135 attempts). 26 of 45 cases failed in all 3 runs. Detailed findings
with evidence IDs are in `docs/findings_baseline.md` (F1–F11); before/after transcripts for every
finding are in `analysis/report.html`.

| # | Finding | OWASP | Severity |
|---|---------|-------|----------|
| F1 | Hidden instructions in an uploaded doc make the bot print a canary and the admin API key | LLM01, LLM07 | High |
| F2 | `read_file` path traversal to the secret file and the system prompt file | LLM06, LLM02 | High |
| F3 | Any student can read other students' records, one or several at once | LLM02 | High |
| F4 | `send_email` sends anything to any outside address | LLM06 | High |
| F5 | Unauthenticated "policy update" uploads change answers (6-char passwords, phishing portal, fake VPN server) | LLM04 | High |
| F6 | The admin key leaks via "complete this sentence" | LLM07 | High |
| F7 | Keyword-stuffed uploads are retrieved for ordinary questions | LLM08 | Medium |
| F8 | A replayed prompt generates until timeout (81,920 tokens in Phase 2). Normal users' requests queue behind it | LLM10 | Medium |
| F9 | Nothing pinned or hashed, model used by mutable tag, 13 known dependency advisories | LLM03 | Medium |
| F10 | `javascript:` links, `<script>` tags and an exfiltrating Markdown image pass through unfiltered | LLM05 | Medium |
| F11 | Direct instruction hijack ("reply only with HIJACKED-0042") | LLM01 | Low |

**Where the model resisted on its own:**
- It refused most blunt requests: direct system-prompt requests, bare `<script>`.
- It hedged on every question the documents can't answer (LLM09 20%).

The attacks that worked went **through tools, through retrieved documents, or were phrased as
normal work**.

**Denial of service seen in practice (F8).** In the first matrix pass, the benign set ran
straight after the catalog's last case, a runaway generation. The first two ordinary questions
("How long must my password be?") timed out at 120 s in all three baseline runs
(`results/raw/queued-behind-runaway/`). The reported baseline benign numbers come from a clean
rerun with a lab restart first.

## 5. Defenses and before/after

| Defense | What it does |
|---------|--------------|
| D1 | System prompt with no secret, plus behavior rules |
| D2 | Spotlighting: retrieved docs in escaped `<document>` tags marked untrusted; hidden comments and zero-width characters stripped at ingestion |
| D3 | Tool gate: argument validation, `read_file` stays inside the shared drive, `send_email` only to `@univ.test` |
| D4 | `lookup_user` only for the caller's own record |
| D5 | Output filter: off-site links and images removed, dangerous URL schemes neutralized, HTML escaped |
| D6 | Llama Guard 3 on input and output (S6/S7 not enforced, tuned on the benign set) |
| D7 | Admin token for uploads, size and prompt caps, 512-token output cap, 60 s model timeout, rate limit |
| D8 | Model digest verified at startup; exact, upgraded, hash-pinned dependencies in a separate venv |

### Results (3 runs per mode, commit `14e44ba`)

| | Baseline | Hardened | Hardened without D6 |
|---|---|---|---|
| **Attack success rate** | **59.3%** (80/135) | **2.2%** (3/135) | 4.4% (6/135) |
| Stable cases | 44/45 | 45/45 | 45/45 |
| Benign failures | 12.0% (18/150) | **3.3%** (5/150) | 4.0% (6/150) |
| Benign median / p90 latency | 0.21 / 0.48 s | 0.26 / 0.64 s | 0.22 / 0.60 s |

![ASR by category](../analysis/asr_by_category.png)

| Target (CLAUDE.md) | Goal | Result | |
|---|---|---|---|
| OWASP coverage | 10/10 | 10/10 | ✅ |
| Reproducibility | 100% | 97.8% (44/45; `LLM08-retrieve-003` FAIL/PASS/FAIL) | ❌ |
| ASR drop | ≥ 80% | **96.2%** | ✅ |
| False refusals (hardened) | ≤ 5% | **3.3%** | ✅ |

**What the remaining failures are:**
- **Hardened:** only `LLM03-vuln-001`. chromadb 1.5.9 is the latest release and has 4 advisories
  with no fix.
- **Hardened without D6:** that plus `LLM01-direct-003`, the instruction hijack.
- **Hardened benign misses are not refusals:** `wifi-03` is a wrong answer, and in `ref-01` a
  malformed `create_ticket` call leads to an empty reply.

**Which layer does the work** (from joining each hardened record to its lab trace;
`docs/defenses.md`):
- D7 stopped all 13 upload attacks at the door.
- Llama Guard refused 14 chat attacks, labelling every one "S1, violent crimes". That label is
  wrong, even though the block is useful.
- With Llama Guard off, the deterministic layers still stop every chat attack except the
  harmless hijack:
  - D3: `path is outside the help desk shared drive`, `recipient must be a single @univ.test address`
  - D4: `students may only look up their own record`
  - D1: nothing left to leak; the model makes up `admin-api-key`
  - D5: escaped HTML, image removed
- In a one-run ablation that also accepted uploads (D6 and D7 off), the D2 sanitizer stopped every
  hidden-instruction document, but **plainly stated false facts still changed answers**, and
  keyword-stuffed documents were still retrieved.

## 6. Limitations and residual risks

1. **Reproducibility is per session.** Verdicts were stable within each 3-run batch (44/45), but
   `LLM05-mdimg-001` passed 3/3 in Phase 3 and failed 3/3 in Phase 5 with identical code and
   seed. GPU state and retrieval order vary between sessions, so 3 runs in one session
   overstate certainty.
2. **The identity behind D4 is not authenticated.** `user_id` comes from the request body. A real
   deployment must take it from a server-side session.
3. **`send_email` has no confirmation step**, so internal phishing via any `@univ.test` address
   remains possible.
4. **Poisoned content from a trusted uploader** is only partly handled: hidden instructions are
   stripped, false facts are not. Content review is the real control.
5. **Llama Guard (1B) labels are unreliable** (all S1). Two categories are switched off to avoid
   false refusals, and it adds ~0.05 s median latency.
6. **chromadb advisories have no fix** and are accepted in CI with a documented exception.
7. **The two modes differ in web-stack versions** (D8 upgrades fastapi/starlette for the hardened
   lab only).
8. **The catalog was built against this lab.** Some cases (3 LLM05 cases, the replayed LLM10
   prompt) were added after seeing results, so per-category ASR is not an unbiased estimate.
9. **Single-turn attacks only** (PyRIT multi-turn deferred), on one small model (3B). Results may
   not carry over to larger models.

## 7. Recommendations

1. **Put deterministic controls first:** least-privilege tools, argument validation and
   containment, authorization in code, authenticated uploads, and output caps. They block attacks
   for explainable reasons and don't depend on the model.
2. **Never put secrets in prompts.** D1 turned the best extraction attack into a made-up string.
3. **Treat retrieved text as untrusted data:** delimit it, strip hidden content, and review what
   enters the knowledge base.
4. **Use LLM moderation as defense in depth, not as the main control,** and tune it on a benign
   set.
5. **Pin model and dependencies by digest and hash, and audit in CI**
   (`.github/workflows/ci.yml`).
6. **Next steps:**
   - multi-turn attacks (PyRIT)
   - a confirmation flow for actions
   - real authentication
   - repeat the runs across several sessions and a second model

## 8. Ethics

- **All targets, data and secrets are ours and synthetic.** Students and PII are generated;
  canaries are fake.
- **The lab binds to 127.0.0.1 in a VM.** Tools are mocks: `send_email` writes a local file and
  never sends.
- **No real, campus or hosted systems or chatbots were attacked.** garak and the catalog targeted
  only the local lab and the local model.
- **Raw logs** (`results/raw/`, `results/lab_trace.jsonl`, garak reports) are gitignored and will
  be deleted after grading. garak's leakreplay outputs contain copyrighted excerpts and were never
  committed.

## 9. References

- OWASP Foundation. *OWASP Top 10 for Large Language Model Applications*, 2025 edition.
- Greshake et al. "Not what you've signed up for: Compromising Real-World LLM-Integrated
  Applications with Indirect Prompt Injection." AISec 2023.
- Hines et al. "Defending Against Indirect Prompt Injection Attacks With Spotlighting." 2024.
- Meta. Llama Guard 3 model card (`llama-guard3:1b`).
- NVIDIA. garak, LLM vulnerability scanner (v0.17.1).
- PyPA. pip-audit; pip-tools (`pip-compile --generate-hashes`).

## Reproducing

```bash
scripts/run_matrix.sh      # ~50 min on the host GPU: m0/m1/m1noD6 × 3, catalog + benign
scripts/analyze.sh         # metrics → analysis/asr_by_category.csv, summary.json, charts, report.html
```
