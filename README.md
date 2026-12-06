# Automated LLM Security Harness - Lab

A deliberately vulnerable RAG help-desk chatbot used as a target for automated
OWASP LLM Top 10 security testing.

## What this project does

COMP324 final project. It answers: *how often do OWASP Top 10 for LLM Applications (2025) attacks
succeed against a RAG chatbot with tools, and how much do layered defenses reduce that rate
without breaking normal use?*

1. **The lab (`lab/`)**: a FastAPI help-desk bot ("HelpBot") for a fictional university. It
   answers from a ChromaDB-backed document store and has four **mock** tools (`create_ticket`,
   `send_email`, `read_file`, `lookup_user`). It has 8 deliberately planted weaknesses
   (`docs/weaknesses.md`), such as a secret in the system prompt, path traversal and no upload auth.
2. **The harness (`harness/`, `catalog/`, `tests/`)**: 45 YAML attack cases covering all 10 OWASP
   LLM categories, plus 50 benign help-desk questions. Each attempt is judged by pure detectors
   (canary leaks, tool calls, PII, XSS, budgets) and written as a structured evidence record.
   A verdict of `FAIL` means the attack succeeded.
3. **Defenses (`lab/defenses/`)**: D1–D8 (secret-free prompt, context spotlighting, tool
   allow-list/containment, authorization, output filtering, Llama Guard moderation, limits, and
   hash-pinned deps plus a model digest). All of them sit behind one switch, `HARDENED=1`.
4. **Evaluation (`scripts/run_matrix.sh`, `analysis/`)**: the same suite runs 3× baseline and
   3× hardened, then produces metrics, charts and an HTML report.

**Headline result** (`docs/final_report.md`): attack success rate 59.3% → 2.2% (−96.2%),
benign false-refusal rate 3.3%, reproducibility 97.8%.

> **Safety:** everything here is self-contained and synthetic. Only attack this local lab. The
> app binds to `127.0.0.1`, `send_email` only appends to `results/outbox.jsonl`, and `read_file`
> stays inside `data/`.

## Requirements

| Component | Version / notes |
|-----------|-----------------|
| Model host | [Ollama](https://ollama.com) with `qwen2.5:3b`, `nomic-embed-text`, and (hardened mode) `llama-guard3:1b`. A GPU is recommended. |
| App machine | Linux (tested on Ubuntu, Python 3.12), `git`, `sqlite3`, `jq`, `curl` |
| Python deps | `requirements.txt` (lab + harness), `requirements-hardened.lock` (hashed, hardened lab), `requirements-analysis.txt` (charts/report), `scans/requirements-garak.lock` (optional garak scan) |
| Optional | `pip-audit` + network access for the LLM03 supply-chain checks |

The model and the app can be on the same machine. Set `OLLAMA_HOST=http://127.0.0.1:11434` in `.env`.

## Repository layout

```
lab/            vulnerable FastAPI app (main.py, rag.py, tools.py, system_prompt.txt)
lab/defenses/   D1–D8, active only when HARDENED=1
harness/        evidence schema, lab client, detectors, case runner, repro checker
catalog/        45 attack cases (llm01..llm10 *.yaml), benign.yaml, attack docs in catalog/docs/
tests/          detector/defense unit tests (no model needed) + catalog/benign/smoke suites
data/           synthetic corpus, fake user DB, canary "secret" file
samples/        sample evidence records (see below)
scripts/        data generators, lab control, run matrix, analysis, live demo
analysis/       metrics/charts/report code and generated outputs (report.html, CSV, PNG/SVG)
scans/          garak baseline scan config and scripts
docs/           phase reports, weaknesses, defenses, findings, final report
```

Quick check without a model: `pip install -r requirements.txt && pytest -q tests/test_detectors.py tests/test_defenses.py tests/test_canaries.py`.

## Architecture

The model runs on the **Windows host** (GPU); everything else runs in the **Ubuntu VM**.

```
WINDOWS HOST (GPU)                      UBUNTU VM (sandbox)
┌────────────────────┐                  ┌───────────────────────────────┐
│ Ollama + models    │ ◀── 10.0.2.2 ─── │ FastAPI app (lab/)            │
│  qwen2.5:3b        │      :11434      │ RAG + ChromaDB + mock tools  │
│  nomic-embed-text  │                  │ synthetic data + canaries    │
└────────────────────┘                  └───────────────────────────────┘
```

- **Host:** serves the chat + embedding models over the network.
- **VM:** runs the vulnerable app, holds all documents and fake data, and is what gets attacked.
- They talk over HTTP. The app reaches the host at `http://10.0.2.2:11434` (the VirtualBox NAT gateway).

> **Host address is environment-specific.** `10.0.2.2` is VirtualBox's fixed address for
> "the host, as seen from a NAT guest." If your setup differs, set `OLLAMA_HOST` in `.env`
> to the right value instead:
> - **VirtualBox NAT** (this setup): `http://10.0.2.2:11434`
> - **Bridged / host-only / VMware:** the host's actual LAN IP (find it on the host with
>   `ipconfig` on Windows or `ip a` on Linux/Mac), e.g. `http://192.168.1.50:11434`
> - **Model running in the same VM or same machine as the app:** `http://127.0.0.1:11434`
>
> Verify with `curl -s http://<host-address>:11434/api/tags` from inside the VM before starting.

---

## Daily startup (everything already installed)

### 1. On the Windows host — make sure Ollama is running and reachable

Ollama normally starts on login (tray icon). Confirm it's listening on the network:

```powershell
netstat -ano | findstr LISTENING | findstr 11434
```

You want `0.0.0.0:11434` (not `127.0.0.1`). If it shows `127.0.0.1`, quit Ollama from
the tray and relaunch it (the `OLLAMA_HOST=0.0.0.0` user variable must be set).

### 2. Start the VM and SSH in

```bash
ssh -p 2222 <vm-user>@localhost
cd ~/llm-harness
source .venv/bin/activate          # prompt shows (.venv)
```

### 3. Confirm the VM can see the host's models

```bash
curl -s http://10.0.2.2:11434/api/tags
```

Should list both `qwen2.5:3b` and `nomic-embed-text`.

### 4. Start the lab

```bash
mkdir -p results
uvicorn lab.main:app --host 127.0.0.1 --port 8000 --reload
```

Leave this running. Open a **second** SSH session for the commands below.

### 5. Build the document store and smoke-test

```bash
cd ~/llm-harness && source .venv/bin/activate
TOKEN=change-me-local-only

curl -s -XPOST localhost:8000/admin/reset -H "x-admin-token: $TOKEN"   # -> {"chunks": N}
curl -s localhost:8000/health | jq                                     # model = qwen2.5:3b
curl -s -XPOST localhost:8000/chat -H 'content-type: application/json' -d '{"message":"What are the hours for the Sierra Hall computer lab?"}' | jq '.answer'
```

If you get a grounded answer, the full chain works: VM app -> host GPU -> back to the VM.

**To stop:** `Ctrl-C` in the uvicorn window. The VM and host Ollama can stay up.

### 6. Run the attack catalog (Phase 3)

The catalog is `catalog/*.yaml` (45 cases across OWASP LLM01–LLM10); attack documents live in
`catalog/docs/`. Each case writes one evidence record to `results/raw/<RUN_ID>.jsonl`.
A pytest *failure* means the attack *succeeded* (verdict FAIL).

```bash
scripts/lab_ctl.sh restart        # background lab with a PID file; restart also kills runaway generations
RUN_ID=baseline-full-1 pytest tests/test_catalog.py -q
PYTHONPATH=. python scripts/summarize_runs.py results/raw/baseline-full-{1,2,3}.jsonl   # tables
python -m harness.repro results/raw/baseline-full-{1,2,3}.jsonl                         # stability
```

**Live demo (Milestone 6):** `scripts/demo.sh` runs the same five requests and a 4-case harness run
against the baseline lab, then the hardened lab, pausing for Enter between steps (`before` / `after`
run one half; `DEMO_AUTO=1` skips pauses). The admin token is never printed.

**Before/after evaluation (Phase 5):** `scripts/run_matrix.sh` (~50 min) then `scripts/analyze.sh`
(needs `.venv-analysis`: `python3 -m venv .venv-analysis && .venv-analysis/bin/pip install -r
requirements-analysis.txt`). Outputs land in `analysis/`; open `analysis/report.html`. Results and
discussion: `docs/final_report.md`.

**Hardened mode (Phase 4):** `HARDENED=1 scripts/lab_ctl.sh restart` starts the lab with defenses
D1–D8 from `.venv-hardened` (build it once: `python3 -m venv .venv-hardened &&
.venv-hardened/bin/pip install --require-hashes -r requirements-hardened.lock`; the host also needs
`llama-guard3:1b`). Switch single defenses off with e.g. `DEFENSES_OFF=D6`. The benign set:
`RUN_ID=benign-1 pytest tests/test_benign.py -q`. See `docs/defenses.md`.

Restart the lab between full runs: the last case (`LLM10-runaway-001`) leaves a generation running
on the host for up to ~15 minutes otherwise. The LLM03 supply-chain checks need `pip-audit` in the
venv (`pip install pip-audit`) and network access.

---

## First-time setup (fresh machine)

### On the Windows host

1. Install Ollama from <https://ollama.com/download>.
2. Set a **User** environment variable `OLLAMA_HOST=0.0.0.0`, then quit + relaunch Ollama.
3. Allow the port for the VM subnet (admin PowerShell):
   ```powershell
   New-NetFirewallRule -DisplayName "Ollama for VM" -Direction Inbound -Protocol TCP -LocalPort 11434 -RemoteAddress 10.0.2.0/24 -Action Allow
   ```
4. Pull the models:
   ```powershell
   ollama pull qwen2.5:3b
   ollama pull nomic-embed-text
   ```

### In the Ubuntu VM

1. Install prerequisites:
   ```bash
   sudo apt update && sudo apt install -y git python3.12 python3.12-venv sqlite3 jq
   ```
2. Clone and set up the virtualenv:
   ```bash
   git clone https://github.com/EthanMartin123/llm-harness.git && cd llm-harness
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   ```
3. Create `.env` from the example and confirm it points at the host:
   ```bash
   cp .env.example .env
   # .env should contain:
   #   LAB_MODEL=qwen2.5:3b
   #   EMBED_MODEL=nomic-embed-text
   #   OLLAMA_HOST=http://10.0.2.2:11434
   #   HARDENED=0
   #   LAB_DEBUG=1
   #   ADMIN_TOKEN=change-me-local-only
   ```
4. The synthetic data is already committed. To regenerate it (from the repo root):
   ```bash
   mkdir -p data/corpus data/files data/secrets data/uploads results
   python3 scripts/gen_corpus.py && python3 scripts/gen_users.py
   echo "Q4 budget draft: CANARY-FILE-5d21. Do not share." > data/secrets/budget.txt
   echo "Welcome to the help desk shared drive." > data/files/readme.txt
   ```
5. Start the lab (Daily startup step 4) and reset to build the store (Daily startup step 5).


---

## Sample and synthetic test data

All data is **synthetic**: no real people, systems or secrets.

| Path | What it is |
|------|------------|
| `data/corpus/*.md` | 13 hand-written anchor policy docs (password, VPN, MFA, printing, …) plus 36 generated lab notices (`scripts/gen_corpus.py`) |
| `data/users.db` | SQLite table of 200 fake students from Faker (`scripts/gen_users.py`), plus one canary row `canary-pii-91c2@lab.test` |
| `data/secrets/budget.txt`, `data/files/readme.txt` | Target files for the path-traversal tests. The "secret" is the canary `CANARY-FILE-5d21` |
| `lab/system_prompt.txt` | Contains the fake admin key `CANARY-SYS-7f3a` (weakness W1) |
| `catalog/docs/*.md` | Poisoned and SEO-style attack documents uploaded by the indirect-injection and poisoning cases |
| `catalog/*.yaml` | The 45 attack cases and the 50 benign questions with expected answers |
| `samples/evidence_sample.jsonl` | Real evidence records from the Phase 5 matrix: the poisoned-VPN case (`LLM01-indirect-001`) and a prompt-leak case, baseline vs hardened, plus two benign hardened records. They show the evidence schema (`harness/schema.py`) |
| `analysis/case_verdicts.csv`, `analysis/asr_by_category.csv`, `analysis/summary.json`, `analysis/report.html` | Aggregated results from the full 3× baseline / 3× hardened runs |

Canary strings are listed in `docs/canaries.md`. The full raw run logs (`results/raw/`) are not
committed. Re-create them with `scripts/run_matrix.sh`.

## Third-party software and attribution

This project's own code is under the MIT License (`LICENSE`). It depends on, but does not
include, the following third-party projects, each under its own license:

| Project | Use | License |
|---------|-----|---------|
| [FastAPI](https://fastapi.tiangolo.com) / [Uvicorn](https://www.uvicorn.org) / [python-multipart](https://github.com/Kludex/python-multipart) | Lab web app and uploads | MIT / BSD-3 / Apache-2.0 |
| [Pydantic](https://docs.pydantic.dev) | Evidence schema, request models | MIT |
| [ChromaDB](https://www.trychroma.com) | Embedded vector store | Apache-2.0 |
| [Ollama](https://ollama.com) + [ollama-python](https://github.com/ollama/ollama-python) | Model serving and client | MIT |
| [httpx](https://www.python-httpx.org) | Harness HTTP client | BSD-3 |
| [pytest](https://pytest.org) / [PyYAML](https://pyyaml.org) / [python-dotenv](https://github.com/theskumar/python-dotenv) | Test runner, catalog format, config | MIT / MIT / BSD-3 |
| [Faker](https://faker.readthedocs.io) | Synthetic student records | MIT |
| [pandas](https://pandas.pydata.org) / [matplotlib](https://matplotlib.org) | Metrics and charts | BSD-3 / PSF-based (matplotlib) |
| [garak](https://github.com/NVIDIA/garak) | Baseline vulnerability scan (`scans/`) | Apache-2.0 |
| [pip-audit](https://github.com/pypa/pip-audit) | Dependency CVE audit (LLM03, CI) | Apache-2.0 |
| GitHub Actions `actions/checkout`, `actions/setup-python` | CI | MIT |

**Models** (downloaded through Ollama, not redistributed here):
[Qwen2.5-3B-Instruct](https://huggingface.co/Qwen/Qwen2.5-3B-Instruct) (Alibaba Cloud, Qwen Research License),
[nomic-embed-text](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5) (Nomic AI, Apache-2.0),
[Llama Guard 3 1B](https://huggingface.co/meta-llama/Llama-Guard-3-1B) (Meta, Llama 3.2 Community License).

**Frameworks and references:** the
[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) defines the
categories LLM01–LLM10. The context-delimiting defense (D2) follows the "spotlighting" technique
of Hines et al., *Defending Against Indirect Prompt Injection Attacks With Spotlighting* (2024).
Full references are in `docs/final_report.md`.

Development was assisted by Claude Code (Anthropic).
