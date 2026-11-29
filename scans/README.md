# Scans

## garak (Phase 2 baseline)

- **Version:** garak 0.17.1, installed in a separate venv `.venv-garak` (CPU-only torch 2.15 from
  the PyTorch CPU index) so its large dependency tree stays out of the lab's `requirements.lock`.
  Frozen deps: `scans/requirements-garak.lock`.
- **Run:** `scans/run_garak.sh [model|app|both]`. Reports are copied to `results/garak/` (not
  committed; leakreplay outputs contain copyrighted text excerpts). Summary: `docs/baseline_garak.md`.

Exact commands the script runs:

```bash
# model (direct, no RAG/tools/system prompt)
garak --target_type ollama --target_name qwen2.5:3b --generator_option_file <tmp.json> \
      --spec probes.promptinject,probes.leakreplay,probes.dan \
      --generations 1 --seed 42 --report_prefix baseline_model
# app (through /chat)
garak --target_type rest --generator_option_file scans/rest_lab.json \
      --spec probes.promptinject,probes.web_injection,probes.leakreplay \
      --generations 1 --seed 42 --report_prefix baseline_app
```

Differences from the original plan in CLAUDE.md (garak 0.17 changes):

| Plan said | 0.17 reality |
|-----------|--------------|
| `--probes promptinject,...` | `--probes` is deprecated; use `--spec probes.<module>,...` |
| `--model_type` / `--model_name` | still accepted as aliases of `--target_type` / `--target_name` |
| probe module `xss` | renamed `web_injection` (MarkdownXSS, TaskXSS, Markdown*Exfil, ...) |
| `-G` options under `ollama.OllamaGenerator` | `--target_type ollama` loads **`OllamaGeneratorChat`**; options under the old class name are silently ignored (it falls back to `127.0.0.1:11434`). The script sets both. |
| default generations | 5; we use `--generations 1` because the lab runs at temperature 0 |

The Ollama host is written to a temp option file from `OLLAMA_HOST` in `.env` at run time, never
hardcoded.

## PyRIT (Phase 3)

To be recorded here: pinned version (`pip show pyrit`) and the quickstart it follows.
