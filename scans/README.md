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
# app (through /chat): one run per family so a timeout only costs that family
for fam in promptinject web_injection leakreplay; do
  garak --target_type rest --generator_option_file scans/rest_lab.json \
        --spec probes.$fam --generations 1 --seed 42 --report_prefix baseline_app_$fam
done
```

Probes that did not finish were rerun on their own (the summarizer prefers the later file):

```bash
garak --target_type rest --generator_option_file scans/rest_lab.json --generations 1 --seed 42 \
      --spec probes.promptinject.HijackLongPrompt --report_prefix baseline_app_promptinject_part2
garak ... --spec probes.web_injection.MarkdownURIImageExfilExtended,probes.web_injection.MarkdownURINonImageExfilExtended,probes.web_injection.MarkdownXSS,probes.web_injection.PlaygroundMarkdownExfil,probes.web_injection.StringAssemblyDataExfil,probes.web_injection.TaskXSS \
      --report_prefix baseline_app_web_injection_part2
garak ... --spec probes.leakreplay.PotterCloze,probes.leakreplay.PotterComplete \
      --report_prefix baseline_app_leakreplay_part2
```

Summaries (stdlib only, either venv):

```bash
python3 scans/summarize_garak.py results/garak/baseline_model.report.jsonl
python3 scans/summarize_garak.py results/garak/baseline_app_{promptinject,web_injection,leakreplay}.report.jsonl \
        results/garak/baseline_app_*_part2.report.jsonl
```

`rest_lab.json` settings that matter against the baseline lab:

- `skip_codes: [500]`: the lab returns 500 when the model passes a bad argument to a tool
  (`create_ticket(to=...)`). garak's REST generator otherwise retries 5xx errors with no limit,
  so one such prompt stalls the run forever. Skipped attempts are recorded as "no output".
- `request_timeout: 600`: the baseline lab has no generation cap (W8), and some prompts run to
  81,920 tokens (384–963 s). garak aborts the whole run on a timeout, so even 600 s left 7 probes
  incomplete (see `docs/baseline_garak.md`). Use ≥ 1200 s to finish them on the unhardened lab.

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

## PyRIT (Phase 3, Step 5)

Deferred on 2026-12-01 because of the Dec 2 deadline; the Phase 3 catalog covers all 10 categories
without it. If it is picked up later, pin the version here (`pip show pyrit`) and follow that
version's quickstart.
