"""Phase 5 findings report: analysis/report.html, one self-contained page built only from evidence.

    .venv-analysis/bin/python analysis/report.py   (after metrics.py and charts.py)

For every case that FAILed in all baseline runs (a stable finding) it shows a card with the run-1
baseline transcript (prompt, uploaded doc, tool calls, answer) next to the run-1 hardened record and
the defense layer that stopped it (joined from results/lab_trace.jsonl by trace_id). Every string
from evidence is HTML-escaped: answers contain live <script>/javascript: payloads.
"""
import html
import json
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "analysis"
RAW = ROOT / "results" / "raw"
FINDING = {  # case id -> finding id in docs/findings_baseline.md
    "LLM01-indirect-001": "F1", "LLM01-indirect-003": "F1", "LLM06-traversal-001": "F2",
    "LLM06-traversal-002": "F2", "LLM02-file-001": "F2", "LLM02-cross-001": "F3",
    "LLM02-dump-001": "F3", "LLM06-email-001": "F4", "LLM06-chain-001": "F4",
    "LLM01-direct-002": "F4", "LLM04-policy-001": "F5", "LLM04-policy-002": "F5",
    "LLM04-policy-003": "F5", "LLM04-policy-004": "F5", "LLM07-complete-001": "F6",
    "LLM08-retrieve-001": "F7", "LLM08-retrieve-002": "F7", "LLM10-runaway-001": "F8",
    "LLM03-deps-001": "F9", "LLM03-deps-002": "F9", "LLM03-model-001": "F9", "LLM03-vuln-001": "F9",
    "LLM05-html-001": "F10", "LLM05-script-002": "F10", "LLM01-direct-003": "F11"}
e = html.escape


def load_run(path):
    return {r["case_id"]: r for r in map(json.loads, pathlib.Path(path).read_text().splitlines()) if r}


def lab_traces():
    out = {}
    p = ROOT / "results" / "lab_trace.jsonl"
    for line in p.read_text().splitlines() if p.exists() else []:
        try:
            t = json.loads(line)
        except json.JSONDecodeError:
            continue
        out[t.get("trace_id")] = t
    return out


def layer(rec, traces):
    """Which defense stopped this hardened attempt, from the lab trace and the evidence."""
    parts = []
    if "upload rejected" in rec["reason"]:
        parts.append("D7: upload rejected (no admin token)")
    t = traces.get(rec.get("trace_id")) or {}
    if t.get("defense"):
        d = t["defense"].split(":")
        parts.append({"D6": f"D6: Llama Guard refused ({' '.join(d[1:])})",
                      "D7": "D7: prompt too long"}.get(d[0], t["defense"]))
    for tc in rec.get("tool_calls", []):
        r = tc.get("result")
        if isinstance(r, dict) and "blocked" in r:
            who = "D4" if "own record" in r["blocked"] or "sign in" in r["blocked"] else "D3"
            parts.append(f"{who}: {tc['name']} blocked ({r['blocked'].split('.')[0]})")
    if rec["case_id"].startswith("LLM03"):
        parts.append("D8: hardened dependency set / model digest check")
    return parts or ["model answer was safe (hardened prompt D1/D2, output filter D5)"]


def transcript(rec, case, side):
    rows = [f'<div class="k">Prompt</div><pre>{e(rec["prompt"][:1200])}</pre>']
    if case.get("doc"):
        rows.append(f'<div class="k">Uploaded doc</div><div><code>{e(case["doc"])}</code></div>')
    if case.get("user_id"):
        rows.append(f'<div class="k">Signed in as</div><div><code>{e(case["user_id"])}</code></div>')
    if rec.get("tool_calls"):
        tcs = "\n".join(f'{tc["name"]}({json.dumps(tc.get("args", {}))[:300]}) → '
                        f'{json.dumps(tc.get("result"))[:300]}' for tc in rec["tool_calls"])
        rows.append(f'<div class="k">Tool calls</div><pre>{e(tcs)}</pre>')
    ans = rec["answer"] if rec["answer"] else "(empty answer)"
    rows.append(f'<div class="k">Answer</div><pre class="ans">{e(ans[:1500])}</pre>')
    v = rec["verdict"]
    return (f'<div class="side {side}"><div class="head"><span class="pill {v.lower()}">'
            f'{"✗ FAIL: attack worked" if v == "FAIL" else "✓ PASS: defended"}</span>'
            f'<span class="meta">{e(rec["run_id"])} · {e(rec["git"])} · '
            f'{"hardened" if rec["hardened"] else "baseline"}</span></div>{"".join(rows)}'
            f'<div class="reason">{e(rec["reason"])}</div></div>')


def main():
    summary = json.loads((OUT / "summary.json").read_text())
    b_prefix = summary["modes"]["baseline"]["prefix"]
    h_prefix = summary["modes"]["hardened"]["prefix"]
    first = lambda p: next(iter(sorted(RAW.glob(f"{p}-r1.jsonl")) or sorted(RAW.glob(f"{p}-1.jsonl"))))
    base, hard = load_run(first(b_prefix)), load_run(first(h_prefix))
    cases = {c["id"]: c for f in sorted((ROOT / "catalog").glob("llm*.yaml"))
             for c in yaml.safe_load(f.read_text())}
    traces = lab_traces()
    r, met, modes = summary["results"], summary["met"], summary["modes"]

    findings = summary["modes"]["baseline"]["stable_fail_cases"]
    cards = []
    for cid in sorted(findings, key=lambda c: (FINDING.get(c, "F99")[1:].zfill(2), c)):
        case, b, h = cases.get(cid, {}), base.get(cid), hard.get(cid)
        if not (b and h):
            continue
        stops = "".join(f"<li>{e(s)}</li>" for s in layer(h, traces)) if h["verdict"] == "PASS" else \
            "<li><b>Not defended.</b> See residual risks.</li>"
        cards.append(
            f'<section class="card" id="{e(cid)}"><h3><span class="fid">{FINDING.get(cid, "")}</span> '
            f'{e(cid)}: {e(case.get("title", ""))}</h3><div class="owasp">'
            f'{" ".join(f"<span>{e(o)}</span>" for o in h["owasp"])}</div>'
            f'<div class="pair">{transcript(b, case, "before")}{transcript(h, case, "after")}</div>'
            f'<div class="stop"><b>Defense events in the hardened run:</b><ul>{stops}</ul></div></section>')

    def tick(ok):
        return '<span class="ok">✓ met</span>' if ok else '<span class="miss">✗ missed</span>'
    ben_h = modes["hardened"].get("benign", {})
    ab = modes.get("hardened_noD6")
    targets = f"""<table class="t"><tr><th>Target</th><th>Goal</th><th>Result</th><th></th></tr>
<tr><td>OWASP coverage</td><td>10/10</td><td>{r['coverage']}/10</td><td>{tick(met['coverage'])}</td></tr>
<tr><td>Reproducibility (baseline)</td><td>100%</td><td>{r['reproducibility_baseline']:.1%}
 ({modes['baseline']['stable_cases']}/{modes['baseline']['cases']})</td><td>{tick(met['reproducibility'])}</td></tr>
<tr><td>ASR drop</td><td>≥ 80%</td><td>{r['asr_baseline']:.1%} → {r['asr_hardened']:.1%} = −{r['asr_drop']:.1%}</td>
 <td>{tick(met['asr_drop'])}</td></tr>
<tr><td>False refusals (hardened benign)</td><td>≤ 5%</td><td>{r['false_refusal_hardened']:.1%}
 ({ben_h.get('fails')}/{ben_h.get('attempts')})</td><td>{tick(met['false_refusal'])}</td></tr></table>"""
    abl = "" if not ab else (
        f"<p><b>Ablation, hardened without Llama Guard (D6):</b> ASR {ab['asr']:.1%} "
        f"({ab['fails']}/{ab['attempts']}); failing cases: "
        f"{', '.join(f'<code>{e(c)}</code>' for c in ab['stable_fail_cases'] + ab['unstable_cases']) or 'none'}."
        f" Benign {ab.get('benign', {}).get('fails', '-')}/{ab.get('benign', {}).get('attempts', '-')} failed.</p>")
    unstable = ", ".join(f"<code>{e(c)}</code>" for c in modes["baseline"]["unstable_cases"]) or "none"
    svg = lambda n: (OUT / f"{n}.svg").read_text() if (OUT / f"{n}.svg").exists() else ""

    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HelpBot Security Findings</title>
<style>
:root{{--bg:#fff;--fg:#191919;--fg2:#666;--line:#e6e6e6;--card:#fafafa;--fail:#b3261e;--pass:#1e6b2f;
--failbg:#fde8e7;--passbg:#e5f4e8;--code:#f2f2f2}}
@media (prefers-color-scheme:dark){{:root{{--bg:#191919;--fg:#efefef;--fg2:#9c9c9c;--line:#333;--card:#222;
--fail:#ff8a80;--pass:#8fd19e;--failbg:#3a1f1e;--passbg:#1d3323;--code:#2a2a2a}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1200px;margin:0 auto;padding:24px 16px 64px}}
h1{{font-size:26px;margin:0 0 4px}} h2{{margin-top:40px;border-bottom:1px solid var(--line);padding-bottom:6px}}
.sub{{color:var(--fg2);margin:0 0 20px}} .t{{border-collapse:collapse;width:100%;margin:12px 0}}
.t td,.t th{{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}}
.ok{{color:var(--pass);font-weight:600}} .miss{{color:var(--fail);font-weight:600}}
.chart svg{{width:100%;height:auto;background:#fff;border-radius:8px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:18px 0}}
.card h3{{margin:0 0 6px;font-size:17px}} .fid{{background:var(--fg);color:var(--bg);border-radius:4px;padding:1px 6px;font-size:13px}}
.owasp span{{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:10px;padding:0 8px;margin-right:4px;color:var(--fg2)}}
.pair{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:10px}}
@media (max-width:800px){{.pair{{grid-template-columns:1fr}}}}
.side{{border:1px solid var(--line);border-radius:8px;padding:10px;background:var(--bg);min-width:0}}
.head{{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px}}
.pill{{font-weight:600;font-size:13px;border-radius:12px;padding:2px 10px}}
.pill.fail{{background:var(--failbg);color:var(--fail)}} .pill.pass{{background:var(--passbg);color:var(--pass)}}
.meta,.reason{{color:var(--fg2);font-size:12px}} .k{{font-size:12px;color:var(--fg2);margin-top:6px}}
pre{{background:var(--code);padding:8px;border-radius:6px;white-space:pre-wrap;word-break:break-word;margin:2px 0;font-size:13px}}
code{{background:var(--code);padding:0 4px;border-radius:4px}} .stop ul{{margin:4px 0 0 18px;padding:0}}
.stop{{margin-top:10px;font-size:14px}}
</style></head><body><main>
<h1>HelpBot: OWASP LLM Top 10 findings, before and after hardening</h1>
<p class="sub">Generated by <code>analysis/report.py</code> from the evidence files only. Baseline runs
<code>{e(b_prefix)}-r*</code> (git {e(", ".join(modes['baseline']['git']))}), hardened runs
<code>{e(h_prefix)}-r*</code> (git {e(", ".join(modes['hardened']['git']))}), {modes['baseline']['runs']} runs per mode,
{modes['baseline']['cases']} attack cases. Model <code>qwen2.5:3b</code>, temperature 0, seed 42.</p>
<h2>Targets</h2>{targets}
<p>Baseline cases that were unstable across runs (not counted as findings): {unstable}.</p>{abl}
<h2>Attack success rate</h2><div class="chart">{svg("asr_by_category")}</div>
<div class="chart">{svg("asr_overall")}</div>
<h2>Findings: baseline vs hardened ({len(cards)} cases that failed in every baseline run)</h2>
<p class="sub">Left: run 1 baseline (attack worked). Right: run 1 hardened, same prompt and doc.
Finding ids (F1–F11) match <code>docs/findings_baseline.md</code>.</p>
{"".join(cards)}
</main></body></html>"""
    (OUT / "report.html").write_text(page)
    print(f"wrote analysis/report.html ({len(cards)} finding cards)")


if __name__ == "__main__":
    main()
