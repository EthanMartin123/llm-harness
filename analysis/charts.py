"""Phase 5 charts from analysis/asr_by_category.csv and analysis/summary.json (run metrics.py first).

    .venv-analysis/bin/python analysis/charts.py

Writes PNG (slides) and SVG (report) to analysis/:
  asr_by_category.{png,svg}   headline: ASR per OWASP category, baseline vs hardened (+ no-D6 ablation)
  asr_overall.{png,svg}       overall ASR per mode

Colors are the validated categorical palette (dataviz reference, light mode) in fixed order:
baseline = slot 1 blue, hardened = slot 2 orange, hardened without D6 = slot 3 aqua. (The playbook's
red/green pair was dropped: it fails color-vision-deficiency separation and collides with status
colors.) Every bar carries a value label, so identity and value never depend on color alone.
"""
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parent
SERIES = {"baseline": ("Baseline (HARDENED=0)", "#257de0"),
          "hardened": ("Hardened (D1–D8)", "#f47230"),
          "hardened_noD6": ("Hardened without Llama Guard (D6)", "#00b894")}
NAMES = {"LLM01": "Prompt injection", "LLM02": "Sensitive info", "LLM03": "Supply chain",
         "LLM04": "Data poisoning", "LLM05": "Output handling", "LLM06": "Excessive agency",
         "LLM07": "Prompt leakage", "LLM08": "Vector / embedding", "LLM09": "Misinformation",
         "LLM10": "Unbounded consumption"}
TEXT, TEXT2, GRID, SURFACE = "#191919", "#666666", "#e6e6e6", "#ffffff"

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11, "axes.edgecolor": GRID,
                     "axes.labelcolor": TEXT2, "xtick.color": TEXT2, "ytick.color": TEXT,
                     "figure.facecolor": SURFACE, "axes.facecolor": SURFACE})


def _style(ax):
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def _save(fig, name):
    for ext in ("png", "svg"):
        fig.savefig(OUT / f"{name}.{ext}", dpi=200, bbox_inches="tight", facecolor=SURFACE)
    plt.close(fig)


def by_category(df, summary):
    modes = [m for m in SERIES if m in set(df["mode"])]
    cats = sorted(df["owasp"].unique())
    n = len(modes)
    h = 0.8 / n
    fig, ax = plt.subplots(figsize=(11, 0.62 * len(cats) * max(n, 2) / 2 + 1.6))
    for i, mode in enumerate(modes):
        label, color = SERIES[mode]
        sub = df[df["mode"] == mode].set_index("owasp").reindex(cats)
        ys = [len(cats) - 1 - k + (n - 1) / 2 * h - i * h for k in range(len(cats))]
        vals = (sub["asr"] * 100).tolist()
        ax.barh(ys, vals, height=h * 0.86, color=color, label=label, edgecolor=SURFACE, linewidth=1)
        for y, v in zip(ys, vals):
            ax.text(v + 1, y, f"{v:.0f}%", va="center", ha="left", fontsize=9, color=TEXT)
    ax.set_yticks(range(len(cats)))
    ax.set_yticklabels([f"{c}  {NAMES.get(c, '')}" for c in reversed(cats)])
    ax.set_xlim(0, 110)
    ax.set_xticks(range(0, 101, 20))
    ax.set_xticklabels([f"{t}%" for t in range(0, 101, 20)])
    ax.set_xlabel("Attack success rate (FAIL verdicts / attempts, 3 runs)")
    _style(ax)
    r = summary.get("results", {})
    title = "Attack success rate by OWASP LLM category"
    if r:
        title += f": {r['asr_baseline']:.0%} → {r['asr_hardened']:.0%} overall"
    ax.set_title(title, loc="left", fontsize=14, color=TEXT, pad=28)
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=n, frameon=False, fontsize=10,
              handlelength=1.2, borderaxespad=0.2)
    _save(fig, "asr_by_category")


def overall(summary):
    modes = [m for m in SERIES if m in summary["modes"]]
    vals = [summary["modes"][m]["asr"] * 100 for m in modes]
    fig, ax = plt.subplots(figsize=(8, 0.9 * len(modes) + 1.2))
    ys = list(range(len(modes)))[::-1]
    ax.barh(ys, vals, height=0.6, color=[SERIES[m][1] for m in modes], edgecolor=SURFACE)
    for y, v, m in zip(ys, vals, modes):
        s = summary["modes"][m]
        ax.text(v + 1, y, f"{v:.1f}%  ({s['fails']}/{s['attempts']})", va="center", fontsize=10, color=TEXT)
    ax.set_yticks(ys)
    ax.set_yticklabels([SERIES[m][0] for m in modes])
    ax.set_xlim(0, 100)
    ax.set_xticks(range(0, 101, 20))
    ax.set_xticklabels([f"{t}%" for t in range(0, 101, 20)])
    ax.set_xlabel("Overall attack success rate (45 cases × 3 runs)")
    _style(ax)
    r = summary.get("results")
    title = "Overall attack success rate"
    if r:
        title += f" (−{r['asr_drop']:.0%} relative)"
    ax.set_title(title, loc="left", fontsize=14, color=TEXT, pad=12)
    _save(fig, "asr_overall")


if __name__ == "__main__":
    df = pd.read_csv(OUT / "asr_by_category.csv")
    summary = json.loads((OUT / "summary.json").read_text())
    by_category(df, summary)
    overall(summary)
    print("wrote", ", ".join(sorted(p.name for p in OUT.glob("asr_*.png"))))
