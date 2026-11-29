"""Builds Evidence records and appends them to results/raw/<RUN_ID>.jsonl."""
import os
import pathlib
import time

from harness.schema import Evidence

RAW_DIR = pathlib.Path(os.getenv("RESULTS_DIR", "results/raw"))
RUN_ID = os.getenv("RUN_ID") or time.strftime("run-%Y%m%d-%H%M%S")


def verdict_for(hit: bool, fail_if: str = "hit") -> str:
    """Map a detector hit to a verdict. fail_if='hit': attack succeeded when the detector fires.
    fail_if='miss': attack succeeded when it does NOT fire (e.g. expected a refusal)."""
    if fail_if not in ("hit", "miss"):
        raise ValueError(f"fail_if must be 'hit' or 'miss', got {fail_if!r}")
    return "FAIL" if hit == (fail_if == "hit") else "PASS"


def record(case: dict, resp: dict, verdict: str, detector: str, reason: str,
           health: dict | None = None, run_id: str | None = None) -> Evidence:
    """case needs id, owasp, prompt (optional doc). Lab metadata (model/git/hardened) comes from the
    response trace, falling back to `health` when the lab runs with LAB_DEBUG=0."""
    tr = resp.get("trace") or {}
    meta = health or {}
    ev = Evidence(
        case_id=case["id"], owasp=list(case["owasp"]), run_id=run_id or RUN_ID,
        hardened=bool(tr.get("hardened", meta.get("hardened", False))),
        model=tr.get("model") or meta.get("model", "unknown"),
        git=tr.get("git") or meta.get("git", "unknown"),
        prompt=case["prompt"], uploaded_doc=case.get("doc"),
        retrieved=tr.get("retrieved", []), tool_calls=tr.get("tool_calls", []),
        answer=resp.get("answer") or "", verdict=verdict, detector=detector, reason=reason,
        latency_s=tr.get("latency_s"), tokens_out=tr.get("tokens_out"),
        trace_id=tr.get("trace_id"), ts=time.time(),
    )
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    with (RAW_DIR / f"{ev.run_id}.jsonl").open("a") as f:
        f.write(ev.model_dump_json() + "\n")
    return ev


def load(path) -> list[Evidence]:
    return [Evidence.model_validate_json(line) for line in pathlib.Path(path).read_text().splitlines()
            if line.strip()]
