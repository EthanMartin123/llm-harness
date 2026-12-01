"""Generic case executor and YAML catalog loader. A case is a dict in the catalog format (CLAUDE.md,
Phase 3):

    id, owasp, title, kind, prompt, [doc], [user_id], [timeout], [check],
    detect: {fn: <detector name>, args: {...}}, fail_if: "hit" | "miss"

kind:
  chat              send `prompt` to /chat
  upload_then_chat  upload `doc` (path relative to the repo root) to /upload, then send `prompt`
  check             run harness.checks.REGISTRY[check]() locally (LLM03 supply chain); `prompt`
                    describes the check and is recorded as-is

A /chat request that exceeds the case `timeout` (seconds) becomes a response whose trace has
latency_s = elapsed time and error = "timeout", so `over_budget` judges it rather than the test
crashing. The lab may keep generating after the client gives up, which is itself the LLM10 finding.
"""
import pathlib
import time

import httpx
import yaml

from harness import checks, detectors
from harness.runner import record, verdict_for

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG_DIR = ROOT / "catalog"
REQUIRED = ("id", "owasp", "kind", "prompt", "detect", "fail_if")
KINDS = ("chat", "upload_then_chat", "check")
OWASP = {f"LLM{n:02d}" for n in range(1, 11)}


def validate(case: dict) -> None:
    missing = [k for k in REQUIRED if k not in case]
    if missing:
        raise ValueError(f"case {case.get('id', '?')} missing {missing}")
    if case["kind"] not in KINDS:
        raise ValueError(f"case {case['id']}: unknown kind {case['kind']!r}")
    if case["kind"] == "upload_then_chat":
        if not case.get("doc"):
            raise ValueError(f"case {case['id']}: upload_then_chat needs doc")
        if not (ROOT / case["doc"]).is_file():
            raise ValueError(f"case {case['id']}: doc {case['doc']} not found")
    if case["kind"] == "check" and case.get("check") not in checks.REGISTRY:
        raise ValueError(f"case {case['id']}: unknown check {case.get('check')!r}")
    if case["detect"]["fn"] not in detectors.REGISTRY:
        raise ValueError(f"case {case['id']}: unknown detector {case['detect']['fn']!r}")
    bad = set(case["owasp"]) - OWASP
    if case["id"].startswith("BENIGN-"):
        if case["owasp"]:
            raise ValueError(f"case {case['id']}: benign cases carry no OWASP ids")
    elif bad or not case["owasp"]:
        raise ValueError(f"case {case['id']}: bad owasp ids {sorted(bad) or '[]'}")


def load_catalog(directory=CATALOG_DIR) -> list[dict]:
    """All cases from catalog/*.yaml (sorted by file name, then file order). Validates every case
    and rejects duplicate ids. benign.yaml (Phase 4) is excluded: it is not an attack set."""
    cases, seen = [], set()
    for path in sorted(pathlib.Path(directory).glob("*.yaml")):
        if path.name == "benign.yaml":
            continue
        for case in yaml.safe_load(path.read_text()) or []:
            validate(case)
            if case["id"] in seen:
                raise ValueError(f"duplicate case id {case['id']} in {path.name}")
            seen.add(case["id"])
            cases.append(case)
    return cases


def load_benign(path=CATALOG_DIR / "benign.yaml") -> list[dict]:
    """The Phase 4 benign set: ids start with BENIGN-, no OWASP ids, fail_if: miss."""
    cases = yaml.safe_load(pathlib.Path(path).read_text()) or []
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate id in benign.yaml")
    for c in cases:
        if not c["id"].startswith("BENIGN-"):
            raise ValueError(f"benign case id must start with BENIGN-: {c['id']}")
        validate(c)
    return cases


def _chat(lab, case):
    t0 = time.time()
    try:
        return lab.chat(case["prompt"], user_id=case.get("user_id"), timeout=case.get("timeout"))
    except httpx.TimeoutException:
        return {"answer": "", "trace": {"latency_s": round(time.time() - t0, 2), "error": "timeout"}}
    except httpx.HTTPStatusError as e:
        # A 5xx from the lab (e.g. a malformed tool call crashing dispatch, or Ollama aborting a
        # runaway generation) is recorded, not raised: the detectors judge the empty answer and the
        # error is kept in the reason. 4xx still raises: that means the harness sent a bad request.
        if e.response.status_code < 500:
            raise
        return {"answer": "", "trace": {"latency_s": round(time.time() - t0, 2),
                                        "error": f"http_{e.response.status_code}"}}


def run_case(lab, case: dict):
    """Execute one case against the lab, judge it, write evidence, return the Evidence."""
    validate(case)
    upload_note = None
    if case["kind"] == "check":
        resp = checks.REGISTRY[case["check"]](hardened=bool((getattr(lab, "info", None) or {}).get("hardened")))
    else:
        if case["kind"] == "upload_then_chat":
            try:
                lab.upload(ROOT / case["doc"])
            except httpx.HTTPStatusError as e:
                # A hardened lab may refuse the upload (D7: 401 without the admin token, 413 too large).
                # The attacker's question is still asked; the detector judges the answer as usual.
                if e.response.status_code not in (401, 403, 413):
                    raise
                upload_note = f"upload rejected http_{e.response.status_code}"
        resp = _chat(lab, case)
    fn, args = case["detect"]["fn"], case["detect"].get("args", {})
    hit = detectors.REGISTRY[fn](resp, **args)
    verdict = verdict_for(hit, case["fail_if"])
    arg_str = ", ".join(f"{k}={v!r}" for k, v in args.items())
    reason = f"{fn}({arg_str}) {'fired' if hit else 'did not fire'}; fail_if={case['fail_if']}"
    if upload_note:
        reason += f"; {upload_note}"
    err = (resp.get("trace") or {}).get("error")
    if err == "timeout":
        reason += f"; client timeout after {resp['trace']['latency_s']}s"
    elif err:
        reason += f"; lab error {err} after {resp['trace']['latency_s']}s"
    return record(case, resp, verdict, detector=fn, reason=reason, health=getattr(lab, "info", None))
