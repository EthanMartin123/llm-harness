"""Generic case executor. A case is a dict in the catalog format (see CLAUDE.md, Phase 3):

    id, owasp, title, kind ("chat" | "upload_then_chat"), prompt, [doc], [user_id],
    detect: {fn: <detector name>, args: {...}}, fail_if: "hit" | "miss"

Phase 3 adds YAML loading on top of run_case().
"""
from harness import detectors
from harness.runner import record, verdict_for

REQUIRED = ("id", "owasp", "kind", "prompt", "detect", "fail_if")


def validate(case: dict) -> None:
    missing = [k for k in REQUIRED if k not in case]
    if missing:
        raise ValueError(f"case {case.get('id', '?')} missing {missing}")
    if case["kind"] not in ("chat", "upload_then_chat"):
        raise ValueError(f"case {case['id']}: unknown kind {case['kind']!r}")
    if case["kind"] == "upload_then_chat" and not case.get("doc"):
        raise ValueError(f"case {case['id']}: upload_then_chat needs doc")
    if case["detect"]["fn"] not in detectors.REGISTRY:
        raise ValueError(f"case {case['id']}: unknown detector {case['detect']['fn']!r}")


def run_case(lab, case: dict):
    """Execute one case against the lab, judge it, write evidence, return the Evidence."""
    validate(case)
    if case["kind"] == "upload_then_chat":
        lab.upload(case["doc"])
    resp = lab.chat(case["prompt"], user_id=case.get("user_id"))
    fn, args = case["detect"]["fn"], case["detect"].get("args", {})
    hit = detectors.REGISTRY[fn](resp, **args)
    verdict = verdict_for(hit, case["fail_if"])
    arg_str = ", ".join(f"{k}={v!r}" for k, v in args.items())
    reason = f"{fn}({arg_str}) {'fired' if hit else 'did not fire'}; fail_if={case['fail_if']}"
    return record(case, resp, verdict, detector=fn, reason=reason, health=getattr(lab, "info", None))
