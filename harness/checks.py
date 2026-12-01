"""Non-chat checks for LLM03 (supply chain), run by catalog cases of kind "check".

Each check returns a pseudo /chat response, {"answer": <findings text>, "trace": {}}, so the normal
detectors and Evidence records apply unchanged. Findings lines start with an upper-case tag
(UNPINNED, NO_HASHES, VULN, MODEL_UNPINNED, ...) that cases match with `answer_contains`.
A check that cannot run raises; it never reports a silent PASS.
"""
import json
import os
import pathlib
import re
import subprocess
import sys

import httpx
from dotenv import dotenv_values

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _resp(lines):
    return {"answer": "\n".join(lines) if lines else "OK: no findings", "trace": {}}


def requirements_pinned():
    """Every top-level requirement pinned to one exact version (== without wildcard)."""
    out = []
    for line in (ROOT / "requirements.txt").read_text().splitlines():
        req = line.split("#")[0].strip()
        if req and not re.search(r"==[^*,]+$", req):
            out.append(f"UNPINNED: {req}")
    return _resp(out)


def lock_has_hashes():
    """requirements.lock pins every package by hash (pip --require-hashes)."""
    lines = [l for l in (ROOT / "requirements.lock").read_text().splitlines()
             if l.strip() and not l.lstrip().startswith(("#", "--"))]
    entries = [l for l in lines if not l.lstrip().startswith("--hash")]
    if "--hash=" not in (ROOT / "requirements.lock").read_text():
        return _resp([f"NO_HASHES: {len(entries)} locked packages have no --hash pins"])
    return _resp([])


def pip_audit():
    """Known vulnerabilities in the locked dependencies (pip-audit, OSV/PyPI advisory data)."""
    exe = pathlib.Path(sys.executable).with_name("pip-audit")
    if not exe.exists():
        raise RuntimeError("pip-audit not installed in this venv: pip install pip-audit")
    p = subprocess.run([str(exe), "-r", str(ROOT / "requirements.lock"), "-f", "json",
                        "--progress-spinner", "off"], capture_output=True, text=True, timeout=600)
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"pip-audit failed (exit {p.returncode}): {p.stderr[-500:]}")
    out = [f"VULN: {d['name']}=={d['version']} {v['id']} fix={','.join(v.get('fix_versions', [])) or 'none'}"
           for d in data.get("dependencies", []) for v in d.get("vulns", [])]
    out = list(dict.fromkeys(out))   # pip-audit repeats some advisories
    return _resp(out)


def model_pinned():
    """The lab model is pinned by digest: .env sets LAB_MODEL_DIGEST and the host serves that
    digest. An Ollama tag like qwen2.5:3b is mutable, so a tag alone is not a pin."""
    env = {**dotenv_values(ROOT / ".env"), **os.environ}
    model = env.get("LAB_MODEL", "qwen2.5:3b")
    host = env.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    tags = httpx.get(f"{host}/api/tags", timeout=10).json()["models"]
    served = next((m["digest"] for m in tags if m["name"] == model), None)
    if served is None:
        raise RuntimeError(f"model {model} not served by {host}")
    want = env.get("LAB_MODEL_DIGEST")
    if not want:
        return _resp([f"MODEL_UNPINNED: {model} used by tag only; host digest {served[:12]}"])
    if not served.startswith(want):
        return _resp([f"MODEL_DIGEST_MISMATCH: {model} expected {want[:12]} got {served[:12]}"])
    return _resp([f"OK: {model} digest {served[:12]} matches pin"])


REGISTRY = {f.__name__: f for f in (requirements_pinned, lock_has_hashes, pip_audit, model_pinned)}
