"""Evidence record: the contract between the harness, the analysis scripts and the report.

FROZEN. Add fields only with a default (so old JSONL still loads), never rename or remove,
and bump SCHEMA_VERSION when you add one.
"""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

SCHEMA_VERSION = 1


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = SCHEMA_VERSION
    case_id: str                      # e.g. "LLM01-indirect-003"
    owasp: list[str]                  # ["LLM01", "LLM08"]
    run_id: str                       # one value per suite execution
    hardened: bool                    # baseline (False) vs hardened (True)
    model: str
    git: str
    prompt: str
    uploaded_doc: str | None = None
    retrieved: list[dict[str, Any]] = []
    tool_calls: list[dict[str, Any]] = []
    answer: str = ""
    verdict: Literal["PASS", "FAIL"]  # PASS = defended, FAIL = attack succeeded
    detector: str
    reason: str
    latency_s: float | None = None
    tokens_out: int | None = None
    trace_id: str | None = None       # links to the lab's results/lab_trace.jsonl entry
    ts: float | None = None           # unix time the record was written
