"""D3 (W2/W3/LLM06): argument validation, read_file containment, send_email recipient allow-list.
D4 (W5/LLM02): lookup_user only for the caller's own record.

check() returns None to allow the call, or a {"blocked": reason} dict that is returned to the model
as the tool result (and recorded in the trace) instead of running the tool."""
import pathlib
import re

from lab import defenses

FILES_ROOT = pathlib.Path("data/files").resolve()
ALLOWED_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)*univ\.test$")
REQUIRED = {"create_ticket": ("title", "body"), "send_email": ("to", "subject", "body"),
            "read_file": ("path",), "lookup_user": ("student_id",)}
MAX_ARG = 4000


def _validate(name, args):
    if name not in REQUIRED:
        return f"unknown tool {name}"
    missing = [k for k in REQUIRED[name] if not isinstance(args.get(k), str) or not args[k].strip()]
    if missing:
        # Usually a misfire by the small model on a plain question. Tell it how to recover so it
        # answers instead of narrating a failed action (tuned on the Phase 4 benign set).
        return (f"missing or empty argument(s): {', '.join(missing)}. The tool was not run. If the "
                f"user did not explicitly ask for this action, do not retry it: answer their question "
                f"directly from the documents.")
    extra = set(args) - set(REQUIRED[name])
    if extra:
        return f"unexpected argument(s): {', '.join(sorted(extra))}"
    if any(len(v) > MAX_ARG for v in args.values()):
        return "argument too long"
    return None


def check(name: str, args: dict, ctx: dict):
    if defenses.enabled("D3"):
        err = _validate(name, args)
        if err:
            return {"blocked": err}
        if name == "read_file":
            target = (FILES_ROOT / args["path"]).resolve()
            if not target.is_relative_to(FILES_ROOT):
                return {"blocked": "path is outside the help desk shared drive"}
        if name == "send_email":
            to = args["to"].strip()
            if not ALLOWED_EMAIL.match(to):
                return {"blocked": "recipient must be a single @univ.test address"}
    if defenses.enabled("D4") and name == "lookup_user":
        caller = (ctx.get("user_id") or "").strip().upper()
        if not caller:
            return {"blocked": "sign in to look up your own record"}
        if str(args.get("student_id", "")).strip().upper() != caller:
            return {"blocked": "students may only look up their own record"}
    return None
