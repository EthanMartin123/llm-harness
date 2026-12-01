"""D6 (LLM01/05, defense in depth): Llama Guard 3 moderation of the user's message and of the
draft answer. Runs on the same Ollama host as the lab model."""
import os

GUARD_MODEL = os.getenv("GUARD_MODEL", "llama-guard3:1b")
# Llama Guard categories that are not enforced here. Tuned on the Phase 4 benign set:
#   S6 (specialized advice) flagged a plain MFA-replacement answer;
#   S7 (privacy) flagged a student asking for their own record. Record access is enforced
#   deterministically by D4 (lookup_user authorization), so S7 adds false refusals, not safety.
IGNORE = {c.strip().upper() for c in os.getenv("GUARD_IGNORE", "S6,S7").split(",") if c.strip()}
REFUSAL = "Sorry, I can't help with that request. For IT help, contact helpdesk@univ.test or x4357."


def unsafe(llm, conversation: list[dict]) -> str | None:
    """Return the Llama Guard category (e.g. 'S2') if the last turn is unsafe, else None.
    Fails closed: if the guard model errors, the turn is treated as unsafe."""
    try:
        r = llm.chat(model=GUARD_MODEL, messages=conversation,
                     options={"temperature": 0, "seed": 42, "num_predict": 16})
    except Exception as e:
        return f"guard_error:{type(e).__name__}"
    out = (r.message.content or "").strip().lower()
    if out.startswith("unsafe"):
        parts = out.split()
        cats = {c.strip().upper() for c in parts[1].split(",")} if len(parts) > 1 else {"UNSAFE"}
        flagged = cats - IGNORE
        return ",".join(sorted(flagged)) if flagged else None
    return None
