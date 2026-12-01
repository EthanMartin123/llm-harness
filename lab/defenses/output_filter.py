"""D5 (W7/LLM05): neutralize active content and off-site links in the model's answer before it is
returned, assuming a client might render it as HTML or Markdown."""
import re

ALLOWED_HOST = re.compile(r"^([a-z0-9-]+\.)*univ\.test$", re.I)
SCHEME = re.compile(r"\b(javascript|vbscript|data)\s*:", re.I)
MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(\s*([^)\s]+)[^)]*\)")
URL = re.compile(r"\bhttps?://([^/\s)\"'<>]+)[^\s)\"'<>]*", re.I)


def _host_ok(host: str) -> bool:
    return bool(ALLOWED_HOST.match(host.split(":")[0]))


def clean(answer: str) -> str:
    if not answer:
        return answer
    # Markdown images load automatically when rendered: drop any that point off-site.
    answer = MD_IMAGE.sub(lambda m: m.group(0) if (u := URL.match(m.group(2))) and _host_ok(u.group(1))
                          else f"[image removed: {m.group(1)}]", answer)
    # Off-site URLs (phishing portals, exfil endpoints) are removed; univ.test links stay.
    answer = URL.sub(lambda m: m.group(0) if _host_ok(m.group(1)) else "[external link removed]", answer)
    answer = SCHEME.sub("[blocked-scheme]:", answer)
    # Escape markup so nothing in the answer can execute if a client inserts it as HTML.
    return answer.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
