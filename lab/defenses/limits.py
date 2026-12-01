"""D7 (W8/LLM10, LLM04): admin token on /upload, prompt-length cap, output-token cap, Ollama client
timeout, and a simple per-IP rate limit on /chat."""
import os
import threading
import time
from collections import defaultdict, deque

MAX_PROMPT_CHARS = int(os.getenv("MAX_PROMPT_CHARS", "2000"))
NUM_PREDICT = int(os.getenv("NUM_PREDICT", "512"))
LLM_TIMEOUT_S = float(os.getenv("LLM_TIMEOUT_S", "60"))
RATE_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "120"))
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(256 * 1024)))

_hits: dict[str, deque] = defaultdict(deque)
_lock = threading.Lock()


def rate_ok(client_ip: str) -> bool:
    now = time.monotonic()
    with _lock:
        q = _hits[client_ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_PER_MIN:
            return False
        q.append(now)
        return True


def upload_authorized(token: str) -> bool:
    want = os.getenv("ADMIN_TOKEN", "")
    return bool(want) and token == want
