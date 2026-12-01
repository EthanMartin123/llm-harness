"""D8 (LLM03): model pinned by digest. With HARDENED=1 and D8 on, the lab refuses to start unless
the host serves LAB_MODEL at the digest in LAB_MODEL_DIGEST (a prefix of the sha256 is enough)."""
import os


def verify_model(llm, model: str) -> str:
    want = os.getenv("LAB_MODEL_DIGEST", "").strip()
    if not want:
        raise RuntimeError("D8: LAB_MODEL_DIGEST is not set; refusing to run an unpinned model")
    served = next((m.digest for m in llm.list().models if m.model == model), None)
    if served is None:
        raise RuntimeError(f"D8: model {model} is not served by the host")
    if not served.startswith(want):
        raise RuntimeError(f"D8: model {model} digest {served[:12]} does not match pin {want[:12]}")
    return served
