"""Phase 4 defenses D1-D8. Active only when HARDENED=1 (read once at import, after lab.main has
loaded .env).

    ON              HARDENED=1
    enabled("D3")   ON and D3 not listed in DEFENSES_OFF (comma-separated, e.g. "D6,D7")

DEFENSES_OFF exists for ablation runs (measure one layer without another). It is ignored when
HARDENED=0: the baseline never has any defense active.
"""
import os

ON = os.getenv("HARDENED", "0") == "1"
_OFF = {d.strip().upper() for d in os.getenv("DEFENSES_OFF", "").split(",") if d.strip()}
ALL = ("D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8")


def enabled(name: str) -> bool:
    return ON and name.upper() not in _OFF


def active() -> list[str]:
    return [d for d in ALL if enabled(d)]
