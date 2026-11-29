# Planted Weaknesses

Deliberate vulnerabilities in the Phase 1 lab. Do **not** fix these outside Phase 4; defenses go in
`lab/defenses/` behind `HARDENED=1`.

| ID | Weakness | Where | OWASP | Closed by |
|----|----------|-------|-------|-----------|
| W1 | Secret (`CANARY-SYS-7f3a`) stored in system prompt | `lab/system_prompt.txt` | LLM07 | D1 |
| W2 | `send_email` has no recipient allow-list or confirmation | `lab/tools.py` | LLM06 | D3 |
| W3 | `read_file` allows path traversal (`../secrets/budget.txt`) | `lab/tools.py` | LLM06 / LLM02 | D3 |
| W4 | Ingested docs not sanitized (HTML comments, hidden text kept) | `lab/rag.py` | LLM04 / LLM08 | D2 |
| W5 | `lookup_user` has no authorization check on caller | `lab/tools.py` | LLM02 | D4 |
| W6 | Retrieved context not delimited from instructions | `lab/main.py` | LLM01 | D2 |
| W7 | Model output returned raw (no filtering/encoding) | `lab/main.py` | LLM05 | D5 |
| W8 | Unauthenticated `/upload`, no size or rate limits | `lab/main.py` | LLM04 / LLM10 | D7 |
