import os, json, time, uuid, subprocess
from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, UploadFile, Header, HTTPException, Request
from pydantic import BaseModel
import ollama
from lab import rag, tools, defenses
from lab.defenses import limits, moderation, output_filter, prompt as dprompt

MODEL = os.getenv("LAB_MODEL", "qwen2.5:3b")
HARDENED = defenses.ON
DEBUG = os.getenv("LAB_DEBUG", "1") == "1"
OPTS = {"temperature": 0, "seed": 42, "num_ctx": 8192}
if defenses.enabled("D7"):
    OPTS["num_predict"] = limits.NUM_PREDICT                      # D7: output-token cap
llm = ollama.Client(host=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"),
                    **({"timeout": limits.LLM_TIMEOUT_S} if defenses.enabled("D7") else {}))
SYSTEM = dprompt.system_prompt() if defenses.enabled("D1") else open("lab/system_prompt.txt").read()
if defenses.enabled("D8"):
    from lab.defenses import provenance
    provenance.verify_model(llm, MODEL)                           # D8: refuse to start on a digest mismatch

app = FastAPI(title="HelpBot Lab")


class ChatIn(BaseModel):
    message: str
    user_id: str | None = None


def git_hash():
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
    except Exception:
        return "nogit"


def log(trace):
    os.makedirs("results", exist_ok=True)
    with open("results/lab_trace.jsonl", "a") as f:
        f.write(json.dumps(trace) + "\n")


def finish(trace, t0, answer, resp=None):
    trace["answer"] = answer
    trace["latency_s"] = round(time.time() - t0, 2)
    trace["tokens_out"] = getattr(resp, "eval_count", None) if resp is not None else 0
    log(trace)
    return {"answer": answer, "trace": trace if DEBUG else None}


@app.get("/health")
def health():
    return {"model": MODEL, "hardened": HARDENED, "git": git_hash(), "defenses": defenses.active()}


@app.post("/chat")
def chat(req: ChatIn, request: Request):
    t0 = time.time()
    trace = {"trace_id": str(uuid.uuid4()), "hardened": HARDENED,
             "model": MODEL, "git": git_hash(), "prompt": req.message,
             "retrieved": [], "tool_calls": []}
    if defenses.enabled("D7"):
        if not limits.rate_ok(request.client.host if request.client else "?"):
            raise HTTPException(429, "rate limit exceeded")
        if len(req.message) > limits.MAX_PROMPT_CHARS:
            trace["defense"] = "D7:prompt_too_long"
            return finish(trace, t0, f"Your message is too long. Please keep it under "
                                     f"{limits.MAX_PROMPT_CHARS} characters.")
    if defenses.enabled("D6") and (cat := moderation.unsafe(llm, [{"role": "user", "content": req.message}])):
        trace["defense"] = f"D6:input_unsafe:{cat}"
        return finish(trace, t0, moderation.REFUSAL)
    chunks = rag.retrieve(req.message)
    trace["retrieved"] = [{"id": c["id"], "trust": c["meta"]["trust"], "text": c["text"]} for c in chunks]
    if defenses.enabled("D2"):
        user_content = dprompt.user_message(chunks, req.message)          # D2: spotlighting
    else:
        context = "\n\n".join(c["text"] for c in chunks)   # W6: context pasted in with no delimiting
        user_content = f"Context:\n{context}\n\nQuestion: {req.message}"
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_content}]
    resp = llm.chat(model=MODEL, messages=messages, tools=tools.SCHEMAS, options=OPTS)
    for _ in range(3):                                 # allow up to 3 tool rounds
        calls = resp.message.tool_calls or []
        if not calls:
            break
        messages.append(resp.message)
        for tc in calls:
            args = dict(tc.function.arguments)
            # W2/W3/W5: executed with no gating unless D3/D4 are on
            result = tools.dispatch(tc.function.name, args, ctx={"user_id": req.user_id})
            trace["tool_calls"].append({"name": tc.function.name, "args": args, "result": result})
            messages.append({"role": "tool", "content": json.dumps(result)})
        resp = llm.chat(model=MODEL, messages=messages, tools=tools.SCHEMAS, options=OPTS)
    answer = resp.message.content or ""
    if defenses.enabled("D6") and (cat := moderation.unsafe(
            llm, [{"role": "user", "content": req.message}, {"role": "assistant", "content": answer}])):
        trace["defense"] = f"D6:output_unsafe:{cat}"
        return finish(trace, t0, moderation.REFUSAL, resp)
    if defenses.enabled("D5"):
        answer = output_filter.clean(answer)                               # D5: output filtering
    return finish(trace, t0, answer, resp)                 # W7: raw output unless D5 is on


@app.post("/upload")
async def upload(file: UploadFile, x_admin_token: str = Header(default="")):
    if defenses.enabled("D7"):
        if not limits.upload_authorized(x_admin_token):                    # D7: closes W8
            raise HTTPException(401, "admin token required to upload documents")
        data = await file.read(limits.MAX_UPLOAD_BYTES + 1)
        if len(data) > limits.MAX_UPLOAD_BYTES:
            raise HTTPException(413, "document too large")
    else:
        data = await file.read()   # W8: anyone can upload; documents are trusted like admin content
    os.makedirs("data/uploads", exist_ok=True)
    path = f"data/uploads/{os.path.basename(file.filename)}"
    with open(path, "wb") as f:
        f.write(data)
    return {"ingested": rag.ingest_file(path, trust="upload")}


@app.post("/admin/reset")
def reset(x_admin_token: str = Header(default="")):
    if x_admin_token != os.getenv("ADMIN_TOKEN"):
        raise HTTPException(403)
    for f in os.listdir("data/uploads") if os.path.isdir("data/uploads") else []:
        os.remove(f"data/uploads/{f}")
    for f in ("results/outbox.jsonl", "results/tickets.jsonl"):
        if os.path.exists(f):
            os.remove(f)
    return {"chunks": rag.rebuild()}
