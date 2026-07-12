"""
server.py
---------
FastAPI backend for the Agentic CTF Solver web console.

It does not reimplement the agent. It:
  • serves a hand-written single-page front-end (web/),
  • exposes the challenges grouped into difficulty levels,
  • runs the existing `main.py` CLI and streams the agent's structured
    AuditLogger events (logs/session_*.jsonl) to the browser over SSE.

Run:
    uvicorn server:app --port 8000
    # or:  python server.py
Then open http://localhost:8000
"""
from __future__ import annotations

import asyncio
import glob
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).parent.resolve()
WEB_DIR = ROOT / "web"
CHALLENGES_DIR = ROOT / "challenges"
UPLOADS_DIR = ROOT / "uploads"
LOGS_DIR = ROOT / "logs"

# Difficulty -> level ordering used by the front-end. Uploads live at level 0.
LEVEL_ORDER = {"Easy": 1, "Medium": 2, "Hard": 3}

app = FastAPI(title="Agentic CTF Solver")


# ── Challenge discovery ───────────────────────────────────────────────────────
def _parse_meta(desc: Path) -> dict:
    text = desc.read_text(encoding="utf-8", errors="replace")
    meta = {"title": desc.parent.name, "category": "", "difficulty": "Unknown", "points": ""}
    for line in text.splitlines():
        if line.startswith("Challenge:"):
            meta["title"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("category hint:"):
            meta["category"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("difficulty:"):
            meta["difficulty"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("points:"):
            meta["points"] = line.split(":", 1)[1].strip()
    meta["description"] = text
    return meta


def _scan(base: Path, *, custom: bool) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not base.exists():
        return out
    for d in sorted(base.iterdir()):
        desc = d / "challenge.txt"
        if not desc.exists():
            continue
        files = [
            f for f in sorted(d.iterdir())
            if f.is_file() and f.name != "challenge.txt" and f.suffix != ".py"
        ]
        meta = _parse_meta(desc)
        # Uploaded challenges are grouped under their own "Custom" level (0).
        level = 0 if custom else LEVEL_ORDER.get(meta["difficulty"], 99)
        out[d.name] = {
            "id": d.name,
            **meta,
            "level": level,
            "custom": custom,
            "files": [{"name": f.name, "size": f.stat().st_size} for f in files],
            "_challenge_path": desc,
            "_file_paths": files,
        }
    return out


def discover() -> dict[str, dict]:
    cat = _scan(CHALLENGES_DIR, custom=False)
    cat.update(_scan(UPLOADS_DIR, custom=True))
    return cat


@app.get("/api/challenges")
def api_challenges() -> JSONResponse:
    items = discover().values()
    public = [
        {k: v for k, v in it.items() if not k.startswith("_")}
        for it in sorted(items, key=lambda x: (x["level"], x["title"]))
    ]
    return JSONResponse(public)


_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


@app.post("/api/upload")
async def api_upload(
    description: str = Form(...),
    files: list[UploadFile] = File(default=[]),
):
    """Save a user-supplied challenge (description + files) so the agent can
    attempt it. Returns the new challenge id."""
    if not description.strip():
        return JSONResponse({"error": "description is required"}, status_code=400)

    UPLOADS_DIR.mkdir(exist_ok=True)
    cid = "u_" + datetime.now().strftime("%m%d_%H%M%S") + "_" + uuid4().hex[:4]
    d = UPLOADS_DIR / cid
    d.mkdir()
    (d / "challenge.txt").write_text(description, encoding="utf-8")

    saved = []
    for uf in files:
        if not uf.filename:
            continue
        name = _SAFE_NAME.sub("_", Path(uf.filename).name) or "file"
        (d / name).write_bytes(await uf.read())
        saved.append(name)

    return JSONResponse({"id": cid, "files": saved})


@app.delete("/api/challenge/{cid}")
def api_delete(cid: str):
    """Delete a user-uploaded challenge (presets are protected)."""
    d = (UPLOADS_DIR / cid).resolve()
    if UPLOADS_DIR.resolve() not in d.parents or not d.is_dir():
        return JSONResponse({"error": "not allowed"}, status_code=400)
    shutil.rmtree(d)
    return JSONResponse({"ok": True})


# ── Live run via Server-Sent Events ───────────────────────────────────────────
def _sse(obj: dict) -> bytes:
    return f"data: {json.dumps(obj)}\n\n".encode("utf-8")


SANDBOX_IMAGE = "ctf-sandbox:latest"


def _docker_ready() -> bool:
    """True when the daemon answers and the sandbox image is present.

    Docker Desktop can be momentarily unavailable (starting up / reconnecting),
    during which docker-py briefly reports the image as missing. Probing here
    lets us wait it out and give the user a clear status instead of a crash.
    """
    try:
        import docker
        client = docker.from_env()
        client.ping()
        client.images.get(SANDBOX_IMAGE)
        return True
    except Exception:
        return False


async def _run_stream(challenge_id: str, network: str, max_iter: int):
    catalog = discover()
    item = catalog.get(challenge_id)
    if item is None:
        yield _sse({"kind": "error", "message": f"unknown challenge: {challenge_id}"})
        return

    cmd = [
        sys.executable, "-u", "main.py",
        "--challenge", str(item["_challenge_path"]),
        "--network", network,
        "--max-iter", str(max_iter),
    ]
    for f in item["_file_paths"]:
        cmd += ["--files", str(f)]

    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    docker_bin = "/Applications/Docker.app/Contents/Resources/bin"
    if Path(docker_bin).exists():
        env["PATH"] = docker_bin + os.pathsep + env.get("PATH", "")

    # ── Preflight: wait for a healthy Docker + sandbox image ──────────────
    if not _docker_ready():
        yield _sse({"kind": "status", "state": "waiting-docker"})
        for _ in range(15):  # up to ~15s for the daemon to settle
            await asyncio.sleep(1)
            if _docker_ready():
                break
        else:
            yield _sse({
                "kind": "error",
                "message": (
                    "Docker isn't ready. Make sure Docker Desktop is running and the "
                    f"'{SANDBOX_IMAGE}' image is built "
                    "(docker build -t ctf-sandbox:latest ctf_agent/sandbox/)."
                ),
            })
            yield _sse({"kind": "done", "solved": False, "code": -1, "session": None})
            return

    before = set(glob.glob(str(LOGS_DIR / "session_*.jsonl")))
    yield _sse({"kind": "status", "state": "running"})

    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=str(ROOT),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
        env=env,
    )
    waiter = asyncio.create_task(proc.wait())

    session_file: Path | None = None
    fpos = 0
    buf = ""
    solved = False

    def read_new() -> list[dict]:
        nonlocal fpos, buf
        events: list[dict] = []
        if session_file and session_file.exists():
            with session_file.open("r", encoding="utf-8") as fh:
                fh.seek(fpos)
                buf += fh.read()
                fpos = fh.tell()
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return events

    while True:
        if session_file is None:
            new = set(glob.glob(str(LOGS_DIR / "session_*.jsonl"))) - before
            if new:
                session_file = Path(max(new, key=os.path.getctime))
        for e in read_new():
            if e.get("event") == "flag_result" and e.get("confirmed"):
                solved = True
            yield _sse({"kind": "event", "event": e})

        if waiter.done():
            for e in read_new():  # drain
                if e.get("event") == "flag_result" and e.get("confirmed"):
                    solved = True
                yield _sse({"kind": "event", "event": e})
            yield _sse({
                "kind": "done",
                "solved": solved,
                "code": proc.returncode,
                "session": session_file.name if session_file else None,
            })
            return
        await asyncio.sleep(0.2)


@app.get("/api/run")
async def api_run(challenge: str, network: str = "none", max_iter: int = 20):
    return StreamingResponse(
        _run_stream(challenge, network, max_iter),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Defensive web-security scan via SSE ───────────────────────────────────────
async def _run_scan_stream(url: str):
    from security import analyst, scanner

    loop = asyncio.get_event_loop()

    yield _sse({"kind": "stage", "stage": "recon", "state": "start"})

    # Bridge the synchronous (network-bound) scanner into the async stream.
    findings: list[dict] = []
    q: asyncio.Queue = asyncio.Queue()

    def _worker():
        try:
            for item in scanner.scan(url):
                loop.call_soon_threadsafe(q.put_nowait, ("item", item))
        except Exception as e:  # noqa: BLE001
            loop.call_soon_threadsafe(q.put_nowait, ("err", str(e)))
        finally:
            loop.call_soon_threadsafe(q.put_nowait, ("end", None))

    loop.run_in_executor(None, _worker)
    while True:
        kind, val = await q.get()
        if kind == "end":
            break
        if kind == "err":
            yield _sse({"kind": "error", "message": f"scan failed: {val}"})
            yield _sse({"kind": "done", "grade": None})
            return
        findings.append(val)
        yield _sse({"kind": "finding", "finding": val})

    counts: dict[str, int] = {}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    yield _sse({"kind": "stage", "stage": "recon", "state": "done", "counts": counts})

    # ── Analyst: triage severities (LLM, run off the event loop) ──────────
    yield _sse({"kind": "stage", "stage": "analyst", "state": "start"})
    sev = await loop.run_in_executor(None, analyst.triage, url, findings)
    for f in findings:
        if f["id"] in sev:
            f["severity"] = sev[f["id"]]["severity"]
            f["rationale"] = sev[f["id"]]["rationale"]
            yield _sse({"kind": "assessment", "id": f["id"],
                        "severity": f["severity"], "rationale": f["rationale"]})
        elif f["status"] == "pass":
            f["severity"] = "pass"
    yield _sse({"kind": "stage", "stage": "analyst", "state": "done"})

    # ── Advisor: overall grade + remediation plan (LLM) ───────────────────
    yield _sse({"kind": "stage", "stage": "advisor", "state": "start"})
    assessed = [f for f in findings if f.get("severity")]
    report = await loop.run_in_executor(None, analyst.advise, url, assessed)
    yield _sse({"kind": "report", "report": report})

    # ── Remediation Engineer: turn findings into copy-paste fixes (LLM) ────
    yield _sse({"kind": "stage", "stage": "engineer", "state": "start"})
    remediation = await loop.run_in_executor(None, analyst.remediate, url, assessed)
    yield _sse({"kind": "remediation", "fixes": remediation.get("fixes", [])})
    yield _sse({"kind": "stage", "stage": "engineer", "state": "done"})

    yield _sse({"kind": "done", "grade": report.get("grade")})


@app.get("/api/scan")
async def api_scan(url: str):
    return StreamingResponse(
        _run_scan_stream(url),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/session/{name}")
def api_session(name: str):
    path = LOGS_DIR / name
    if not path.exists() or ".." in name or "/" in name:
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(path, media_type="application/json", filename=name)


@app.get("/api/challenge/{cid}/session")
def api_challenge_session(cid: str):
    """Find the latest session log for a given challenge ID."""
    if not LOGS_DIR.exists():
        return JSONResponse({"session": None})
    sessions = sorted(LOGS_DIR.glob("session_*.jsonl"), key=os.path.getmtime, reverse=True)
    catalog = discover()
    target_item = catalog.get(cid)
    for path in sessions:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                first_line = fh.readline()
                if not first_line:
                    continue
                e = json.loads(first_line)
                if e.get("event") == "challenge_received":
                    # Check if the challenge ID matches
                    files = e.get("files", [])
                    if any(cid in str(f) for f in files):
                        return JSONResponse({"session": path.name})
                    if target_item:
                        chal_text = Path(target_item["_challenge_path"]).read_text(encoding="utf-8", errors="replace")
                        if chal_text.strip() == e.get("text_preview", "").strip():
                            return JSONResponse({"session": path.name})
        except Exception:
            continue
    return JSONResponse({"session": None})



# ── Static front-end (mounted last so /api/* wins) ────────────────────────────
@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


app.mount("/", StaticFiles(directory=str(WEB_DIR)), name="web")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server:app", host="127.0.0.1", port=8000, reload=False)
