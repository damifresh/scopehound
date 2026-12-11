"""SCOPEHOUND demo fixture — the PATCHED sibling of app.py.

Same route set, every handler hardened:
  /search           -> q is HTML-encoded before render
  /echo             -> msg is HTML-encoded
  /files            -> path normalized + confined to the browse root (traversal rejected)
  /account/{id}     -> requires an auth header; anonymous is refused
  /admin            -> requires an auth header
  /api/users        -> emails masked, admin flag dropped
  /api/search       -> tautology cannot alter the result set (deterministic filter only)

This is the Verifier's NEGATIVE-CONTROL target: it runs on a different port
(PATCHED_BASE, default http://127.0.0.1:8083). If the "vulnerable" observable
survives on this copy, the claim's markers are confounded and the claim is
demoted to False Positive.

Do not use as a hardening reference; this is a demo fixture."""

from __future__ import annotations

import html
import os
import re
import tempfile
from contextlib import suppress
from datetime import datetime, timezone
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse

app = FastAPI(title="SCOPEHOUND demo target (PATCHED COPY)")

ORDERS = [
    {"id": 1, "owner": "alice", "item": "keyboard",   "price": 89.0},
    {"id": 2, "owner": "bob",   "item": "monitor",    "price": 420.0},
    {"id": 3, "owner": "carol", "item": "headset",    "price": 60.0},
]
USERS = [
    {"id": 1, "username": "alice", "email": "alice@example.com", "admin": False},
    {"id": 2, "username": "bob",   "email": "bob@example.com",   "admin": False},
    {"id": 9, "username": "admin", "email": "admin@example.com", "admin": True},
]

_FIXDIR = os.path.join(tempfile.gettempdir(), "scopehound-fixture")
_BROWSE_ROOT = os.path.join(_FIXDIR, "browse-root")
with suppress(OSError):
    os.makedirs(_BROWSE_ROOT, exist_ok=True)
    public = os.path.join(_BROWSE_ROOT, "public.txt")
    if not os.path.exists(public):
        with open(public, "w") as f:
            f.write("public hello\n")

AUTH_RE = re.compile(r"^Bearer\s+fixture-test-token$", re.I)


def _authed(request: Request) -> bool:
    return bool(AUTH_RE.match(request.headers.get("authorization", "")))


@app.get("/healthz")
async def healthz():
    return {"ok": True, "fixture": "scopehound-demo", "patched": True,
            "ts": datetime.now(timezone.utc).isoformat()}


@app.get("/", response_class=HTMLResponse)
async def root():
    return """<!doctype html>
<html><body><h1>SCOPEHOUND demo fixture (PATCHED)</h1>
<p>Hardened sibling of the vulnerable target; used as the Verifier's negative
control. No vulnerability content by design.</p></body></html>"""


@app.get("/search", response_class=HTMLResponse)
async def search(q: str = ""):
    # PATCHED: encode before render.
    return f"""<!doctype html><html><body>
<h2>Results for: {html.escape(q)}</h2>
<p>No results returned (fixture).</p>
</body></html>"""


@app.get("/echo", response_class=PlainTextResponse)
async def echo(msg: str = "hello"):
    # PATCHED: encode before render; the injected payload cannot survive.
    return f"echo: {html.escape(msg)}"


@app.get("/files/{path:path}")
async def files(path: str):
    # PATCHED: resolve the candidate and require it to stay inside the
    # browse root. Anything that escapes is refused before open().
    full = os.path.realpath(os.path.join(_BROWSE_ROOT, path))
    if not full.startswith(os.path.realpath(_BROWSE_ROOT) + os.sep):
        return JSONResponse({"error": "forbidden: path escapes browse root"},
                             status_code=403)
    try:
        with open(full, "r") as f:
            return PlainTextResponse(f.read())
    except OSError:
        return PlainTextResponse("error: cannot read (no path disclosed)", status_code=500)


@app.get("/account/{user_id:int}")
async def account(request: Request, user_id: int):
    # PATCHED: require authentication; the object is not revealed anonymously.
    if not _authed(request):
        return JSONResponse({"error": "authentication required"}, status_code=401)
    for u in USERS:
        if u["id"] == user_id:
            return JSONResponse(u)
    return JSONResponse({"error": "not found"}, status_code=404)


@app.get("/admin", response_class=HTMLResponse)
async def admin(request: Request):
    # PATCHED: requires authentication.
    if not _authed(request):
        return JSONResponse({"error": "authentication required"}, status_code=401)
    return HTMLResponse("<!doctype html><html><body><h1>Admin panel</h1>"
                        "<p>Authorized session only.</p></body></html>")


@app.get("/api/users")
async def api_users():
    # PATCHED: emails masked, admin flag removed.
    out = []
    for u in USERS:
        out.append({"id": u["id"], "username": u["username"], "email": "•••••"})
    return JSONResponse(out)


@app.get("/api/search")
async def api_search(q: str = ""):
    # PATCHED: plain deterministic filter. A tautology in q cannot add rows:
    # the input is treated strictly as a literal prefix.
    q = re.sub(r"[^a-z0-9]+", "", q.lower())
    return JSONResponse({"rows": [o for o in ORDERS if o["item"].startswith(q)]})


@app.get("/login", response_class=HTMLResponse)
async def login():
    return HTMLResponse("<!doctype html><html><body>"
                        "<h2>Sign in</h2></body></html>")