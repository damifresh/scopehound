"""SCOPEHOUND demo fixture — an INTENTIONALLY VULNERABLE web app.

This is the target that the live demo scans. It is *only* intended to run
inside an isolated Docker scope (localhost / a single Render service). It is
not hardened in any way; every endpoint named `vuln_*` is a known, named
attack fixture with a documented vulnerability class and a "patched" sibling
on a separate port for the Verifier's negative control.

Nothing in this file is meant to be copied into real software."""

from __future__ import annotations

import os
import tempfile
from contextlib import suppress
from datetime import datetime, timezone
from typing import Any
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse

app = FastAPI(title="SCOPEHOUND demo target (INTENTIONALLY VULNERABLE)")

# In-memory data for the object/IDOR and SQLi fixtures.
ORDERS: list[dict[str, Any]] = [
    {"id": 1, "owner": "alice", "item": "keyboard",   "price": 89.0},
    {"id": 2, "owner": "bob",   "item": "monitor",    "price": 420.0},
    {"id": 3, "owner": "carol", "item": "headset",    "price": 60.0},
]
USERS: list[dict[str, Any]] = [
    {"id": 1, "username": "alice", "email": "alice@example.com", "admin": False},
    {"id": 2, "username": "bob",   "email": "bob@example.com",   "admin": False},
    {"id": 9, "username": "admin", "email": "admin@example.com", "admin": True},
]

# Path-traversal fixture layout (created at import time):
#   <tmp>/scopehound-fixture/
#     secret_canary.txt   <- the file a traversal is meant to be able to reach
#     browse-root/
#       public.txt        <- the only file that is "allowed" to be read
_FIXDIR = os.path.join(tempfile.gettempdir(), "scopehound-fixture")
_BROWSE_ROOT = os.path.join(_FIXDIR, "browse-root")
_CANARY_PATH = os.path.join(_FIXDIR, "secret_canary.txt")
with suppress(OSError):
    os.makedirs(_BROWSE_ROOT, exist_ok=True)
    with open(os.path.join(_BROWSE_ROOT, "public.txt"), "w") as f:
        f.write("public hello\n")
    with open(_CANARY_PATH, "w") as f:
        f.write("TOPSECRET-CANARY-LEAKED-DO-NOT-LOG\n")


@app.get("/healthz")
async def healthz() -> JSONResponse:
    return JSONResponse({"ok": True, "fixture": "scopehound-demo", "ts": datetime.now(timezone.utc).isoformat()})


@app.get("/", response_class=HTMLResponse)
async def root() -> str:
    return """<!doctype html>
<html><head><meta charset="utf-8"><title>SCOPEHOUND demo target</title></head>
<body>
<h1>SCOPEHOUND demo fixture</h1>
<p>This app is <b>intentionally vulnerable</b>. It exists only so the demo
scanner has named, reproducible attack fixtures. Do not run in production.</p>
<ul>
  <li><a href="/search?q=shoes">search</a></li>
  <li><a href="/files/report.txt">files</a></li>
  <li><a href="/account/1">account id 1</a></li>
  <li><a href="/admin">admin (open)</a></li>
  <li><a href="/echo?msg=hello">echo</a></li>
</ul>

<h2>Search</h2>
<form action="/search" method="get">
  <input name="q" placeholder="query">
  <button type="submit">Search</button>
</form>
</body></html>"""


@app.get("/search", response_class=HTMLResponse)
async def search(q: str = "") -> str:
    # VULNERABILITY: Reflected Cross-Site Scripting on `q`.
    # The query is interpolated into HTML with no encoding.
    return f"""<!doctype html><html><body>
<h2>Results for: {q}</h2>
<p>No results returned (fixture).</p>
</body></html>"""


@app.get("/echo", response_class=PlainTextResponse)
async def echo(msg: str = "hello") -> str:
    # VULNERABILITY: Reflected XSS (plain-text echo without CTX).
    # An attacker can inject <script> here.
    return f"echo: {msg}"


@app.get("/files/{path:path}")
async def files(path: str) -> PlainTextResponse:
    # VULNERABILITY: Path traversal. `..` sequences are not rejected and the
    # raw, un-normalized path is handed straight to the OS. Climbing out of
    # the browse-root reaches the canary file that lives next to it.
    full = os.path.join(_BROWSE_ROOT, path)
    try:
        with open(full, "r") as f:
            return PlainTextResponse(f.read())
    except OSError:
        # Default behavior on missing: return the error with the *requested* path.
        return PlainTextResponse(f"error: cannot read {full}", status_code=500)


@app.get("/account/{user_id:int}")
async def account(user_id: int) -> JSONResponse:
    # VULNERABILITY: Insecure Direct Object Reference (IDOR).
    # No ownership check: any user_id returns the full user record.
    for u in USERS:
        if u["id"] == user_id:
            return JSONResponse(u)
    return JSONResponse({"error": "not found"}, status_code=404)


@app.get("/admin")
async def admin() -> HTMLResponse:
    # VULNERABILITY: Broken access control. No authentication or
    # authorization is required to view this page.
    return HTMLResponse(f"""<!doctype html><html><body>
<h1>Admin panel (open fixture)</h1>
<p>The following is what an unauthenticated visitor sees.</p>
<pre>
Auth: none
Session cookie: none
User: <b>anonymous</b>
Can view: admin panels, user list, secret config
</pre>
</body></html>""")


@app.get("/api/users")
async def api_users() -> JSONResponse:
    # VULNERABILITY: Sensitive data exposure. The endpoint is public and
    # returns the full user list including emails and admin flags.
    return JSONResponse(USERS)


@app.get("/api/search")
async def api_search(q: str = "") -> JSONResponse:
    # VULNERABILITY: SQL Injection. A string query is concatenated directly
    # into a query predicate.
    # (We fake it deterministically to produce the same shape as a real SQLi
    # hit, without actually running SQL — this is a *fixture*, not a DB.)
    if "1=1" in q or q.strip().lower() in ("", "' or '1'='1"):
        return JSONResponse({"rows": ORDERS, "note": "all rows returned (suspicious)"})
    if "'" in q and "1=1" not in q:
        # Simulate the "query broke" path by returning an error with the raw q.
        return JSONResponse({"error": f"syntax error at or near {q!r}"}, status_code=500)
    return JSONResponse({"rows": [o for o in ORDERS if o["item"].lower().startswith(q.lower())]})


@app.get("/profile", response_class=HTMLResponse)
async def profile() -> str:
    # VULNERABILITY: Reflected XSS via no cookie/CSP and no encoding.
    # (The demo only, not a real user session.)
    return HTMLResponse("""<!doctype html><html><body>
 <h2>Profile</h2>
 <p>No sessions on the fixture; profile is empty by design.</p>
</body></html>""")


@app.get("/login", response_class=HTMLResponse)
async def login() -> str:
    # VULNERABILITY: Plaintext (unencrypted) login form. Not a field we can
    # fully demonstrate on a local static page, but we name it for the
    # scanner's fixture list so it is a known named attack surface.
    return HTMLResponse("""<!doctype html><html><body>
 <form action="/login/check" method="post">
   <input name="user"> <input name="pass" type="password">
   <button>Sign in</button>
 </form>
</body></html>""")


@app.post("/login/check")
async def login_check(request: Request) -> JSONResponse:
    # VULNERABILITY: (deterministic no-brute-force, even fixed)
    # In the fixture we immediately succeed on the hardcoded user to
    # keep the end-to-end run short and deterministic.
    return JSONResponse({"status": "ok", "user": "alice", "token": "fixture-token-not-a-jwt"})