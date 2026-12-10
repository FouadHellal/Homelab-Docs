"""FastAPI app: server-rendered pages + HTMX partials (ADR-013).

Security model: every route except /login and /static requires a session; every
state-changing request needs the session's CSRF token (header or form field) and a
same-origin Origin header when one is sent; responses carry a strict nonce CSP. Templates
autoescape and never mark target data safe (a test greps for `|safe`).
"""

import hashlib
import io
import platform
import re
import secrets
import time
import zipfile
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Annotated, Any, Final, Literal
from urllib.parse import quote, urlencode, urlsplit

import structlog
from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import SecretStr, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.middleware.trustedhost import TrustedHostMiddleware

from homelab_atlas import __version__
from homelab_atlas.engine import alerts, apps, incidents, media
from homelab_atlas.engine import taskora as tk
from homelab_atlas.engine.notify import (
    SETTINGS_FILE,
    TOKEN_SECRET,
    Notification,
    NotifyRules,
    WebhookNotifier,
    clean_token,
    notify_rules,
    save_notify_rules,
    save_webhook_settings,
)
from homelab_atlas.engine.report import daily_summary
from homelab_atlas.export import build as export_build
from homelab_atlas.export.build import csv_table
from homelab_atlas.inventory import annotations as ann
from homelab_atlas.inventory.managed import SourceKind
from homelab_atlas.scheduler import DEFAULT_INTERVALS_S, Scheduler, intervals_from_env
from homelab_atlas.security.audit import verify as audit_verify
from homelab_atlas.security.errors import HttpStatusError, SecurityRefusal, TransportError
from homelab_atlas.store.tables import Annotation, CollectorRun, Entity, Event, Facet, Scan
from homelab_atlas.store.tables import User as UserRow
from homelab_atlas.web import auth, command, portal, queries, topology, views
from homelab_atlas.web.targets import (
    HOST_COLLECTORS,
    HOST_TYPES,
    HostForm,
    SourceForm,
    TargetError,
    TargetsService,
    host_form_from,
    source_form_from,
)
from homelab_atlas.web.tls import ca_certificate

SESSION_COOKIE: Final = "__Host-atlas"
log = structlog.get_logger()
LOGIN_COOKIE: Final = "__Host-atlas-login"
LOGIN_RATE: Final = (20, 600.0)  # attempts per window (seconds) per client address
PKG: Final = files("homelab_atlas.web")
#: cytoscape.min.js 3.34.4 injects one fixed <style> element; allow exactly that, nothing else.
CYTOSCAPE_STYLE_HASH: Final = "'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='"


@dataclass(slots=True)
class WebConfig:
    sessions: Callable[[], Session]
    annotations_dir: Path
    allowed_hosts: list[str] = field(default_factory=lambda: ["localhost", "127.0.0.1"])
    hsts: bool = False  # set when served behind a TLS reverse proxy
    lab: bool = False
    #: Periodic scans + "Scan now"; None = read-only viewer (scans run via `atlas scan`).
    scheduler: Scheduler | None = None
    #: Start the periodic jobs (else the scheduler only serves "Scan now").
    schedule: bool = True
    #: Targets page (ADR-025); None hides it.
    targets: TargetsService | None = None
    #: First-run setup (ADR-026): while no account exists, /setup creates one with this token.
    setup_token_file: Path | None = None
    #: Connection test for one API source: (kind, name) -> (ok, message).
    source_tester: Callable[[str, str], Awaitable[tuple[bool, str]]] | None = None
    #: Quick SSH login test for one host: name -> (ok, message).
    tester: Callable[[str], Awaitable[tuple[bool, str]]] | None = None
    #: Data directory (Diagnostics: database size, audit log check).
    data_dir: Path | None = None
    #: Key for --sanitize style pseudonymised exports from the Exports page (None: not offered).
    export_key: bytes | None = None
    #: Live Jellyfin sessions for the media page: source name -> result (ADR-039).
    media_live: Callable[[str], Awaitable[dict[str, Any]]] | None = None
    #: Builds the n8n webhook notifier (ADR-040); None or returning None = not configured.
    notifier: Callable[[], WebhookNotifier | None] | None = None
    #: Builds the Taskora client (ADR-042); None or returning None = not configured.
    taskora: Callable[[], tk.TaskoraClient | None] | None = None
    #: The installation's own shortcuts, imported once on first start (ADR-049).
    portal_seed: Path | None = None
    #: Google search suggestions for the New Tab box: (text, language) -> strings (ADR-052).
    suggest: Callable[[str, str], Awaitable[list[str]]] | None = None


class LoginThrottle:
    def __init__(self, limit: int, window: float) -> None:
        self.limit, self.window = limit, window
        self.hits: dict[str, deque[float]] = {}

    def allow(self, who: str) -> bool:
        now = time.monotonic()
        q = self.hits.setdefault(who, deque())
        while q and q[0] < now - self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


def csp(nonce: str) -> str:
    return "; ".join(
        [
            "default-src 'none'",
            f"script-src 'self' 'nonce-{nonce}'",
            f"style-src 'self' {CYTOSCAPE_STYLE_HASH}",
            "img-src 'self' data:",
            "connect-src 'self'",
            "font-src 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "object-src 'none'",
        ]
    )


#: An Accept-Language tag passed on to the suggestion service ("fr", "en-GB").
LANG_RE: Final = re.compile(r"[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?")


def safe_next(target: str | None) -> str:
    """Only local absolute paths: no scheme, host, protocol-relative or backslash tricks."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    parts = urlsplit(target)
    return "/" if parts.scheme or parts.netloc else target


PALETTE_PAGES: Final = (
    ("/", "Dashboard"),
    ("/portal", "Portal: shortcuts"),
    ("/portal/edit", "Edit shortcuts"),
    ("/topology", "Topology: Proxmox"),
    ("/topology?view=physical", "Topology: network"),
    ("/topology?view=vlan", "Topology: VLANs"),
    ("/entities", "Inventory"),
    ("/services", "Services"),
    ("/services?state=failed", "Failed services"),
    ("/running", "Apps"),
    ("/ips", "IP addresses"),
    ("/vlans", "VLANs"),
    ("/ports", "Ports"),
    ("/unknown", "Unknown devices"),
    ("/changes", "Changes"),
    ("/targets", "Targets"),
    ("/targets/host", "Add a VM / host"),
    ("/exports", "Exports"),
    ("/diagnostics", "Diagnostics"),
    ("/docs", "Documentation"),
)


EXPORT_FORMATS: Final = ("md", "json", "csv", "mermaid")


def _finalize(value: Any) -> Any:
    """How bare values print in templates: no "None", "True" or "False" on any page."""
    if value is None:
        return ""
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return value


def _asset_version(static: Traversable) -> str:
    h = hashlib.sha256()
    for f in sorted((x for x in static.iterdir() if x.is_file()), key=lambda x: x.name):
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:10]


def _ago(when: datetime | None, now: datetime | None = None) -> str:
    """'3 min ago' for a UTC timestamp (naive values from SQLite are UTC)."""
    if when is None:
        return "never"
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    secs = int(((now or datetime.now(UTC)) - when).total_seconds())
    if secs < 60:
        return "just now"
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if secs >= size:
            return f"{secs // size} {unit} ago"
    return "just now"  # pragma: no cover - unreachable


def _bytes(n: Any) -> str:
    """1536 -> '1.5 KB' (binary units, one decimal); '' for anything not a number."""
    if not isinstance(n, int | float) or isinstance(n, bool) or n < 0:
        return ""
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024 or unit == "PB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return ""  # pragma: no cover - unreachable


def _duration(secs: Any) -> str:
    """93784 -> '1 d 2 h'; '' for anything not a number."""
    if not isinstance(secs, int | float) or isinstance(secs, bool) or secs < 0:
        return ""
    s = int(secs)
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    if d:
        return f"{d} d {h} h" if h else f"{d} d"
    if h:
        return f"{h} h {m} min" if m else f"{h} h"
    return f"{m} min" if m else f"{s} s"


def _safe_error(exc: Exception) -> str:
    """Errors from the security layer are already secret-free; keep them short."""
    if isinstance(exc, SecurityRefusal):
        return f"refused: {exc.reason.value}"
    return str(exc)[:200] or type(exc).__name__


def create_app(cfg: WebConfig) -> FastAPI:
    templates = Jinja2Templates(directory=str(PKG / "templates"))
    templates.env.autoescape = True
    templates.env.globals["version"] = __version__
    # Cache-busting token for /static URLs: changes whenever an asset changes, so a browser
    # never keeps an old app.js/topology.js after an update.
    templates.env.globals["asset_v"] = _asset_version(PKG / "static")
    templates.env.filters["ago"] = _ago
    templates.env.filters["bytes"] = _bytes
    templates.env.filters["duration"] = _duration
    templates.env.finalize = _finalize  # None -> "", True/False -> yes/no, everywhere
    apps.configure_custom(cfg.data_dir / apps.CUSTOM_FILE if cfg.data_dir else None)
    if cfg.data_dir is not None:
        alerts.configure(cfg.data_dir / alerts.RULES_FILE)
    throttle = LoginThrottle(*LOGIN_RATE)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        with cfg.sessions() as s:
            errors = ann.sync(s, cfg.annotations_dir)
            s.commit()
        with cfg.sessions() as s:
            try:
                seeded = portal.seed_once(s, cfg.portal_seed)
                s.commit()
            except (portal.PortalError, OSError) as exc:
                s.rollback()
                log.warning("portal.seed_failed", file=str(cfg.portal_seed), error=str(exc)[:200])
            else:
                if seeded is not None:
                    log.info("portal.seeded", added=seeded[0], skipped=seeded[1])
        _app.state.annotation_errors = errors
        if cfg.scheduler is not None and cfg.schedule:
            cfg.scheduler.start()
        try:
            yield
        finally:
            if cfg.scheduler is not None:
                cfg.scheduler.shutdown()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.annotation_errors = []
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=cfg.allowed_hosts)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request.state.nonce = secrets.token_urlsafe(16)
        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = csp(request.state.nonce)
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = (
            "same-origin"  # no-referrer would make browsers send Origin: null on form POSTs
        )
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        # /healthz holds no data; the New Tab extension probes it from its own origin.
        h["Cross-Origin-Resource-Policy"] = (
            "cross-origin" if request.url.path == "/healthz" else "same-origin"
        )
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=(), payment=()"
        if cfg.hsts:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if not request.url.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"  # the inventory is sensitive (THREAT-MODEL A3)
        return response

    app.mount("/static", StaticFiles(directory=str(PKG / "static")), name="static")

    # ------------------------------------------------------------------ plumbing

    def db() -> Any:
        with cfg.sessions() as s:
            yield s
            s.commit()

    DB = Annotated[Session, Depends(db)]

    def current(request: Request, s: DB) -> auth.CurrentUser:
        user = auth.resolve(s, request.cookies.get(SESSION_COOKIE))
        if user is None:
            is_api = request.url.path.startswith("/api/")
            if request.method == "GET" and "hx-request" not in request.headers and not is_api:
                # Keep the query (/entity?key=...), within the login form's 512-char limit.
                back = request.url.path
                if request.url.query and len(back) + len(request.url.query) < 500:
                    back += f"?{request.url.query}"
                location = f"/login?next={quote(back, safe='/')}"
                raise HTTPException(303, headers={"Location": location})
            raise HTTPException(401, "login required")
        return user

    User = Annotated[auth.CurrentUser, Depends(current)]

    async def csrf(request: Request, user: User) -> auth.CurrentUser:
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).netloc != request.url.netloc:
            raise HTTPException(403, "cross-origin request")
        supplied = request.headers.get("x-csrf-token")
        if supplied is None:
            form = await request.form(max_fields=64, max_part_size=16 * 1024)
            value = form.get("csrf_token")
            supplied = value if isinstance(value, str) else None
        if not auth.csrf_ok(user.csrf, supplied):
            raise HTTPException(403, "CSRF token missing or invalid")
        return user

    Csrf = Annotated[auth.CurrentUser, Depends(csrf)]

    def page(
        request: Request, name: str, user: auth.CurrentUser | None, status: int = 200, **ctx: Any
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            name,
            {
                "user": user,
                "csrf": user.csrf if user else "",
                "nonce": request.state.nonce,
                "lab": cfg.lab,
                "path": request.url.path,
                **ctx,
            },
            status_code=status,
        )

    def partial(request: Request) -> bool:
        return request.headers.get("hx-request") == "true"

    @app.get("/atlas-ca.crt", include_in_schema=False)
    def ca_cert() -> Response:
        """Public CA certificate from `atlas tls trust` (public data: no key, no inventory)."""
        data = ca_certificate(cfg.data_dir) if cfg.data_dir is not None else None
        if data is None:
            raise HTTPException(404, "no trusted certificate issued yet (atlas tls trust)")
        return Response(
            data,
            media_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": 'attachment; filename="atlas-ca.crt"'},
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> Response:
        """Liveness for the container healthcheck: no auth, no data, no DB."""
        return Response("ok", media_type="text/plain")

    @app.get("/suggest", include_in_schema=False)
    async def suggest(
        request: Request, q: Annotated[str, Query(max_length=200)] = ""
    ) -> JSONResponse:
        """Search suggestions for the public New Tab box: no login, holds none of our data."""
        text = q.strip()
        if not text or cfg.suggest is None:
            return JSONResponse([])
        first = (request.headers.get("accept-language") or "").split(",")[0].split(";")[0]
        lang = first.strip() if LANG_RE.fullmatch(first.strip()) else "en"
        return JSONResponse(await cfg.suggest(text, lang))

    # ------------------------------------------------------------------ auth

    def setup_open(s: Session) -> bool:
        f = cfg.setup_token_file
        return (
            f is not None
            and f.is_file()
            and not s.scalar(select(func.count()).select_from(UserRow))
        )

    def login_cookie_page(
        request: Request, name: str, status: int = 200, **ctx: Any
    ) -> HTMLResponse:
        token = secrets.token_urlsafe(32)
        resp = page(request, name, None, status, login_csrf=token, **ctx)
        resp.set_cookie(
            LOGIN_COOKIE,
            token,
            max_age=600,
            secure=True,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    @app.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request, s: DB) -> Response:
        if not setup_open(s):
            return RedirectResponse("/login", 303)
        return login_cookie_page(request, "setup.html", error=None, username="admin")

    @app.post("/setup", response_class=HTMLResponse)
    def setup_submit(
        request: Request,
        s: DB,
        setup_token: Annotated[str, Form(max_length=128)],
        username: Annotated[str, Form(max_length=64)],
        password: Annotated[str, Form(max_length=1024)],
        password2: Annotated[str, Form(max_length=1024)],
        csrf_token: Annotated[str, Form(max_length=128)],
    ) -> Response:
        if not auth.csrf_ok(request.cookies.get(LOGIN_COOKIE) or "", csrf_token):
            raise HTTPException(403, "setup CSRF token missing or invalid")
        if not setup_open(s):
            return RedirectResponse("/login", 303)
        who = request.client.host if request.client else "?"
        if not throttle.allow(who):
            raise HTTPException(429, "too many attempts")
        assert cfg.setup_token_file is not None  # noqa: S101 - setup_open checked it
        expected = cfg.setup_token_file.read_text(encoding="utf-8").strip()
        name = username.strip().lower()

        def again(msg: str, code: int) -> HTMLResponse:
            return login_cookie_page(request, "setup.html", code, error=msg, username=name)

        if not expected or not auth.csrf_ok(expected, setup_token.strip()):
            return again("setup token does not match (see the atlas startup log)", 401)
        if password != password2:
            return again("the two passwords differ", 422)
        try:
            auth.create_user(s, name, password)
        except auth.AuthError as exc:
            return again(str(exc), 422)
        s.commit()
        cfg.setup_token_file.unlink(missing_ok=True)  # one use only
        result = auth.login(s, name, password)
        resp = RedirectResponse("/targets" if cfg.targets is not None else "/", 303)
        if result.token is not None:
            resp.set_cookie(
                SESSION_COOKIE,
                result.token,
                secure=True,
                httponly=True,
                samesite="strict",
                path="/",
            )
        resp.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return resp

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request, s: DB, next: str = "/") -> Response:  # noqa: A002
        if setup_open(s):
            return RedirectResponse("/setup", 303)
        if auth.resolve(s, request.cookies.get(SESSION_COOKIE)) is not None:
            return RedirectResponse(safe_next(next), 303)
        token = secrets.token_urlsafe(32)
        resp = page(
            request,
            "login.html",
            None,
            login_csrf=token,
            next=safe_next(next),
            error=None,
            p=portal.view(s, signed_in=False),
            open=safe_next(next) != "/",  # sent here from a page: go straight to the form
        )
        resp.set_cookie(
            LOGIN_COOKIE,
            token,
            max_age=600,
            secure=True,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(
        request: Request,
        s: DB,
        username: Annotated[str, Form(max_length=64)],
        password: Annotated[str, Form(max_length=1024)],
        csrf_token: Annotated[str, Form(max_length=128)],
        next: Annotated[str, Form(max_length=512)] = "/",  # noqa: A002
    ) -> Response:
        if not auth.csrf_ok(request.cookies.get(LOGIN_COOKIE) or "", csrf_token):
            raise HTTPException(403, "login CSRF token missing or invalid")
        who = request.client.host if request.client else "?"
        if not throttle.allow(who):
            raise HTTPException(429, "too many login attempts")
        result = auth.login(s, username.strip().lower(), password)
        if result.token is None:
            s.commit()  # persist failure counters / lockout
            token = secrets.token_urlsafe(32)
            resp = page(
                request,
                "login.html",
                None,
                401,
                login_csrf=token,
                next=safe_next(next),
                error=result.reason,
                p=portal.view(s, signed_in=False),
            )
            resp.set_cookie(
                LOGIN_COOKIE,
                token,
                max_age=600,
                secure=True,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return resp
        ok = RedirectResponse(safe_next(next), 303)
        ok.set_cookie(
            SESSION_COOKIE, result.token, secure=True, httponly=True, samesite="strict", path="/"
        )
        ok.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return ok

    @app.post("/logout")
    def logout(request: Request, s: DB, _user: Csrf) -> Response:
        auth.logout(s, request.cookies.get(SESSION_COOKIE))
        resp = RedirectResponse("/login", 303)
        resp.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return resp

    # ------------------------------------------------------------------ portal (ADR-049)

    @app.get("/portal", response_class=HTMLResponse)
    def portal_page(request: Request, s: DB) -> Response:
        """Signed in: every shortcut plus inventory suggestions. Visitors see theirs on /login."""
        user = auth.resolve(s, request.cookies.get(SESSION_COOKIE))
        if user is None:
            return RedirectResponse("/login", 303)  # visitors get the shortcuts there
        data = portal.view(s, signed_in=True)
        suggest = portal.suggestions(s, _command(s)["quick"])
        return page(request, "portal.html", user, p=data, suggest=suggest[:12])

    def _portal_edit(
        request: Request,
        s: Session,
        user: auth.CurrentUser,
        status: int = 200,
        *,
        error: str | None = None,
        draft: dict[str, Any] | None = None,
    ) -> HTMLResponse:
        q = request.query_params
        if draft is None and q.get("add_url"):
            draft = {
                "id": None,
                "name": q.get("add_name", "")[: portal.MAX_NAME],
                "url": q.get("add_url", "")[: portal.MAX_URL],
                "category_id": None,
                "description": "",
                "icon": "",
                "favorite": False,
                "public": False,
            }
        return page(
            request,
            "portal_edit.html",
            user,
            status,
            p=portal.view(s, signed_in=True),
            cats=portal.categories(s),
            icons=portal.icon_choices(),
            draft=draft,
            error=error,
            msg=q.get("msg", "")[:200],
        )

    def _back(msg: str, anchor: str = "") -> RedirectResponse:
        return RedirectResponse(
            f"/portal/edit?{urlencode({'msg': msg})}{'#' + anchor if anchor else ''}", 303
        )

    async def _form(request: Request) -> dict[str, str]:
        form = await request.form(max_fields=32, max_part_size=8 * 1024)
        return {k: v for k, v in form.items() if isinstance(v, str)}

    def _int(value: str | None) -> int | None:
        return int(value) if value and value.isdigit() and len(value) < 10 else None

    @app.get("/portal/edit", response_class=HTMLResponse)
    def portal_edit(request: Request, s: DB, user: User) -> Response:
        return _portal_edit(request, s, user)

    @app.post("/portal/links", response_class=HTMLResponse)
    async def portal_link_save(request: Request, s: DB, user: Csrf) -> Response:
        f = await _form(request)
        lid = _int(f.get("id"))
        draft: dict[str, Any] = {
            "id": lid,
            "name": f.get("name", "")[:200],
            "url": f.get("url", "")[: portal.MAX_URL + 1],
            "category_id": _int(f.get("category_id")),
            "description": f.get("description", "")[:400],
            "icon": f.get("icon", "")[:64],
            "favorite": f.get("favorite") == "1",
            "public": f.get("public") == "1",
        }
        try:
            link = portal.save_link(
                s,
                lid,
                category_id=draft["category_id"] or 0,
                name=draft["name"],
                url=draft["url"],
                description=draft["description"],
                icon=draft["icon"],
                favorite=draft["favorite"],
                public=draft["public"],
            )
        except portal.PortalError as exc:
            s.rollback()
            return _portal_edit(request, s, user, 422, error=str(exc), draft=draft)
        log.info("portal.link_saved", link=link.id, new=lid is None, by=user.username)
        return _back(f"Saved {link.name}.", f"l-{link.id}")

    @app.post("/portal/links/{lid}/delete")
    def portal_link_delete(s: DB, user: Csrf, lid: int) -> Response:
        try:
            name = portal.delete_link(s, lid)
        except portal.PortalError as exc:
            return _back(str(exc))
        log.info("portal.link_deleted", link=lid, by=user.username)
        return _back(f"Deleted {name}.")

    @app.post("/portal/links/{lid}/move")
    async def portal_link_move(request: Request, s: DB, user: Csrf, lid: int) -> Response:
        direction = (await _form(request)).get("direction", "")
        if direction not in ("up", "down"):
            raise HTTPException(400, "direction must be up or down")
        try:
            link = portal.move_link(s, lid, direction)
        except portal.PortalError as exc:
            return _back(str(exc))
        return _back(f"Moved {link.name} {direction}.", f"l-{link.id}")

    @app.post("/portal/links/{lid}/toggle")
    async def portal_link_toggle(request: Request, s: DB, user: Csrf, lid: int) -> Response:
        field = (await _form(request)).get("field", "")
        if field not in ("favorite", "public"):
            raise HTTPException(400, "field must be favorite or public")
        try:
            link = portal.toggle(s, lid, field)  # type: ignore[arg-type]
        except portal.PortalError as exc:
            return _back(str(exc))
        if field == "favorite":
            msg = f"{link.name} {'added to' if link.favorite else 'removed from'} favorites."
        else:
            msg = f"{link.name} is {'visible' if link.public else 'hidden'} before login."
        log.info("portal.link_toggled", link=lid, field=field, by=user.username)
        return _back(msg, f"l-{link.id}")

    @app.post("/portal/categories", response_class=HTMLResponse)
    async def portal_category_save(request: Request, s: DB, user: Csrf) -> Response:
        f = await _form(request)
        try:
            cat = portal.save_category(s, _int(f.get("id")), f.get("name", "")[:200])
        except portal.PortalError as exc:
            s.rollback()
            return _portal_edit(request, s, user, 422, error=str(exc))
        log.info("portal.category_saved", category=cat.id, by=user.username)
        return _back(f"Saved {cat.name}.", f"c{cat.id}")

    @app.post("/portal/categories/{cid}/delete")
    def portal_category_delete(s: DB, user: Csrf, cid: int) -> Response:
        try:
            name, n = portal.delete_category(s, cid)
        except portal.PortalError as exc:
            return _back(str(exc))
        log.info("portal.category_deleted", category=cid, links=n, by=user.username)
        return _back(f"Deleted {name} and its {n} shortcut{'s' if n != 1 else ''}.")

    @app.post("/portal/categories/{cid}/move")
    async def portal_category_move(request: Request, s: DB, user: Csrf, cid: int) -> Response:
        direction = (await _form(request)).get("direction", "")
        if direction not in ("up", "down"):
            raise HTTPException(400, "direction must be up or down")
        try:
            cat = portal.move_category(s, cid, direction)
        except portal.PortalError as exc:
            return _back(str(exc))
        return _back(f"Moved {cat.name} {direction}.", f"c{cat.id}")

    @app.post("/portal/import", response_class=HTMLResponse)
    async def portal_import(request: Request, s: DB, user: Csrf) -> Response:
        form = await request.form(max_fields=8, max_part_size=portal.MAX_SEED_BYTES + 1024)
        text = form.get("seed")
        try:
            doc = portal.parse_seed(text if isinstance(text, str) else "")
            added, skipped = portal.import_seed(s, doc)
        except portal.PortalError as exc:
            s.rollback()
            return _portal_edit(request, s, user, 422, error=f"Import: {exc}")
        log.info("portal.imported", added=added, skipped=skipped, by=user.username)
        msg = f"Imported {added} shortcut{'s' if added != 1 else ''}"
        return _back(msg + (f"; {skipped} were already there." if skipped else "."))

    @app.post("/portal/settings")
    async def portal_settings(request: Request, s: DB, user: Csrf) -> Response:
        on = (await _form(request)).get("public") == "1"
        portal.set_public(s, on)
        log.info("portal.public", on=on, by=user.username)
        return _back(
            "Shortcuts marked visible now show before login."
            if on
            else "Nothing shows before login now; the portal only offers the login button."
        )

    # ------------------------------------------------------------------ pages

    def _configured() -> dict[str, list[str]]:
        if cfg.targets is None:
            return {}
        inv, _ = cfg.targets.inventory()
        hosts = inv.hosts
        return {
            "proxmox": [x.name for x in inv.sources.proxmox],
            "unifi": [x.name for x in inv.sources.unifi],
            "nas": [x.name for x in inv.sources.unas],
            "jellyfin": [x.name for x in inv.sources.jellyfin],
            "kubernetes": [x.name for x in inv.sources.k8s],
            "linux-ssh": [h.name for h in hosts if "linux-ssh" in h.collectors],
            "docker": [h.name for h in hosts if "docker" in h.collectors],
        }

    def _unifi_urls() -> list[str]:
        if cfg.targets is None:
            return []
        inv, _ = cfg.targets.inventory()
        out = []
        for u in inv.sources.unifi:
            if u.connection == "cloud":
                out.append("https://unifi.ui.com")
            else:
                parts = urlsplit(u.url)
                out.append(f"https://{parts.netloc}")
        return out

    def _jellyfin_urls() -> dict[str, str]:
        if cfg.targets is None:
            return {}
        inv, _ = cfg.targets.inventory()
        out = {}
        for j in inv.sources.jellyfin:
            parts = urlsplit(j.url)
            out[j.name] = f"{parts.scheme}://{parts.netloc}/web/"
        return out

    command_cache: dict[str, Any] = {}

    def _command(s: Session) -> dict[str, Any]:
        """Built once per new collector run (or every 30 s for ages), not on every render."""
        stamp = (command.last_run_id(s), int(time.monotonic() // 30))
        if command_cache.get("stamp") == stamp:
            return dict(command_cache["data"])
        try:
            intervals = intervals_from_env()
        except ValueError:
            intervals = dict(DEFAULT_INTERVALS_S)
        cards = views.machines(s)
        fresh = command.freshness(s, intervals)
        svc = command.services(s, cards, fresh)
        problems = command.issues(s, cards, fresh, svc)
        data = {
            "summary": command.summary(s, cards, fresh),
            "services": svc,
            "issues": problems,
            "overall": command.overall(fresh, problems),
            "resources": command.resources(s),
            "quick": command.quick_links(cards, _unifi_urls(), cfg.data_dir, _jellyfin_urls()),
            "integrations": command.integrations(s, fresh, _configured()),
            "groups": command.GROUPS,
        }
        command_cache.update(stamp=stamp, data=data)
        return dict(data)

    @app.get("/", response_class=HTMLResponse)
    def command_center(
        request: Request,
        s: DB,
        user: User,
        hours: Annotated[int, Query(ge=1, le=24 * 30)] = 24,
        sev: Annotated[str, Query(max_length=16)] = "",
        q: Annotated[str, Query(max_length=64)] = "",
    ) -> Response:
        data = _command(s)
        data["timeline"] = command.timeline(s, hours=hours, severity=sev or None, q=q or None)
        data["incidents"] = incidents.open_incidents(s)
        if partial(request) and request.headers.get("hx-target") == "timeline":
            return page(request, "_timeline.html", user, c=data, hours=hours, sev=sev, q=q)
        return page(request, "command.html", user, c=data, hours=hours, sev=sev, q=q,
                    sched=cfg.scheduler, scheduled=cfg.schedule)  # fmt: skip

    # ------------------------------------------------------------------ media (ADR-039/040)

    live_cache: dict[str, tuple[float, dict[str, Any]]] = {}
    LIVE_TTL_S = 15.0

    def _jellyfin(name: str | None) -> tuple[Any, Any]:
        if cfg.targets is None:
            return None, None
        inv, _ = cfg.targets.inventory()
        srcs = list(inv.sources.jellyfin)
        src = next((x for x in srcs if x.name == name), srcs[0] if srcs else None)
        return inv, src

    @app.get("/media", response_class=HTMLResponse)
    def media_page(
        request: Request,
        s: DB,
        user: User,
        src: Annotated[str, Query(max_length=64)] = "",
        msg: Annotated[str, Query(max_length=200)] = "",
    ) -> Response:
        inv, source = _jellyfin(src or None)
        diag = facts = None
        if source is not None:
            diag = media.diagnose(s, inv, source, _intervals())
            row = s.get(Facet, (f"jellyfin:{source.name}", "jellyfin"))
            facts = dict(row.data) if row is not None else None
        notifier = cfg.notifier() if cfg.notifier else None
        return page(
            request,
            "media.html",
            user,
            sources=[x.name for x in inv.sources.jellyfin] if inv else [],
            source=source,
            diag=diag,
            facts=facts,
            history=incidents.recent_incidents(s, "media.", 20),
            can_notify=notifier is not None,
            sched=cfg.scheduler,
            msg=msg,
            jellyfin_url=_ui_url(source.url) if source else None,
        )

    def _ui_url(url: str) -> str:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}/web/"

    @app.get("/media/sessions", response_class=HTMLResponse)
    async def media_sessions(
        request: Request, s: DB, user: User, src: Annotated[str, Query(max_length=64)] = ""
    ) -> Response:
        """Live sessions (htmx poll while the page is open), cached 15 s, never stored."""
        _inv, source = _jellyfin(src or None)
        live: dict[str, Any] | None = None
        if source is not None and cfg.media_live is not None:
            hit = live_cache.get(source.name)
            if hit and time.monotonic() - hit[0] < LIVE_TTL_S:
                live = hit[1]
            else:
                live = await cfg.media_live(source.name)
                live_cache[source.name] = (time.monotonic(), live)
        stored = None
        if source is not None:
            row = s.get(Facet, (f"jellyfin:{source.name}", "jellyfin"))
            stored = dict(row.data) if row is not None else None
        return page(request, "_media_sessions.html", user, live=live, stored=stored, source=source)

    @app.post("/media/refresh", response_class=HTMLResponse)
    async def media_refresh(
        request: Request, user: Csrf, src: Annotated[str, Form(max_length=64)] = ""
    ) -> Response:
        """Rescan the Jellyfin source and its machine now (the normal read-only scan)."""
        inv, source = _jellyfin(src or None)
        if source is None or cfg.scheduler is None:
            raise HTTPException(404, "no Jellyfin source or no scheduler")
        hosts = [source.name, *([h] if (h := media.jellyfin_host(inv, source)) else [])]
        state = cfg.scheduler.trigger(hosts)
        live_cache.pop(source.name, None)
        text = "Refresh started" if state == "started" else "Refresh queued after the current scan"
        return HTMLResponse(
            f"<span role='status'>{escape(text)}: {escape(', '.join(hosts))}.</span>"
        )

    @app.post("/media/diagnose", response_class=HTMLResponse)
    async def media_notify(
        request: Request, s: DB, user: Csrf, src: Annotated[str, Form(max_length=64)] = ""
    ) -> Response:
        """Send the current diagnosis to the n8n webhook (a 'diagnostic request')."""
        inv, source = _jellyfin(src or None)
        notifier = cfg.notifier() if cfg.notifier else None
        if source is None or notifier is None:
            raise HTTPException(404, "no Jellyfin source or no n8n webhook configured")
        d = media.diagnose(s, inv, source, _intervals())
        note = Notification(
            kind="diagnostic.requested",
            title=f"Media diagnosis for {source.name}: {d.headline}",
            severity="warning" if d.status in ("down", "degraded") else "info",
            key=f"media.diagnostic:{source.name}",
            entity=f"jellyfin:{source.name}",
            evidence=[f"{c.label}: {c.state} - {c.detail}" for c in d.checks],
            link=notify_rules(cfg.data_dir).link("/media"),
        )
        ok, info = await notifier.send(note)
        log.info("media.diagnostic_sent", source=source.name, ok=ok, by=user.username)
        cls = "ok" if ok else "failed"
        return HTMLResponse(f"<span class='pill {cls}' role='status'>{escape(info)}</span>")

    def _intervals() -> dict[str, int]:
        try:
            return intervals_from_env()
        except ValueError:
            return dict(DEFAULT_INTERVALS_S)

    @app.get("/integrations", response_class=HTMLResponse)
    def integrations_page(request: Request, s: DB, user: User) -> Response:
        notifier = cfg.notifier() if cfg.notifier else None
        hook = None
        if notifier is not None:
            parts = urlsplit(notifier.cfg.url)
            hook = {"host": parts.netloc, "path": parts.path, "scheme": parts.scheme}
        return page(
            request,
            "integrations.html",
            user,
            c=_command(s),
            hook=hook,
            token=notifier is not None and notifier.has_token,
            sent=incidents.recent_incidents(s, None, 15),
            rules=notify_rules(cfg.data_dir),
            taskora=_taskora_view(s),
            editable=cfg.targets is not None and cfg.targets.editable and cfg.data_dir is not None,
            msg=request.query_params.get("msg", "")[:200],
        )

    @app.post("/integrations/n8n")
    def n8n_save(
        user: Csrf,
        url: Annotated[str, Form(max_length=512)],
        token: Annotated[str, Form(max_length=512)] = "",
        allow_http: Annotated[str, Form(max_length=4)] = "",
    ) -> Response:
        """Save the n8n webhook: URL to <data>/n8n.yaml, token to the encrypted vault."""
        svc = targets_svc()
        if cfg.data_dir is None or not svc.editable:
            raise HTTPException(403, "read-only here")
        try:
            save_webhook_settings(cfg.data_dir, url.strip(), bool(allow_http))
            if (cleaned := clean_token(SecretStr(token))) is not None:
                svc.set_secret(TOKEN_SECRET, cleaned, "ui.n8n.token")
        except (ValueError, TargetError) as exc:
            return RedirectResponse(f"/integrations?{urlencode({'msg': str(exc)[:180]})}", 303)
        log.info("n8n.saved", by=user.username)
        return RedirectResponse("/integrations?msg=Saved.+Send+a+test+notification.", 303)

    @app.post("/integrations/n8n/rules")
    def n8n_rules(
        user: Csrf,
        incidents_on: Annotated[str, Form(alias="incidents", max_length=4)] = "",
        resolved: Annotated[str, Form(max_length=4)] = "",
        daily: Annotated[str, Form(max_length=4)] = "",
        reminder_hours: Annotated[int, Form(ge=0, le=168)] = 24,
        changes: Annotated[str, Form(max_length=8)] = "warning",
        quiet_start: Annotated[str, Form(max_length=2)] = "",
        quiet_end: Annotated[str, Form(max_length=2)] = "",
        atlas_url: Annotated[str, Form(max_length=200)] = "",
    ) -> Response:
        """Which notifications go out, quiet hours, and the link back to atlas (ADR-041)."""
        svc = targets_svc()
        if cfg.data_dir is None or not svc.editable:
            raise HTTPException(403, "read-only here")
        try:
            rules = NotifyRules(
                incidents=bool(incidents_on),
                resolved=bool(resolved),
                daily=bool(daily),
                reminder_hours=reminder_hours,
                changes=changes,  # type: ignore[arg-type]
                quiet_start=int(quiet_start) if quiet_start.strip() else None,
                quiet_end=int(quiet_end) if quiet_end.strip() else None,
                atlas_url=atlas_url.strip() or None,
            )
        except ValueError as exc:
            msg = "; ".join(str(e.get("msg")) for e in getattr(exc, "errors", lambda: [])()[:2])
            return RedirectResponse(f"/integrations?{urlencode({'msg': msg or 'invalid'})}", 303)
        save_notify_rules(cfg.data_dir, rules)
        log.info("n8n.rules_saved", by=user.username)
        return RedirectResponse("/integrations?msg=Notification+rules+saved.", 303)

    @app.post("/integrations/n8n/summary", response_class=HTMLResponse)
    async def n8n_summary(s: DB, user: Csrf) -> Response:
        """Send the daily summary now (same content as the 07:00 one)."""
        notifier = cfg.notifier() if cfg.notifier else None
        if notifier is None or cfg.targets is None:
            raise HTTPException(404, "no n8n webhook configured")
        inv, _ = cfg.targets.inventory()
        note = daily_summary(s, inv, _intervals())
        note = note.model_copy(update={"link": notify_rules(cfg.data_dir).link("/")})
        ok, info = await notifier.send(note)
        log.info("n8n.summary_now", ok=ok, by=user.username)
        return HTMLResponse(
            f"<span class='pill {'ok' if ok else 'failed'}' role='status'>{escape(info)}</span>"
        )

    # ------------------------------------------------------------------ Taskora (ADR-042)

    def _taskora_view(s: Session) -> dict[str, Any]:
        settings = tk.load_settings(cfg.data_dir)
        client = cfg.taskora() if cfg.taskora else None
        return {
            "settings": settings,
            "token": client is not None and client.has_token,
            **tk.status(s),
        }

    def _editable() -> tuple[Any, Path]:
        svc = targets_svc()
        if cfg.data_dir is None or not svc.editable:
            raise HTTPException(403, "read-only here")
        return svc, cfg.data_dir

    def _taskora_client() -> tk.TaskoraClient:
        client = cfg.taskora() if cfg.taskora else None
        if client is None:
            raise HTTPException(404, "Taskora is not configured")
        return client

    def _pill(ok: bool, text: str) -> HTMLResponse:
        return HTMLResponse(
            f"<span class='pill {'ok' if ok else 'failed'}' role='status'>{escape(text)}</span>"
        )

    @app.post("/integrations/taskora")
    def taskora_save(
        user: Csrf,
        url: Annotated[str, Form(max_length=200)],
        instance: Annotated[str, Form(max_length=64)] = "atlas",
        token: Annotated[str, Form(max_length=512)] = "",
        allow_http: Annotated[str, Form(max_length=4)] = "",
        ca_file: Annotated[str, Form(max_length=128)] = "",
        incidents_on: Annotated[str, Form(alias="incidents", max_length=4)] = "",
        cmdb_auto: Annotated[str, Form(max_length=4)] = "",
    ) -> Response:
        """Save Taskora's address and options to <data>/taskora.yaml, the token to the vault."""
        svc, data_dir = _editable()
        try:
            settings = tk.TaskoraSettings(
                url=url.strip(),
                instance=instance.strip() or "atlas",
                allow_http=bool(allow_http),
                ca_file=ca_file.strip() or None,
                incidents=bool(incidents_on),
                cmdb_auto=bool(cmdb_auto),
            )
            tk.save_settings(data_dir, settings)
            if (cleaned := clean_token(SecretStr(token))) is not None:
                if not re.fullmatch(r"tki_[A-Za-z0-9_-]{32,128}", cleaned.get_secret_value()):
                    raise ValueError("a Taskora integration token starts with tki_")
                svc.set_secret(tk.TOKEN_SECRET, cleaned, "ui.taskora.token")
        except (ValueError, TargetError) as exc:
            msg = "; ".join(str(e.get("msg")) for e in getattr(exc, "errors", lambda: [])()[:2])
            return RedirectResponse(
                f"/integrations?{urlencode({'msg': (msg or str(exc))[:180]})}#taskora-h", 303
            )
        log.info("taskora.saved", by=user.username, incidents=settings.incidents)
        return RedirectResponse("/integrations?msg=Taskora+settings+saved.#taskora-h", 303)

    @app.post("/integrations/taskora/test", response_class=HTMLResponse)
    async def taskora_test(
        user: Csrf, what: Annotated[str, Form(max_length=16)] = "health"
    ) -> Response:
        client = _taskora_client()
        try:
            if what == "incident":
                now = datetime.now(UTC).isoformat()
                res = await client.upsert(
                    tk.IncidentEvent(
                        instance=client.settings.instance,
                        incidentId=1,
                        revision=1,
                        fingerprint="atlas.test",
                        kind="atlas.test",
                        title="atlas test incident (creates no ticket)",
                        severity="info",
                        state="open",
                        firstObservedAt=now,
                        lastObservedAt=now,
                        test=True,
                    )
                )
                text = str(res.get("note") or "accepted")[:200]
            else:
                h = await client.health()
                if not h.get("enabled"):
                    text = "Connected, but the atlas integration is disabled in Taskora"
                elif not h.get("companyConfigured"):
                    text = "Connected; choose the company in Taskora → Integrations → atlas"
                else:
                    scopes = ", ".join(map(str, h.get("scopes") or []))
                    text = f"Connected (CMDB: {h.get('cmdbMode')}, scopes: {scopes})"
        except tk.TaskoraError as exc:
            log.info("taskora.test", ok=False, by=user.username)
            return _pill(False, str(exc))
        log.info("taskora.test", ok=True, what=what, by=user.username)
        return _pill(True, text)

    @app.post("/integrations/taskora/inventory")
    async def taskora_inventory(
        s: DB, user: Csrf, mode: Annotated[str, Form(max_length=8)] = "preview"
    ) -> Response:
        client = _taskora_client()
        chosen: Literal["preview", "apply"] = "apply" if mode == "apply" else "preview"
        try:
            result = await tk.inventory_sync(s, client, chosen)
            s.commit()
        except tk.TaskoraError as exc:
            return RedirectResponse(
                f"/integrations?{urlencode({'msg': str(exc)[:180]})}#taskora-h", 303
            )
        log.info("taskora.inventory", mode=chosen, by=user.username, **result["stats"])
        word = "Preview ready (nothing written)" if chosen == "preview" else "CMDB sync applied"
        return RedirectResponse(f"/integrations?{urlencode({'msg': word})}#taskora-inv", 303)

    @app.post("/integrations/taskora/retry")
    def taskora_retry(
        s: DB, user: Csrf, replay: Annotated[str, Form(max_length=4)] = ""
    ) -> Response:
        n = tk.replay_all(s) if replay else tk.retry_held(s)
        s.commit()
        log.info("taskora.retry", replay=bool(replay), count=n, by=user.username)
        what = "re-sent" if replay else "retried"
        msg = f"{n} incident(s) will be {what} within a minute."
        return RedirectResponse(f"/integrations?{urlencode({'msg': msg})}#taskora-h", 303)

    @app.post("/integrations/taskora/delete")
    def taskora_delete(user: Csrf) -> Response:
        svc, data_dir = _editable()
        (data_dir / tk.SETTINGS_FILE).unlink(missing_ok=True)
        svc.set_secret(tk.TOKEN_SECRET, None, "ui.taskora.delete")
        log.info("taskora.removed", by=user.username)
        return RedirectResponse("/integrations?msg=Taskora+integration+removed.", 303)

    # ------------------------------------------------------------------ alert rules (ADR-047)

    def _rules_path() -> Path | None:
        return cfg.data_dir / alerts.RULES_FILE if cfg.data_dir is not None else None

    @app.get("/alerts", response_class=HTMLResponse)
    def alerts_page(request: Request, s: DB, user: User) -> Response:
        rules = alerts.load_rules(_rules_path())
        inv = cfg.targets.inventory()[0] if cfg.targets is not None else None
        previews: dict[str, list[alerts.Finding]] = {}
        if inv is not None:
            now = datetime.now(UTC)
            for p in alerts.evaluate(s, inv, _intervals(), now, rules, include_disabled=True):
                previews[p.rule.id] = p.findings
        groups = [
            (label, [r for r in rules if alerts.BY_TYPE[r.type].category == cat])
            for cat, label in alerts.CATEGORIES.items()
        ]
        editable = cfg.targets is not None and cfg.targets.editable and cfg.data_dir is not None
        return page(
            request,
            "alerts.html",
            user,
            groups=[(label, rs) for label, rs in groups if rs],
            types=alerts.TYPES,
            by_type=alerts.BY_TYPE,
            categories=alerts.CATEGORIES,
            previews=previews,
            editable=editable,
            msg=request.query_params.get("msg", "")[:200],
        )

    @app.post("/alerts/save")
    async def alerts_save(request: Request, user: Csrf) -> Response:
        path = _rules_path()
        if path is None or cfg.targets is None or not cfg.targets.editable:
            raise HTTPException(403, "read-only here")
        form = await request.form()

        def val(name: str, limit: int = 200) -> str:
            v = form.get(name)
            return str(v)[:limit].strip() if isinstance(v, str) else ""

        rules = alerts.load_rules(path)
        by_id = {r.id: r for r in rules}
        rid, kind = val("id", 48), val("type", 48)
        current = by_id.get(rid)
        if current is not None:
            kind = current.type
        rtype = alerts.BY_TYPE.get(kind)
        if rtype is None:
            raise HTTPException(400, "unknown rule type")
        params: dict[str, int | list[str]] = {}
        for p in rtype.params:
            raw = val(f"param_{p.name}", 400)
            if p.kind == "int":
                if raw and not raw.lstrip("-").isdigit():
                    return RedirectResponse(
                        f"/alerts?{urlencode({'msg': f'{p.label}: a number'})}", 303
                    )
                params[p.name] = int(raw) if raw else int(p.default)  # type: ignore[arg-type]
            else:
                params[p.name] = [x.strip() for x in raw.split(",") if x.strip()][:50]
        name = val("name", 80) or rtype.label
        try:
            rule = alerts.Rule(
                id=rid if current is not None else alerts.new_rule_id(name, set(by_id)),
                name=name,
                type=kind,
                enabled=bool(val("enabled")),
                severity=val("severity", 8) or rtype.severity,  # type: ignore[arg-type]
                params=params,
                match=val("match") or "*",
                exclude=val("exclude"),
                ticket=bool(val("ticket")),
                notify=bool(val("notify")),
                builtin=current.builtin if current is not None else False,
            )
        except ValueError as exc:
            msg = "; ".join(str(e.get("msg")) for e in getattr(exc, "errors", lambda: [])()[:2])
            return RedirectResponse(f"/alerts?{urlencode({'msg': msg or 'invalid rule'})}", 303)
        by_id[rule.id] = rule
        alerts.save_rules(path, list(by_id.values()))
        log.info("alerts.saved", rule=rule.id, enabled=rule.enabled, by=user.username)
        return RedirectResponse(
            f"/alerts?{urlencode({'msg': f'Saved {rule.name}.'})}#r-{rule.id}", 303
        )

    @app.post("/alerts/{rule_id}/delete")
    def alerts_delete(user: Csrf, rule_id: str) -> Response:
        path = _rules_path()
        if path is None or cfg.targets is None or not cfg.targets.editable:
            raise HTTPException(403, "read-only here")
        rules = alerts.load_rules(path)
        keep = [r for r in rules if r.id != rule_id or r.builtin]
        if len(keep) == len(rules) and not any(r.id == rule_id and r.builtin for r in rules):
            raise HTTPException(404, "no such rule")
        # A built-in rule is reset to its defaults; an own rule is removed.
        defaults = {r.id: r for r in alerts.builtin_rules()}
        keep = [defaults.get(r.id, r) if r.id == rule_id else r for r in keep]
        alerts.save_rules(path, keep)
        log.info("alerts.deleted", rule=rule_id, by=user.username)
        return RedirectResponse("/alerts?msg=Done.", 303)

    # ------------------------------------------------------------------ incidents (ADR-041)

    @app.get("/incidents", response_class=HTMLResponse)
    def incidents_page(request: Request, s: DB, user: User) -> Response:
        now = datetime.now(UTC)
        open_ = incidents.open_incidents(s)
        recent = [i for i in incidents.recent_incidents(s, None, 40) if i.resolved_at]
        settings = tk.load_settings(cfg.data_dir)
        return page(
            request,
            "incidents.html",
            user,
            open_=open_,
            recent=recent,
            now=now,
            rules=notify_rules(cfg.data_dir),
            tickets=tk.links_by_incident(s, [i.id for i in (*open_, *recent)]),
            taskora_base=settings.base if settings else None,
        )

    @app.post("/incidents/{incident_id}/ack")
    def incident_ack(s: DB, user: Csrf, incident_id: int) -> Response:
        if not incidents.acknowledge(s, incident_id, user.username):
            raise HTTPException(404, "no such open incident")
        s.commit()
        log.info("incident.ack", incident=incident_id, by=user.username)
        return RedirectResponse("/incidents", 303)

    @app.post("/incidents/{incident_id}/snooze")
    def incident_snooze(
        s: DB, user: Csrf, incident_id: int, hours: Annotated[int, Form(ge=0, le=168)] = 24
    ) -> Response:
        if not incidents.snooze(s, incident_id, hours):
            raise HTTPException(404, "no such open incident")
        s.commit()
        log.info("incident.snooze", incident=incident_id, hours=hours, by=user.username)
        return RedirectResponse("/incidents", 303)

    @app.post("/integrations/n8n/delete")
    def n8n_delete(user: Csrf) -> Response:
        svc = targets_svc()
        if cfg.data_dir is None or not svc.editable:
            raise HTTPException(403, "read-only here")
        (cfg.data_dir / SETTINGS_FILE).unlink(missing_ok=True)
        svc.set_secret(TOKEN_SECRET, None, "ui.n8n.delete")
        return RedirectResponse("/integrations?msg=n8n+notifications+removed.", 303)

    @app.post("/integrations/n8n/test", response_class=HTMLResponse)
    async def n8n_test(request: Request, user: Csrf) -> Response:
        notifier = cfg.notifier() if cfg.notifier else None
        if notifier is None:
            raise HTTPException(404, "no n8n webhook configured")
        ok, info = await notifier.send(
            Notification(
                kind="test",
                title="atlas test notification",
                severity="info",
                link=notify_rules(cfg.data_dir).link("/integrations"),
            )
        )
        log.info("n8n.test", ok=ok, by=user.username)
        return HTMLResponse(
            f"<span class='pill {'ok' if ok else 'failed'}' role='status'>{escape(info)}</span>"
        )

    @app.get("/overview", response_class=HTMLResponse)
    def dashboard(request: Request, s: DB, user: User) -> Response:
        cards = views.machines(s)
        names, addresses = _target_names()
        return page(
            request,
            "dashboard.html",
            user,
            d=queries.dashboard(s, names),
            annotation_errors=app.state.annotation_errors,
            sched=cfg.scheduler,
            scheduled=cfg.schedule,
            machines=cards,
            top_apps=views.top_apps(cards),
            health={n: queries.target_health(rs) for n, rs in queries.latest_runs(s).items()},
            target_names=names or set(),
            discovered=views.discovered_not_documented(
                s, addresses | {n.lower() for n in names or ()}
            ),
            can_add=cfg.targets is not None and cfg.targets.editable,
        )

    @app.post("/scan", response_class=HTMLResponse)
    async def scan_now(request: Request, user: Csrf) -> Response:
        """Manual full scan (same read-only engine as the schedule). Needs CSRF."""
        if cfg.scheduler is None:
            raise HTTPException(404, "scheduler disabled (start with atlas serve --schedule)")
        state = cfg.scheduler.trigger()
        if not partial(request):
            return RedirectResponse("/", 303)
        msg = "Scan started." if state == "started" else "Queued: it runs after the current scan."
        return page(
            request, "_scan_status.html", user, sched=cfg.scheduler, message=msg, status=202
        )

    @app.get("/entities", response_class=HTMLResponse)
    def entity_list(
        request: Request,
        s: DB,
        user: User,
        kind: Annotated[str | None, Query(max_length=32)] = None,
        q: Annotated[str | None, Query(max_length=64)] = None,
    ) -> Response:
        rows = queries.entities(s, kind, q)
        name = "_entity_rows.html" if partial(request) else "entities.html"
        return page(request, name, user, rows=rows, kinds=queries.kinds(s), kind=kind, q=q or "")

    @app.get("/entity", response_class=HTMLResponse)
    def entity_page(
        request: Request, s: DB, user: User, key: Annotated[str, Query(max_length=256)]
    ) -> Response:
        detail = queries.entity_detail(s, key)
        if detail is None:
            raise HTTPException(404, "no such entity")
        run = views.running(s, key) if detail["entity"].kind in views.MACHINE_KINDS else None
        has_run = run is not None and (run["services"] or run["containers"] or run["processes"])
        card = next((m for m in views.machines(s) if m["key"] == key), None)
        health = None
        if card is not None and card.get("target"):
            health = queries.target_health(queries.latest_runs(s).get(card["target"]))
        return page(
            request,
            "entity.html",
            user,
            d=detail,
            run=run if has_run else None,
            card=card,
            health=health,
            sched=cfg.scheduler,
        )

    @app.get("/kubernetes", response_class=HTMLResponse)
    def kubernetes_page(request: Request, s: DB, user: User) -> Response:
        return page(request, "kubernetes.html", user, clusters=views.kubernetes_view(s))

    @app.get("/ips", response_class=HTMLResponse)
    def ips(
        request: Request,
        s: DB,
        user: User,
        q: Annotated[str | None, Query(max_length=64)] = None,
        everything: bool = False,
        source: str = "unifi",
    ) -> Response:
        # UniFi's own client list by default (ADR-046); "seen" = every address atlas saw.
        uni = views.unifi_ip_table(s, q) if source == "unifi" else None
        if uni is not None and not uni["have_unifi"]:
            uni, source = None, "seen"
        if uni is not None:
            name = "_unifi_ip_rows.html" if partial(request) else "ips.html"
            return page(request, name, user, u=uni, q=q or "", source="unifi", everything=False)
        groups = views.ip_groups(s, q, everything=everything)
        name = "_ip_groups_rows.html" if partial(request) else "ips.html"
        return page(request, name, user, g=groups, q=q or "", everything=everything, source="seen")

    @app.get("/running", response_class=HTMLResponse)
    def running_page(
        request: Request, s: DB, user: User, q: Annotated[str | None, Query(max_length=64)] = None
    ) -> Response:
        return page(
            request,
            "running.html",
            user,
            r=views.everything_running(s, q),
            q=q or "",
            unrec=views.unrecognised_ports(s),
            rules=apps.load_rules(),
            categories=apps.CATEGORY_LABELS,
            can_name=cfg.data_dir is not None,
            msg=request.query_params.get("msg", "")[:200],
        )

    @app.get("/app", response_class=HTMLResponse)
    def app_page(
        request: Request,
        s: DB,
        user: User,
        name: Annotated[str, Query(min_length=1, max_length=96)],
    ) -> Response:
        """One app or service: what it is, where it runs, evidence, versions (ADR-038)."""
        return page(request, "app.html", user, a=views.app_detail(s, name))

    @app.post("/apps/name")
    def name_app(
        user: Csrf,
        name: Annotated[str, Form(max_length=64)],
        category: Annotated[str, Form(max_length=16)],
        kind: Annotated[str, Form(max_length=8)],
        value: Annotated[str, Form(max_length=96)],
        ports: Annotated[str, Form(max_length=64)] = "",
        machines: Annotated[str, Form(max_length=2048)] = "",
    ) -> Response:
        """Turn an unrecognised port into an app rule (ADR-034). Only atlas's own data changes."""
        if cfg.data_dir is None or kind not in ("image", "proc", "port"):
            raise HTTPException(404, "not available")
        try:
            plist = [int(p) for p in ports.split(",") if p.strip()][:8]
            rule = views.custom_rule_from(
                name=name,
                category=category,
                kind=kind,
                value=value,
                ports=plist,
                machines=[m for m in machines.split(",") if m][:32],
            )
            apps.save_rule(rule)
        except (ValueError, ValidationError) as exc:
            msg = f"Not saved: {str(exc).splitlines()[0][:150]}"
            return RedirectResponse(f"/running?msg={quote(msg)}#unrecognised", 303)
        msg = f"{rule.name} saved: it is recognised from now on, on every page"
        return RedirectResponse(f"/running?msg={quote(msg)}#unrecognised", 303)

    @app.post("/apps/forget")
    def forget_app(user: Csrf, name: Annotated[str, Form(max_length=64)]) -> Response:
        done = apps.delete_rule(name)
        msg = f"{name} removed" if done else f"{name}: no such rule"
        return RedirectResponse(f"/running?msg={quote(msg)}#yours", 303)

    ServiceFilters = tuple[str | None, str, str | None, str | None]

    def service_filters(
        machine: Annotated[str | None, Query(max_length=64)] = None,
        state: Annotated[str, Query(max_length=10)] = "running",
        kind: Annotated[str | None, Query(max_length=10)] = None,
        q: Annotated[str | None, Query(max_length=64)] = None,
    ) -> ServiceFilters:
        state = state if state in views.SERVICE_STATES else "running"
        return machine or None, state, kind if kind in ("systemd", "container") else None, q

    Filters = Annotated[ServiceFilters, Depends(service_filters)]

    @app.get("/services", response_class=HTMLResponse)
    def services_page(request: Request, s: DB, user: User, f: Filters) -> Response:
        machine, state, kind, q = f
        t = views.service_table(s, machine=machine, state=state, kind=kind, q=q)
        name = "_services_rows.html" if partial(request) else "services.html"
        query = urlencode(
            {k: v for k, v in zip(("machine", "state", "kind", "q"), f, strict=True) if v}
        )
        return page(
            request,
            name,
            user,
            t=t,
            machine=machine or "",
            state=state,
            kind=kind or "",
            q=q or "",
            query=query,
        )

    @app.get("/docs", response_class=HTMLResponse)
    def docs_page(request: Request, s: DB) -> Response:
        """The guide is public (it holds no inventory data): reachable from the login page."""
        return page(request, "docs.html", auth.resolve(s, request.cookies.get(SESSION_COOKIE)))

    # ------------------------------------------------------------------ exports, diagnostics

    @app.get("/exports", response_class=HTMLResponse)
    def exports_page(request: Request, s: DB, user: User) -> Response:
        counts: dict[str, int] = {
            str(k): int(n)
            for k, n in s.execute(select(Entity.kind, func.count()).group_by(Entity.kind))
        }
        return page(
            request, "exports.html", user, counts=counts, can_sanitize=cfg.export_key is not None
        )

    @app.get("/export/{fmt}")
    def export_download(s: DB, _user: User, fmt: str, sanitize: bool = False) -> Response:
        """The CLI's exports, from the browser. Data was redacted at scan time; `sanitize`
        also pseudonymises names, IPs and MACs for sharing (same key as `atlas export`)."""
        if fmt not in EXPORT_FORMATS:
            raise HTTPException(404, "unknown export format")
        if sanitize and cfg.export_key is None:
            raise HTTPException(400, "sanitized exports are not available here")
        doc = export_build.build(s)
        if sanitize and cfg.export_key is not None:
            doc = export_build.sanitize(doc, cfg.export_key)
        suffix = "-sanitized" if sanitize else ""
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
        if fmt == "json":
            body, mime, name = export_build.to_json(doc).encode(), "application/json", "json"
        elif fmt == "md":
            body, mime, name = export_build.to_markdown(doc).encode(), "text/markdown", "md"
        elif fmt == "mermaid":
            text = "%% physical\n" + export_build.to_mermaid(doc["topology"]["physical"])
            text += "\n%% logical\n" + export_build.to_mermaid(doc["topology"]["logical"])
            body, mime, name = text.encode(), "text/plain", "mmd"
        else:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for fname, text in export_build.to_csv(doc).items():
                    z.writestr(fname, text)
            body, mime, name = buf.getvalue(), "application/zip", "csv.zip"
        return Response(
            body,
            media_type=mime,
            headers={"Content-Disposition": f'attachment; filename="atlas{suffix}-{stamp}.{name}"'},
        )

    @app.get("/diagnostics", response_class=HTMLResponse)
    def diagnostics_page(request: Request, s: DB, user: User) -> Response:
        return page(request, "diagnostics.html", user, x=_diagnostics(s, audit=False))

    @app.get("/diagnostics/report")
    def diagnostics_report(s: DB, _user: User) -> Response:
        """A text report to paste into an issue: versions, scheduler, per-target errors.
        No secrets (they never reach the DB), but target names and IPs: review before sharing."""
        x = _diagnostics(s, audit=True)
        lines = [f"# atlas diagnostics ({x['now']})", "", "## Versions"]
        lines += [f"- {k}: {v}" for k, v in x["versions"].items()]
        lines += ["", "## Database"] + [f"- {k}: {v}" for k, v in x["db"].items()]
        lines += ["", "## Audit log", f"- {x['audit']}"]
        lines += ["", "## Scheduler"] + [f"- {c}" for c in x["scheduler"]]
        lines += ["", "## Targets"]
        for t in x["targets"]:
            lines.append(f"- {t['name']}: {t['health']}")
            lines += [
                f"  - {r['collector']} {r['status']}: {e}" for r in t["runs"] for e in r["errors"]
            ]
        lines += ["", "## Recent scans"] + [f"- {r}" for r in x["scans"]]
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
        return Response(
            "\n".join(lines) + "\n",
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="atlas-diagnostics-{stamp}.md"'},
        )

    def _diagnostics(s: Session, *, audit: bool) -> dict[str, Any]:
        names, _ = _target_names()
        latest = queries.latest_runs(s)
        targets = [
            {"name": n, "health": queries.target_health(latest.get(n)), "runs": latest.get(n, [])}
            for n in sorted(names if names is not None else latest)
        ]
        scans = [
            f"#{sc.id} {sc.label or ''} {sc.status} {sc.started_at:%Y-%m-%d %H:%M}"
            for sc in s.scalars(select(Scan).order_by(Scan.id.desc()).limit(10))
        ]
        db: dict[str, Any] = {
            k: s.scalar(select(func.count()).select_from(tbl))
            for k, tbl in (
                ("entities", Entity),
                ("facets", Facet),
                ("events", Event),
                ("scans", Scan),
                ("collector runs", CollectorRun),
            )
        }
        audit_line = "not checked (press Download report)"
        if cfg.data_dir is not None:
            dbf = cfg.data_dir / "atlas.db"
            if dbf.is_file():
                db["file size"] = f"{dbf.stat().st_size / 1e6:.1f} MB"
            if audit:
                rep = audit_verify(cfg.data_dir / "audit")
                audit_line = f"{'ok' if rep.ok else 'BROKEN'}: {rep.records} records" + (
                    f", {rep.error}" if rep.error else ""
                )
        sched = []
        if cfg.scheduler is not None:
            st = cfg.scheduler.status
            nxt = cfg.scheduler.next_runs()
            for name, c in st.collectors.items():
                when = nxt.get(name)
                sched.append(
                    f"{name}: every {c.interval_s // 60} min, last {c.last_status or '-'}"
                    + (f", backoff x{c.failures}" if c.backoff_until else "")
                    + (f", next {when:%H:%M} UTC" if when else "")
                )
            if st.running:
                sched.append(f"running: {st.running}")
            if st.queued:
                sched.append(f"queued: {', '.join(st.queued)}")
        else:
            sched.append("no scheduler (scans only with `atlas scan`)")
        return {
            "now": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
            "versions": {
                "atlas": __version__,
                "python": platform.python_version(),
                "platform": platform.platform(terse=True),
                "lab": cfg.lab,
            },
            "db": db,
            "audit": audit_line,
            "scheduler": sched,
            "targets": targets,
            "scans": scans,
        }

    @app.get("/api/palette")
    def palette(s: DB, _user: User) -> JSONResponse:
        """Quick-find entries: pages, machines and recognised apps (labels are data)."""
        items: list[dict[str, str]] = [
            {"label": label, "hint": "page", "href": href} for href, label in PALETTE_PAGES
        ]
        cards = views.machines(s)
        for m in cards:
            hint = " · ".join(
                x for x in (views.KIND_LABELS.get(m["kind"], m["kind"]), (m["ips"] or [""])[0]) if x
            )
            items.append(
                {
                    "label": m["short"],
                    "hint": hint,
                    "href": f"/entity?key={quote(m['key'], safe='')}",
                }
            )
        apps = sorted({a["name"] for m in cards for a in m["apps"]})
        items += [{"label": a, "hint": "app", "href": f"/app?name={quote(a)}"} for a in apps]
        return JSONResponse({"items": items[:800]})

    @app.get("/services.csv")
    def services_csv(s: DB, _user: User, f: Filters) -> Response:
        """The Services table as CSV, with the same filters (values were redacted at scan)."""
        machine, state, kind, q = f
        t = views.service_table(s, machine=machine, state=state, kind=kind, q=q)
        body = csv_table(t["rows"], list(views.SERVICE_COLUMNS))
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
        return Response(
            body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="atlas-services-{stamp}.csv"'},
        )

    @app.get("/vlans", response_class=HTMLResponse)
    def vlans(request: Request, s: DB, user: User) -> Response:
        return page(request, "vlans.html", user, rows=queries.vlan_table(s))

    @app.get("/ports", response_class=HTMLResponse)
    def ports(
        request: Request, s: DB, user: User, q: Annotated[str | None, Query(max_length=64)] = None
    ) -> Response:
        name = "_port_rows.html" if partial(request) else "ports.html"
        return page(request, name, user, rows=queries.port_table(s, q), q=q or "")

    @app.get("/changes", response_class=HTMLResponse)
    def changes(
        request: Request,
        s: DB,
        user: User,
        severity: Annotated[str | None, Query(max_length=16)] = None,
        q: Annotated[str | None, Query(max_length=64)] = None,
        before: Annotated[int | None, Query(ge=1)] = None,
        since: Annotated[str | None, Query(max_length=8)] = None,
        machine: Annotated[str | None, Query(max_length=256)] = None,
    ) -> Response:
        keys = queries.related_keys(s, machine) if machine else None
        rows = queries.changes(s, severity, q, before, since=since, keys=keys)
        ctx: dict[str, Any] = {
            "rows": rows,
            "severity": severity or "",
            "q": q or "",
            "since": since or "",
            "machine": machine or "",
        }
        if partial(request) and before:
            return page(request, "_change_rows.html", user, **ctx)
        ctx["summary"] = queries.changes_summary(s, since, keys)
        ctx["machines"] = views.machines(s)
        ctx["query"] = urlencode(
            {
                k: v
                for k, v in (
                    ("severity", severity),
                    ("q", q),
                    ("since", since),
                    ("machine", machine),
                )
                if v
            }
        )
        name = "_changes_results.html" if partial(request) else "changes.html"
        return page(request, name, user, **ctx)

    @app.get("/changes.csv")
    def changes_csv(
        s: DB,
        _user: User,
        severity: Annotated[str | None, Query(max_length=16)] = None,
        q: Annotated[str | None, Query(max_length=64)] = None,
        since: Annotated[str | None, Query(max_length=8)] = None,
        machine: Annotated[str | None, Query(max_length=256)] = None,
    ) -> Response:
        keys = queries.related_keys(s, machine) if machine else None
        rows = queries.changes(s, severity, q, since=since, keys=keys, limit=20000)
        flat = [
            {
                "time": r["event"].created_at.isoformat(timespec="seconds"),
                "severity": r["event"].severity,
                "type": r["event"].type,
                "entity": r["name"],
                "summary": r["event"].summary,
                "path": r["event"].path,
                "scan": r["event"].scan_id,
            }
            for r in rows
        ]
        body = csv_table(flat, ["time", "severity", "type", "entity", "summary", "path", "scan"])
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
        return Response(
            body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="atlas-changes-{stamp}.csv"'},
        )

    @app.get("/unknown", response_class=HTMLResponse)
    def unknown(
        request: Request,
        s: DB,
        user: User,
        all: bool = False,  # noqa: A002 - query parameter name
        everything: bool = False,
    ) -> Response:
        rows = queries.unknown_devices(s, include_ack=all)
        # Infrastructure first: phones, TVs and IoT only on request (classify.py, ADR-027).
        hidden = [r for r in rows if r.get("category") in ("personal", "iot")]
        shown = rows if everything else [r for r in rows if r not in hidden]
        return page(
            request,
            "unknown.html",
            user,
            rows=shown,
            all=all,
            everything=everything,
            hidden=len(hidden),
            can_add=cfg.targets is not None and cfg.targets.editable,
        )

    @app.post("/unknown/ack", response_class=HTMLResponse)
    def acknowledge(
        request: Request, s: DB, user: Csrf, key: Annotated[str, Form(max_length=256)]
    ) -> Response:
        entity = s.get(Entity, key)
        if entity is None or entity.kind != "unknown-device":
            raise HTTPException(404, "no such unknown device")
        current_doc = _doc_for(s, key)
        ann.save(cfg.annotations_dir, current_doc.model_copy(update={"acknowledged": True}))
        entity.status = "acknowledged"
        ann.sync(s, cfg.annotations_dir)
        if partial(request):
            return HTMLResponse("")  # row removed client-side by hx-swap="outerHTML"
        return RedirectResponse("/unknown", 303)

    @app.get("/topology", response_class=HTMLResponse)
    def topology_page(request: Request, s: DB, user: User, view: str = "board") -> Response:
        # board: Proxmox nodes with their guests (HTML, ADR-045); the graphs stay available.
        view = view if view in ("board", "net", "physical", "logical", "vlan") else "board"
        cards = views.machines(s)
        pve = views.proxmox_summary(cards) if view in ("board", "logical") else None
        board = views.proxmox_board(s) if view == "board" else None
        net = views.network_board(s) if view == "net" else None
        return page(request, "topology.html", user, view=view, pve=pve, board=board, net=net)

    @app.get("/api/topology")
    def topology_json(s: DB, _user: User, view: str = "logical") -> JSONResponse:
        if view not in ("physical", "logical", "vlan"):
            raise HTTPException(400, "unknown view")
        return JSONResponse({"elements": topology.build(s, view)})  # type: ignore[arg-type]

    # ------------------------------------------------------------------ annotations

    def _doc_for(s: Session, key: str) -> ann.AnnotationDoc:
        row = s.get(Annotation, key)
        if row is None:
            return ann.AnnotationDoc(entity=key)
        return ann.AnnotationDoc(
            entity=key,
            owner=row.owner,
            purpose=row.purpose,
            criticality=row.criticality,  # type: ignore[arg-type]
            tags=row.tags,
            links=[ann.Link(**x) for x in row.links],
            notes=row.notes,
            acknowledged=row.acknowledged,
        )

    @app.get("/entity/annotation", response_class=HTMLResponse)
    def annotation_form(
        request: Request, s: DB, user: User, key: Annotated[str, Query(max_length=256)]
    ) -> Response:
        if s.get(Entity, key) is None:
            raise HTTPException(404, "no such entity")
        return page(
            request, "_annotation_form.html", user, key=key, doc=_doc_for(s, key), error=None
        )

    @app.post("/entity/annotation", response_class=HTMLResponse)
    def annotation_save(
        request: Request,
        s: DB,
        user: Csrf,
        key: Annotated[str, Form(max_length=256)],
        owner: Annotated[str, Form(max_length=128)] = "",
        purpose: Annotated[str, Form(max_length=512)] = "",
        criticality: Annotated[str, Form(max_length=16)] = "",
        tags: Annotated[str, Form(max_length=1024)] = "",
        links: Annotated[str, Form(max_length=8192)] = "",
        notes: Annotated[str, Form(max_length=8192)] = "",
    ) -> Response:
        if s.get(Entity, key) is None:
            raise HTTPException(404, "no such entity")
        previous = _doc_for(s, key)
        try:
            parsed_links = []
            for line in links.splitlines():
                if line.strip():
                    title, sep, url = line.partition("|")
                    if not sep:
                        raise ValueError("links: one per line as 'Title | https://...'")
                    parsed_links.append(ann.Link(title=title.strip(), url=url.strip()))
            doc = ann.AnnotationDoc(
                entity=key,
                owner=owner.strip() or None,
                purpose=purpose.strip() or None,
                criticality=criticality or None,  # type: ignore[arg-type]
                tags=[t.strip() for t in tags.split(",") if t.strip()],
                links=parsed_links,
                notes=notes.strip() or None,
                acknowledged=previous.acknowledged,
            )
        except ValueError as exc:
            msg = str(exc).splitlines()
            return page(
                request,
                "_annotation_form.html",
                user,
                422,
                key=key,
                doc=previous,
                error=next((m for m in msg if m and not m.startswith(" ")), "invalid input")[:300],
            )
        ann.save(cfg.annotations_dir, doc)
        ann.sync(s, cfg.annotations_dir)
        return page(request, "_annotation.html", user, a=s.get(Annotation, key), key=key)

    # ------------------------------------------------------------------ targets (ADR-025)

    def targets_svc() -> TargetsService:
        if cfg.targets is None:
            raise HTTPException(404, "targets page disabled")
        return cfg.targets

    def _target_names() -> tuple[set[str] | None, set[str]]:
        """Configured target names (hosts and sources) and host addresses."""
        if cfg.targets is None:
            return None, set()
        inv, _ = cfg.targets.inventory()
        names = {h.name for h in inv.hosts}
        for kind in ("proxmox", "unifi", "unas", "jellyfin", "k8s"):
            names |= {src.name for src in getattr(inv.sources, kind)}
        return names, {h.address for h in inv.hosts}

    def _kind(kind: str) -> SourceKind:
        if kind not in ("proxmox", "unifi", "unas", "jellyfin", "k8s"):
            raise HTTPException(404, "unknown source kind")
        return kind  # type: ignore[return-value]

    def _secret(value: str) -> SecretStr | None:
        return SecretStr(value) if value.strip() else None

    @app.get("/targets", response_class=HTMLResponse)
    def targets_page(
        request: Request, s: DB, user: User, msg: Annotated[str, Query(max_length=200)] = ""
    ) -> Response:
        svc = targets_svc()
        runs = queries.latest_runs(s)
        health = {name: queries.target_health(rs) for name, rs in runs.items()}
        names, _ = _target_names()
        tally: dict[str, int] = {}
        for n in sorted(names or ()):
            h = health.get(n, "never")
            tally[h] = tally.get(h, 0) + 1
        return page(
            request,
            "targets.html",
            user,
            v=svc.view(),
            message=msg,
            sched=cfg.scheduler,
            runs=runs,
            health=health,
            tally=tally,
        )

    @app.post("/targets/scan-many", response_class=HTMLResponse)
    async def target_scan_many(
        request: Request, s: DB, user: Csrf, which: Annotated[str, Form(max_length=16)] = "failed"
    ) -> Response:
        """Queue a scan of every target that failed or was never scanned (or of all of them)."""
        if cfg.scheduler is None:
            raise HTTPException(404, "scheduler disabled")
        names, _ = _target_names()
        latest = queries.latest_runs(s)
        todo = sorted(
            n
            for n in names or ()
            if which == "all" or queries.target_health(latest.get(n)) in ("failed", "never")
        )
        if todo:
            cfg.scheduler.trigger(hosts=todo)
        msg = f"Queued {len(todo)} target(s): {', '.join(todo)}" if todo else "Nothing to rescan."
        return RedirectResponse(f"/targets?msg={quote(msg[:190])}", 303)

    @app.get("/targets/host", response_class=HTMLResponse)
    def target_host_form(
        request: Request,
        user: User,
        name: Annotated[str, Query(max_length=64)] = "",
        prefill_name: Annotated[str, Query(max_length=64)] = "",
        prefill_address: Annotated[str, Query(max_length=255)] = "",
        prefill_type: Annotated[str, Query(max_length=16)] = "",
    ) -> Response:
        svc = targets_svc()
        inv, _ = svc.inventory()
        entry = svc.host(name) if name else None
        if name and entry is None:
            raise HTTPException(404, "no such host")
        form = host_form_from(entry, inv)
        if entry is None:  # "Add as target" from the Unknown devices page
            form.name = re.sub(r"[^A-Za-z0-9._-]+", "-", prefill_name).strip("-.")[:64]
            form.address = prefill_address.strip()
            if prefill_type in HOST_TYPES:
                form.type = prefill_type
                if prefill_type == "pi":
                    form.collectors = ["linux-ssh", "pi"]
        return page(
            request,
            "target_host.html",
            user,
            f=form,
            editable=svc.editable,
            types=HOST_TYPES,
            collectors=HOST_COLLECTORS,
            error=None,
            secret_set=bool(entry and svc.has_secret(entry.ssh.password)),
            pinned=entry.ssh.host_keys if entry else (),
            atlas_key=svc.atlas_public_key(create=True),
        )

    @app.post("/targets/host", response_class=HTMLResponse)
    async def target_host_save(
        request: Request,
        user: Csrf,
        name: Annotated[str, Form(max_length=64)],
        address: Annotated[str, Form(max_length=255)],
        type: Annotated[str, Form(max_length=16)] = "linux",  # noqa: A002
        collectors: Annotated[list[str] | None, Form()] = None,
        ssh_user: Annotated[str, Form(max_length=32)] = "",
        ssh_port: Annotated[int, Form(ge=1, le=65535)] = 22,
        auth: Annotated[str, Form(max_length=16)] = "password",
        password: Annotated[str, Form(max_length=1024)] = "",
        sudo: Annotated[str, Form(max_length=4)] = "",
        key_name: Annotated[str, Form(max_length=64)] = "",
        host_key: Annotated[str, Form(max_length=2048)] = "",
        host_key_confirmed: Annotated[str, Form(max_length=4)] = "",
        original: Annotated[str, Form(max_length=64)] = "",
    ) -> Response:
        svc = targets_svc()
        form = HostForm(
            name=name.strip(),
            address=address.strip(),
            type=type,
            collectors=list(collectors or []),
            user=ssh_user.strip(),
            port=ssh_port,
            auth=auth if auth in ("key", "key-installed") else "password",  # type: ignore[arg-type]
            sudo=bool(sudo),
            key_name=key_name.strip(),
            host_key=host_key.strip(),
            host_key_confirmed=bool(host_key_confirmed),
            original=original,
        )
        try:
            svc.save_host(form, _secret(password))
        except TargetError as exc:
            entry = svc.host(original or form.name)
            return page(
                request,
                "target_host.html",
                user,
                422,
                f=form,
                editable=svc.editable,
                types=HOST_TYPES,
                collectors=HOST_COLLECTORS,
                error=str(exc)[:300],
                secret_set=bool(entry and svc.has_secret(entry.ssh.password)),
                pinned=entry.ssh.host_keys if entry else (),
                atlas_key=svc.atlas_public_key(create=True),
            )
        msg = f"{form.name} saved"
        if cfg.scheduler is not None and form.collectors:
            cfg.scheduler.trigger(hosts=[form.name])  # first scan right away, not in an hour
            msg += "; its first scan is queued"
        return RedirectResponse(f"/targets?msg={quote(msg)}", 303)

    @app.post("/targets/host/delete")
    def target_host_delete(user: Csrf, name: Annotated[str, Form(max_length=64)]) -> Response:
        try:
            targets_svc().delete_host(name)
        except TargetError as exc:
            return RedirectResponse(f"/targets?msg={quote(str(exc)[:150])}", 303)
        return RedirectResponse(f"/targets?msg={quote(name + ' removed')}", 303)

    @app.post("/targets/hostkey", response_class=HTMLResponse)
    async def target_hostkey(
        request: Request,
        user: Csrf,
        address: Annotated[str, Form(max_length=255)],
        ssh_port: Annotated[int, Form(ge=1, le=65535)] = 22,
        name: Annotated[str, Form(max_length=64)] = "",
    ) -> Response:
        try:
            hk = await targets_svc().fetch_host_key(name.strip(), address.strip(), ssh_port)
        except (TargetError, SecurityRefusal, TransportError) as exc:
            return page(request, "_hostkey.html", user, hk=None, error=_safe_error(exc))
        return page(request, "_hostkey.html", user, hk=hk, error=None)

    @app.get("/targets/source", response_class=HTMLResponse)
    def target_source_form(
        request: Request,
        user: User,
        kind: Annotated[str, Query(max_length=8)],
        name: Annotated[str, Query(max_length=64)] = "",
    ) -> Response:
        svc = targets_svc()
        k = _kind(kind)
        src = svc.source(k, name) if name else None
        if name and src is None:
            raise HTTPException(404, "no such source")
        return page(
            request,
            "target_source.html",
            user,
            f=source_form_from(k, src),
            editable=svc.editable,
            error=None,
            secret_set=bool(src and svc.has_secret(src.credential)),
            pinned=src.tls if src else None,
        )

    @app.post("/targets/source", response_class=HTMLResponse)
    async def target_source_save(
        request: Request,
        user: Csrf,
        kind: Annotated[str, Form(max_length=8)],
        name: Annotated[str, Form(max_length=64)],
        url: Annotated[str, Form(max_length=512)] = "",
        credential: Annotated[str, Form(max_length=4096)] = "",
        cert_pem: Annotated[str, Form(max_length=65536)] = "",
        cert_sha256: Annotated[str, Form(max_length=64)] = "",
        cert_confirmed: Annotated[str, Form(max_length=4)] = "",
        original: Annotated[str, Form(max_length=64)] = "",
        connection: Annotated[str, Form(max_length=8)] = "local",
        console_id: Annotated[str, Form(max_length=160)] = "",
        allow_http: Annotated[str, Form(max_length=4)] = "",
        jf_host: Annotated[str, Form(max_length=64)] = "",
    ) -> Response:
        svc = targets_svc()
        form = SourceForm(
            kind=_kind(kind),
            name=name.strip(),
            url=url.strip(),
            cert_pem=cert_pem,
            cert_sha256=cert_sha256.strip(),
            cert_confirmed=bool(cert_confirmed),
            original=original,
            connection="cloud" if connection == "cloud" and kind == "unifi" else "local",
            console_id=console_id.strip(),
            allow_http=bool(allow_http) and kind == "jellyfin",
            jf_host=jf_host.strip() if kind == "jellyfin" else "",
        )
        try:
            if form.connection == "cloud":
                key = _secret(credential) or svc.stored_credential(form.kind, original or form.name)
                if key is None:
                    raise TargetError("enter the API key from unifi.ui.com")
                form.url = await svc.cloud_url(key, form.console_id)
            svc.save_source(form, _secret(credential))
        except TargetError as exc:
            src = svc.source(form.kind, original or form.name)
            return page(
                request,
                "target_source.html",
                user,
                422,
                f=form,
                editable=svc.editable,
                error=str(exc)[:300],
                secret_set=bool(src and svc.has_secret(src.credential)),
                pinned=src.tls if src else None,
            )
        msg = f"{form.name} saved"
        if cfg.scheduler is not None:
            cfg.scheduler.trigger(hosts=[form.name])
            msg += "; its first scan is queued"
        return RedirectResponse(f"/targets?msg={quote(msg)}", 303)

    @app.post("/targets/unifi/consoles", response_class=HTMLResponse)
    async def target_unifi_consoles(
        request: Request,
        user: Csrf,
        credential: Annotated[str, Form(max_length=4096)] = "",
        name: Annotated[str, Form(max_length=64)] = "",
        original: Annotated[str, Form(max_length=64)] = "",
    ) -> Response:
        svc = targets_svc()
        key = _secret(credential) or svc.stored_credential("unifi", original or name)
        if key is None:
            return page(
                request, "_consoles.html", user, consoles=[], error="enter the API key first"
            )
        try:
            found = await svc.find_unifi_consoles(key)
        except (TargetError, SecurityRefusal, TransportError, HttpStatusError) as exc:
            msg = (
                "the key was refused"
                if isinstance(exc, HttpStatusError) and exc.status in (401, 403)
                else _safe_error(exc)
            )
            return page(request, "_consoles.html", user, consoles=[], error=msg)
        return page(request, "_consoles.html", user, consoles=found, error=None)

    @app.post("/targets/source/test", response_class=HTMLResponse)
    async def target_source_test(
        request: Request,
        user: Csrf,
        kind: Annotated[str, Form(max_length=8)],
        name: Annotated[str, Form(max_length=64)],
    ) -> Response:
        targets_svc()
        if cfg.source_tester is None:
            return page(
                request,
                "_test_result.html",
                user,
                ok=False,
                text="testing is not available in the demo lab",
            )
        ok, text = await cfg.source_tester(_kind(kind), name)
        return page(request, "_test_result.html", user, ok=ok, text=text)

    @app.post("/targets/source/delete")
    def target_source_delete(
        user: Csrf,
        kind: Annotated[str, Form(max_length=8)],
        name: Annotated[str, Form(max_length=64)],
    ) -> Response:
        try:
            targets_svc().delete_source(_kind(kind), name)
        except TargetError as exc:
            return RedirectResponse(f"/targets?msg={quote(str(exc)[:150])}", 303)
        return RedirectResponse(f"/targets?msg={quote(name + ' removed')}", 303)

    @app.post("/targets/cert", response_class=HTMLResponse)
    async def target_cert(
        request: Request,
        user: Csrf,
        kind: Annotated[str, Form(max_length=8)],
        url: Annotated[str, Form(max_length=512)],
        name: Annotated[str, Form(max_length=64)] = "",
    ) -> Response:
        try:
            cert = await targets_svc().fetch_certificate(_kind(kind), name.strip(), url.strip())
        except (TargetError, SecurityRefusal, TransportError) as exc:
            return page(request, "_cert.html", user, cert=None, error=_safe_error(exc))
        return page(request, "_cert.html", user, cert=cert, error=None)

    @app.post("/targets/test", response_class=HTMLResponse)
    async def target_test(
        request: Request, user: Csrf, name: Annotated[str, Form(max_length=64)]
    ) -> Response:
        targets_svc()
        if cfg.tester is None:
            return page(
                request,
                "_test_result.html",
                user,
                ok=False,
                text="testing is not available in the demo lab",
            )
        ok, text = await cfg.tester(name)
        return page(request, "_test_result.html", user, ok=ok, text=text)

    @app.post("/targets/scan", response_class=HTMLResponse)
    async def target_scan(
        request: Request, user: Csrf, name: Annotated[str, Form(max_length=64)]
    ) -> Response:
        targets_svc()
        if cfg.scheduler is None:
            return page(
                request,
                "_test_result.html",
                user,
                ok=False,
                text="scanning from the UI is off (atlas serve without a scheduler)",
            )
        state = cfg.scheduler.trigger(hosts=[name])
        text = (
            f"Scan of {name} started; this row updates when it is done."
            if state == "started"
            else f"{name} is queued: it is scanned right after the current scan."
        )
        return page(request, "_test_result.html", user, ok=True, text=text)

    return app
