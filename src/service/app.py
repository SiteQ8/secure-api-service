"""The routes, who may call each of them, and what every answer carries."""

from __future__ import annotations

import json
import math
import re
import secrets
import sys
import threading
import time
import traceback
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs

from . import __version__, passwords, tokens, validation
from .config import Settings
from .limits import Limiter, caller
from .store import Store, User
from .validation import Text

LONGEST_BODY = 16 * 1024
MOST_RESOURCES = 1000
# However often a session is renewed, its user signs in again after this. Without an end, whoever
# holds a stolen token that its owner has forgotten would keep it for good. Thirty days is the most
# that NIST SP 800-63B-4 recommends for AAL1, its level for a sign-in with one factor.
LONGEST_SESSION = 30 * 86400

OPEN, USER, ADMIN = "open", "user", "admin"
BEARER = "Bearer"  # how a token is sent
ID = "[A-Za-z0-9_-]{22}"

# An answer is data and never a page: nothing in it may be framed, run or guessed at, and
# nothing between here and the caller may keep a copy.
EVERY_ANSWER = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",  # says frame-ancestors again, to browsers that do not know it
}


class Refused(Exception):
    """Any answer but success."""

    def __init__(self, status: int, code: str, message: str, headers: Optional[Dict[str, str]] = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


@dataclass
class Request:
    id: str
    method: str
    path: str
    query: Mapping[str, List[str]]
    address: str
    origin: str
    authorization: str
    body: Dict[str, str] = field(default_factory=dict)
    part: str = ""
    user: Optional[User] = None
    session: str = ""

    @property
    def who(self) -> User:
        """The user, for the routes that have one."""
        if self.user is None:
            raise Refused(401, "sign_in", "Sign in first", {"WWW-Authenticate": BEARER})
        return self.user


Answer = Tuple[int, Any]


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    access: str  # there is no default: a route that says nothing cannot be written down
    handler: Callable[[Request], Answer]
    about: str
    body: Optional[Mapping[str, Text]] = None

    def match(self, path: str) -> Optional["re.Match[str]"]:
        return re.fullmatch(re.escape(self.path).replace(re.escape("{id}"), f"({ID})"), path)


writing = threading.Lock()


def to_stderr(event: str, **fields: Any) -> None:
    """One line of JSON for each event. Everything beyond ASCII is escaped, so nobody can write
    a line of their own into the log or hide one."""
    line = {"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": event, **fields}
    with writing:  # print writes the end of the line apart, and another event could come in between
        print(json.dumps(line), file=sys.stderr, flush=True)


class Service:
    """The API as one WSGI callable. Any WSGI server can run it."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        log: Callable[..., None] = to_stderr,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.settings, self.store, self.log, self.clock = settings, store, log, clock
        self.requests = Limiter(settings.requests_per_minute, 60, clock)
        # Guesses are counted for a name from one address, and more loosely for a name from
        # anywhere. The second is loose on purpose: a tight one would let a stranger lock
        # somebody out by guessing badly.
        self.guesses_here = Limiter(5, 15 * 60, clock)
        self.guesses_anywhere = Limiter(50, 15 * 60, clock)
        self.hashing = threading.BoundedSemaphore(4)  # each hash takes 32 MB
        self.nobody = passwords.keep(secrets.token_hex(16))

        login = {"username": Text(1, 64), "password": Text(1, passwords.LONGEST)}
        self.routes = [
            Route("GET", "/health", OPEN, self.health, "Whether the service answers"),
            Route("GET", "/openapi.json", USER, self.openapi, "This list, as OpenAPI"),
            Route("POST", "/api/v1/auth/login", OPEN, self.login, "Sign in", login),
            Route(
                "POST",
                "/api/v1/auth/refresh",
                OPEN,
                self.refresh,
                "Trade a refresh token for new ones",
                {"refresh_token": Text(43, 43)},
            ),
            Route("POST", "/api/v1/auth/logout", USER, self.logout, "End the session, its tokens included"),
            Route("GET", "/api/v1/users/me", USER, self.me, "The user who is signed in"),
            Route("GET", "/api/v1/users", ADMIN, self.users, "All users, for administrators"),
            Route("GET", "/api/v1/resources", USER, self.list_resources, "Your resources, 50 at a time"),
            Route(
                "POST",
                "/api/v1/resources",
                USER,
                self.add_resource,
                "Add a resource",
                {"name": Text(1, 100), "description": Text(0, 2000, required=False)},
            ),
            Route("GET", "/api/v1/resources/{id}", USER, self.get_resource, "One of your resources"),
            Route("DELETE", "/api/v1/resources/{id}", USER, self.delete_resource, "Delete one of your resources"),
        ]

    # ---- one request from start to end

    def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        began = time.perf_counter()
        id = secrets.token_hex(8)
        request = Request(
            id=id,
            method=environ.get("REQUEST_METHOD", ""),
            path=environ.get("PATH_INFO", ""),
            query=parse_qs(environ.get("QUERY_STRING", "")[:1000]),
            # the other end of the connection, never what a header says it is
            address=environ.get("REMOTE_ADDR", ""),
            origin=environ.get("HTTP_ORIGIN", ""),
            authorization=environ.get("HTTP_AUTHORIZATION", ""),
        )
        more: Dict[str, str] = {}
        try:
            status, body = self._answer(request, environ)
        except Refused as no:
            status, more = no.status, no.headers
            body = {"error": no.code, "message": no.message, "request": id}
        except Exception:
            # the caller gets the number of the request, the log gets the rest
            self.log("error", request=id, trace=traceback.format_exc())
            status, body = 500, {"error": "internal", "message": "Something went wrong here", "request": id}

        # A message can repeat what the caller sent, and half a character cannot be written in UTF-8.
        text = b"" if status == 204 else json.dumps(body, ensure_ascii=False).encode("utf-8", "replace")
        headers = {
            **EVERY_ANSWER,
            "X-Request-Id": id,
            "Content-Length": str(len(text)),
            **self._cross_origin(request),
            **more,
        }
        if self.settings.production:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        self.log(
            "request",
            request=id,
            method=request.method[:10],
            path=request.path[:200],
            status=status,
            user=request.user.id if request.user else None,
            address=request.address,
            ms=round((time.perf_counter() - began) * 1000),
        )
        start_response(f"{status} {HTTPStatus(status).phrase}", list(headers.items()))
        return [text]

    def _answer(self, request: Request, environ: Mapping[str, Any]) -> Answer:
        if request.path != "/health":
            self._may_ask(self.requests, caller(request.address))
        here = [(r, m) for r in self.routes for m in [r.match(request.path)] if m]
        if not here:
            raise Refused(404, "not_found", "There is nothing here")
        if request.method == "OPTIONS" and request.origin in self.settings.origins:
            return 204, None
        found = next(((r, m) for r, m in here if r.method == request.method), None)
        if not found:
            raise Refused(
                405, "method", "This path does not take that", {"Allow": ", ".join(r.method for r, _ in here)}
            )
        route, match = found
        request.part = match.group(1) if match.groups() else ""

        # who is asking comes before what they sent
        if route.access != OPEN:
            request.user, request.session = self._user(request)
        if route.access == ADMIN and request.who.role != "admin":
            self.log("denied", request=request.id, user=request.who.id, path=request.path)
            raise Refused(403, "not_allowed", "This is for administrators")
        if route.body is not None:
            request.body = self._body(route.body, environ)
        return route.handler(request)

    def _may_ask(self, limiter: Limiter, key: str) -> None:
        wait = limiter.wait(key)
        if wait:
            raise Refused(429, "too_many", "Too many requests, try again later", {"Retry-After": str(math.ceil(wait))})

    def _user(self, request: Request) -> Tuple[User, str]:
        scheme, _, token = request.authorization.partition(" ")
        no = Refused(401, "sign_in", "Sign in first", {"WWW-Authenticate": BEARER})
        if scheme.lower() != "bearer":
            raise no
        try:
            claims = tokens.read(token, self.settings.secret, self.clock())
        except tokens.BadToken as why:
            self.log("bad_token", request=request.id, why=str(why), address=request.address)
            raise no from None
        # The session has to be open still, and the role is the one of today and not the one of
        # the day the token was written.
        user = self.store.user_of_session(claims["sid"], claims["sub"])
        if not user:
            raise no
        return user, claims["sid"]

    def _body(self, fields: Mapping[str, Text], environ: Mapping[str, Any]) -> Dict[str, str]:
        # A form on another site can send text/plain without asking first, but not this type.
        if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != "application/json":
            raise Refused(415, "type", "Send application/json")
        length = environ.get("CONTENT_LENGTH", "")
        if not length.isdecimal():  # isdigit is true for a raised two as well, and int is not
            raise Refused(411, "length", "Say how long the body is")
        if int(length) > LONGEST_BODY:
            raise Refused(413, "too_large", f"The body can have {LONGEST_BODY} bytes")
        try:
            raw = environ["wsgi.input"].read(int(length))
        except OSError:
            raise Refused(408, "slow", "The body did not arrive in time") from None
        try:
            return validation.read(raw, fields)
        except validation.BadBody as why:
            raise Refused(400, "body", str(why)) from None

    def _cross_origin(self, request: Request) -> Dict[str, str]:
        if request.origin not in self.settings.origins:
            return {}
        headers = {"Access-Control-Allow-Origin": request.origin, "Vary": "Origin"}
        if request.method == "OPTIONS":
            headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE"
            headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            headers["Access-Control-Max-Age"] = "600"
        return headers

    # ---- signing in

    def _tokens(self, user: str, session: str, refresh: str) -> Answer:
        s = self.settings
        access = tokens.write(user, session, s.secret, s.access_seconds, self.clock())
        return 200, {
            "access_token": access,
            "token_type": BEARER,
            "expires_in": s.access_seconds,
            "refresh_token": refresh,
        }

    def login(self, request: Request) -> Answer:
        name = request.body["username"].casefold()
        here = f"{name} {caller(request.address)}"
        # counted before the password is looked at, or a hundred guesses sent at once all pass
        self._may_ask(self.guesses_here, here)
        self._may_ask(self.guesses_anywhere, name)
        found = self.store.user_by_name(request.body["username"])
        with self.hashing:
            # A name that does not exist costs a hash as well, so the time it takes tells nothing.
            right = passwords.matches(request.body["password"], found[1] if found else self.nobody)
        if not found or not right:
            # The name stays out of the log: people type their password into the wrong field.
            self.log("login_failed", request=request.id, user=found[0].id if found else None, address=request.address)
            raise Refused(401, "login", "The name or the password is wrong")
        self.guesses_here.forget(here)
        user = found[0]
        session, refresh = self.store.open_session(user.id, self.settings.refresh_seconds, self.clock())
        self.log("login", request=request.id, user=user.id, address=request.address)
        return self._tokens(user.id, session, refresh)

    def refresh(self, request: Request) -> Answer:
        result, user, session, token = self.store.renew(
            request.body["refresh_token"], self.settings.refresh_seconds, LONGEST_SESSION, self.clock()
        )
        if result == "reused":
            # with its user, because the session is gone and nobody could look it up any more
            self.log("refresh_token_reused", request=request.id, user=user, address=request.address)
        if result != "ok":
            raise Refused(401, "sign_in", "Sign in first", {"WWW-Authenticate": BEARER})
        return self._tokens(user, session, token)

    def logout(self, request: Request) -> Answer:
        self.store.close_session(request.session)
        return 204, None

    # ---- the rest

    def health(self, request: Request) -> Answer:
        return 200, {"status": "ok"}

    def me(self, request: Request) -> Answer:
        return 200, asdict(request.who)

    def users(self, request: Request) -> Answer:
        return 200, {"users": [asdict(u) for u in self.store.users()]}

    def list_resources(self, request: Request) -> Answer:
        after = request.query.get("after", [""])[0]
        found = self.store.resources(request.who.id, after, 50)
        return 200, {"resources": [asdict(r) for r in found], "next": found[-1].id if len(found) == 50 else None}

    def add_resource(self, request: Request) -> Answer:
        made = self.store.add_resource(
            request.who.id, request.body["name"], request.body["description"], MOST_RESOURCES, self.clock()
        )
        if not made:
            raise Refused(409, "full", f"You have {MOST_RESOURCES} resources, delete one first")
        return 201, asdict(made)

    def _missing(self, request: Request) -> Refused:
        # the same answer for what belongs to somebody else and for what does not exist
        return Refused(404, "not_found", "There is no such resource")

    def get_resource(self, request: Request) -> Answer:
        found = self.store.resource(request.who.id, request.part)
        if not found:
            raise self._missing(request)
        return 200, asdict(found)

    def delete_resource(self, request: Request) -> Answer:
        if not self.store.delete_resource(request.who.id, request.part):
            raise self._missing(request)
        return 204, None

    def openapi(self, request: Request) -> Answer:
        """Written from the routes themselves, so a route cannot be missing from it."""
        paths: Dict[str, Any] = {}
        for r in self.routes:
            entry: Dict[str, Any] = {"summary": r.about, "responses": {"default": {"description": "See the README"}}}
            if r.access != OPEN:
                entry["security"] = [{"token": []}]
            if "{id}" in r.path:
                entry["parameters"] = [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "string", "pattern": f"^{ID}$"}}
                ]
            if r.body is not None:
                fields = {
                    n: {"type": "string", "minLength": t.shortest, "maxLength": t.longest} for n, t in r.body.items()
                }
                needed = [n for n, t in r.body.items() if t.required]
                schema = {"type": "object", "properties": fields, "required": needed, "additionalProperties": False}
                entry["requestBody"] = {"required": True, "content": {"application/json": {"schema": schema}}}
            paths.setdefault(r.path, {})[r.method.lower()] = entry
        scheme = {"token": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}
        info = {"title": "Secure API Service", "version": __version__}
        return 200, {"openapi": "3.1.0", "info": info, "paths": paths, "components": {"securitySchemes": scheme}}
