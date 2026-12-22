"""Calls the service the way a WSGI server would, without a network."""

import io
import json
from types import SimpleNamespace

from src.service import passwords
from src.service.app import Service
from src.service.config import load
from src.service.store import Store

PASSWORD = "correct horse battery"


class Lab:
    """A service with an empty database, a clock that stands still and a log to read."""

    def __init__(self, **env):
        self.now = 1_800_000_000.0
        self.log = []
        self.store = Store(":memory:")
        settings = load({"ENVIRONMENT": "test", "SECRET_KEY": "k" * 32, "RATE_LIMIT_PER_MINUTE": "1000", **env})
        self.service = Service(settings, self.store, log=self._note, clock=lambda: self.now)

    def _note(self, event, **fields):
        self.log.append({"event": event, **fields})

    def add(self, name, role="user"):
        return self.store.add_user(name, passwords.keep(PASSWORD), role, self.now)

    def call(self, method, path, body=None, token=None, address="192.0.2.1", raw=None, **headers):
        path, _, query = path.partition("?")
        data = raw if raw is not None else b"" if body is None else json.dumps(body).encode()
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REMOTE_ADDR": address,
            "wsgi.input": io.BytesIO(data),
        }
        if body is not None or raw is not None:
            environ.update(CONTENT_TYPE="application/json", CONTENT_LENGTH=str(len(data)))
        if token:
            environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        environ.update({k: v for k, v in headers.items() if v is not None})
        for name in [k for k, v in headers.items() if v is None]:
            environ.pop(name, None)
        seen = {}

        def start_response(status, headers):
            seen.update(status=int(status.split()[0]), headers=dict(headers))

        text = b"".join(self.service(environ, start_response)).decode()
        return SimpleNamespace(
            status=seen["status"], headers=seen["headers"], text=text, body=json.loads(text) if text else None
        )

    def sign_in(self, name, password=PASSWORD, **more):
        return self.call("POST", "/api/v1/auth/login", {"username": name, "password": password}, **more)

    def token(self, name):
        return self.sign_in(name).body["access_token"]
