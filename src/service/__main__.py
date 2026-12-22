"""python3 -m src.service serve | add-user NAME [--admin]"""

from __future__ import annotations

import argparse
import getpass
import io
import os
import socket
import sqlite3
import sys
import time
from socketserver import ThreadingMixIn
from typing import Any, List, Optional
from wsgiref import simple_server

from . import passwords
from .app import Service
from .config import Settings, WrongSetting, load
from .store import Store


class Server(ThreadingMixIn, simple_server.WSGIServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # callers who leave or never finish are no fault of the service
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


class InTime(io.RawIOBase):
    """What a caller sends, until the time for all of it is over. The timeout of a socket starts
    again with every byte, so with that alone a byte now and then holds a connection for good."""

    def __init__(self, connection: socket.socket, seconds: float) -> None:
        self.connection, self.seconds = connection, seconds
        self.ends = time.monotonic() + seconds

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self.ends - time.monotonic()
        if left <= 0:
            raise socket.timeout("the request took too long")
        self.connection.settimeout(left)
        try:
            return self.connection.recv_into(buffer)
        finally:
            self.connection.settimeout(self.seconds)  # the answer has its own time


class Handler(simple_server.WSGIRequestHandler):
    timeout = 15  # seconds, for all that a caller sends and then for the answer
    error_content_type = "application/json"
    error_message_format = '{"error": "request", "message": "The request cannot be read"}'

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(InTime(self.connection, self.timeout))

    def version_string(self) -> str:
        return "service"  # and not the version of Python

    def log_message(self, format: str, *args: object) -> None:
        pass  # the service writes its own log


def serve(settings: Settings) -> int:
    simple_server.ServerHandler.server_software = None  # type: ignore[assignment]
    app = Service(settings, Store(settings.database))
    with simple_server.make_server(settings.host, settings.port, app, Server, Handler) as server:
        print(f"Listening on http://{settings.host}:{server.server_port} ({settings.environment})", file=sys.stderr)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print(file=sys.stderr)
    return 0


def add_user(settings: Settings, name: str, admin: bool) -> int:
    if not 1 <= len(name) <= 64 or not name.isprintable():
        print("The name needs 1 to 64 characters", file=sys.stderr)
        return 1
    # never as an option: the list of processes and the history of the shell would both show it
    password = getpass.getpass() if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    wrong = passwords.complaint(password, name)
    if wrong:
        print(wrong, file=sys.stderr)
        return 1
    try:
        Store(settings.database).add_user(name, passwords.keep(password), "admin" if admin else "user", time.time())
    except sqlite3.IntegrityError:
        print(f"There is a user {name} already", file=sys.stderr)
        return 1
    print(f"Added {name}", file=sys.stderr)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m src.service", description="A small API whose security can be read from top to bottom."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="Start the service")
    adding = commands.add_parser("add-user", help="Add a user. The password is asked for, or read from standard input")
    adding.add_argument("name")
    adding.add_argument("--admin", action="store_true", help="Give the user the role of an administrator")
    options = parser.parse_args(argv)
    os.umask(0o077)  # the database holds the password hashes, so nobody else reads the file
    try:
        settings = load(os.environ)
    except WrongSetting as why:
        print(why, file=sys.stderr)
        return 2
    return serve(settings) if options.command == "serve" else add_user(settings, options.name, options.admin)


if __name__ == "__main__":
    sys.exit(main())
