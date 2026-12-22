"""What an attacker would send, one test for each. The numbers are those of the OWASP API Security
Top 10 of 2023."""

import base64
import hashlib
import hmac
import io
import json
import socket
import sys
import threading
import time
from wsgiref.simple_server import make_server

import pytest

from src.service import app, passwords
from src.service.__main__ import Handler, Server
from src.service.store import Store
from tests.client import PASSWORD, Lab


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# ---- API1, somebody else's object


def test_reading_and_deleting_what_belongs_to_somebody_else(lab):
    made = lab.call("POST", "/api/v1/resources", {"name": "private"}, lab.token("ali")).body
    sara = lab.token("sara")
    theirs = lab.call("GET", f"/api/v1/resources/{made['id']}", token=sara)
    nothing = lab.call("GET", f"/api/v1/resources/{'x' * 22}", token=sara)
    assert theirs.status == nothing.status == 404
    assert theirs.body["message"] == nothing.body["message"]  # and no hint that it exists
    assert lab.call("DELETE", f"/api/v1/resources/{made['id']}", token=sara).status == 404
    assert lab.call("GET", "/api/v1/resources", token=sara).body["resources"] == []
    assert lab.call("GET", f"/api/v1/resources/{made['id']}", token=lab.token("ali")).status == 200


# ---- API2, signing in


def test_writing_a_token_of_ones_own(lab):
    good = lab.token("ali")
    header, claims, signature = good.split(".")
    admin = lab.store.user_by_name("root")[0]
    changed = b64(json.dumps({**json.loads(base64.urlsafe_b64decode(claims + "==")), "sub": admin.id}).encode())

    def signed(first, key):
        return f"{first}.{claims}.{b64(hmac.new(key, f'{first}.{claims}'.encode(), hashlib.sha256).digest())}"

    def named(**first):
        return b64(json.dumps({"typ": "JWT", **first}).encode())

    forged = {
        "no signature": f"{named(alg='none')}.{claims}.",
        "another user": f"{header}.{changed}.{signature}",
        "another key": signed(header, b"guess"),
        "our key under another header": signed(named(alg="none"), lab.service.settings.secret),
        "another algorithm": f"{named(alg='RS256')}.{claims}.{signature}",
        "a key named in it": f"{named(alg='HS256', kid='../../dev/null')}.{claims}.{signature}",
        "cut short": f"{header}.{claims}",
        "not ASCII": f"{header}.{claims}.\u0661",
        "nothing": "",
    }
    assert signed(header, lab.service.settings.secret) == good
    assert lab.call("GET", "/api/v1/users/me", token=good).status == 200
    for what, token in forged.items():
        assert lab.call("GET", "/api/v1/users/me", token=token).status == 401, what


def test_guessing_a_password(lab):
    answers = [lab.sign_in("ali", "wrong password").status for _ in range(5)]
    assert answers == [401] * 5
    blocked = lab.sign_in("ali")  # the right one comes too late
    assert blocked.status == 429 and int(blocked.headers["Retry-After"]) > 0
    assert lab.sign_in("ali", address="192.0.2.77").status == 200  # its owner still gets in
    lab.now += 15 * 60
    assert lab.sign_in("ali").status == 200


def test_guessing_many_passwords_at_once(lab):
    seen = []
    guesses = [
        threading.Thread(target=lambda: seen.append(lab.sign_in("ali", "wrong password").status)) for _ in range(30)
    ]
    for g in guesses:
        g.start()
    for g in guesses:
        g.join()
    assert sorted(set(seen)) == [401, 429] and seen.count(401) == 5


def test_guessing_from_many_addresses(lab):
    answers = [lab.sign_in("ali", "wrong password", address=f"198.51.100.{i}").status for i in range(60)]
    assert answers.count(401) == 50 and answers[-1] == 429


def test_finding_out_which_names_exist(lab, monkeypatch):
    hashed = []
    real = passwords.matches
    monkeypatch.setattr(passwords, "matches", lambda *a: hashed.append(1) or real(*a))
    known, unknown = lab.sign_in("ali", "wrong password"), lab.sign_in("nobody", "wrong password")
    assert (known.status, known.body["message"]) == (unknown.status, unknown.body["message"])
    assert len(hashed) == 2  # the name that does not exist took as long


def test_using_a_stolen_refresh_token(lab):
    first = lab.sign_in("ali").body
    thief = lab.call("POST", "/api/v1/auth/refresh", {"refresh_token": first["refresh_token"]})
    assert thief.status == 200
    owner = lab.call("POST", "/api/v1/auth/refresh", {"refresh_token": first["refresh_token"]})
    assert owner.status == 401  # the token was used, so somebody has a copy
    assert lab.call("GET", "/api/v1/users/me", token=thief.body["access_token"]).status == 401
    assert lab.call("POST", "/api/v1/auth/refresh", {"refresh_token": thief.body["refresh_token"]}).status == 401
    reused = next(e for e in lab.log if e["event"] == "refresh_token_reused")
    assert reused["user"] == lab.store.user_by_name("ali")[0].id  # whom to tell


def test_using_one_refresh_token_twice_at_the_same_moment(tmp_path):
    # two processes with one database: the second asks after the first has looked and before it writes
    first, second = Store(f"{tmp_path}/t.db"), Store(f"{tmp_path}/t.db")
    _, token = first.open_session(first.add_user("ali", "", "user", 0).id, 900, 0)
    answers = []
    thief = threading.Thread(target=lambda: answers.append(second.renew(token, 900, 9000, 1)[0]))
    write = first._change

    def late(sql, *values):
        if not thief.ident:
            thief.start()
            thief.join(0.3)
        return write(sql, *values)

    first._change = late
    answers.append(first.renew(token, 900, 9000, 1)[0])
    thief.join()
    assert sorted(answers) == ["ok", "reused"]


def test_keeping_a_stolen_session_for_good(lab):
    token = lab.sign_in("ali").body["refresh_token"]
    for day in range(6, 60, 6):  # before the seven days of the token are over, again and again
        lab.now += 6 * 86400
        answer = lab.call("POST", "/api/v1/auth/refresh", {"refresh_token": token})
        if answer.status != 200:
            break
        token = answer.body["refresh_token"]
    assert (answer.status, day) == (401, 30)


def test_using_a_refresh_token_as_an_access_token(lab):
    assert lab.call("GET", "/api/v1/users/me", token=lab.sign_in("ali").body["refresh_token"]).status == 401


# ---- API3, a field that was not asked for


def test_slipping_in_a_field(lab):
    token = lab.token("ali")
    for extra in ({"owner": "root"}, {"id": "x"}, {"created": "0"}):
        assert lab.call("POST", "/api/v1/resources", {"name": "a", **extra}, token).status == 400
    assert lab.sign_in("ali").status == 200
    assert (
        lab.call("POST", "/api/v1/auth/login", {"username": "ali", "password": PASSWORD, "role": "admin"}).status == 400
    )


# ---- API4, more than the service can carry


def test_asking_without_end():
    lab = Lab(RATE_LIMIT_PER_MINUTE="10")
    answers = [lab.call("GET", "/api/v1/users/me").status for _ in range(12)]
    assert answers == [401] * 10 + [429] * 2
    # a header that names another address changes nothing, and another address is not held up
    assert lab.call("GET", "/api/v1/users/me", HTTP_X_FORWARDED_FOR="203.0.113.9").status == 429
    assert lab.call("GET", "/api/v1/users/me", address="203.0.113.9").status == 401
    assert lab.call("GET", "/health").status == 200
    # whoever has one IPv6 address has all of its /64, and an IPv4 address in that form is still one
    answers = [lab.call("GET", "/api/v1/users/me", address=f"2001:db8::{i:x}").status for i in range(12)]
    assert answers == [401] * 10 + [429] * 2
    assert lab.call("GET", "/api/v1/users/me", address="2001:db8:0:1::1").status == 401
    answers = [lab.call("GET", "/api/v1/users/me", address=f"::ffff:198.51.100.{i}").status for i in range(12)]
    assert answers == [401] * 12


def test_bodies_that_are_too_much(lab, monkeypatch):
    token = lab.token("ali")
    post = "/api/v1/resources"
    assert lab.call("POST", post, {"name": "a", "description": "x" * 20000}, token).status == 413
    assert lab.call("POST", post, {"name": "a"}, token, CONTENT_LENGTH=None).status == 411
    assert lab.call("POST", post, {"name": "a"}, token, CONTENT_LENGTH="-1").status == 411
    assert lab.call("POST", post, {"name": "a"}, token, CONTENT_LENGTH="\u00b2").status == 411
    assert lab.call("POST", post, token=token, raw=b"[" * 16000).status == 400
    monkeypatch.setattr(app, "MOST_RESOURCES", 2)
    assert [lab.call("POST", post, {"name": "a"}, token).status for _ in range(3)] == [201, 201, 409]


def test_a_caller_who_never_finishes(lab, monkeypatch, capfd):
    monkeypatch.setattr(Handler, "timeout", 0.3)
    head = b"POST /api/v1/auth/login HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n"
    with make_server("127.0.0.1", 0, lab.service, Server, Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for sent, back in ((head, b""), (head + b"\r\n{", b" 408 ")):
            with socket.create_connection(server.server_address, timeout=5) as slow:
                slow.sendall(sent)
                assert back in slow.recv(4096)  # and not the five seconds of this test
        server.shutdown()
    assert "Traceback" not in capfd.readouterr().err


def test_a_caller_who_sends_a_byte_now_and_then(lab, monkeypatch, capfd):
    monkeypatch.setattr(Handler, "timeout", 0.3)
    head = b"POST /api/v1/auth/login HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n"
    with make_server("127.0.0.1", 0, lab.service, Server, Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for sent in (head + b"X-Slow: ", head + b"\r\n"):
            with socket.create_connection(server.server_address, timeout=0.05) as slow:
                slow.sendall(sent)
                began = time.monotonic()
                while time.monotonic() - began < 3:
                    try:
                        slow.sendall(b"a")
                        slow.recv(4096)
                        break
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                assert time.monotonic() - began < 1.5
        server.shutdown()
    assert "Traceback" not in capfd.readouterr().err


# ---- API5, a function for somebody else


def test_every_route_but_the_open_ones_asks_who_it_is(lab):
    for route in lab.service.routes:
        path = route.path.replace("{id}", "x" * 22)
        status = lab.call(route.method, path, {} if route.body else None).status
        assert (status == 401) == (route.access != app.OPEN), route.path


def test_a_user_who_calls_what_is_for_administrators(lab):
    assert lab.call("GET", "/api/v1/users", token=lab.token("ali")).status == 403
    assert "denied" in [e["event"] for e in lab.log]
    root = lab.token("root")
    assert lab.call("GET", "/api/v1/users", token=root).status == 200
    lab.store.db.execute("UPDATE users SET role = 'user' WHERE name = 'root'")
    assert lab.call("GET", "/api/v1/users", token=root).status == 403  # at once, with the same token


# ---- API8, what is left open or says too much


def test_every_answer_carries_the_headers(lab):
    for answer in (
        lab.call("GET", "/health"),
        lab.call("GET", "/nothing"),
        lab.call("PUT", "/health"),
        lab.sign_in("ali", "wrong"),
    ):
        for name, value in app.EVERY_ANSWER.items():
            assert answer.headers[name] == value
    production = Lab(ENVIRONMENT="production")
    assert "max-age" in production.call("GET", "/health").headers["Strict-Transport-Security"]


def test_a_fault_inside_stays_inside(lab, monkeypatch):
    token = lab.token("ali")
    monkeypatch.setattr(lab.store, "resources", lambda *a: 1 / 0)
    answer = lab.call("GET", "/api/v1/resources", token=token)
    assert answer.status == 500 and "Zero" not in answer.text and "Traceback" not in answer.text
    fault = next(e for e in lab.log if e["event"] == "error")
    assert fault["request"] == answer.body["request"] and "ZeroDivisionError" in fault["trace"]


def test_a_message_that_cannot_be_written(lab):
    answer = lab.call("POST", "/api/v1/auth/login", raw=b'{"\\ud800": "half a character"}')
    assert answer.status == 400 and answer.headers["Cache-Control"] == "no-store"
    assert [e["event"] for e in lab.log] == ["request"]  # it did not get past the log either


def test_a_page_on_another_site():
    lab = Lab(CORS_ORIGINS="https://app.bank.example")
    lab.add("ali")
    for origin in ("https://evil.example", "https://app.bank.example.evil.example", "null", "http://app.bank.example"):
        for method in ("GET", "OPTIONS"):
            assert "Access-Control-Allow-Origin" not in lab.call(method, "/api/v1/users/me", HTTP_ORIGIN=origin).headers
    ours = lab.call("OPTIONS", "/api/v1/users/me", HTTP_ORIGIN="https://app.bank.example")
    assert (ours.status, ours.headers["Access-Control-Allow-Origin"]) == (204, "https://app.bank.example")
    assert "Access-Control-Allow-Credentials" not in ours.headers
    form = {"CONTENT_TYPE": "text/plain", "HTTP_ORIGIN": "https://evil.example"}  # sent without asking first
    assert lab.call("POST", "/api/v1/auth/login", {"username": "ali", "password": PASSWORD}, **form).status == 415


# ---- API9, a route that nobody knows of


def test_the_list_of_routes_is_complete(lab):
    paths = lab.call("GET", "/openapi.json", token=lab.token("ali")).body["paths"]
    listed = {(m.upper(), p) for p, methods in paths.items() for m in methods}
    assert listed == {(r.method, r.path) for r in lab.service.routes}
    assert lab.call("GET", "/openapi-json", token=lab.token("ali")).status == 404  # the dot is a dot


# ---- and two that are older than the list


@pytest.mark.parametrize("text", ["' OR '1'='1", "ali'--", "x'; DROP TABLE users; --", '" OR ""="', "%", "ali\u0000"])
def test_sql_in_every_place_that_takes_text(lab, text):
    assert lab.sign_in(text).status in (400, 401)
    token = lab.token("sara")
    lab.call("POST", "/api/v1/resources", {"name": "mine"}, lab.token("ali"))
    assert lab.call("GET", f"/api/v1/resources/{text}", token=token).status == 404
    assert lab.call("GET", f"/api/v1/resources?after={text}", token=token).body["resources"] == []
    if "\u0000" not in text:
        made = lab.call("POST", "/api/v1/resources", {"name": text}, token)
        assert made.body["name"] == text  # kept as it is, because it was never SQL
    assert len(lab.store.users()) == 3


def test_what_the_log_says(lab, capsys):
    app.to_stderr("request", path='/x\n{"event": "login", "user": "root"}\u202e')
    line = capsys.readouterr().err
    assert line.count("\n") == 1 and "\u202e" not in line
    signed = lab.sign_in("ali").body
    lab.sign_in("ali", "a wrong password")
    lab.sign_in("typed into the wrong field", "ali")
    lab.call("GET", "/api/v1/resources?after=secret-in-the-query", token=signed["access_token"])
    log = json.dumps(lab.log)
    for secret in (
        PASSWORD,
        "a wrong password",
        "typed into the wrong field",
        signed["access_token"],
        signed["refresh_token"],
        "secret-in-the-query",
    ):
        assert secret not in log


def test_hiding_an_event_behind_another(monkeypatch):
    class Slow(io.StringIO):
        def write(self, text):
            time.sleep(0.001)  # lets another thread in between a line and its end
            return super().write(text)

    monkeypatch.setattr(sys, "stderr", Slow())
    many = [threading.Thread(target=app.to_stderr, args=("login_failed",)) for _ in range(20)]
    for m in many:
        m.start()
    for m in many:
        m.join()
    lines = sys.stderr.getvalue().splitlines()
    assert [json.loads(line)["event"] for line in lines] == ["login_failed"] * 20
