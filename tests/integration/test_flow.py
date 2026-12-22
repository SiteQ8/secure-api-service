import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

from tests.client import PASSWORD


def test_from_signing_in_to_signing_out(lab):
    first = lab.sign_in("Ali").body
    token = first["access_token"]
    assert lab.call("GET", "/api/v1/users/me", token=token).body["name"] == "ali"

    made = lab.call("POST", "/api/v1/resources", {"name": "عقد", "description": "نسخة"}, token)
    assert made.status == 201
    path = f"/api/v1/resources/{made.body['id']}"
    assert lab.call("GET", path, token=token).body["name"] == "عقد"
    assert [r["name"] for r in lab.call("GET", "/api/v1/resources", token=token).body["resources"]] == ["عقد"]
    assert lab.call("DELETE", path, token=token).status == 204
    assert lab.call("GET", path, token=token).status == 404

    lab.now += 901
    assert lab.call("GET", "/api/v1/users/me", token=token).status == 401
    second = lab.call("POST", "/api/v1/auth/refresh", {"refresh_token": first["refresh_token"]}).body
    assert lab.call("GET", "/api/v1/users/me", token=second["access_token"]).status == 200

    assert lab.call("POST", "/api/v1/auth/logout", token=second["access_token"]).status == 204
    assert lab.call("GET", "/api/v1/users/me", token=second["access_token"]).status == 401
    assert lab.call("POST", "/api/v1/auth/refresh", {"refresh_token": second["refresh_token"]}).status == 401


def test_a_long_list_comes_in_pages(lab):
    token = lab.token("ali")
    for i in range(60):
        lab.call("POST", "/api/v1/resources", {"name": str(i)}, token)
    page = lab.call("GET", "/api/v1/resources", token=token).body
    rest = lab.call("GET", f"/api/v1/resources?after={page['next']}", token=token).body
    assert [r["name"] for r in page["resources"] + rest["resources"]] == [str(i) for i in range(60)]
    assert rest["next"] is None


def test_the_command_line_and_a_real_server(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    env = {
        **os.environ,
        "DATABASE_URL": f"sqlite:///{tmp_path}/t.db",
        "PORT": str(port),
        "HOST": "127.0.0.1",
        "ENVIRONMENT": "production",
        "SECRET_KEY": "s" * 32,
    }
    command = [sys.executable, "-m", "src.service"]

    def add(name, password):
        return subprocess.run(
            [*command, "add-user", name], input=password + "\n", env=env, capture_output=True, text=True
        )

    assert add("ali", PASSWORD).returncode == 0
    assert oct((tmp_path / "t.db").stat().st_mode)[-3:] == "600"
    assert "already" in add("ali", PASSWORD).stderr
    assert add("sara", "short").returncode == 1

    server = subprocess.Popen([*command, "serve"], env=env, stderr=subprocess.DEVNULL)
    try:
        body = json.dumps({"username": "ali", "password": PASSWORD}).encode()
        call = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/auth/login", body, {"Content-Type": "application/json"}
        )
        for attempt in range(50):
            try:
                answer = urllib.request.urlopen(call, timeout=5)
                break
            except OSError:
                time.sleep(0.1)
        assert "access_token" in json.load(answer)
        assert "max-age" in answer.headers["Strict-Transport-Security"]
        assert answer.headers["Server"] is None
    finally:
        server.terminate()
        server.wait(5)


def test_production_does_not_start_without_a_key(tmp_path):
    env = {**os.environ, "ENVIRONMENT": "production", "SECRET_KEY": "", "DATABASE_URL": f"sqlite:///{tmp_path}/t.db"}
    run = subprocess.run(
        [sys.executable, "-m", "src.service", "serve"], env=env, capture_output=True, text=True, timeout=20
    )
    assert run.returncode == 2 and "SECRET_KEY" in run.stderr
