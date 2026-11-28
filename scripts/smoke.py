"""Verify a live Waitress server and optional MCP stdio transport using test data."""
import asyncio
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests
from werkzeug.security import generate_password_hash

from app import create_app
from app.db import db
from app.ingest import ingest, remote_records
from app.maintenance import demo_events


async def mcp_smoke(env):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    parameters = StdioServerParameters(command=sys.executable, args=["-m", "integrations.hermes.server"],
                                       env={name: env[name] for name in (
                                           "SENTINELGUARD_PORT", "SENTINELGUARD_READ_TOKEN")})
    async with stdio_client(parameters) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tools = await session.list_tools()
        assert len(tools.tools) == 12
        result = await session.call_tool("sentinelguard_search_events", {"limit": 2})
        assert not result.isError
        serialized = str(result.structuredContent if result.structuredContent is not None else result.content)
        assert "synthetic" in serialized, serialized


def check_hermes(directory, env, executable):
    config = Path(directory) / "hermes" / "config.yaml"
    config.parent.mkdir()
    config.write_text(json.dumps({"mcp_servers": {"sentinelguard": {
        "command": sys.executable, "args": ["-m", "integrations.hermes.server"], "cwd": str(Path.cwd()),
        "env": {"SENTINELGUARD_READ_TOKEN": "${SENTINELGUARD_READ_TOKEN}",
                "SENTINELGUARD_PORT": "${SENTINELGUARD_PORT}"},
    }}}), encoding="utf-8")
    isolated = {k: v for k, v in env.items() if not k.startswith("HERMES_")}
    isolated["HERMES_HOME"] = str(config.parent)
    isolated["HERMES_CONFIG"] = str(config)
    subprocess.run([executable, "mcp", "test", "sentinelguard"], env=isolated, check=True, timeout=45)


def main():
    with tempfile.TemporaryDirectory(prefix="sentinelguard-smoke-") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        token = secrets.token_urlsafe(32)
        password = secrets.token_urlsafe(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("SENTINELGUARD_")}
        env |= {"SENTINELGUARD_INSTANCE": directory, "SENTINELGUARD_PORT": str(port),
                "SENTINELGUARD_READ_TOKEN": token, "SENTINELGUARD_HTTPS": "0"}
        app = create_app({"DATABASE": str(Path(directory) / "sentinel.sqlite3"), "SECRET_KEY": secrets.token_hex(32)})
        with app.app_context():
            with db():
                db().execute("INSERT INTO users(name,password,role) VALUES(?,?,?)",
                             ("smoke-admin", generate_password_hash(password), "admin"))
            ingest(db(), "synthetic:demo", "jsonl", remote_records(demo_events(int(time.time()))))
        with subprocess.Popen([sys.executable, "run.py"], env=env) as server:
            try:
                with requests.Session() as client:
                    for _ in range(50):
                        if server.poll() is not None:
                            raise RuntimeError(f"Waitress exited with code {server.returncode}")
                        try:
                            login = client.get(url + "/login", timeout=1)
                            break
                        except requests.ConnectionError:
                            time.sleep(0.1)
                    else:
                        raise RuntimeError("Waitress did not become reachable")
                    csrf = re.search(r'name="csrf" value="([^"]+)"', login.text)[1]
                    page = client.post(url + "/login", timeout=10,
                                       data={"username": "smoke-admin", "password": password, "csrf": csrf})
                    assert page.status_code == 200 and "SOC overview" in page.text
                    assert "Successful login after repeated failures" in page.text
                asyncio.run(asyncio.wait_for(mcp_smoke(env), 30))
                if "--hermes" in sys.argv:
                    executable = shutil.which("hermes")
                    if not executable:
                        raise RuntimeError("Hermes CLI not found")
                    check_hermes(directory, env, executable)
            finally:
                if server.poll() is None:
                    server.terminate()
                server.wait(timeout=15)
    print("Waitress sign-in, seeded dashboard and MCP stdio tool call passed.")


if __name__ == "__main__":
    main()
