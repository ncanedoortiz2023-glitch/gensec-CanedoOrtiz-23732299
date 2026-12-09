"""FastAgent client and controlled end-to-end audit tests."""

import asyncio
from io import BytesIO
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import dns.rdata
import dns.resolver

import website_security_server as server

PROJECT = Path(__file__).resolve().parent
TARGET = "https://audit.example/account"


def test_cli_discovers_the_server_and_skill_without_credentials(monkeypatch):
    import app

    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("WEBSITE_SECURITY_ALLOWED_ORIGINS", raising=False)
    result = subprocess.run(
        [sys.executable, "-B", str(PROJECT / "app.py"), "--list-tools"],
        cwd=PROJECT,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    # This command exits successfully only when both the skill and its reader are present.
    assert tuple(result.stdout.splitlines()) == app.TOOLS


def test_full_assessment_through_fastagent_and_mcp(monkeypatch, tmp_path, capsys):
    """Drive the real client and MCP server with a scripted model and fake site I/O."""
    from fast_agent.llm.internal.passthrough import PassthroughLLM
    from fast_agent.mcp.common import create_namespaced_name
    from fast_agent.mcp.helpers.content_helpers import tool_result_text_for_llm
    from fast_agent.mcp.prompt import Prompt
    from fast_agent.types.llm_stop_reason import LlmStopReason
    from mcp import CallToolRequest
    from mcp.types import CallToolRequestParams
    import yaml

    import app

    config = yaml.safe_load((PROJECT / "fastagent.config.yaml").read_text())
    config["mcp"]["servers"][app.SERVER].update(
        command=sys.executable,
        args=["-B", str(Path(__file__).resolve())],
        cwd=str(PROJECT),
    )
    (tmp_path / "fastagent.config.yaml").write_text(yaml.safe_dump(config))
    shutil.copytree(PROJECT / "skills", tmp_path / "skills")
    monkeypatch.setattr(app, "PROJECT_DIR", tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GOOGLE_API_KEY", "fixture-only")
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "https://audit.example,http://audit.example")
    monkeypatch.setattr(sys, "argv", ["app.py", "-m", f"Audit {TARGET}"])

    class LocalModelAgent(app.FastAgent):
        def agent(self, **kwargs):
            return super().agent(**(kwargs | {"model": "passthrough"}))

    monkeypatch.setattr(app, "FastAgent", LocalModelAgent)

    skill_path = tmp_path / "skills" / "website-security-audit" / "SKILL.md"
    calls = [
        ("read_skill", {"path": str(skill_path)}),
        ("check_https_configuration", {"url": TARGET}),
        ("analyze_ssl_certificate", {"url": TARGET}),
        ("check_security_headers", {"url": TARGET}),
        ("check_cookie_security", {"url": TARGET}),
        ("analyze_email_security_records", {"domain": "audit.example"}),
        ("calculate_security_score", {}),
    ]
    results = {}
    index = 0

    async def scripted_reply(self, messages, request_params=None, tools=None, is_template=False):
        nonlocal index
        latest = messages[-1]
        if index == 0:
            assert latest.first_text() == f"Audit {TARGET}"
            assert {tool.name for tool in tools} == {
                "read_skill", *(create_namespaced_name(app.SERVER, name) for name in app.TOOLS),
            }
        else:
            previous_name = calls[index - 1][0]
            reply = latest.tool_results[str(index - 1)]
            assert not reply.isError
            if previous_name == "read_skill":
                assert reply.content[0].text == skill_path.read_text()
            else:
                results[previous_name] = json.loads(tool_result_text_for_llm(reply))

        if index == len(calls):
            score = results["calculate_security_score"]
            return Prompt.assistant(json.dumps(score), stop_reason=LlmStopReason.END_TURN)

        name, arguments = calls[index]
        if name == "calculate_security_score":
            arguments = {"results": results.copy()}
        if name != "read_skill":
            name = create_namespaced_name(app.SERVER, name)
        call_id = str(index)
        index += 1
        return Prompt.assistant(
            "",
            stop_reason=LlmStopReason.TOOL_USE,
            tool_calls={
                call_id: CallToolRequest(
                    method="tools/call",
                    params=CallToolRequestParams(name=name, arguments=arguments),
                ),
            },
        )

    monkeypatch.setattr(PassthroughLLM, "_apply_prompt_provider_specific", scripted_reply)

    async def verify():
        async with asyncio.timeout(60):
            assert await app.main() == 0

    asyncio.run(verify())
    assert results["check_https_configuration"]["http"]["redirects_to_https"] is True
    assert results["analyze_ssl_certificate"]["hostname_valid"] is True
    assert "X-Frame-Options" in results["check_security_headers"]["missing"]
    assert results["check_cookie_security"]["cookies"][0]["missing_attributes"] == ["HttpOnly"]
    assert "fictional-value" not in repr(results["check_cookie_security"])
    assert results["analyze_email_security_records"]["dmarc"]["status"] == "missing"
    output = capsys.readouterr().out
    assert '"overall_score": 70.41' in output
    assert '"coverage_percent": 100.0' in output


class SiteConnection:
    """In-memory HTTP socket used only by the child MCP server."""

    def __init__(self, port):
        self.port = port
        self.request = b""

    def sendall(self, data):
        self.request += data

    def makefile(self, mode):
        if self.port == 80:
            assert self.request.startswith(b"HEAD /account HTTP/1.1\r\n")
            return BytesIO(
                b"HTTP/1.1 301 Moved Permanently\r\n"
                b"Location: https://audit.example/account\r\n\r\n"
            )
        if self.request.startswith(b"GET /account HTTP/1.1\r\n"):
            return BytesIO(
                b"HTTP/1.1 200 OK\r\n"
                b"Set-Cookie: session=fictional-value; Secure; SameSite=Lax\r\n\r\n"
            )
        assert self.request.startswith(b"HEAD /account HTTP/1.1\r\n")
        return BytesIO(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Security-Policy: default-src 'self'\r\n"
            b"X-Content-Type-Options: nosniff\r\n\r\n"
        )

    def getpeercert(self):
        return {
            "issuer": ((("commonName", "Controlled test CA"),),),
            "subject": ((("commonName", "audit.example"),),),
            "notAfter": "Dec 31 23:59:59 2099 GMT",
        }

    def setsockopt(self, *args):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def run_site_fixture():
    def resolve_hostname(resolver, name, **kwargs):
        assert name == "audit.example"
        return SimpleNamespace(addresses=lambda: ["1.1.1.1"])

    def resolve_mail(name, kind, **kwargs):
        if name == "_dmarc.audit.example.":
            raise dns.resolver.NoAnswer
        assert name == "audit.example."
        records = {"TXT": '"v=spf1 -all"', "MX": "0 ."}
        return [dns.rdata.from_text("IN", kind, records[kind])]

    def connect(address, timeout, source_address=None):
        host, port = address
        assert host == "1.1.1.1" and port in (80, 443)
        assert timeout == server.TIMEOUT_SECONDS
        return SiteConnection(port)

    def wrap_socket(context, connection, *, server_hostname):
        assert server_hostname == "audit.example"
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        return connection

    with (
        patch.object(dns.resolver.Resolver, "resolve_name", resolve_hostname),
        patch.object(dns.resolver, "resolve", resolve_mail),
        patch.object(server.socket, "create_connection", connect),
        patch.object(ssl.SSLContext, "wrap_socket", wrap_socket),
    ):
        server.mcp.run(transport="stdio")


if __name__ == "__main__":
    run_site_fixture()
