"""Offline checks for the header tool and its MCP stdio entry point."""

import asyncio
import os
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import pytest

import website_security_server as server


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/hosts",
        "https://user@audit.example/",
        "https://audit.example:0/",
        "https://audit.example:65536/",
        "https://[2606:4700::1]junk/",
        "https://audit.example/\n",
        "https://different.example/",
        "http://audit.example:8080/",
    ],
)
def test_invalid_or_unauthorized_urls_stop_before_resolution(monkeypatch, url):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "http://audit.example")
    resolve = Mock(side_effect=AssertionError("Unexpected DNS lookup"))
    monkeypatch.setattr(server, "_public_address", resolve)
    assert server.check_security_headers(url)["ok"] is False
    resolve.assert_not_called()


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.1", "169.254.169.254", "168.63.129.16",
     "100.100.100.200", "fd00:ec2::254", "::ffff:127.0.0.1", "224.0.0.1"],
)
def test_mixed_dns_results_are_blocked(monkeypatch, address):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "https://audit.example")
    answers = SimpleNamespace(addresses=lambda: iter(["1.1.1.1", address]))
    monkeypatch.setattr(server.dns.resolver.Resolver, "resolve_name", Mock(return_value=answers))
    connect = Mock(side_effect=AssertionError("Unexpected connection"))
    monkeypatch.setattr(server.socket, "create_connection", connect)
    assert server.check_security_headers("https://audit.example") == {
        "ok": False,
        "error": "The target must resolve exclusively to public addresses.",
    }
    connect.assert_not_called()


def test_head_preserves_header_values_and_does_not_follow_redirect(monkeypatch):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "http://audit.example")
    answers = SimpleNamespace(addresses=lambda: iter(["1.1.1.1"]))
    monkeypatch.setattr(server.dns.resolver.Resolver, "resolve_name", Mock(return_value=answers))
    client, peer = socket.socketpair()
    with client, peer:
        peer.settimeout(1)
        peer.sendall(
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://169.254.169.254/\r\n"
            b"content-security-policy: default-src 'self'\r\n"
            b"Content-Security-Policy: frame-ancestors 'none'\r\n"
            b"X-Content-Type-Options: nosniff\r\n\r\n"
        )
        connection = Mock(wraps=client, close=Mock(), setsockopt=Mock())
        connect = Mock(return_value=connection)
        monkeypatch.setattr(server.socket, "create_connection", connect)
        result = server.check_security_headers("http://audit.example/path?q=1")
        request = peer.recv(4096)
    assert request.startswith(b"HEAD /path?q=1 HTTP/1.1\r\n")
    assert b"Host: audit.example\r\n" in request
    connect.assert_called_once_with(("1.1.1.1", 80), server.TIMEOUT_SECONDS, None)
    assert result == {
        "ok": True,
        "status_code": 302,
        "present": {
            "Content-Security-Policy": ["default-src 'self'", "frame-ancestors 'none'"],
            "X-Content-Type-Options": ["nosniff"],
        },
        "missing": [
            "Strict-Transport-Security", "X-Frame-Options", "Referrer-Policy",
            "Permissions-Policy",
        ],
    }


def test_lookup_timeout_returns_error(monkeypatch):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "https://audit.example")
    monkeypatch.setattr(
        server.dns.resolver.Resolver, "resolve_name", Mock(side_effect=dns.exception.Timeout)
    )
    assert server.check_security_headers("https://audit.example")["error"].endswith("timed out.")


@pytest.mark.parametrize("failure", [TimeoutError, ConnectionRefusedError])
def test_connection_failure_returns_error(monkeypatch, failure):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "https://1.1.1.1")
    monkeypatch.setattr(server.socket, "create_connection", Mock(side_effect=failure))
    result = server.check_security_headers("https://1.1.1.1")
    assert result["ok"] is False
    assert "present" not in result


def test_tool_can_be_discovered_and_called_over_stdio():
    async def verify():
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-B", str(Path(server.__file__).resolve())],
            env={**os.environ, server.ALLOWED_ORIGINS_ENV: ""},
        )
        async with asyncio.timeout(15):
            async with stdio_client(parameters) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = (await session.list_tools()).tools
                    assert [tool.name for tool in tools] == ["check_security_headers"]
                    result = await session.call_tool(
                        "check_security_headers", {"url": "https://audit.example"}
                    )
                    assert result.structuredContent == {
                        "ok": False,
                        "error": "The target origin is not authorized.",
                    }

    asyncio.run(verify())
