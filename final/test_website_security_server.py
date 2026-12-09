"""Offline tests for all six website security tools and the MCP stdio entry point."""

import asyncio
import os
from pathlib import Path
import socket
import ssl
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import dns.exception
import dns.rdata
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


def test_successful_response_with_no_security_headers(monkeypatch):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "https://audit.example")
    monkeypatch.setattr(server, "_public_address", Mock(return_value="1.1.1.1"))
    monkeypatch.setattr(server, "_head", Mock(return_value=(200, {})))

    assert server.check_security_headers("https://audit.example") == {
        "ok": True,
        "status_code": 200,
        "present": {},
        "missing": list(server.SECURITY_HEADERS),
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
                    assert {tool.name for tool in tools} == {
                        "check_security_headers", "analyze_ssl_certificate", "check_https_configuration",
                        "check_cookie_security", "analyze_email_security_records",
                        "calculate_security_score",
                    }
                    result = await session.call_tool(
                        "check_security_headers", {"url": "https://audit.example"}
                    )
                    assert result.structuredContent == {
                        "ok": False,
                        "error": "The target origin is not authorized.",
                    }
                    calls = {
                        "analyze_ssl_certificate": {"url": "https://audit.example"},
                        "check_https_configuration": {"url": "https://audit.example"},
                        "check_cookie_security": {"url": "https://audit.example"},
                        "analyze_email_security_records": {"domain": "audit.example"},
                    }
                    for name, arguments in calls.items():
                        result = await session.call_tool(name, arguments)
                        assert not result.isError
                        assert result.structuredContent["ok"] is False
                    score = await session.call_tool("calculate_security_score", {"results": {}})
                    assert not score.isError
                    assert score.structuredContent["overall_score"] is None
                    assert score.structuredContent["coverage_percent"] == 0

    asyncio.run(verify())


@pytest.fixture
def authorized_website(monkeypatch):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "http://audit.example,https://audit.example")
    address = Mock(return_value="1.1.1.1")
    monkeypatch.setattr(server, "_public_address", address)
    return address


def test_analyze_ssl_certificate_uses_verified_context(monkeypatch, authorized_website):
    connection = MagicMock()
    connect = Mock(return_value=connection)
    monkeypatch.setattr(server.socket, "create_connection", connect)
    certificate = {
        "issuer": ((("commonName", "Example issuer"),),),
        "subject": ((("commonName", "audit.example"),),),
        "notAfter": "Jan 11 12:00:00 2040 GMT",
    }
    tls_socket = MagicMock()
    tls_socket.__enter__.return_value.getpeercert.return_value = certificate

    def wrap_socket(context, raw_socket, *, server_hostname):
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname
        assert raw_socket is connection.__enter__.return_value
        assert server_hostname == "audit.example"
        return tls_socket

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap_socket)
    clock = Mock(wraps=server.datetime)
    clock.now.return_value = server.datetime(2040, 1, 1, tzinfo=server.UTC)
    monkeypatch.setattr(server, "datetime", clock)

    assert server.analyze_ssl_certificate("http://audit.example/page") == {
        "ok": True,
        "issuer": [{"commonName": "Example issuer"}],
        "subject": [{"commonName": "audit.example"}],
        "expiration_date": "2040-01-11T12:00:00+00:00",
        "hostname_valid": True,
        "days_remaining": 10,
    }
    authorized_website.assert_called_once_with("audit.example")
    connect.assert_called_once_with(("1.1.1.1", 443), timeout=server.TIMEOUT_SECONDS)


def _verification_error(code):
    error = ssl.SSLCertVerificationError("verification failed")
    error.verify_code = code
    error.verify_message = "example certificate verification error"
    return error


@pytest.mark.parametrize("code,validity", [(62, False), (64, False), (10, None), (18, None)])
def test_analyze_ssl_certificate_rejects_bad_certificates(
    monkeypatch, authorized_website, code, validity
):
    monkeypatch.setattr(server.socket, "create_connection", Mock(return_value=MagicMock()))
    handshake = Mock(side_effect=_verification_error(code))
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", handshake)
    result = server.analyze_ssl_certificate("https://audit.example")
    assert result["ok"] is False
    assert result["hostname_valid"] is validity
    assert result["verification_code"] == code
    assert "subject" not in result
    handshake.assert_called_once()


def test_analyze_ssl_certificate_requires_authorized_https_origin(monkeypatch):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "http://audit.example")
    resolve = Mock()
    monkeypatch.setattr(server, "_public_address", resolve)
    assert server.analyze_ssl_certificate("http://audit.example")["ok"] is False
    resolve.assert_not_called()


def test_analyze_ssl_certificate_reports_connection_timeout(monkeypatch, authorized_website):
    monkeypatch.setattr(server.socket, "create_connection", Mock(side_effect=TimeoutError))
    assert "timed out" in server.analyze_ssl_certificate("https://audit.example")["error"]


@pytest.mark.parametrize(
    "status,location,expected",
    [
        (301, "https://audit.example/new#section", True),
        (308, "https://169.254.169.254/new", True),
        (302, "/same-scheme", False),
        (200, None, False),
        (302, None, None),
    ],
)
def test_check_https_configuration_checks_only_authorized_origins(
    monkeypatch, authorized_website, status, location, expected
):
    https_head = Mock(return_value=(403, {}))
    monkeypatch.setattr(server, "_head", https_head)
    client, peer = socket.socketpair()
    with client, peer:
        peer.settimeout(1)
        location_header = f"Location: {location}\r\n" if location else ""
        peer.sendall(f"HTTP/1.1 {status} Test\r\n{location_header}\r\n".encode("ascii"))
        connection = Mock(wraps=client, close=Mock(), setsockopt=Mock())
        connect = Mock(return_value=connection)
        monkeypatch.setattr(server.socket, "create_connection", connect)
        result = server.check_https_configuration("https://audit.example/page?q=1")
        assert peer.recv(4096).startswith(b"HEAD /page?q=1 HTTP/1.1\r\n")

    assert result["https"] == {"available": True, "status_code": 403}
    assert result["http"]["redirects_to_https"] is expected
    if location:
        assert result["http"]["redirect_origin_authorized"] == ("169.254" not in location)
    authorized_website.assert_called_once_with("audit.example")
    https_head.assert_called_once_with(("https", "audit.example", 443), "/page?q=1", "1.1.1.1")
    connect.assert_called_once_with(("1.1.1.1", 80), server.TIMEOUT_SECONDS, None)


def test_check_https_configuration_rejects_bad_tls_and_skips_unauthorized_http(
    monkeypatch, authorized_website
):
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, "https://audit.example:8443")
    https_head = Mock(side_effect=_verification_error(18))
    monkeypatch.setattr(server, "_head", https_head)
    http_head = Mock()
    monkeypatch.setattr(server, "_http_redirect", http_head)
    result = server.check_https_configuration("https://audit.example:8443")
    assert result["https"]["available"] is False
    assert result["https"]["verification_code"] == 18
    assert result["http"]["redirects_to_https"] is None
    https_head.assert_called_once_with(("https", "audit.example", 8443), "/", "1.1.1.1")
    http_head.assert_not_called()


def test_new_tools_reject_authorized_private_address(monkeypatch):
    origin = "https://169.254.169.254"
    monkeypatch.setenv(server.ALLOWED_ORIGINS_ENV, origin)
    connect = Mock()
    monkeypatch.setattr(server.socket, "create_connection", connect)
    for tool in (server.analyze_ssl_certificate, server.check_https_configuration):
        assert tool(origin)["ok"] is False
    connect.assert_not_called()


def test_cookie_check_reads_separate_headers_and_redacts_values(monkeypatch, authorized_website):
    client, peer = socket.socketpair()
    with client, peer:
        peer.settimeout(1)
        peer.sendall(
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://different.example/\r\n"
            b"Set-Cookie: session=session-secret; SECURE; httponly; SameSite=Lax\r\n"
            b"Set-Cookie: prefs=prefs-secret; Expires=Wed, 01 Jan 2040 00:00:00 GMT; SameSite=None\r\n"
            b"Set-Cookie: session=new-secret; SameSite=attribute-secret\r\n"
            b"Set-Cookie: malformed-secret\r\n\r\n"
        )
        connection = Mock(wraps=client, close=Mock(), setsockopt=Mock())
        connect = Mock(return_value=connection)
        monkeypatch.setattr(server.socket, "create_connection", connect)
        result = server.check_cookie_security("http://audit.example/page")
        assert peer.recv(4096).startswith(b"GET /page HTTP/1.1\r\n")
        connect.assert_called_once_with(("1.1.1.1", 80), server.TIMEOUT_SECONDS, None)

    assert "secret" not in repr(result)
    assert result["status_code"] == 302
    assert result["cookies_returned"] is True
    session, prefs, repeated_session, malformed = result["cookies"]
    assert session == {
        "status": "parsed", "name": "session", "secure": True, "http_only": True,
        "same_site": "lax", "missing_attributes": [], "findings": [],
    }
    assert prefs["missing_attributes"] == ["Secure", "HttpOnly"]
    assert prefs["findings"] == ["samesite_none_requires_secure"]
    assert repeated_session["name"] == "session"
    assert repeated_session["same_site"] is None
    assert repeated_session["findings"] == ["invalid_samesite"]
    assert malformed == {"status": "malformed"}


def test_cookie_check_distinguishes_no_cookies_from_missing_attributes(
    monkeypatch, authorized_website
):
    response = Mock(side_effect=[(200, {}), (200, {"Set-Cookie": ["test=hidden"]})])
    monkeypatch.setattr(server, "_response_headers", response)
    assert server.check_cookie_security("https://audit.example") == {
        "ok": True, "status_code": 200, "cookies_returned": False, "cookies": [],
    }
    result = server.check_cookie_security("https://audit.example")
    assert result["cookies_returned"] is True
    assert result["cookies"][0]["missing_attributes"] == ["Secure", "HttpOnly", "SameSite"]


@pytest.mark.parametrize("error", [TimeoutError, ConnectionRefusedError])
def test_cookie_check_reports_connection_errors(monkeypatch, authorized_website, error):
    monkeypatch.setattr(server, "_response_headers", Mock(side_effect=error))
    result = server.check_cookie_security("https://audit.example")
    assert result["ok"] is False
    assert "cookies" not in result


def test_email_records_detect_weak_policies_and_join_txt_chunks(monkeypatch, authorized_website):
    responses = {
        ("audit.example.", "TXT"): ['"unrelated text"', '"v=spf1 " "+all"'],
        ("_dmarc.audit.example.", "TXT"): ['"v=DMARC1; p=none; pct=50"'],
        ("audit.example.", "MX"): ["20 backup.audit.example.", "10 mail.audit.example."],
    }

    def resolve(name, kind, *, lifetime, search):
        assert lifetime == server.TIMEOUT_SECONDS
        assert search is False
        return [dns.rdata.from_text("IN", kind, value) for value in responses[(name, kind)]]

    monkeypatch.setattr(server.dns.resolver, "resolve", resolve)
    result = server.analyze_email_security_records("AUDIT.example.")
    assert result["ok"] is True
    assert result["domain"] == "audit.example"
    assert result["spf"]["records"] == ["v=spf1 +all"]
    assert result["spf"]["findings"] == ["spf_allows_any_sender"]
    assert result["dmarc"]["findings"] == ["dmarc_monitoring_only", "dmarc_partial_policy"]
    assert result["mx"]["records"] == [
        {"preference": 10, "exchange": "mail.audit.example."},
        {"preference": 20, "exchange": "backup.audit.example."},
    ]


def test_email_records_recognize_no_mail_and_absent_dmarc(monkeypatch, authorized_website):
    resolve = Mock(side_effect=[
        [dns.rdata.from_text("IN", "TXT", '"v=spf1 -all"')],
        server.dns.resolver.NXDOMAIN,
        [dns.rdata.from_text("IN", "MX", "0 .")],
    ])
    monkeypatch.setattr(server.dns.resolver, "resolve", resolve)
    result = server.analyze_email_security_records("audit.example")
    assert result["ok"] is True
    assert result["spf"]["declares_no_authorized_senders"] is True
    assert result["dmarc"]["status"] == "name_not_found"
    assert result["mx"]["declares_no_inbound_mail"] is True
    assert result["mx"]["findings"] == []


def test_email_records_distinguish_missing_and_failed_lookups(monkeypatch, authorized_website):
    monkeypatch.setattr(server.dns.resolver, "resolve", Mock(side_effect=[
        server.dns.resolver.NoAnswer, dns.exception.Timeout, ConnectionRefusedError,
    ]))
    result = server.analyze_email_security_records("audit.example")
    assert result["ok"] is False
    assert result["spf"]["status"] == "missing"
    assert result["dmarc"]["status"] == "error"
    assert "timed out" in result["dmarc"]["error"]
    assert result["mx"]["status"] == "error"


@pytest.mark.parametrize("domain", ["https://audit.example", "1.1.1.1", "different.example"])
def test_email_records_validate_and_authorize_before_querying(monkeypatch, authorized_website, domain):
    resolve = Mock()
    monkeypatch.setattr(server.dns.resolver, "resolve", resolve)
    assert server.analyze_email_security_records(domain)["ok"] is False
    resolve.assert_not_called()


def test_security_score_awards_full_budget_for_completed_passing_checks():
    result = server.calculate_security_score({
        "check_security_headers": {
            "ok": True,
            "present": {name: ["configured"] for name in server.SECURITY_HEADERS},
            "missing": [],
        },
        "analyze_ssl_certificate": {"ok": True, "hostname_valid": True, "days_remaining": 30},
        "check_https_configuration": {
            "ok": True,
            "https": {"available": True},
            "http": {"redirects_to_https": True},
        },
        "check_cookie_security": {
            "ok": True,
            "cookies_returned": True,
            "cookies": [
                {"status": "parsed", "secure": True, "http_only": True, "same_site": "strict"},
                {"status": "parsed", "secure": True, "http_only": True, "same_site": "none"},
            ],
        },
        "analyze_email_security_records": {
            "ok": True,
            "spf": {"status": "present", "records": ["v=spf1 -all"], "findings": []},
            "dmarc": {"status": "present", "records": ["v=DMARC1; p=reject"], "findings": []},
            "mx": {
                "status": "present",
                "records": [{"preference": 10, "exchange": "mail.example."}],
                "findings": [],
            },
        },
    })
    assert result["overall_score"] == 100
    assert result["coverage_percent"] == 100
    assert result["breakdown"] == {
        "budget_points": 100, "applicable_points": 100, "completed_points": 100, "earned_points": 100,
    }
    assert [category["earned_points"] for category in result["category_scores"].values()] == [
        30, 25, 20, 15, 10,
    ]
    assert result["weaknesses"] == []


def test_security_score_normalizes_only_completed_applicable_checks():
    result = server.calculate_security_score({
        "check_security_headers": {
            "ok": True,
            "present": {"Content-Security-Policy": ["default-src 'self'"]},
            "missing": ["X-Frame-Options"],
        },
        "analyze_ssl_certificate": {"ok": False, "hostname_valid": None, "verification_code": 10},
        "check_https_configuration": {
            "ok": True,
            "https": {"available": False, "error": "The target lookup or connection timed out."},
            "http": {"redirects_to_https": True, "redirect_origin_authorized": False},
        },
        "check_cookie_security": {
            "ok": True,
            "cookies_returned": True,
            "cookies": [
                {"status": "parsed", "secure": True, "http_only": False, "same_site": "none"},
                {"status": "malformed"},
            ],
        },
        "analyze_email_security_records": {
            "ok": False,
            "spf": {"status": "present", "records": ["v=spf1 -all"], "findings": []},
            "dmarc": {"status": "error", "records": [], "findings": []},
            "mx": {"status": "present", "records": [{"preference": 0, "exchange": "."}], "findings": []},
        },
    })
    assert result["overall_score"] == 46.6
    assert result["coverage_percent"] == 52.55
    assert result["breakdown"] == {
        "budget_points": 100, "applicable_points": 98, "completed_points": 51.5, "earned_points": 24,
    }
    assert {weakness["check"] for weakness in result["weaknesses"]} == {
        "X-Frame-Options", "certificate_verification", "certificate_has_at_least_30_days_remaining",
        "cookie_1_HttpOnly",
    }
    assert [check["status"] for check in result["category_scores"]["email_security_records"]["checks"]] == [
        "passed", "unavailable", "not_applicable",
    ]


def test_security_score_handles_no_completed_checks_and_no_cookies():
    result = server.calculate_security_score({
        "check_security_headers": {"ok": False, "error": "Timed out."},
        "check_cookie_security": {"ok": True, "cookies_returned": False, "cookies": []},
    })
    assert result["overall_score"] is None
    assert result["coverage_percent"] == 0
    assert result["breakdown"]["applicable_points"] == 85
    assert result["weaknesses"] == []
    assert result["category_scores"]["cookie_security"]["coverage_percent"] is None
    assert all(
        check["status"] == "not_applicable"
        for check in result["category_scores"]["cookie_security"]["checks"]
    )


def test_security_score_detects_weak_configurations_from_samples():
    result = server.calculate_security_score({
        "analyze_ssl_certificate": {"ok": True, "hostname_valid": True, "days_remaining": 29},
        "check_https_configuration": {
            "ok": True,
            "https": {"available": False, "error": "TLS certificate verification failed.", "verification_code": 18},
            "http": {"redirects_to_https": False},
        },
        "check_cookie_security": {
            "ok": True,
            "cookies_returned": True,
            "cookies": [
                {"status": "parsed", "secure": False, "http_only": True, "same_site": "none"},
            ],
        },
        "analyze_email_security_records": {
            "spf": {
                "status": "present", "records": ["v=spf1 +all"], "findings": ["spf_allows_any_sender"],
            },
            "dmarc": {"status": "missing", "records": [], "findings": []},
            "mx": {"status": "name_not_found", "records": [], "findings": []},
        },
    })
    assert result["overall_score"] == 35.71
    assert result["coverage_percent"] == 70
    assert {weakness["check"] for weakness in result["weaknesses"]} == {
        "certificate_has_at_least_30_days_remaining", "verified_https_available",
        "first_http_response_redirects_to_https", "cookie_1_Secure", "cookie_1_SameSite",
        "spf", "dmarc", "mx",
    }
