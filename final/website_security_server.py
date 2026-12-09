"""Read-only website security header inspection over MCP stdio."""

import http.client
import ipaddress
import os
import re
import socket
from urllib.parse import quote, urlsplit

import dns.exception
import dns.resolver
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Website Security Auditor")
SECURITY_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
TIMEOUT_SECONDS = 5
ALLOWED_ORIGINS_ENV = "WEBSITE_SECURITY_ALLOWED_ORIGINS"
BLOCKED_NETWORKS = tuple(map(ipaddress.ip_network, (
    "168.63.129.16/32",  # Azure platform virtual IP
    "64:ff9b::/96",       # Well-known NAT64 prefix
    "64:ff9b:1::/48",     # Local-use NAT64 prefix
    "2002::/16",         # 6to4
    "2001::/32",         # Teredo
)))


def _parse_url(url: str) -> tuple[tuple[str, str, int], str]:
    """Return a normalized origin and origin-form HTTP request target."""
    if not url or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("The URL must contain no whitespace or control characters.")
    if "\\" in url or "#" in url:
        raise ValueError("The URL must contain no backslashes or fragments.")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("An absolute HTTP or HTTPS URL is required.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are forbidden.")

    if not re.fullmatch(r"(?:\[[^\[\]]+\]|[^:\[\]]+)(?::[0-9]+)?", parsed.netloc):
        raise ValueError("The URL authority is invalid.")

    host = parsed.hostname
    if "%" in host:
        raise ValueError("Encoded or scoped hostnames are forbidden.")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        host = host.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise ValueError("The URL hostname is invalid.") from None
    port = parsed.port
    if port == 0:
        raise ValueError("The URL port must be greater than zero.")
    origin = (parsed.scheme, host, port or (443 if parsed.scheme == "https" else 80))
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=")
    if parsed.query:
        path += "?" + quote(parsed.query, safe="/?%:@!$&'()*+,;=")
    return origin, path


def _allowed_origins() -> set[tuple[str, str, int]]:
    """Read exact authorized origins from the server operator's environment."""
    origins = set()
    for entry in os.getenv(ALLOWED_ORIGINS_ENV, "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            origin, _ = _parse_url(entry)
            parsed = urlsplit(entry)
            if parsed.path not in ("", "/") or "?" in entry:
                raise ValueError("Expected an origin.")
        except ValueError:
            raise ValueError(f"{ALLOWED_ORIGINS_ENV} must list valid HTTP(S) origins.") from None
        origins.add(origin)
    return origins


def _public_address(host: str) -> str:
    """Resolve both IP families and reject the target if any address is unsafe."""
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        answers = dns.resolver.Resolver().resolve_name(
            host, family=socket.AF_UNSPEC, lifetime=TIMEOUT_SECONDS, search=False
        )
        addresses = [ipaddress.ip_address(value) for value in answers.addresses()]
    if not addresses or any(
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None)
        or any(address in network for network in BLOCKED_NETWORKS)
        for address in addresses
    ):
        raise ValueError("The target must resolve exclusively to public addresses.")
    return str(addresses[0])


def _head(
    origin: tuple[str, str, int], path: str, address: str
) -> tuple[int, dict[str, list[str]]]:
    scheme, host, port = origin
    connection_type = (
        http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    )
    connection = connection_type(host, port, timeout=TIMEOUT_SECONDS)

    def connect_to_validated_address(_destination, timeout, source_address):
        # Keep the original hostname for the HTTP Host header and HTTPS certificate checks.
        return socket.create_connection((address, port), timeout, source_address)

    connection._create_connection = connect_to_validated_address
    try:
        connection.request("HEAD", path)
        with connection.getresponse() as response:
            headers = {
                name: values
                for name in SECURITY_HEADERS
                if (values := response.headers.get_all(name))
            }
            return response.status, headers
    finally:
        connection.close()


@mcp.tool(structured_output=True)
def check_security_headers(url: str) -> dict[str, bool | int | str | dict[str, list[str]] | list[str]]:
    """Inspect the security response headers of an authorized website URL.

    Invoke this tool when the user asks which browser security headers a known,
    authorized page sends. Supply an absolute HTTP or HTTPS URL whose origin is
    listed in WEBSITE_SECURITY_ALLOWED_ORIGINS on the server. The tool sends one
    HEAD request and reports the first response, including redirect responses.
    Present headers retain all received values. Missing headers describe that
    response only. A failed inspection returns an error instead of findings.
    """
    try:
        origin, path = _parse_url(url)
        if origin not in _allowed_origins():
            return {"ok": False, "error": "The target origin is not authorized."}
        address = _public_address(origin[1])
        status, present = _head(origin, path, address)
    except ValueError as error:
        return {"ok": False, "error": str(error)}
    except (TimeoutError, dns.exception.Timeout):
        return {"ok": False, "error": "The target lookup or request timed out."}
    except dns.exception.DNSException:
        return {"ok": False, "error": "The target hostname could not be resolved."}
    except (OSError, http.client.HTTPException):
        return {"ok": False, "error": "The HTTP request failed."}
    return {
        "ok": True,
        "status_code": status,
        "present": present,
        "missing": [name for name in SECURITY_HEADERS if name not in present],
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
