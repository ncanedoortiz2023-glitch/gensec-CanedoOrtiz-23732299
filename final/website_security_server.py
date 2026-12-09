"""Read-only website security inspection over MCP stdio."""

from datetime import UTC, datetime
from fractions import Fraction
import http.client
import ipaddress
import os
import re
import socket
import ssl
from typing import Any
from urllib.parse import quote, urldefrag, urljoin, urlsplit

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
    return _response_headers(origin, path, address, "HEAD", SECURITY_HEADERS)


def _response_headers(
    origin: tuple[str, str, int],
    path: str,
    address: str,
    method: str,
    names: tuple[str, ...],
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
        connection.request(method, path)
        with connection.getresponse() as response:
            headers = {
                name: values
                for name in names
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


def _target_for_scheme(origin: tuple[str, str, int], scheme: str) -> tuple[str, str, int]:
    if origin[0] == scheme:
        return origin
    return scheme, origin[1], 443 if scheme == "https" else 80


def _connection_failure(error: Exception) -> dict[str, Any]:
    if isinstance(error, ssl.SSLCertVerificationError):
        return {
            "error": "TLS certificate verification failed.",
            "verification_code": error.verify_code,
            "verification_message": error.verify_message,
        }
    if isinstance(error, (TimeoutError, dns.exception.Timeout)):
        return {"error": "The target lookup or connection timed out."}
    if isinstance(error, dns.exception.DNSException):
        return {"error": "The target hostname could not be resolved."}
    if isinstance(error, ValueError):
        return {"error": str(error)}
    if isinstance(error, ssl.SSLError):
        return {"error": "The TLS handshake failed."}
    return {"error": "Communication with the target failed."}


CONNECTION_ERRORS = (OSError, http.client.HTTPException, dns.exception.DNSException, ValueError)


@mcp.tool(structured_output=True)
def analyze_ssl_certificate(url: str) -> dict[str, Any]:
    """Inspect the verified TLS certificate for an authorized website.

    Invoke when the user asks who issued a site's certificate, whether it
    matches the hostname, or when it expires. HTTPS URLs retain their port;
    HTTP URLs select HTTPS on port 443. Both the supplied and probed origins
    must be on WEBSITE_SECURITY_ALLOWED_ORIGINS. The tool performs only a TLS
    handshake. Verification failures return diagnostic details. Hostname
    validity is unknown when verification fails before the hostname check.
    """
    try:
        origin, _ = _parse_url(url)
        target = _target_for_scheme(origin, "https")
        allowed = _allowed_origins()
        if origin not in allowed or target not in allowed:
            return {"ok": False, "error": "The supplied and HTTPS origins must be authorized."}
        _, host, port = target
        address = _public_address(host)
        context = ssl.create_default_context()
        with socket.create_connection((address, port), timeout=TIMEOUT_SECONDS) as connection:
            with context.wrap_socket(connection, server_hostname=host) as tls:
                certificate = tls.getpeercert()
        if not certificate or "notAfter" not in certificate:
            return {"ok": False, "error": "The verified certificate had no expiration date."}
        expiration = datetime.fromtimestamp(ssl.cert_time_to_seconds(certificate["notAfter"]), UTC)
    except CONNECTION_ERRORS as error:
        result = {"ok": False, "hostname_valid": None, **_connection_failure(error)}
        # OpenSSL verification codes for DNS hostname and IP address mismatch.
        if isinstance(error, ssl.SSLCertVerificationError) and error.verify_code in (62, 64):
            result["hostname_valid"] = False
        return result

    return {
        "ok": True,
        "issuer": [dict(group) for group in certificate.get("issuer", ())],
        "subject": [dict(group) for group in certificate.get("subject", ())],
        "expiration_date": expiration.isoformat(),
        "hostname_valid": True,
        "days_remaining": (expiration - datetime.now(UTC)).days,
    }


def _http_redirect(
    target: tuple[str, str, int], path: str, address: str
) -> tuple[int, str | None]:
    _, host, port = target
    connection = http.client.HTTPConnection(host, port, timeout=TIMEOUT_SECONDS)

    def connect_to_validated_address(_destination, timeout, source_address):
        return socket.create_connection((address, port), timeout, source_address)

    connection._create_connection = connect_to_validated_address
    try:
        connection.request("HEAD", path)
        with connection.getresponse() as response:
            locations = response.headers.get_all("Location", [])
            return response.status, locations[0] if len(locations) == 1 else None
    finally:
        connection.close()


def _redirect_origin(
    target: tuple[str, str, int], path: str, location: str
) -> tuple[str, str, int]:
    _, host, port = target
    authority = f"[{host}]" if ":" in host else host
    destination = urljoin(f"http://{authority}:{port}{path}", location)
    origin, _ = _parse_url(urldefrag(destination).url)
    return origin


@mcp.tool(structured_output=True)
def check_https_configuration(url: str) -> dict[str, Any]:
    """Check verified HTTPS availability and whether HTTP redirects to HTTPS.

    Invoke when the user asks whether an authorized page serves HTTPS or
    upgrades HTTP requests. The supplied origin must be allowed. Each scheme
    is probed only if its exact origin is listed in WEBSITE_SECURITY_ALLOWED_ORIGINS.
    The supplied scheme keeps its port, and the other uses its default port.
    Both checks use HEAD on the supplied path. HTTPS availability requires a
    certificate-verified HTTP response. The HTTP check reports only the first
    redirect and whether its destination origin is authorized. No redirect is
    followed. A null finding means the corresponding check was inconclusive.
    """
    try:
        origin, path = _parse_url(url)
        allowed = _allowed_origins()
        if origin not in allowed:
            return {"ok": False, "error": "The target origin is not authorized."}
        address = _public_address(origin[1])
    except CONNECTION_ERRORS as error:
        return {"ok": False, **_connection_failure(error)}

    https_target = _target_for_scheme(origin, "https")
    https: dict[str, Any] = {"available": None}
    if https_target in allowed:
        try:
            status, _ = _head(https_target, path, address)
            https.update(available=True, status_code=status)
        except CONNECTION_ERRORS as error:
            https.update(available=False, **_connection_failure(error))
    else:
        https["error"] = "The HTTPS origin is not authorized."

    http_target = _target_for_scheme(origin, "http")
    http: dict[str, Any] = {"redirects_to_https": None}
    if http_target in allowed:
        try:
            status, location = _http_redirect(http_target, path, address)
            http["status_code"] = status
            if status not in {301, 302, 303, 307, 308}:
                http["redirects_to_https"] = False
            elif not location:
                http["error"] = "The redirect did not contain a single Location header."
            else:
                destination = _redirect_origin(http_target, path, location)
                http.update(
                    redirects_to_https=destination[0] == "https",
                    redirect_origin_authorized=destination in allowed,
                )
        except CONNECTION_ERRORS as error:
            http.update(_connection_failure(error))
    else:
        http["error"] = "The HTTP origin is not authorized."

    return {"ok": True, "https": https, "http": http}


def _cookie_attributes(header: str) -> dict[str, Any]:
    pair, *fields = header.split(";")
    name, separator, _ = pair.strip().partition("=")
    if not separator or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
        return {"status": "malformed"}

    attributes = {}
    for field in fields:
        key, _, value = field.strip().partition("=")
        attributes[key.strip().lower()] = value.strip().lower()

    missing = [
        label for label in ("Secure", "HttpOnly", "SameSite")
        if label.lower() not in attributes
    ]
    findings = []
    same_site = attributes.get("samesite")
    if same_site is not None:
        if same_site not in {"strict", "lax", "none"}:
            findings.append("invalid_samesite")
            same_site = None
        elif same_site == "none" and "secure" not in attributes:
            findings.append("samesite_none_requires_secure")

    return {
        "status": "parsed",
        "name": name,
        "secure": "secure" in attributes,
        "http_only": "httponly" in attributes,
        "same_site": same_site,
        "missing_attributes": missing,
        "findings": findings,
    }


@mcp.tool(structured_output=True)
def check_cookie_security(url: str) -> dict[str, Any]:
    """Inspect cookie security attributes on the first response from an authorized URL.

    Invoke when the user asks whether cookies set by a page include Secure,
    HttpOnly, and SameSite. Inspect each Set-Cookie header separately from one
    read-only GET, without reading the body or following redirects. Results
    include cookie names and recognized security attributes. Cookie values and
    raw headers are omitted. An empty cookie list means the response set none.
    Missing attributes should be evaluated in light of each cookie's purpose.
    """
    try:
        origin, request_target = _parse_url(url)
        if origin not in _allowed_origins():
            return {"ok": False, "error": "The target origin is not authorized."}
        address = _public_address(origin[1])
        status, headers = _response_headers(
            origin, request_target, address, "GET", ("Set-Cookie",)
        )
    except CONNECTION_ERRORS as error:
        return {"ok": False, **_connection_failure(error)}

    cookies = [_cookie_attributes(value) for value in headers.get("Set-Cookie", ())]
    return {
        "ok": True,
        "status_code": status,
        "cookies_returned": bool(cookies),
        "cookies": cookies,
    }


def _mail_query(name: str, record_type: str) -> tuple[dict[str, Any], list]:
    try:
        answer = dns.resolver.resolve(
            f"{name}.", record_type, lifetime=TIMEOUT_SECONDS, search=False
        )
        return {"status": "present"}, list(answer)
    except dns.resolver.NXDOMAIN:
        return {"status": "name_not_found"}, []
    except dns.resolver.NoAnswer:
        return {"status": "missing"}, []
    except CONNECTION_ERRORS as error:
        return {"status": "error", **_connection_failure(error)}, []


def _mail_txt(name: str, version: str) -> dict[str, Any]:
    result, records = _mail_query(name, "TXT")
    texts = [b"".join(record.strings).decode("utf-8", errors="replace") for record in records]
    pattern = r"^v=spf1(?:\s|$)" if version == "spf1" else r"^v\s*=\s*DMARC1(?:\s*;|\s*$)"
    matches = [text for text in texts if re.match(pattern, text, re.IGNORECASE)]
    if not matches and result["status"] == "present":
        result["status"] = "missing"
    result["records"] = matches
    return result


def _spf_findings(records: list[str]) -> tuple[list[str], bool]:
    if len(records) > 1:
        return ["multiple_spf_records"], False
    if not records:
        return [], False
    mechanisms = records[0].lower().split()[1:]
    for mechanism in mechanisms:
        if mechanism in {"all", "+all"}:
            return ["spf_allows_any_sender"], False
        if mechanism in {"~all", "?all"}:
            return ["spf_does_not_fail_unauthorized_senders"], False
        if mechanism == "-all":
            return [], mechanisms == ["-all"]
    if not any(mechanism.startswith("redirect=") for mechanism in mechanisms):
        return ["spf_has_no_explicit_fallback"], False
    return [], False


def _dmarc_findings(records: list[str]) -> list[str]:
    if len(records) > 1:
        return ["multiple_dmarc_records"]
    if not records:
        return []

    tags = {}
    for field in records[0].split(";"):
        if not field.strip():
            continue
        key, separator, value = field.strip().partition("=")
        key = key.strip().lower()
        if not separator or not key or key in tags:
            return ["invalid_dmarc_tags"]
        tags[key] = value.strip().lower()

    findings = []
    policy = tags.get("p")
    if policy == "none":
        findings.append("dmarc_monitoring_only")
    elif policy not in {"quarantine", "reject"}:
        findings.append("invalid_or_missing_dmarc_policy")
    if "pct" in tags:
        percentage = tags["pct"]
        if not re.fullmatch(r"[0-9]{1,3}", percentage) or int(percentage) > 100:
            findings.append("invalid_dmarc_percentage")
        elif int(percentage) < 100:
            findings.append("dmarc_partial_policy")
    return findings


@mcp.tool(structured_output=True)
def analyze_email_security_records(domain: str) -> dict[str, Any]:
    """Check direct SPF, DMARC, and MX records for an authorized DNS domain.

    Invoke when the user asks about email security for a specific domain.
    Supply a bare domain name matching a host in WEBSITE_SECURITY_ALLOWED_ORIGINS.
    The tool queries TXT at the domain and at _dmarc, and MX at the domain.
    It reports missing records separately from lookup failures and highlights
    common weak policies. Missing records warrant review if the domain sends
    or receives mail. A null MX explicitly declines inbound mail, and an SPF
    record containing only -all declares no authorized senders. This is a
    direct record check without SPF include expansion or inherited DMARC lookup.
    """
    try:
        if any(character in domain for character in "/?#:@[]"):
            raise ValueError("Supply a bare DNS domain without a scheme, path, or port.")
        (_, host, _), _ = _parse_url(f"https://{domain}")
        if re.fullmatch(r"[0-9.]+", host) or "." not in host:
            raise ValueError("Supply a fully qualified DNS domain rather than an IP address.")
        if not any(origin[1] == host for origin in _allowed_origins()):
            return {"ok": False, "error": "The domain is not authorized."}
    except ValueError as error:
        return {"ok": False, "error": str(error)}

    spf = _mail_txt(host, "spf1")
    spf["findings"], no_senders = _spf_findings(spf["records"])
    spf["declares_no_authorized_senders"] = no_senders
    dmarc = _mail_txt(f"_dmarc.{host}", "dmarc1")
    dmarc["findings"] = _dmarc_findings(dmarc["records"])

    mx, answers = _mail_query(host, "MX")
    mx["records"] = sorted(
        ({"preference": record.preference, "exchange": record.exchange.to_text()}
         for record in answers),
        key=lambda record: (record["preference"], record["exchange"]),
    )
    null_mx = mx["records"] == [{"preference": 0, "exchange": "."}]
    mx["declares_no_inbound_mail"] = null_mx
    mx["findings"] = (
        ["invalid_null_mx"]
        if not null_mx and any(record["exchange"] == "." for record in mx["records"])
        else []
    )

    return {
        "ok": all(result["status"] != "error" for result in (spf, dmarc, mx)),
        "domain": host,
        "spf": spf,
        "dmarc": dmarc,
        "mx": mx,
        "interpretation": "Assess missing records against the domain's intended email use.",
    }


def _score_object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _score_status(outcome: Any) -> str:
    if outcome is True:
        return "passed"
    if outcome is False:
        return "failed"
    return "unavailable"


def _score_headers(result: dict[str, Any]) -> list[tuple[str, Fraction | int, str]]:
    present = _score_object(result.get("present"))
    missing = result.get("missing")
    checks = []
    for header in SECURITY_HEADERS:
        outcome = None
        if result.get("ok") is True:
            values = present.get(header)
            if isinstance(values, list) and values and all(isinstance(value, str) for value in values):
                outcome = any(value.strip() for value in values)
            elif isinstance(missing, list) and header in missing:
                outcome = False
        checks.append((header, 5, _score_status(outcome)))
    return checks


def _score_tls(result: dict[str, Any]) -> list[tuple[str, Fraction | int, str]]:
    verified = result.get("ok") is True
    code = result.get("verification_code")
    verification_failed = result.get("ok") is False and type(code) is int
    days = result.get("days_remaining")
    hostname = result.get("hostname_valid")
    lifetime = days >= 30 if verified and type(days) is int else None
    if verification_failed and code == 10:
        lifetime = False  # OpenSSL reports an expired certificate.
    verification = _score_status(verified) if verified or verification_failed else "unavailable"
    return [
        ("certificate_verification", 15, verification),
        ("certificate_hostname", 5, _score_status(hostname if verified or verification_failed else None)),
        ("certificate_has_at_least_30_days_remaining", 5, _score_status(lifetime)),
    ]


def _score_https(result: dict[str, Any]) -> list[tuple[str, Fraction | int, str]]:
    if result.get("ok") is not True:
        result = {}
    https = _score_object(result.get("https"))
    http = _score_object(result.get("http"))
    available = https.get("available")
    if available is False and "error" in https and type(https.get("verification_code")) is not int:
        available = None  # A connection or lookup error is inconclusive.
    return [
        ("verified_https_available", 10, _score_status(available)),
        ("first_http_response_redirects_to_https", 10, _score_status(http.get("redirects_to_https"))),
    ]


def _score_cookies(result: dict[str, Any]) -> list[tuple[str, Fraction | int, str]]:
    attributes = ("Secure", "HttpOnly", "SameSite")
    cookies = result.get("cookies")
    if result.get("ok") is not True or not isinstance(cookies, list):
        return [(attribute, 5, "unavailable") for attribute in attributes]
    if not cookies:
        status = "not_applicable" if result.get("cookies_returned") is False else "unavailable"
        return [(attribute, 5, status) for attribute in attributes]

    checks = []
    weight = Fraction(5, len(cookies))
    for index, raw in enumerate(cookies, 1):
        cookie = _score_object(raw)
        outcomes = (None, None, None)
        if cookie.get("status") == "parsed":
            secure = cookie.get("secure")
            same_site = cookie.get("same_site")
            if same_site in ("lax", "strict"):
                same_site_ok = True
            elif same_site == "none":
                same_site_ok = secure
            else:
                missing = cookie.get("missing_attributes")
                findings = cookie.get("findings")
                explicitly_bad = (
                    (isinstance(missing, list) and "SameSite" in missing)
                    or (isinstance(findings, list) and "invalid_samesite" in findings)
                )
                same_site_ok = False if explicitly_bad else None
            outcomes = (secure, cookie.get("http_only"), same_site_ok)
        checks.extend(
            (f"cookie_{index}_{attribute}", weight, _score_status(outcome))
            for attribute, outcome in zip(attributes, outcomes, strict=True)
        )
    return checks


def _score_email(result: dict[str, Any]) -> list[tuple[str, Fraction | int, str]]:
    checks = []
    for name, weight in (("spf", 4), ("dmarc", 4), ("mx", 2)):
        record = _score_object(result.get(name))
        status = "unavailable"
        records = record.get("records")
        findings = record.get("findings")
        if record.get("status") in ("missing", "name_not_found"):
            status = "failed"
        elif record.get("status") == "present" and isinstance(records, list) and records:
            if name == "mx" and records == [{"preference": 0, "exchange": "."}]:
                status = "not_applicable"
            elif isinstance(findings, list):
                status = "failed" if findings else "passed"
        checks.append((name, weight, status))
    return checks


def _score_metrics(checks: list[tuple[str, Fraction | int, str]]) -> dict[str, Any]:
    possible = sum(weight for _, weight, _ in checks)
    applicable = sum(weight for _, weight, status in checks if status != "not_applicable")
    completed = sum(weight for _, weight, status in checks if status in ("passed", "failed"))
    earned = sum(weight for _, weight, status in checks if status == "passed")
    return {
        "budget_points": int(possible),
        "applicable_points": round(float(applicable), 2),
        "completed_points": round(float(completed), 2),
        "earned_points": round(float(earned), 2),
        "score": round(100 * float(earned / completed), 2) if completed else None,
        "coverage_percent": round(100 * float(completed / applicable), 2) if applicable else None,
    }


@mcp.tool(structured_output=True)
def calculate_security_score(results: dict[str, Any]) -> dict[str, Any]:
    """Summarize already collected security tool results for the same website.

    Invoke after the relevant checks have run. Map each original tool name to
    its structured result. Omitted checks are unavailable. This tool makes no
    network requests and uses only the supplied evidence.

    Headers (30): 5 each for the six nonempty headers reported by
    check_security_headers. Presence does not measure policy strength.
    TLS (25): 15 for certificate verification, 5 for hostname validity, and
    5 for at least 30 reported days remaining. An explicit expired certificate
    fails the lifetime check. Unverified certificate details remain unavailable.
    HTTPS (20): 10 for verified HTTPS availability and 10 for a first-hop HTTP
    redirect to HTTPS. An observed HTTPS redirect earns points even when its
    destination was out of scope, since the redirect check measures only the
    first response. Inconclusive connection errors are unavailable.
    Cookies (15): 5 each for Secure, HttpOnly, and recognized SameSite, divided
    equally among returned cookies. SameSite=None requires Secure. Malformed
    cookies are unavailable and a confirmed empty response is non-applicable.
    Email (10): 4 each for SPF and DMARC and 2 for MX. A published record with
    no reported findings earns full points. Missing records or findings earn
    zero, and lookup errors are unavailable. A null MX is non-applicable.
    Interpret missing mail records in light of the domain's intended use.

    Every completed failed check earns zero. The score is earned points divided
    by completed points, scaled to 100. Coverage is completed points divided
    by applicable points, also scaled to 100. Non-applicable checks are
    excluded from both denominators. Unavailable checks reduce coverage but
    have no effect on the normalized score. Zero denominators return null.
    """
    categories = {}
    weaknesses = []
    all_checks = []
    for category, tool, calculate in (
        ("http_security_headers", "check_security_headers", _score_headers),
        ("ssl_tls_certificate", "analyze_ssl_certificate", _score_tls),
        ("https_configuration", "check_https_configuration", _score_https),
        ("cookie_security", "check_cookie_security", _score_cookies),
        ("email_security_records", "analyze_email_security_records", _score_email),
    ):
        checks = calculate(_score_object(results.get(tool)))
        all_checks.extend(checks)
        categories[category] = {
            **_score_metrics(checks),
            "checks": [
                {
                    "check": check,
                    "status": status,
                    "weight_points": round(float(weight), 4),
                    "earned_points": round(float(weight), 4) if status == "passed" else 0,
                }
                for check, weight, status in checks
            ],
        }
        weaknesses.extend(
            {"category": category, "check": check}
            for check, _, status in checks if status == "failed"
        )
    overall = _score_metrics(all_checks)
    return {
        "overall_score": overall["score"],
        "coverage_percent": overall["coverage_percent"],
        "breakdown": {key: value for key, value in overall.items() if key.endswith("_points")},
        "category_scores": categories,
        "weaknesses": weaknesses,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
