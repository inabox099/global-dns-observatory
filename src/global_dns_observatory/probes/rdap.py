import hashlib
import ipaddress
import json
import logging
import socket
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx2
from pydantic import ValidationError

from global_dns_observatory.contracts.models import RDAPDNSSEC, RDAPHttpObservation, RDAPResult, Task, canonical, now

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 3600.0
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REDIRECTS = 3
MAX_OBSERVATIONS = 12
HTTP_TIMEOUT = 5.0
RDAP_TOTAL_TIMEOUT = 30.0
RDAP_MEDIA_TYPE = "application/rdap+json"
PUBLIC_V6 = ipaddress.IPv6Network("2000::/3")
SPECIAL_V6 = tuple(map(ipaddress.IPv6Network, ("2001::/23", "2002::/16")))
_rdap_request = ContextVar("rdap_http_request", default=False)


class _RDAPLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _rdap_request.get()


# HTTPX logs complete URLs, including query parameters; suppress only this request context.
logging.getLogger("httpx2").addFilter(_RDAPLogFilter())


class RDAPFailure(ValueError):
    pass


@dataclass(frozen=True)
class CachedBootstrap:
    url: str
    sha256: str
    data: dict[str, Any]
    fetched_at: datetime


class BootstrapCache:
    """Process-local, time-bounded copy of the IANA RDAP bootstrap registry."""

    def __init__(self, ttl: float = BOOTSTRAP_TTL) -> None:
        self.ttl = ttl
        self._lock = threading.Lock()
        self._entry: tuple[float, CachedBootstrap] | None = None

    def get(self) -> CachedBootstrap | None:
        with self._lock:
            if self._entry is None or time.monotonic() - self._entry[0] >= self.ttl:
                self._entry = None
                return None
            return self._entry[1]

    def put(self, entry: CachedBootstrap) -> None:
        with self._lock:
            self._entry = (time.monotonic(), entry)


BOOTSTRAP_CACHE = BootstrapCache()


def _is_json_content_type(value: str | None, *, bootstrap: bool = False) -> bool:
    if value is None:
        return False
    content_type = value.split(";", 1)[0].strip().lower()
    return content_type == "application/json" if bootstrap else content_type in {
        "application/json", RDAP_MEDIA_TYPE,
    }


def _public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if not address.is_global or address.is_multicast or address.is_reserved or address.is_unspecified:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return (address.ipv4_mapped is None and address.scope_id is None and address in PUBLIC_V6
                and not any(address in network for network in SPECIAL_V6))
    return True


def _safe_public_url(value: str) -> tuple[str, ...]:
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise RDAPFailure("unsafe_url") from exc
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None
            or port not in (None, 443) or parts.fragment):
        raise RDAPFailure("unsafe_url")
    try:
        resolved = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RDAPFailure("host_resolution_failed") from exc
    addresses = []
    for item in resolved:
        address = item[4][0]
        if not isinstance(address, str):
            raise RDAPFailure("host_resolution_failed")
        if not _public_address(address):
            raise RDAPFailure("non_public_destination")
        addresses.append(address)
    if not addresses:
        raise RDAPFailure("host_resolution_failed")
    return tuple(dict.fromkeys(addresses))


class PublicHTTPTransport(httpx2.HTTPTransport):
    """Connect to the validated IP, preserving the original HTTPS host and SNI."""

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        addresses = request.extensions.get("gdo_public_addresses")
        if not isinstance(addresses, tuple) or not addresses or not all(
            isinstance(address, str) and _public_address(address) for address in addresses
        ):
            raise RDAPFailure("missing_public_addresses")
        original_url = request.url
        original_sni = request.extensions.get("sni_hostname")
        timeouts = request.extensions.get("timeout", {})
        original_timeout = timeouts.get("connect")
        deadline = time.monotonic() + original_timeout if isinstance(original_timeout, (float, int)) else None
        request.extensions["sni_hostname"] = original_url.host
        last_error: httpx2.ConnectError | httpx2.ConnectTimeout | None = None
        try:
            for index, address in enumerate(addresses):
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 and last_error is not None:
                        raise last_error
                    timeouts["connect"] = max(0.001, remaining / (len(addresses) - index))
                request.url = original_url.copy_with(host=address)
                try:
                    return super().handle_request(request)
                except (httpx2.ConnectError, httpx2.ConnectTimeout) as exc:
                    last_error = exc
            if last_error is not None:
                raise last_error
            raise RDAPFailure("host_resolution_failed")
        finally:
            request.url = original_url
            if original_sni is None:
                request.extensions.pop("sni_hostname", None)
            else:
                request.extensions["sni_hostname"] = original_sni
            if original_timeout is not None:
                timeouts["connect"] = original_timeout


def _evidence_url(value: str) -> str:
    parsed = urlsplit(value)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _request(
    client: httpx2.Client,
    url: str,
    stage: Literal["bootstrap", "registry", "registrar"],
    observations: list[RDAPHttpObservation],
    deadline: float,
) -> tuple[int, bytes, dict[str, str], str]:
    redirects = 0
    current = url
    headers = {
        "Accept": "application/json" if stage == "bootstrap" else RDAP_MEDIA_TYPE,
        "User-Agent": "Global-DNS-Observatory/0.1",
    }
    while True:
        if len(observations) >= MAX_OBSERVATIONS:
            raise RDAPFailure("http_attempt_budget")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RDAPFailure("http_deadline")
        addresses = _safe_public_url(current)
        log_context = _rdap_request.set(True)
        try:
            with client.stream(
                "GET", current, headers=headers, follow_redirects=False, timeout=min(HTTP_TIMEOUT, remaining),
                extensions={"gdo_public_addresses": addresses},
            ) as response:
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise RDAPFailure("response_size_limit")
                    body.extend(chunk)
                response_headers = {
                    key: response.headers[key]
                    for key in ("content-type", "cache-control", "expires", "retry-after", "location")
                    if key in response.headers
                }
                data = bytes(body)
                status_code = response.status_code
        except httpx2.HTTPError as exc:
            raise RDAPFailure(f"http_error:{type(exc).__name__}") from exc
        except OSError as exc:
            raise RDAPFailure(f"network_error:{type(exc).__name__}") from exc
        finally:
            _rdap_request.reset(log_context)
        location = response_headers.get("location")
        observations.append(RDAPHttpObservation(
            stage=stage, url=_evidence_url(current), status_code=status_code,
            content_type=response_headers.get("content-type"),
            response_bytes=len(data), response_sha256=hashlib.sha256(data).hexdigest(),
            redirects=[], cache_control=response_headers.get("cache-control"),
            expires=response_headers.get("expires"), retry_after=response_headers.get("retry-after"),
        ))
        if status_code not in {301, 302, 303, 307, 308} or not location:
            return status_code, data, response_headers, current
        if redirects >= MAX_REDIRECTS:
            raise RDAPFailure("redirect_limit")
        next_url = urljoin(current, location)
        _safe_public_url(next_url)
        current = next_url
        observations[-1].redirects = [_evidence_url(current)]
        redirects += 1


def _domain_service(data: dict[str, Any], domain: str) -> str | None:
    labels = domain.rstrip(".").lower().split(".")
    services = data.get("services")
    if not isinstance(services, list):
        return None
    candidates: list[tuple[int, str]] = []
    for service in services:
        if (not isinstance(service, list) or len(service) != 2 or not isinstance(service[0], list)
                or not isinstance(service[1], list)):
            continue
        for suffix in service[0]:
            if not isinstance(suffix, str):
                continue
            canonical_suffix = suffix.lower().strip(".")
            if labels[-len(canonical_suffix.split(".")):] == canonical_suffix.split("."):
                candidates.extend(
                    (len(canonical_suffix.split(".")), url)
                    for url in service[1] if isinstance(url, str) and url.startswith("https://")
                )
    return max(candidates, default=(0, None))[1]


def _safe_list(value: Any, key: str) -> list[str]:
    result = value.get(key, []) if isinstance(value, dict) else []
    if not isinstance(result, list):
        return []
    return [str(item)[:255] for item in result if isinstance(item, (str, int))]


def _nameservers(data: dict[str, Any]) -> list[str]:
    values = data.get("nameservers", [])
    if not isinstance(values, list):
        return []
    result = []
    for item in values:
        if isinstance(item, dict):
            name = item.get("ldhName") or item.get("unicodeName")
            if not isinstance(name, str):
                continue
            try:
                result.append(canonical(name.rstrip(".").encode("idna").decode("ascii")))
            except (ValueError, UnicodeError):
                continue
    return list(dict.fromkeys(result))[:128]


def _secure_dns(data: dict[str, Any]) -> RDAPDNSSEC | None:
    raw = data.get("secureDNS")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise RDAPFailure("invalid_secure_dns")
    fields: dict[str, Any] = {
        target: raw[source] for source, target in (
            ("zoneSigned", "zone_signed"), ("delegationSigned", "delegation_signed"),
            ("maxSigLife", "max_sig_life"),
        ) if source in raw
    }
    for source, target, mapping in (
        ("dsData", "ds_data", {"keyTag": "key_tag", "algorithm": "algorithm",
                             "digestType": "digest_type", "digest": "digest"}),
        ("keyData", "key_data", {"flags": "flags", "protocol": "protocol",
                               "algorithm": "algorithm", "publicKey": "public_key"}),
    ):
        if source not in raw:
            continue
        entries = raw[source]
        if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
            raise RDAPFailure("invalid_secure_dns")
        fields[target] = [{destination: entry[key] for key, destination in mapping.items() if key in entry}
                          for entry in entries]
    try:
        return RDAPDNSSEC.model_validate(fields)
    except ValidationError as exc:
        raise RDAPFailure("invalid_secure_dns") from exc


def _event_list(data: dict[str, Any]) -> list[dict[str, str]]:
    events = data.get("events", [])
    if not isinstance(events, list):
        return []
    return [
        {"action": event["eventAction"][:100], "date": event["eventDate"][:64]}
        for event in events[:32]
        if isinstance(event, dict) and isinstance(event.get("eventAction"), str)
        and isinstance(event.get("eventDate"), str)
    ]


def _registrar_entity(data: dict[str, Any]) -> dict[str, Any] | None:
    entities = data.get("entities", [])
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles", [])
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        name = None
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for property_name in ("org", "fn"):
                for entry in vcard[1]:
                    if not isinstance(entry, list) or len(entry) < 4 or entry[0] != property_name:
                        continue
                    value = entry[3]
                    if isinstance(value, list) and all(isinstance(part, str) for part in value):
                        value = " ".join(value)
                    if isinstance(value, str) and value.strip():
                        name = value.strip()
                        break
                if name:
                    break
        iana_id = None
        public_ids = entity.get("publicIds", [])
        if isinstance(public_ids, list):
            for item in public_ids:
                if isinstance(item, dict) and "IANA Registrar ID" in str(item.get("type", "")):
                    iana_id = str(item.get("identifier", ""))[:64] or None
        link = None
        links = entity.get("links", [])
        if isinstance(links, list):
            link = next((
                item["href"] for item in links
                if isinstance(item, dict) and item.get("rel") == "related"
                and "rdap" in str(item.get("type", "")).lower()
                and isinstance(item.get("href"), str)
            ), None)
        return {
            "handle": str(entity.get("handle", ""))[:255] or None,
            "name": name[:255] if name else None,
            "iana_id": iana_id,
            "related": link,
        }
    return None


def lookup_rdap(target: str, client: httpx2.Client | None = None, cache: "BootstrapCache | None" = None) -> RDAPResult:
    target = canonical(target)
    started_at = now()
    deadline = time.monotonic() + RDAP_TOTAL_TIMEOUT
    observations: list[RDAPHttpObservation] = []
    bootstrap_digest = None
    bootstrap_url = BOOTSTRAP_URL
    bootstrap_fetched_at = None
    owned_client = client is None
    # Only the production client path shares the process-wide cache; injected clients stay hermetic.
    if cache is None and owned_client:
        cache = BOOTSTRAP_CACHE
    cached = cache.get() if cache is not None else None
    http = client or httpx2.Client(
        timeout=HTTP_TIMEOUT, follow_redirects=False, max_redirects=0, trust_env=False,
        transport=PublicHTTPTransport(trust_env=False, limits=httpx2.Limits(max_connections=1, max_keepalive_connections=0)),
        headers={"Accept": RDAP_MEDIA_TYPE, "User-Agent": "Global-DNS-Observatory/0.1"},
    )
    verdict: str = "error"
    completeness: str = "partial"
    reason = "rdap_error"
    registry: dict[str, Any] = {}
    registrar: dict[str, Any] = {}
    service_url = None
    try:
        bootstrap_data = None
        if cached is not None:
            bootstrap_url, bootstrap_digest, bootstrap_data = cached.url, cached.sha256, cached.data
            bootstrap_fetched_at = cached.fetched_at
        else:
            status, body, _, final_url = _request(http, bootstrap_url, "bootstrap", observations, deadline)
            bootstrap_url = final_url
            if status == 429:
                verdict, reason = "rate_limited", "bootstrap_rate_limited"
            elif status != 200:
                reason = f"bootstrap_http_{status}"
            elif not _is_json_content_type(observations[-1].content_type, bootstrap=True):
                reason = "bootstrap_invalid_content_type"
            else:
                bootstrap_digest = hashlib.sha256(body).hexdigest()
                bootstrap_data = json.loads(body)
                if not isinstance(bootstrap_data, dict):
                    raise RDAPFailure("invalid_bootstrap")
                observations[-1].parsed_summary = {
                    "service_count": len(bootstrap_data.get("services", []))
                    if isinstance(bootstrap_data.get("services"), list) else 0,
                }
                bootstrap_fetched_at = now()
                if cache is not None:
                    cache.put(CachedBootstrap(bootstrap_url, bootstrap_digest, bootstrap_data, bootstrap_fetched_at))
        if bootstrap_data is not None:
            service_url = _domain_service(bootstrap_data, target)
            if service_url is None:
                verdict, reason = "unsupported_bootstrap", "no_domain_service"
            else:
                url = urljoin(service_url.rstrip("/") + "/", "domain/" + quote(target.rstrip("."), safe=""))
                status, body, _, _ = _request(http, url, "registry", observations, deadline)
                if status == 404:
                    verdict, completeness, reason = "not_found", "complete", "registry_not_found"
                elif status == 429:
                    verdict, reason = "rate_limited", "registry_rate_limited"
                elif status == 200:
                    if not _is_json_content_type(observations[-1].content_type):
                        raise RDAPFailure("registry_invalid_content_type")
                    domain = json.loads(body)
                    if not isinstance(domain, dict):
                        raise RDAPFailure("invalid_registry_json")
                    registrar = _registrar_entity(domain) or {}
                    observations[-1].parsed_summary = {
                        "object_class": str(domain.get("objectClassName", ""))[:64],
                        "handle": str(domain.get("handle", ""))[:255],
                        "registrar_entity_found": bool(registrar),
                    }
                    registry = {
                        "handle": str(domain.get("handle", ""))[:255] or None,
                        "status": _safe_list(domain, "status"),
                        "events": _event_list(domain),
                        "nameservers": _nameservers(domain),
                    }
                    verdict, completeness, reason = "found", "complete", "registry_found"
                    registry["secure_dns"] = _secure_dns(domain)
                    related = registrar.get("related")
                    if isinstance(related, str):
                        status, body, _, _ = _request(http, related, "registrar", observations, deadline)
                        if status == 429:
                            verdict, completeness, reason = "rate_limited", "partial", "registrar_rate_limited"
                        elif status == 200:
                            if not _is_json_content_type(observations[-1].content_type):
                                raise RDAPFailure("registrar_invalid_content_type")
                            registrar_data = json.loads(body)
                            if not isinstance(registrar_data, dict):
                                raise RDAPFailure("invalid_registrar_json")
                            observations[-1].parsed_summary = {
                                "object_class": str(registrar_data.get("objectClassName", ""))[:64],
                                "handle": str(registrar_data.get("handle", ""))[:255],
                            }
                            registrar = {
                                **registrar,
                                "status": _safe_list(registrar_data, "status"),
                                "events": _event_list(registrar_data),
                            }
                        else:
                            completeness, reason = "partial", f"registrar_http_{status}"
                    else:
                        completeness, reason = "partial", "registrar_related_link_unavailable"
                else:
                    reason = f"registry_http_{status}"
    except (RDAPFailure, json.JSONDecodeError, UnicodeDecodeError) as exc:
        if verdict == "found":
            verdict, completeness = "partial", "partial"
        reason = str(exc) if isinstance(exc, RDAPFailure) else "invalid_json"
    finally:
        if owned_client:
            http.close()
    return RDAPResult(
        target=target, completeness=completeness, verdict=verdict, reason=reason,
        lookup_subject=target,
        bootstrap_url=bootstrap_url, bootstrap_sha256=bootstrap_digest,
        bootstrap_fetched_at=bootstrap_fetched_at, bootstrap_cached=cached is not None,
        registry_handle=registry.get("handle"),
        registry_status=registry.get("status", []), registry_events=registry.get("events", []),
        dns_nameservers=registry.get("nameservers", []), secure_dns=registry.get("secure_dns"),
        registrar_name=registrar.get("name"),
        registrar_handle=registrar.get("handle"), registrar_iana_id=registrar.get("iana_id"),
        registrar_status=registrar.get("status", []), registrar_events=registrar.get("events", []),
        observations=observations, attempt_count=len(observations), started_at=started_at, finished_at=now(),
    )


def run_rdap(task: Task, client: httpx2.Client | None = None, cache: "BootstrapCache | None" = None) -> RDAPResult:
    if task.probe_type != "rdap_enrich" or task.policy_scope is not None:
        raise ValueError("RDAP enrichment requires an unscoped rdap_enrich task")
    return lookup_rdap(task.target, client, cache)
