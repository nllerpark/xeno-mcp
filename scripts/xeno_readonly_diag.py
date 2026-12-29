#!/usr/bin/env python3
"""XENO read-only diagnostics, Python 3.9+ standard library.

No refresh, authorization, deployment, config edits, or upstream write tools.
Only fixed public-metadata GETs, MCP discovery/read calls, and optional Cloudflare
control-plane / Zotero key-permission GETs are sent. Tokens stay in process memory.

Typical use:
  python3 scripts/xeno_readonly_diag.py --resource https://xeno.example/mcp \
      --repo . --probe --probe-connections

Credentials: hidden prompt, or XENO_DIAG_ACCESS_TOKEN / XENO_DIAG_CF_TOKEN /
XENO_DIAG_ZOTERO_KEY, according to the explicitly requested check.
Optional issued scope string: XENO_DIAG_SCOPES (never printed).
Never put a token in a command-line argument. No raw responses, exception text,
headers, tokens, session IDs, cursors, bibliographic data, or account data are
printed. JSONL output contains fixed classifications, bounded counts and flags.
Exit 0 means discovery completed; inspect each provider/connection event for
failures. It does not mean every provider or upstream permission is healthy.

Route verification is UNKNOWN unless optional authenticated Cloudflare reads
prove the endpoint mapping. A Worker name, publicOrigin, local SHA or successful
health check alone never establishes the serving Worker or deployed source SHA.
The operator must explicitly select the trusted HTTPS resource. This program
does not discover a token destination from remote metadata and refuses redirects.
"""
from __future__ import annotations

import argparse
import codecs
import getpass
import json
import math
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

PROVIDERS = ("crossref", "arxiv", "openalex", "semantic_scholar", "pubmed")
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
GRANT = re.compile(r"^(conn_[0-9a-f]{16}):g([1-9][0-9]*)\.([a-z][a-z0-9_-]{0,31})\.([a-z][a-z0-9_-]{0,31})$")
ALIAS = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
TOOL = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")
LIMIT = 2 * 1024 * 1024
TIMEOUT = 25
ERROR_CODES = frozenset((
    "egress_blocked", "egress_insecure_scheme", "egress_private_ip_blocked",
    "connection_credential_missing", "connection_token_expired", "connection_inactive",
    "connection_generation_mismatch", "connection_gen_mismatch", "scope_not_allowed",
    "insufficient_scope", "invalid_token", "unauthorized", "access_denied",
    "upstream_insufficient_scope", "upstream_unauthorized", "upstream_forbidden",
    "upstream_response_schema_mismatch", "unsupported_outbound_auth",
    "zotero_upstream_unauthorized", "zotero_rate_limited", "upstream_timeout",
    "upstream_network_error", "upstream_response_too_large", "internal_tool_error",
    "invalid_tool_arguments", "rate_limited", "timeout", "invalid_response",
    "network_error", "upstream_error", "forbidden", "auth_error", "http_error",
    "cooldown", "bad_schema", "provider_error", "blocked", "response_too_large",
    "credential_echo", "cancelled", "ok", "partial", "no_results", "all_failed",
    "zotero_backoff_active", "upstream_backoff_active", "zotero_notes_access_required",
    "stale_connection", "token_invalid_or_revoked", "academic_search_unavailable"
))
SERVICES = frozenset(("academic", "scholarly", "zotero", "clickup", "zenodo", "ms-todo", "ms-onenote"))


def integer(value: Any, low: int = 0, high: int = 2**31 - 1) -> Optional[int]:
    return value if type(value) is int and low <= value <= high else None


def retry_seconds(value: Any) -> Optional[int]:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 2**31 - 1:
        return None
    return math.ceil(value)


class Output:
    """Defence in depth; call sites still project allowlisted fields only."""
    def __init__(self) -> None:
        self.secrets: List[str] = []

    def protect(self, value: Optional[str]) -> None:
        if value:
            self.secrets.extend((value, quote(value, safe=""), json.dumps(value)[1:-1]))

    def emit(self, stage: str, **fields: Any) -> None:
        line = json.dumps({"stage": stage, **fields}, ensure_ascii=True, allow_nan=False)
        for value in sorted(set(self.secrets), key=len, reverse=True):
            if value:
                line = line.replace(value, "[REDACTED]")
        print(line, flush=True)


OUT = Output()


class Arguments(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's normal message can echo a mistakenly pasted credential.
        OUT.emit("arguments", error="invalid_arguments", see_help=True)
        raise SystemExit(2)


def hidden_value(env_name: str, prompt: str, required: bool) -> Optional[str]:
    value = os.environ.get(env_name)
    if value is None and required:
        if not sys.stdin.isatty():
            OUT.emit("credential", error="hidden_input_unavailable", configured=False)
            return None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                value = getpass.getpass(prompt)
        except (getpass.GetPassWarning, EOFError, OSError):
            OUT.emit("credential", error="hidden_input_unavailable", configured=False)
            return None
    OUT.protect(value)
    return value


def valid_token(value: Optional[str]) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", value) is not None and len(value) <= 8192


def resource_parts(resource: str) -> Tuple[str, str, bool]:
    u = urlsplit(resource)
    # The operator selects one exact canonical resource; metadata cannot redirect
    # its credential. Restrict this deployed-session diagnostic to HTTPS DNS names.
    hostname = u.hostname or ""
    dns_name = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (u.scheme != "https" or u.netloc != hostname or len(hostname) > 253 or
            re.fullmatch(dns_name, hostname) is None or u.query or u.fragment or
            re.fullmatch(r"/mcp(?:/c/conn_[0-9a-f]{16})?", u.path) is None):
        raise ValueError("invalid_resource")
    return "https://" + hostname, u.path, "/c/" in u.path


def safe_code(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value in ERROR_CODES else None


def auth_hint(headers: Any) -> Optional[str]:
    value = headers.get("WWW-Authenticate", "")[:8192]
    for code in ("invalid_token", "insufficient_scope", "invalid_request"):
        if re.search(r'\berror\s*=\s*"?' + re.escape(code) + r'\b', value):
            return code
    return None


def retry_header(headers: Any) -> Optional[int]:
    value = headers.get("Retry-After", "")
    if not isinstance(value, str) or len(value) > 100:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", value.strip()):
        return retry_seconds(float(value))
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            return None
        return retry_seconds(max(0.0, (date - datetime.now(timezone.utc)).total_seconds()))
    except (ValueError, TypeError, OverflowError):
        return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


@dataclass
class Reply:
    http: int = 0
    obj: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    auth: Optional[str] = None
    retry: Optional[int] = None
    session: Optional[str] = None


def matching_reply(obj: Any, rpc_id: Optional[int]) -> bool:
    return (isinstance(obj, dict) and (rpc_id is None or
            (obj.get("jsonrpc") == "2.0" and type(obj.get("id")) is int and obj["id"] == rpc_id)) and
            (rpc_id is None or "result" in obj or "error" in obj))


def read_body(response: Any, rpc_id: Optional[int], deadline: float) -> Tuple[Dict[str, Any], Optional[str]]:
    """Stop SSE at the matching JSON-RPC response, not at stream EOF."""
    sse = "text/event-stream" in response.headers.get("Content-Type", "").lower()
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    raw = bytearray()
    pending = ""
    read = getattr(response, "read1", response.read)
    while True:
        if time.monotonic() > deadline:
            return {}, "deadline"
        # urllib's socket timeout is otherwise renewed for every read. Keep the
        # remaining deadline when CPython exposes its standard HTTP socket.
        sock = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(max(0.001, deadline - time.monotonic()))
        chunk = read(65536)
        if not chunk:
            break
        raw.extend(chunk)
        if len(raw) > LIMIT:
            return {}, "response_limit"
        if sse:
            pending = (pending + decoder.decode(chunk)).replace("\r\n", "\n")
            while "\n\n" in pending:
                event, pending = pending.split("\n\n", 1)
                data = "\n".join(line[5:].lstrip(" ") for line in event.splitlines() if line.startswith("data:"))
                if not data:
                    continue
                try:
                    obj = json.loads(data)
                except (ValueError, RecursionError):
                    continue
                if matching_reply(obj, rpc_id):
                    return obj, None
    if not raw:
        return {}, None
    if sse:
        return {}, "matching_rpc_response_missing"
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        return {}, "invalid_json"
    return (obj, None) if matching_reply(obj, rpc_id) else ({}, "matching_rpc_response_missing")


class Transport:
    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def request(self, url: str, token: Optional[str] = None, body: Optional[dict] = None,
                session: Optional[str] = None, protocol: Optional[str] = None,
                rpc_id: Optional[int] = None, zotero_key: bool = False) -> Reply:
        headers = {"User-Agent": "XENO-readonly-diag/2.1",
                   "Accept": "application/json" if body is None else "application/json, text/event-stream"}
        if token:
            if zotero_key:
                if url != "https://api.zotero.org/keys/current" or body is not None or session or protocol:
                    return Reply(error="credential_destination_rejected")
                headers["Zotero-API-Key"] = token
                headers["Zotero-API-Version"] = "3"
            else:
                headers["Authorization"] = "Bearer " + token
        if session:
            headers["MCP-Session-Id"] = session
        if protocol:
            headers["MCP-Protocol-Version"] = protocol
        payload = None
        if body is not None:
            payload = json.dumps(body, allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        reply = Reply()
        deadline = time.monotonic() + TIMEOUT
        try:
            request = urllib.request.Request(url, data=payload, headers=headers,
                                             method="POST" if body is not None else "GET")
            try:
                response = self.opener.open(request, timeout=TIMEOUT)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                reply.http = int(response.code)
                reply.auth = auth_hint(response.headers)
                reply.retry = retry_header(response.headers)
                sid = response.headers.get("MCP-Session-Id")
                if isinstance(sid, str) and re.fullmatch(r"[\x21-\x7e]{1,4096}", sid):
                    reply.session = sid
                    OUT.protect(sid)
                if 300 <= reply.http < 400:
                    reply.error = "redirect_blocked"
                else:
                    reply.obj, reply.error = read_body(response, rpc_id, deadline)
        except (TimeoutError, OSError, urllib.error.URLError):
            reply.error = "network_or_timeout"
        except (UnicodeError, ValueError, RecursionError):
            reply.error = "invalid_response"
        except Exception:
            reply.error = "transport_failure"
        return reply


def zotero_key_access(transport: Transport, token: Optional[str], expected_user: Optional[str]) -> Dict[str, Any]:
    """Independent, opt-in upstream key-permission GET; never reads MCP vaults."""
    result: Dict[str, Any] = {"source": "direct_upstream_permission_read", "http": None,
                              "library": None, "notes": None, "write": None,
                              "expected_user_matches": None, "mcp_permissions_inferred": False}
    if not valid_token(token):
        return {**result, "error": "missing_or_malformed_upstream_key"}
    r = transport.request("https://api.zotero.org/keys/current", token, zotero_key=True)
    result.update(http=r.http, transport_error=r.error)
    if r.http != 200 or r.error is not None:
        return result
    raw_id = r.obj.get("userID")
    actual_id = str(raw_id) if type(raw_id) is int and raw_id > 0 else raw_id
    if not isinstance(actual_id, str) or re.fullmatch(r"[0-9]{1,20}", actual_id) is None:
        return {**result, "error": "key_identity_unrecognized"}
    if expected_user is not None:
        result["expected_user_matches"] = actual_id == expected_user
    access = r.obj.get("access")
    user = access.get("user") if isinstance(access, dict) else None
    if not isinstance(user, dict):
        return {**result, "error": "key_permissions_unrecognized"}
    for name in ("library", "notes", "write"):
        result[name] = user.get(name) if type(user.get(name)) is bool else None
    return result


def route_matches(pattern: Any, resource: str) -> Optional[bool]:
    """Conservative matcher for documented wildcard-host/path route shapes."""
    if not isinstance(pattern, str) or len(pattern) > 2048 or re.search(r"[\x00-\x20\x7f?#\[\]\\]", pattern):
        return None
    pattern = pattern if "://" in pattern else "https://" + pattern
    if not pattern.startswith(("https://", "http://")):
        return None
    scheme, rest = pattern.split("://", 1)
    hostname, slash, path = rest.partition("/")
    if not slash or not hostname or ":" in hostname or "@" in hostname:
        return None
    normalized = scheme + "://" + hostname.lower() + "/" + path
    return re.fullmatch(re.escape(normalized).replace(r"\*", ".*"), resource) is not None


def verify_route(transport: Transport, resource: str, account: Optional[str], zone: Optional[str],
                 expected: Optional[str], token: Optional[str]) -> Dict[str, Any]:
    base = {"status": "unknown", "source_revision_verified": False}
    if not all((account, zone, expected, token)):
        return {**base, "reason": "authenticated_route_evidence_not_supplied"}
    if not (re.fullmatch(r"[0-9a-f]{32}", account or "") and re.fullmatch(r"[0-9a-f]{32}", zone or "") and
            re.fullmatch(r"[A-Za-z0-9_-]{1,63}", expected or "") and valid_token(token)):
        return {**base, "reason": "invalid_route_inputs"}
    api = "https://api.cloudflare.com/client/v4"
    z = transport.request(api + "/zones/" + zone, token)
    zone_info = z.obj.get("result")
    hostname = urlsplit(resource).hostname or ""
    if z.http != 200 or z.obj.get("success") is not True or not isinstance(zone_info, dict):
        return {**base, "reason": "zone_read_unavailable", "control_plane_http": z.http}
    zname = zone_info.get("name")
    zaccount = zone_info.get("account")
    if (not isinstance(zname, str) or not isinstance(zaccount, dict) or zaccount.get("id") != account or
            not (hostname == zname or hostname.endswith("." + zname))):
        return {**base, "reason": "zone_identity_mismatch"}
    r = transport.request(api + "/zones/" + zone + "/workers/routes", token)
    if r.http != 200 or r.obj.get("success") is not True or not isinstance(r.obj.get("result"), list):
        return {**base, "reason": "routes_read_unavailable", "control_plane_http": r.http}
    matches = []
    for route in r.obj["result"]:
        if not isinstance(route, dict):
            return {**base, "reason": "unrecognized_route_record"}
        matched = route_matches(route.get("pattern"), resource)
        if matched is None:
            return {**base, "reason": "route_pattern_requires_review"}
        if matched:
            matches.append(route.get("script"))
    if matches:
        same = all(script == expected for script in matches)
        return {**base, "status": "verified" if same else "unknown", "mapping_kind": "zone_route",
                "reason": "all_matching_routes_agree" if same else "route_target_mismatch_or_ambiguity",
                "expected_worker_matches": same, "matching_routes": len(matches)}
    domains = []
    for page in range(1, 11):
        d = transport.request(api + "/accounts/" + account + "/workers/domains?page=" + str(page) + "&per_page=100", token)
        if d.http != 200 or d.obj.get("success") is not True or not isinstance(d.obj.get("result"), list):
            return {**base, "reason": "domains_read_unavailable", "control_plane_http": d.http}
        domains.extend(d.obj["result"])
        info = d.obj.get("result_info")
        if not isinstance(info, dict):
            # No pagination receipt cannot establish complete absence or uniqueness.
            return {**base, "reason": "domain_pagination_unconfirmed"}
        pages = integer(info.get("total_pages"), 1, 10)
        if pages is None:
            return {**base, "reason": "domain_pagination_unconfirmed"}
        if page >= pages:
            break
    else:
        return {**base, "reason": "domain_page_limit"}
    candidates = [d for d in domains if isinstance(d, dict) and d.get("hostname") == hostname]
    same = (len(candidates) == 1 and candidates[0].get("service") == expected and
            candidates[0].get("zone_id") == zone and candidates[0].get("environment") == "production")
    return {**base, "status": "verified" if same else "unknown", "mapping_kind": "custom_domain",
            "reason": "exact_domain_binding" if same else "domain_target_mismatch_or_ambiguity",
            "expected_worker_matches": same, "matching_domains": len(candidates)}


def scope_report(advertised: Any, issued: Optional[str]) -> Dict[str, Any]:
    known = isinstance(advertised, list) and len(advertised) <= 4096 and all(isinstance(x, str) and len(x) <= 256 for x in advertised)
    current = set(advertised) if known else set()
    supplied = set(issued.split()) if issued and len(issued) <= 65536 else set()
    parsed = [(s, GRANT.fullmatch(s) if len(s) <= 256 else None) for s in sorted(supplied)]
    generation_checks = []
    for scope, old in parsed:
        if old is None:
            continue
        newer = [int(m[2]) for s in current if (m := GRANT.fullmatch(s)) and
                 (m[1], m[3], m[4]) == (old[1], old[3], old[4])]
        service = old[3] if old[3] in SERVICES else "other"
        generation_checks.append({"service": service, "permission": old[4] if old[4] in ("read", "write") else "other",
                                  "issued_generation": int(old[2]), "advertised_generations": sorted(set(newer)),
                                  "issued_scope_advertised": scope in current if known else None,
                                  "older_generation_evidence": bool(scope not in current and newer and int(old[2]) < max(newer))})
    return {"advertised_scopes_known": known, "advertised_scope_count": len(current) if known else None,
            "issued_scopes_known": bool(supplied), "issued_scope_source": "operator_supplied" if supplied else "unknown",
            "issued_scopes_are_token_introspection": False,
            "all_supplied_scopes_advertised": supplied.issubset(current) if supplied and known else None,
            "unmatched_issued_scope_count": len(supplied - current) if supplied and known else None,
            "generation_checks": generation_checks,
            "reauthorization_candidate": any(x["older_generation_evidence"] for x in generation_checks)}


def tool_data(result: Any) -> Dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    data = result.get("structuredContent")
    if isinstance(data, dict):
        return data
    content = result.get("content")
    if isinstance(content, list):
        for item in content[:10]:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                try:
                    data = json.loads(item["text"])
                    if isinstance(data, dict):
                        return data
                except (ValueError, RecursionError):
                    pass
    return {}


def academic_arguments(tool: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or not isinstance(props.get("query"), dict):
        return None, []
    query = props["query"]
    if query.get("type") == "string":
        style = "flat"
    elif query.get("type") == "object" and isinstance(query.get("properties"), dict) and "search" in query["properties"]:
        style = "nested"
    else:
        return None, []
    provider_schema = props.get("providers")
    if provider_schema is None:
        return style + "_openalex_only", ["openalex"]
    if not isinstance(provider_schema, dict) or provider_schema.get("type") != "array":
        return None, []
    items = provider_schema.get("items")
    choices = items.get("enum") if isinstance(items, dict) else None
    if not isinstance(choices, list):
        return None, []
    return style, [p for p in PROVIDERS if p in choices]


def provider_report(data: dict, provider: str) -> Dict[str, Any]:
    base: Dict[str, Any] = {"provider": provider, "outcome": "unclassified", "provider_http": None,
                            "http_evidence": "not_exposed", "retry_after_seconds": None,
                            "rate_limit_origin": None, "record_count": None}
    reported = data.get("providers")
    if isinstance(reported, list):
        reports = [p for p in reported if isinstance(p, dict) and p.get("provider") == provider]
        if len(reports) == 1:
            report = reports[0]
            status = safe_code(report.get("status"))
            http = integer(report.get("httpStatus"), 100, 599)
            return {**base, "outcome": status or "unclassified", "provider_http": http,
                    "http_evidence": "adapter_reported" if http else "not_exposed",
                    "record_count": integer(report.get("resultCount")),
                    "retry_after_seconds": retry_seconds(report.get("retryAfterSeconds")),
                    "rate_limit_origin": "adapter_cooldown" if status == "cooldown" else
                                         "adapter_reports_upstream" if http == 429 else None}
    errors = data.get("errors")
    if isinstance(errors, list):
        errors = [e for e in errors if isinstance(e, dict) and e.get("provider") == provider]
        if len(errors) == 1:
            error = errors[0]
            http = integer(error.get("status"), 100, 599)
            return {**base, "outcome": safe_code(error.get("code")) or "unclassified", "provider_http": http,
                    "http_evidence": "adapter_reported" if http else "not_exposed",
                    "retry_after_seconds": retry_seconds(error.get("retryAfterSeconds")),
                    "rate_limit_origin": "upstream_or_adapter_unknown" if http == 429 else None}
        if errors:
            return {**base, "outcome": "ambiguous_provider_errors"}
    if reported == [provider] and isinstance(data.get("results"), list) and data.get("errors") == []:
        return {**base, "outcome": "ok" if data["results"] else "no_results", "record_count": len(data["results"])}
    return {**base, "tool_error": safe_code(data.get("error"))}


class Session:
    def __init__(self, transport: Transport, resource: str, token: str) -> None:
        self.transport, self.resource, self.token = transport, resource, token
        self.session: Optional[str] = None
        self.protocol: Optional[str] = None
        self.seq = 0
        self.failed = False
        self.auth_problem = False
        self.tool_failures = 0

    def rpc(self, method: str, params: Optional[dict] = None, notification: bool = False) -> Reply:
        if method not in ("initialize", "notifications/initialized", "tools/list", "tools/call"):
            raise ValueError("method_not_allowed")
        self.seq += 1
        body: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not notification:
            body["id"] = self.seq
        if params is not None:
            body["params"] = params
        reply = self.transport.request(self.resource, self.token, body, self.session, self.protocol,
                                       None if notification else self.seq)
        if method == "initialize":
            self.session = reply.session
        elif reply.session and self.session != reply.session:
            reply.error = "session_changed"
        error = reply.obj.get("error")
        result = reply.obj.get("result")
        code = integer(error.get("code"), -(2**31), 2**31 - 1) if isinstance(error, dict) else None
        self.tool_failures += int(isinstance(error, dict) or
                                  (isinstance(result, dict) and result.get("isError") is True))
        OUT.emit("mcp_rpc", method=method, http=reply.http, jsonrpc_error_code=code,
                 transport_error=reply.error, auth_hint=reply.auth, retry_after_seconds=reply.retry,
                 mcp_is_error=result.get("isError") is True if isinstance(result, dict) else None)
        self.auth_problem |= reply.http in (401, 403) or reply.auth in ("invalid_token", "insufficient_scope")
        self.failed |= reply.error is not None or reply.http in (0, 401, 403, 429) or reply.http >= 500
        return reply

    def start(self) -> bool:
        r = self.rpc("initialize", {"protocolVersion": PROTOCOLS[0], "capabilities": {},
                                    "clientInfo": {"name": "xeno-readonly-diag", "version": "2.1"}})
        result = r.obj.get("result")
        if r.http != 200 or r.error or not isinstance(result, dict) or result.get("protocolVersion") not in PROTOCOLS:
            OUT.emit("session", initialized=False, reason="initialize_or_protocol_failed")
            return False
        self.protocol = result["protocolVersion"]
        n = self.rpc("notifications/initialized", notification=True)
        ready = n.http in (200, 202, 204) and n.error is None
        OUT.emit("session", initialized=ready, protocol=self.protocol, session_id_present=self.session is not None)
        return ready

    def list_tools(self) -> Tuple[Dict[str, dict], bool]:
        tools: Dict[str, dict] = {}
        cursor = None
        seen = set()
        for _ in range(30):
            r = self.rpc("tools/list", {"cursor": cursor} if cursor else {})
            result = r.obj.get("result")
            if r.http != 200 or r.error or not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                return tools, False
            if len(result["tools"]) > 4096:
                return tools, False
            for tool in result["tools"]:
                name = tool.get("name") if isinstance(tool, dict) else None
                if not isinstance(name, str) or not TOOL.fullmatch(name) or name in tools:
                    return tools, False
                tools[name] = tool
            cursor = result.get("nextCursor")
            if cursor is None:
                return tools, True
            if not isinstance(cursor, str) or not 1 <= len(cursor) <= 16384 or cursor in seen:
                return tools, False
            OUT.protect(cursor)
            seen.add(cursor)
        return tools, False


def declared_read(tool: Dict[str, Any]) -> bool:
    annotations = tool.get("annotations")
    return (isinstance(annotations, dict) and annotations.get("readOnlyHint") is True and
            annotations.get("destructiveHint") is not True)


def zotero_read_arguments(tool: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return None
    query = props.get("query")
    nested = query.get("properties") if isinstance(query, dict) else None
    if isinstance(nested, dict) and "limit" in nested:
        return {"query": {"limit": 1}}
    if isinstance(props.get("q"), dict) and isinstance(props.get("limit"), dict):
        return {"q": "graphene", "limit": 1}
    return None


def connection_result_count(data: Dict[str, Any], provider: str) -> Optional[int]:
    inner = data.get("data")
    if provider == "zotero":
        rows = inner if isinstance(inner, list) else data.get("items")
    elif provider == "clickup":
        rows = inner.get("teams") if isinstance(inner, dict) else data.get("teams")
    else:
        return None
    return len(rows) if isinstance(rows, list) else None


def local_revision(repo: str) -> Dict[str, Any]:
    report: Dict[str, Any] = {"sha": None, "source_kind": "git_HEAD",
                              "tracked_changes_present": None, "untracked_files_checked": False,
                              "deployed_revision_verified": False}
    try:
        prefix = ["git", "--no-optional-locks", "-C", repo]
        revision = subprocess.run(prefix + ["rev-parse", "--verify", "HEAD"],
                                  capture_output=True, text=True, timeout=10, check=False)
        sha = revision.stdout.strip()
        if revision.returncode != 0 or re.fullmatch(r"[0-9a-f]{40,64}", sha) is None:
            return {**report, "error": "local_git_unavailable"}
        report["sha"] = sha
        status = subprocess.run(prefix + ["status", "--porcelain=v1", "--untracked-files=no"],
                                capture_output=True, text=True, timeout=10, check=False)
        if status.returncode == 0:
            report["tracked_changes_present"] = bool(status.stdout.strip())
    except Exception:
        report["error"] = "local_git_unavailable"
    return report


def probe_academic(session: Session, tools: Dict[str, dict], alias: str, isolated: bool) -> None:
    prefix = "" if isolated else alias + "__"
    candidates = [prefix + suffix for suffix in ("academic_search", "search_papers") if prefix + suffix in tools]
    if len(candidates) != 1:
        OUT.emit("academic_probe", skipped=True, reason="search_tool_missing_or_ambiguous")
        return
    name = candidates[0]
    if not declared_read(tools[name]):
        OUT.emit("academic_probe", skipped=True, reason="read_annotation_unconfirmed")
        return
    style, providers = academic_arguments(tools[name])
    if not style or not providers:
        OUT.emit("academic_probe", skipped=True, reason="input_schema_unrecognized")
        return
    OUT.emit("academic_probe", input_style=style, selected_providers=providers, automatic_retries=False)
    for provider in providers:
        nested = style.startswith("nested")
        arguments: Dict[str, Any] = {"query": {"search": "graphene", "page": 1, "per_page": 1}} if nested else {"query": "graphene", "limit": 1}
        if not style.endswith("_openalex_only"):
            arguments["providers"] = [provider]
        r = session.rpc("tools/call", {"name": name, "arguments": arguments})
        result = r.obj.get("result")
        OUT.emit("provider", mcp_http=r.http, mcp_is_error=result.get("isError") is True if isinstance(result, dict) else None,
                 **provider_report(tool_data(result), provider))
        if session.failed:
            break
        time.sleep(1.1)


def probe_connections(session: Session, tools: Dict[str, dict], zotero: str, clickup: List[str], isolated: bool) -> None:
    if isolated:
        OUT.emit("connection_probe", skipped=True, reason="use_unified_endpoint_for_named_connection_probes")
        return
    reads = [(zotero + "__zotero_search_items", "zotero")]
    reads += [(alias + "__clickup_get_authorized_teams", "clickup") for alias in clickup]
    for name, provider in reads:
        if session.failed:
            break
        if name not in tools:
            OUT.emit("connection_probe", provider=provider, alias=name.split("__")[0], discovered=False)
            continue
        if not declared_read(tools[name]):
            OUT.emit("connection_probe", provider=provider, discovered=True,
                     skipped=True, reason="read_annotation_unconfirmed")
            continue
        arguments = zotero_read_arguments(tools[name]) if provider == "zotero" else {}
        if arguments is None:
            OUT.emit("connection_probe", provider=provider, discovered=True,
                     skipped=True, reason="input_schema_unrecognized")
            continue
        r = session.rpc("tools/call", {"name": name, "arguments": arguments})
        result = r.obj.get("result")
        data = tool_data(result)
        OUT.emit("connection_probe", provider=provider, alias=name.split("__")[0], discovered=True,
                 mcp_http=r.http, mcp_is_error=result.get("isError") is True if isinstance(result, dict) else None,
                 adapter_reported_http=integer(data.get("status"), 100, 599),
                 tool_error=safe_code(data.get("error")),
                 unclassified_tool_error=data.get("error") is not None and safe_code(data.get("error")) is None,
                 retry_after_seconds=retry_seconds(data.get("retryAfterSeconds")),
                 mcp_retry_after_seconds=r.retry,
                 returned_item_count=connection_result_count(data, provider),
                 citation_metadata_present=isinstance(data.get("citationMetadata"), dict),
                 write_permission_verified=False)


def main(argv: Optional[List[str]] = None) -> int:
    parser = Arguments(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--resource", required=True,
                        help="exact trusted HTTPS MCP resource; credentials are sent only here")
    parser.add_argument("--alias", default="academic")
    parser.add_argument("--repo")
    parser.add_argument("--probe", action="store_true", help="one harmless scholarly query per selected provider")
    parser.add_argument("--probe-connections", action="store_true", help="Zotero read and ClickUp workspace reads only")
    parser.add_argument("--no-mcp", action="store_true", help="public metadata and opt-in route/key checks only; no MCP credential")
    parser.add_argument("--zotero-key-access", action="store_true", help="opt-in GET /keys/current with a separately supplied upstream key")
    parser.add_argument("--zotero-user-id", help="optional expected numeric Zotero user ID; output only an equality flag")
    parser.add_argument("--zotero-alias", default="zotero")
    parser.add_argument("--clickup-alias", action="append")
    parser.add_argument("--cf-account-id", help="optional non-secret account ID for authenticated route checks")
    parser.add_argument("--cf-zone-id", help="optional non-secret zone ID; its account/hostname are checked")
    parser.add_argument("--expected-worker", help="expected service name; never evidence by itself")
    args = parser.parse_args(argv)
    try:
        origin, path, isolated = resource_parts(args.resource)
    except (ValueError, TypeError):
        parser.error("invalid resource")
    clickup = args.clickup_alias or ["clickup"]
    if len(clickup) > 4 or any(not ALIAS.fullmatch(x) or "__" in x for x in [args.alias, args.zotero_alias, *clickup]):
        parser.error("invalid alias")
    if args.zotero_user_id is not None and re.fullmatch(r"[0-9]{1,20}", args.zotero_user_id) is None:
        parser.error("invalid user ID")
    OUT.emit("run", diagnostic_version="2.1", utc=datetime.now(timezone.utc).isoformat(),
             read_only=True, automatic_refresh=False, automatic_reauthorization=False,
             secrets_printed=False, writes_to_repository=False)
    if args.repo:
        OUT.emit("local_revision", **local_revision(args.repo))
    transport = Transport()
    if args.zotero_key_access:
        zotero_key = hidden_value("XENO_DIAG_ZOTERO_KEY", "Zotero upstream API key (hidden; permission GET only): ", True)
        OUT.emit("zotero_key_access", **zotero_key_access(transport, zotero_key, args.zotero_user_id))
    cf_required = bool(args.cf_account_id and args.cf_zone_id and args.expected_worker)
    cf_token = hidden_value("XENO_DIAG_CF_TOKEN", "Cloudflare read token (hidden): ", cf_required) if cf_required else None
    OUT.emit("deployment_route", **verify_route(transport, args.resource, args.cf_account_id,
                                                args.cf_zone_id, args.expected_worker, cf_token))
    meta = transport.request(origin + "/.well-known/oauth-protected-resource" + path)
    metadata_available = meta.http == 200 and meta.error is None and meta.obj.get("resource") == args.resource
    metadata_outcome = ("available" if metadata_available else "public_endpoint_denied" if meta.http in (401, 403) else
                        "public_http_error" if meta.http >= 400 else "metadata_unavailable_or_unrecognized")
    OUT.emit("resource_metadata", http=meta.http, transport_error=meta.error,
             http_role="public_metadata", available=metadata_available, outcome=metadata_outcome,
             resource_matches=meta.obj.get("resource") == args.resource if meta.http == 200 else None,
             authentication_evaluated=False, reauthorization_inferred=False,
             proves_token_grant=False, proves_worker_identity=False)
    issued = hidden_value("XENO_DIAG_SCOPES", "", False)
    report = scope_report(meta.obj.get("scopes_supported") if metadata_available else None, issued)
    OUT.emit("scope_comparison", **report)
    if args.no_mcp:
        OUT.emit("assessment", mcp_session_tested=False, public_metadata_available=metadata_available,
                 authentication_evaluated=False, reauthorization_inferred=False,
                 automatic_action="none", source_revision_verified=False)
        return 0 if metadata_available else 1
    token = hidden_value("XENO_DIAG_ACCESS_TOKEN", "Existing XENO access token (hidden; no refresh): ", True)
    if not valid_token(token):
        OUT.emit("credential", configured=False, error="missing_or_malformed_access_token")
        return 2
    session = Session(transport, args.resource, token)
    if not session.start():
        OUT.emit("assessment", authentication_review=session.auth_problem,
                 reauthorization_candidate=report["reauthorization_candidate"], automatic_action="none")
        return 1
    tools, complete = session.list_tools()
    prefix = "" if isolated else args.alias + "__"
    aliases = sorted({name.split("__")[0] for name in tools if "__" in name and
                      name.endswith(("__academic_search", "__search_papers"))})
    OUT.emit("discovery", complete=complete, total_tools=len(tools), expected_alias=args.alias,
             native_present=prefix + "academic_search" in tools, legacy_present=prefix + "search_papers" in tools,
             other_academic_aliases=aliases[:10], alias_to_connection_binding="not_introspected")
    if complete and not session.failed:
        if args.probe:
            probe_academic(session, tools, args.alias, isolated)
        if args.probe_connections:
            probe_connections(session, tools, args.zotero_alias, clickup, isolated)
    OUT.emit("assessment", tool_inventory_complete=complete, authentication_review=session.auth_problem,
             reauthorization_candidate=report["reauthorization_candidate"],
             tool_error_count=session.tool_failures,
             no_automatic_reauthorization=True, write_permissions_verified=False,
             same_token_as_chatgpt="not_established", source_revision_verified=False)
    return 0 if complete and not session.failed else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception:
        OUT.emit("fatal", error="diagnostic_failed_safely")
        raise SystemExit(1)
