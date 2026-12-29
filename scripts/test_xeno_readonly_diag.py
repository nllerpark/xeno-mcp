"""Offline regression tests; no real credentials or external requests."""
import contextlib
import io
import json
import os
import subprocess
import time
import unittest
import urllib.error
from email.message import Message
from unittest.mock import patch
import xeno_readonly_diag as d

RESOURCE = "https://xeno.example/mcp"
ACCOUNT, ZONE = "a" * 32, "b" * 32
WORKER = "xeno-test-worker"
SECRET = "SYNTHETIC_TOKEN_ONLY-not-a-real-secret"
CONN = "conn_0123456789abcdef"

class Body:
    def __init__(self, chunks, status=200, content_type="application/json", headers=None):
        self.chunks, self.code, self.reads = iter(chunks), status, 0
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        for key, value in (headers or {}).items(): self.headers[key] = value
    def read(self, size):
        self.reads += 1
        value = next(self.chunks, b"")
        if isinstance(value, Exception): raise value
        return value
    read1 = read
    def __enter__(self): return self
    def __exit__(self, *args): return False

class FakeTransport:
    def __init__(self, replies): self.replies, self.calls = iter(replies), []
    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return next(self.replies)

def reply(obj, http=200, error=None): return d.Reply(http=http, obj=obj, error=error)
def api(result, info=None):
    value = {"success": True, "result": result}
    if info is not None: value["result_info"] = info
    return reply(value)
def route_replies(worker=WORKER, routes=None, environment="production"):
    return [api({"name": "example", "account": {"id": ACCOUNT}}), api(routes or []),
            api([{"hostname": "xeno.example", "service": worker, "zone_id": ZONE,
                  "environment": environment}], {"total_pages": 1})]

class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.capture = contextlib.redirect_stdout(self.output)
        self.capture.__enter__()
    def tearDown(self): self.capture.__exit__(None, None, None)

    def test_endpoint_validation(self):
        self.assertEqual(d.resource_parts(RESOURCE), ("https://xeno.example", "/mcp", False))
        self.assertEqual(d.resource_parts("https://my-instance.example.org/mcp/c/" + CONN),
                         ("https://my-instance.example.org", "/mcp/c/" + CONN, True))
        for value in ["http://xeno.example/mcp", RESOURCE + "?token=" + SECRET,
                      RESOURCE + "#" + SECRET, "https://" + SECRET + "@xeno.example/mcp",
                      "https://xeno.example:443/mcp", "https://127.0.0.1/mcp", "https://localhost/mcp", "https://xeno.example./mcp",
                      "https://xeno.example/path/mcp", "https://XENO.example/mcp"]:
            with self.assertRaises(ValueError): d.resource_parts(value)

    def test_resource_must_be_explicit(self):
        with patch.object(d, "Transport") as transport, self.assertRaises(SystemExit):
            d.main(["--no-mcp"])
        transport.assert_not_called()

    def test_read_probes_require_read_only_annotation(self):
        transport = FakeTransport([])
        tools = {"academic__search_papers": {}, "zotero__zotero_search_items": {},
                 "clickup__clickup_get_authorized_teams": {"annotations": {"readOnlyHint": False}}}
        session = d.Session(transport, RESOURCE, SECRET)
        d.probe_academic(session, tools, "academic", False)
        d.probe_connections(session, tools, "zotero", ["clickup"], False)
        self.assertEqual(transport.calls, [])
        self.assertIn("read_annotation_unconfirmed", self.output.getvalue())
        self.assertFalse(d.declared_read({"annotations": {"readOnlyHint": True, "destructiveHint": True}}))

    def test_zotero_flat_and_nested_schemas(self):
        flat = {"inputSchema": {"properties": {"q": {"type": "string"}, "limit": {"type": "integer"}}}}
        nested = {"inputSchema": {"properties": {"query": {"properties": {"limit": {"type": "integer"}}}}}}
        self.assertEqual(d.zotero_read_arguments(flat), {"q": "graphene", "limit": 1})
        self.assertEqual(d.zotero_read_arguments(nested), {"query": {"limit": 1}})
        self.assertIsNone(d.zotero_read_arguments({}))

    def test_unrecognized_zotero_schema_is_not_called(self):
        transport = FakeTransport([])
        tool = {"annotations": {"readOnlyHint": True}}
        d.probe_connections(d.Session(transport, RESOURCE, SECRET),
                            {"zotero__zotero_search_items": tool}, "zotero", [], False)
        self.assertEqual(transport.calls, [])
        self.assertIn("input_schema_unrecognized", self.output.getvalue())

    def test_jsonrpc_tool_error_is_counted(self):
        transport = FakeTransport([reply({"error": {"code": -32602, "message": SECRET}})])
        session = d.Session(transport, RESOURCE, SECRET)
        session.rpc("tools/call", {"name": "zotero__zotero_search_items", "arguments": {}})
        self.assertEqual(session.tool_failures, 1)
        self.assertNotIn(SECRET, self.output.getvalue())

    def test_provider_specific_connection_counts(self):
        self.assertEqual(d.connection_result_count({"items": [{"private_title": SECRET}]}, "zotero"), 1)
        self.assertEqual(d.connection_result_count({"data": [{}, {}]}, "zotero"), 2)
        self.assertEqual(d.connection_result_count({"data": {"teams": [{}]}}, "clickup"), 1)
        self.assertEqual(d.connection_result_count({"teams": []}, "clickup"), 0)
        self.assertIsNone(d.connection_result_count({"data": []}, "clickup"))
        self.assertIsNone(d.connection_result_count({"items": []}, "unknown"))

    def test_head_revision_does_not_claim_clean_worktree_or_deployment(self):
        revision = subprocess.CompletedProcess([], 0, "a" * 40 + "\n", SECRET)
        changed = subprocess.CompletedProcess([], 0, " M private-path.txt\n", SECRET)
        with patch.object(d.subprocess, "run", side_effect=[revision, changed]) as run:
            result = d.local_revision("/synthetic-repo")
        self.assertEqual(result["sha"], "a" * 40)
        self.assertTrue(result["tracked_changes_present"])
        self.assertFalse(result["untracked_files_checked"])
        self.assertFalse(result["deployed_revision_verified"])
        self.assertNotIn("private-path", json.dumps(result))
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertTrue(all("--no-optional-locks" in call.args[0] for call in run.call_args_list))
        with patch.object(d.subprocess, "run", side_effect=[revision, OSError(SECRET)]):
            result = d.local_revision("/synthetic-repo")
        self.assertEqual(result["sha"], "a" * 40)
        self.assertIsNone(result["tracked_changes_present"])

    def test_connection_cooldown_and_unknown_error_projection(self):
        tools = {"clickup__clickup_get_authorized_teams": {"annotations": {"readOnlyHint": True}}}
        for code in ("upstream_backoff_active", "stale_connection", "zotero_notes_access_required", SECRET):
            transport = FakeTransport([reply({"result": {"isError": True,
                "structuredContent": {"error": code, "retryAfterSeconds": 12.1}}})])
            d.probe_connections(d.Session(transport, RESOURCE, SECRET), tools, "zotero", ["clickup"], False)
        events = [json.loads(line) for line in self.output.getvalue().splitlines()]
        found = [x for x in events if x["stage"] == "connection_probe" and x["discovered"]]
        self.assertEqual(len(found), 4)
        self.assertEqual([x["tool_error"] for x in found[:3]],
                         ["upstream_backoff_active", "stale_connection", "zotero_notes_access_required"])
        self.assertTrue(all(x["retry_after_seconds"] == 13 for x in found))
        self.assertTrue(found[-1]["unclassified_tool_error"])
        self.assertNotIn(SECRET, self.output.getvalue())

    def test_argparse_does_not_echo_a_pasted_token(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
            d.main(["--access-token", SECRET])
        self.assertNotIn(SECRET, self.output.getvalue() + errors.getvalue())

    def test_hidden_input_refuses_echo_fallback(self):
        with patch.dict(os.environ, {}, clear=True), patch("sys.stdin.isatty", return_value=False), patch("getpass.getpass") as ask:
            self.assertIsNone(d.hidden_value("XENO_DIAG_ACCESS_TOKEN", "token", True))
            ask.assert_not_called()

    def test_token_is_not_silently_trimmed(self):
        self.assertTrue(d.valid_token(SECRET))
        for token in [" " + SECRET, SECRET + "\n", "Bearer " + SECRET, "", None]:
            self.assertFalse(d.valid_token(token))

    def test_output_redaction(self):
        out = d.Output()
        out.protect("fake/key+value")
        out.emit("test", field="fake/key+value", other="fake%2Fkey%2Bvalue")
        text = self.output.getvalue()
        self.assertNotIn("fake/key+value", text)
        self.assertNotIn("fake%2Fkey%2Bvalue", text)

    def test_http_error_body_and_auth_classification(self):
        headers = Message()
        headers["Content-Type"] = "application/json"
        headers["WWW-Authenticate"] = 'Bearer error="insufficient_scope", token="' + SECRET + '"'
        body = io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": SECRET}}).encode())
        error = urllib.error.HTTPError(RESOURCE, 403, SECRET, headers, body)
        transport = d.Transport()
        with patch.object(transport.opener, "open", side_effect=error):
            result = transport.request(RESOURCE, SECRET, {"id": 1}, rpc_id=1)
        self.assertEqual((result.http, result.auth), (403, "insufficient_scope"))
        self.assertEqual(result.obj["error"]["code"], -32001)
        self.assertNotIn(SECRET, self.output.getvalue())

    def test_truthful_client_user_agent_and_accept_headers(self):
        transport = d.Transport()
        response = Body([b"{}"])
        with patch.object(transport.opener, "open", return_value=response) as opened:
            transport.request("https://xeno.example/.well-known/oauth-protected-resource/mcp")
        request = opened.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "XENO-readonly-diag/2.1")
        self.assertEqual(request.get_header("Accept"), "application/json")
        response = Body([b'{"jsonrpc":"2.0","id":1,"result":{}}'])
        with patch.object(transport.opener, "open", return_value=response) as opened:
            transport.request(RESOURCE, SECRET, {"id": 1}, rpc_id=1)
        self.assertEqual(opened.call_args.args[0].get_header("Accept"), "application/json, text/event-stream")

    def test_public_metadata_denial_is_not_token_authentication(self):
        transport = FakeTransport([reply({"resource": RESOURCE, "scopes_supported": [CONN + ":g2.zotero.write"]}, 403)])
        with patch.dict(os.environ, {}, clear=True), patch.object(d, "Transport", return_value=transport):
            self.assertEqual(d.main(["--resource", RESOURCE, "--no-mcp"]), 1)
        events = [json.loads(line) for line in self.output.getvalue().splitlines()]
        metadata = next(x for x in events if x["stage"] == "resource_metadata")
        self.assertEqual(metadata["outcome"], "public_endpoint_denied")
        self.assertFalse(metadata["authentication_evaluated"])
        self.assertFalse(next(x for x in events if x["stage"] == "scope_comparison")["advertised_scopes_known"])
        assessment = next(x for x in events if x["stage"] == "assessment")
        self.assertFalse(assessment["mcp_session_tested"])
        self.assertFalse(assessment["reauthorization_inferred"])
        self.assertEqual(len(transport.calls), 1)

    def test_redirect_is_neither_followed_nor_read(self):
        response = Body([RuntimeError(SECRET)], status=302, headers={"Location": "https://evil.example/?token=" + SECRET})
        transport = d.Transport()
        with patch.object(transport.opener, "open", return_value=response): result = transport.request(RESOURCE, SECRET)
        self.assertEqual(result.error, "redirect_blocked")
        self.assertEqual(response.reads, 0)

    def test_exception_text_is_not_reported(self):
        transport = d.Transport()
        with patch.object(transport.opener, "open", side_effect=RuntimeError(SECRET)): result = transport.request(RESOURCE, SECRET)
        self.assertEqual(result.error, "transport_failure")
        self.assertNotIn(SECRET, self.output.getvalue())

    def test_multiline_sse_stops_at_matching_id(self):
        chunks = [b': heartbeat\r', b'\n\r\n',
                  b'data: {"jsonrpc":"2.0","id":9,"result":{}}\r\n\r\n',
                  b'data: {"jsonrpc":"2.0",\r\ndata: "id":1,"result":{"tools":[]}}\r',
                  b'\n\r\n', RuntimeError("stream still open")]
        response = Body(chunks, content_type="text/event-stream")
        obj, error = d.read_body(response, 1, time.monotonic() + 5)
        self.assertIsNone(error)
        self.assertEqual(obj["id"], 1)
        self.assertEqual(response.reads, 5)

    def test_wrong_or_boolean_rpc_id_rejected(self):
        for value in [{"jsonrpc": "2.0", "id": True, "result": {}}, {"jsonrpc": "2.0", "id": 2, "result": {}}, {"id": 1, "result": {}}]:
            self.assertFalse(d.matching_reply(value, 1))

    def test_size_limit_and_deadline(self):
        self.assertEqual(d.read_body(Body([b"x" * (d.LIMIT + 1)]), None, time.monotonic() + 5)[1], "response_limit")
        response = Body([b"{}"])
        self.assertEqual(d.read_body(response, None, time.monotonic() - 1)[1], "deadline")
        self.assertEqual(response.reads, 0)

    def test_generation_compares_same_connection_and_permission(self):
        report = d.scope_report([CONN + ":g2.zotero.write", CONN + ":g2.zotero.read", "conn_fedcba9876543210:g9.clickup.read"],
                               CONN + ":g1.zotero.write " + CONN + ":g2.zotero.read " + CONN + ":g2.clickup.read")
        self.assertTrue(report["reauthorization_candidate"])
        self.assertFalse(next(x for x in report["generation_checks"] if x["service"] == "clickup")["older_generation_evidence"])
        self.assertFalse(report["issued_scopes_are_token_introspection"])

    def test_unknown_scope_not_false_denial(self):
        report = d.scope_report([], None)
        self.assertIsNone(report["all_supplied_scopes_advertised"])
        self.assertFalse(report["reauthorization_candidate"])

    def test_still_advertised_generation_does_not_suggest_reauthorization(self):
        old = CONN + ":g1.zotero.write"
        report = d.scope_report([old, CONN + ":g2.zotero.write"], old)
        self.assertTrue(report["all_supplied_scopes_advertised"])
        self.assertFalse(report["reauthorization_candidate"])
        self.assertTrue(report["generation_checks"][0]["issued_scope_advertised"])

    def test_distinguishes_m3_m4_query_schemas(self):
        for query, style, providers in [({"type": "string"}, "flat", list(d.PROVIDERS[:-1])),
                                       ({"type": "object", "properties": {"search": {"type": "string"}}}, "nested", list(d.PROVIDERS))]:
            tool = {"inputSchema": {"properties": {"query": query, "providers": {"type": "array", "items": {"enum": providers}}}}}
            self.assertEqual(d.academic_arguments(tool), (style, providers))
        self.assertEqual(d.academic_arguments({"inputSchema": {"properties": {"query": {}}}}), (None, []))

    def test_does_not_invent_provider_http200(self):
        report = d.provider_report({"providers": ["crossref"], "results": [{}], "errors": []}, "crossref")
        self.assertEqual(report["outcome"], "ok")
        self.assertIsNone(report["provider_http"])

    def test_rate_limit_origin_is_explicit(self):
        report = d.provider_report({"providers": ["openalex"], "errors": [{"provider": "openalex", "code": "rate_limited", "status": 429, "retryAfterSeconds": 28997}]}, "openalex")
        self.assertEqual(report["rate_limit_origin"], "upstream_or_adapter_unknown")
        report = d.provider_report({"providers": [{"provider": "openalex", "status": "cooldown", "httpStatus": None, "resultCount": 0, "retryAfterSeconds": 27}]}, "openalex")
        self.assertIsNone(report["provider_http"])
        self.assertEqual(report["rate_limit_origin"], "adapter_cooldown")

    def test_incomplete_tools_pagination(self):
        transport = FakeTransport([reply({"result": {"tools": [{"name": "academic__search_papers"}], "nextCursor": "private-cursor"}}), reply({}, 403)])
        tools, complete = d.Session(transport, RESOURCE, SECRET).list_tools()
        self.assertFalse(complete)
        self.assertEqual(len(tools), 1)
        self.assertNotIn("private-cursor", self.output.getvalue())

    def test_route_name_alone_is_unknown(self):
        transport = FakeTransport([])
        self.assertEqual(d.verify_route(transport, RESOURCE, ACCOUNT, ZONE, WORKER, None)["status"], "unknown")
        self.assertEqual(transport.calls, [])

    def test_verified_route_is_not_source_revision(self):
        transport = FakeTransport(route_replies())
        result = d.verify_route(transport, RESOURCE, ACCOUNT, ZONE, WORKER, SECRET)
        self.assertEqual(result["status"], "verified")
        self.assertFalse(result["source_revision_verified"])
        self.assertEqual(len(transport.calls), 3)

    def test_wrong_worker_or_environment_not_verified(self):
        for transport in [FakeTransport(route_replies(worker="xeno-mcp")), FakeTransport(route_replies(environment="preview"))]:
            self.assertEqual(d.verify_route(transport, RESOURCE, ACCOUNT, ZONE, WORKER, SECRET)["status"], "unknown")

    def test_zone_identity_checked(self):
        transport = FakeTransport([api({"name": "other.example", "account": {"id": ACCOUNT}})])
        result = d.verify_route(transport, RESOURCE, ACCOUNT, ZONE, WORKER, SECRET)
        self.assertEqual(result["reason"], "zone_identity_mismatch")
        self.assertEqual(len(transport.calls), 1)

    def test_route_override_is_checked_before_domain(self):
        transport = FakeTransport(route_replies(routes=[{"pattern": "xeno.example/*", "script": "different-worker"}]))
        result = d.verify_route(transport, RESOURCE, ACCOUNT, ZONE, WORKER, SECRET)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(len(transport.calls), 2)

    def test_domain_inventory_requires_completion(self):
        transport = FakeTransport([api({"name": "example", "account": {"id": ACCOUNT}}), api([]), api([])])
        result = d.verify_route(transport, RESOURCE, ACCOUNT, ZONE, WORKER, SECRET)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "domain_pagination_unconfirmed")

    def test_connection_probes_are_reads_and_no_data_is_printed(self):
        tools = {"zotero_personal__zotero_search_items": {"annotations": {"readOnlyHint": True},
                 "inputSchema": {"properties": {"query": {"properties": {"limit": {"type": "integer"}}}}}},
                 "clickup_personal__clickup_get_authorized_teams": {"annotations": {"readOnlyHint": True}}}
        response = {"content": [{"type": "text", "text": json.dumps({"status": 200, "data": [{"private_title": SECRET}]})}]}
        transport = FakeTransport([reply({"result": response}), reply({"result": response})])
        d.probe_connections(d.Session(transport, RESOURCE, SECRET), tools, "zotero_personal", ["clickup_personal"], False)
        self.assertEqual([call[0][2]["params"]["name"] for call in transport.calls], list(tools))
        self.assertNotIn(SECRET, self.output.getvalue())
        self.assertNotIn("private_title", self.output.getvalue())

    def test_zotero_key_get_projects_only_permissions_and_identity_match(self):
        raw = {"key": SECRET, "userID": 1234567, "username": "PRIVATE_USERNAME",
               "access": {"user": {"library": True, "notes": True, "write": False},
                          "groups": {"sensitive-group": {"write": True}}}}
        transport = FakeTransport([reply(raw)])
        result = d.zotero_key_access(transport, SECRET, "1234567")
        self.assertEqual((result["library"], result["notes"], result["write"]), (True, True, False))
        self.assertTrue(result["expected_user_matches"])
        self.assertFalse(result["mcp_permissions_inferred"])
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertNotIn("PRIVATE_USERNAME", json.dumps(result))
        self.assertNotIn("sensitive-group", json.dumps(result))
        self.assertEqual(transport.calls[0][0][0], "https://api.zotero.org/keys/current")
        self.assertEqual(transport.calls[0][1], {"zotero_key": True})

    def test_zotero_403_does_not_invent_write_false(self):
        result = d.zotero_key_access(FakeTransport([reply({}, 403)]), SECRET, "1234567")
        self.assertEqual(result["http"], 403)
        self.assertIsNone(result["write"])
        self.assertIsNone(result["expected_user_matches"])

    def test_zotero_key_uses_exact_get_header_without_bearer(self):
        transport = d.Transport()
        response = Body([b'{"userID":1234567,"access":{"user":{"write":false}}}'])
        with patch.object(transport.opener, "open", return_value=response) as opened:
            transport.request("https://api.zotero.org/keys/current", SECRET, zotero_key=True)
        request = opened.call_args[0][0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Zotero-api-key"), SECRET)
        self.assertIsNone(request.get_header("Authorization"))
        self.assertNotIn(SECRET, request.full_url)
        with patch.object(transport.opener, "open") as opened:
            result = transport.request("https://other.example/keys/current", SECRET, zotero_key=True)
            self.assertEqual(result.error, "credential_destination_rejected")
            opened.assert_not_called()

if __name__ == "__main__": unittest.main(verbosity=2)
