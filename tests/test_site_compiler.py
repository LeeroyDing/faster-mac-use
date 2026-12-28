from __future__ import annotations

import json
from pathlib import Path

from fmu import headlessify
from fmu.site_compiler import compile_har, compile_samples, heal_site, probe_site
from fmu.site_mcp import TOOLS


def _sample(url: str, *, method: str = "GET", body: dict | None = None, response: dict | None = None, headers: dict | None = None) -> dict:
    return {
        "url": url,
        "method": method,
        "status": 200,
        "mime_type": "application/json",
        "resource_type": "fetch",
        "request_body": body,
        "request_headers": headers or {},
        "response_json": response or {"items": [{"id": 1, "title": "sample"}]},
    }


def test_compile_multi_sample_path_query_and_secret_audit():
    adapter = compile_samples([
        _sample("https://api.example.test/v1/items/12?q=alpha&page=1", headers={"Cookie": "sid=supersecret", "Authorization": "Bearer hidden-token"}),
        _sample("https://api.example.test/v1/items/13?q=beta&page=2", headers={"Cookie": "sid=supersecret"}),
    ])["api.example.test"]
    action = adapter["actions"]["items"]
    assert action["samples"] == 2
    assert action["args"]["id"]["type"] == "int"
    assert action["request"]["query"]["q"] == "{{q}}"
    assert action["pagination"]["parameter"] == "page"
    assert headlessify.audit_adapter_for_secrets(adapter) == []
    text = json.dumps(adapter)
    assert "supersecret" not in text
    assert "hidden-token" not in text


def test_compile_graphql_variables_and_cursor():
    adapter = compile_samples([
        _sample("https://example.test/graphql", method="POST", body={"operationName": "Search", "variables": {"q": "alpha", "after": None}}, response={"data": {"search": {"edges": [{"node": {"id": 1}}], "pageInfo": {"endCursor": "c1"}}}}),
        _sample("https://example.test/graphql", method="POST", body={"operationName": "Search", "variables": {"q": "beta", "after": "c1"}}, response={"data": {"search": {"edges": [{"node": {"id": 2}}], "pageInfo": {"endCursor": "c2"}}}}),
    ])["example.test"]
    action = adapter["actions"]["gql_search"]
    assert action["side_effect"] == "read"
    assert action["request"]["body"]["variables"]["q"] == "{{q}}"
    assert action["request"]["body"]["variables"]["after"] == "{{after}}"
    assert action["pagination"] == {"mode": "cursor", "parameter": "after", "arg": "after"}


def test_compile_har(tmp_path: Path):
    har = tmp_path / "capture.har"
    har.write_text(json.dumps({"log": {"entries": [{"request": {"url": "https://har.example.test/api/search?q=a", "method": "GET", "headers": [{"name": "Cookie", "value": "sid=secret"}]}, "response": {"status": 200, "content": {"mimeType": "application/json", "text": json.dumps({"items": [{"id": 1}]})}}}]}}))
    adapter = compile_har(har, name="har-demo")["har.example.test"]
    assert adapter["site"] == "har-demo"
    assert headlessify.audit_adapter_for_secrets(adapter) == []


def test_run_site_action_pages_follows_cursor(tmp_path: Path):
    adapter = {
        "domain": "example.test",
        "actions": {
            "items": {
                "side_effect": "read", "tier": "mv3_fetch",
                "args": {"after": {"type": "string", "default": "start"}},
                "request": {"method": "GET", "url": "https://example.test/items", "query": {"after": "{{after}}"}, "auth": {"kind": "public"}},
                "pagination": {"mode": "cursor", "parameter": "after", "arg": "after"},
                "extract": {"items": "items", "fields": ["id"]},
                "contract": {"status": 200, "content_type": "json"},
            }
        },
    }
    headlessify.save_adapter(adapter, sites_dir=tmp_path, merge=False)
    seen: list[str] = []
    def fetch(url, spec):
        from urllib.parse import parse_qs, urlparse
        cursor = parse_qs(urlparse(url).query)["after"][0]
        seen.append(cursor)
        return {"ok": True, "status": 200, "json": {"items": [{"id": cursor}], "nextCursor": "done" if cursor == "start" else ""}}
    result = headlessify.run_site_action("example.test", "items", pages=2, sites_dir=tmp_path, bg_fetch_fn=fetch)
    assert seen == ["start", "done"]
    assert result["pages"] == 2
    assert result["data"] == [{"id": "start"}, {"id": "done"}]


def test_mcp_two_tools_only():
    assert [tool["name"] for tool in TOOLS] == ["site_list", "site_call"]


def test_probe_accepts_full_post_action_spec_and_audits_headers():
    spec = {
        "domain": "example.test",
        "action": "search",
        "actionSpec": {
            "request": {
                "url": "https://example.test/graphql",
                "method": "POST",
                "body": {"operationName": "Search", "variables": {"q": "hello"}},
                "headers": {"Content-Type": "application/json"},
                "auth": {"kind": "public"},
            },
            "contract": {"status": 200, "content_type": "json"},
        },
    }
    result = probe_site(
        spec,
        lambda url, opts: {"ok": True, "status": 200, "json": {"data": {"search": []}}},
        lambda domain, url, opts: {"ok": True, "status": 200, "json": {"data": {"search": []}}},
    )
    assert result["ok"]
    assert result["action"]["request"]["method"] == "POST"
    assert result["action"]["request"]["body"]["operationName"] == "Search"
    assert headlessify.audit_adapter_for_secrets({"domain": "example.test", "request": {"headers": {"Authorization": "Bearer secret"}}})


def test_heal_site_l1_l2_l3_and_write_guard(tmp_path: Path):
    adapter = {"domain": "heal.example.test", "actions": {
        "read": {"side_effect": "read", "tier": "http", "request": {"method": "GET", "url": "https://heal.example.test/items"}},
        "write": {"side_effect": "write", "tier": "http", "request": {"method": "POST", "url": "https://heal.example.test/items"}},
    }}
    headlessify.save_adapter(adapter, sites_dir=tmp_path, merge=False)
    calls = []
    def probe(name, spec):
        calls.append(name)
        return {"ok": len(calls) > 1, "status": 401 if len(calls) == 1 else 200}
    result = heal_site("heal.example.test", sites_dir=tmp_path, probe=probe, relogin=lambda host, name: True)
    assert result["ok"] and result["healed"]["read"]["level"] == "L1"
    assert calls == ["read", "read"]
    result2 = heal_site("heal.example.test", "read", sites_dir=tmp_path, probe=lambda n, s: {"ok": True, "status": 200})
    assert result2["healed"]["read"]["level"] == "L2"
    result3 = heal_site("heal.example.test", "read", sites_dir=tmp_path, probe=lambda n, s: {"ok": False, "drift_detected": True}, rerecord=lambda d, n: {"side_effect": "read", "tier": "http", "request": {"method": "GET", "url": "https://heal.example.test/items-v2"}})
    assert result3["healed"]["read"]["level"] == "L3"
    assert (tmp_path / "heal.example.test.yaml.bak").is_file()
