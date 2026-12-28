# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Faster Mac Use; Section 7 attribution terms in ATTRIBUTION.md.
"""Compile request structure, never recorded argument values or response rows."""
from __future__ import annotations

import base64
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlparse

from fmu import headlessify as hf

# Only protocol constants have defaults. Even an invariant search term is private.
_COUNTS = {"offset", "page", "pn", "page_num", "first", "limit", "size", "ps", "pagesize", "page_size", "per_page", "skip"}
_CURSORS = {"cursor", "after", "next_cursor", "end_cursor"}
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")
_PRIVATE = re.compile(r"email|phone|address|otp|verification|passcode|password|secret|token|session|cookie|auth|csrf", re.I)
_ROUTE = re.compile(r"[a-z][a-z_-]{0,29}[0-9]{0,2}(?:\.json)?")
_METRICS = {"number", "priority", "count", "total", "unread", "read", "at", "like", "reply",
            "sys_msg", "up", "isLogin", "hasNextPage", "views", "posts_count", "score", "code",
            "all", "liked", "notification_type", "unread_notifications", "unread_high_priority_notifications"}


def compile_har(path, *, name=None, url=None, observations=None):
    har = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(har, dict) or not isinstance(har.get("log"), dict) or not isinstance(har["log"].get("entries"), list):
        raise ValueError("HAR requires log.entries")
    events = []
    for entry in har["log"]["entries"]:
        request, response = entry["request"], entry["response"]
        content = response.get("content", {})
        text = content.get("text")
        if text and content.get("encoding") == "base64":
            text = base64.b64decode(text, validate=True).decode("utf-8", errors="replace")
        events.append({
            "url": request["url"], "method": request["method"], "status": response["status"], "ms": entry.get("time"),
            "request_headers": {h["name"]: h["value"] for h in request.get("headers", [])},
            "request_body": request.get("postData", {}).get("text"), "response_body": text,
            "mime_type": content.get("mimeType", ""), "resource_type": "fetch",
        })
    return compile_samples(events, name=name, url=url, observations=observations)


def _field(key):
    if not _IDENTIFIER.fullmatch(key) or hf._is_opaque_blob_value(key):
        raise ValueError("Unsafe field name in capture")
    return key


def _route(path, hints):
    parts, args = [], {}
    previous = ""
    for segment in path.split("/"):
        core = unquote(segment.removesuffix(".json"))
        suffix = ".json" if segment.endswith(".json") else ""
        if segment and (not _ROUTE.fullmatch(segment) or core in hints or
                        previous in {"user", "users", "profile", "members", "u", "people", "account", "search"}):
            key = "id" if not args else f"id_{len(args)+1}"
            args[key] = int(core) if core.isdecimal() and len(core) < 16 else core
            segment = "{{" + key + "}}" + suffix
        parts.append(segment)
        previous = segment
    return "/".join(parts), args


def _kind(values):
    kinds = {type(v) for v in values if v is not None}
    if len(kinds) == 1:
        return {int: "int", float: "float", bool: "bool", list: "array", dict: "object"}.get(kinds.pop(), "string")
    return "float" if kinds and kinds <= {float, int} else "string"


def _cursor_path(value, prefix=""):
    if isinstance(value, dict):
        for key in ("endCursor", "nextCursor", "next_cursor", "after", "next"):
            if key in value and not isinstance(value[key], (dict, list)):
                return prefix + key
        for key, child in value.items():
            if isinstance(child, dict):
                found = _cursor_path(child, prefix + _field(key) + ".")
                if found:
                    return found
    return None


def _endpoint_fingerprint(method: str, path: str, operation: str | None = None) -> str:
    raw = f"{method.upper()}:{path}:{operation or ''}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _action(group, path, hints, sample_args):
    first = group[0]
    parsed = urlparse(first["url"])
    method = first["method"]
    args = {}
    streams = {}
    pagination = {}
    bodies = [s["request_body"] for s in group]
    body = bodies[0]
    query = body.get("query") if isinstance(body, dict) else None
    operation = body.get("operationName") if isinstance(body, dict) else None
    # Opaque persisted operations and batches can be mutations. Only an explicit
    # GraphQL query document can be automatically replayed as a POST.
    graphql = isinstance(query, str) and re.match(r"^\s*query\b", query)
    if graphql and ('"' in query or '#' in query or re.search(r'\b\d{5,}\b', query)):
        raise ValueError("Use GraphQL variables instead of inline literals")
    if operation:
        _field(operation)
    op_read = bool(operation and not re.search(r"(?:mutation|create|update|delete|write)", str(operation), re.I))
    read = method in {"GET", "HEAD"} or (
        method == "POST" and (graphql or op_read) and not re.search(r"\b(mutation|subscription)\b", str(query or ""))
    )
    auth = first["auth"]
    kind = auth["kind"]
    descriptor = {"kind": kind}
    if kind in {"cookie_to_header", "page_signer"}:
        descriptor["bindings"] = [{"header": _field(b["header"]), "cookie": _field(b["cookie"])}
                                  for b in auth.get("bindings", auth.get("csrf_bindings", []))]
    request = {"method": method, "url": f"{parsed.scheme}://{parsed.netloc}{path}", "auth": descriptor}
    if "json" in first["safe_headers"].get("content-type", ""):
        request["headers"] = {"Content-Type": "application/json"}
    if first["safe_headers"].get("x-requested-with") == "XMLHttpRequest":
        request.setdefault("headers", {})["X-Requested-With"] = "XMLHttpRequest"

    def variable(key, values, parent=""):
        _field(key)
        key_lower = key.lower()
        if key in streams:
            if values == streams[key]:
                return "{{" + key + "}}"
            key = parent + "_" + key
        streams[key] = values
        spec = args[key] = {"type": _kind(values), "required": True}
        value = values[0]
        if sample_args is not None:
            sample_args[key] = value
        if key_lower in _CURSORS:
            spec.update(type="string", default=None, required=False)
            pagination.update(mode="cursor", arg=key, parameter=key_lower)
            cursor = _cursor_path(first["response_json"])
            if cursor:
                pagination["next"] = cursor
        elif key_lower in _COUNTS and isinstance(value, int) and 0 <= value <= 10000 and str(value) not in hints:
            spec.update(default=value, required=False)
            if key_lower in {"offset", "page", "pn", "page_num"} and not pagination:
                mode = "offset" if key_lower == "offset" else "page"
                pagination.update(mode=mode, parameter=key_lower, arg=key)
                if key_lower == "offset" and len(values) > 1 and isinstance(values[1], int) and values[1] > value:
                    pagination["step"] = values[1] - value
        elif isinstance(value, bool) and all(v == value for v in values) and not _PRIVATE.search(key):
            spec.update(default=value, required=False)
        return "{{" + key + "}}"

    for key in first["path_args"]:
        variable(key, [s["path_args"][key] for s in group])
    queries = [s["query"] for s in group]
    if any(queries):
        request["query"] = {}
        for key in sorted(set().union(*queries)):
            vals = [q.get(key) for q in queries]
            if all(v is None or re.fullmatch(r"-?\d{1,15}", v) for v in vals):
                vals = [int(v) if v is not None else None for v in vals]
            elif all(v in ("true", "false") for v in vals):
                vals = [v == "true" for v in vals]
            request["query"][key] = variable(key, vals, "query")

    def template(rows, parent):
        out = {}
        for key in sorted(set().union(*rows)):
            vals = [row.get(key) for row in rows]
            if all(isinstance(v, dict) for v in vals):
                out[_field(key)] = template(vals, key)
            elif parent == "body" and (key == "operationName" or (key == "query" and graphql)):
                out[key] = vals[0]
            else:
                out[key] = variable(key, vals, parent)
        return out

    if body is not None:
        if not all(isinstance(b, dict) for b in bodies):
            raise ValueError("Only JSON object bodies can be learned")
        request["body"] = template(bodies, "body")
    payload = first["response_json"]
    extract, contract = hf._infer_extract_and_contract(payload, status=first["status"])
    contract["content_type"] = "json"
    contract["fingerprint"] = _endpoint_fingerprint(method, path, operation)
    if operation:
        contract["operation_name"] = operation
    contract.pop("min_items", None)
    for field in contract.get("required_keys", []):
        for part in field.split("."):
            _field(part)
    extract["fields"] = [k for k in extract.get("fields", []) if k.split(".")[-1] in _METRICS]
    action = {"side_effect": "read" if read else "write", "tier": {
        "public": "http", "chrome_session": "mv3_fetch"
    }.get(kind, "page_fetch"), "request": request, "args": args, "extract": extract,
              "contract": contract, "samples": len(group), "compiled": True}
    if pagination:
        action["pagination"] = pagination
    return action


def compile_samples(events, *, name=None, url=None, ui_actions=(), sample_args=None, allow_sensitive=False, observations=None):
    if name and hf.site_slug(name) != name:
        raise ValueError("Use a lowercase site name with letters, digits and hyphens")
    hints = {str(v) for a in ui_actions for v in (a.get("input_values") or [])}
    groups = defaultdict(list)
    for event in hf.filter_network_events(events, allow_sensitive=allow_sensitive):
        parsed = urlparse(event["url"])
        if parsed.username is not None or (url and not hf.is_same_site(event["url"], url)):
            continue
        if sample_args is None and (event["response_json"] is None or not event["status"]):
            continue
        path, event["path_args"] = _route(event["path"], hints)
        body = event["request_body"]
        op = (body.get("operationName") or body.get("query")) if isinstance(body, dict) else ""
        groups[(event["host"], event["method"], path, str(op or ""))].append(event)
    sites = {}
    for (host, method, path, _), rows in sorted(groups.items()):
        action = _action(rows, path, hints, sample_args)
        site = sites.setdefault(host, dict(schema_version=1, site=hf.site_slug(host), domain=host,
                                           shareable=True, auto_learned=False, actions={}))
        stem = hf._derive_action_name(method, path, action["request"].get("body"))
        key = stem
        index = 1
        while key in site["actions"]:
            index += 1
            key = f"{stem}_{index}"
        site["actions"][key] = action
        if observations is not None:
            data = project(rows[0]["response_json"], action["extract"], {})
            observations[host, key] = {
                "ms": rows[0]["ms"],
                "est_tokens": max(1, (len(json.dumps(data, ensure_ascii=False)) + 3) // 4),
            }
    if name and len(sites) > 1:
        raise ValueError("Name one API host at a time")
    for site in sites.values():
        if name:
            site["site"] = name
        if hf.audit_adapter_for_secrets(site):
            raise ValueError("Compiled adapter failed secret audit")
    return sites


def project(payload, extract, args):
    """Limit generated output to structural counts and scalar metrics."""
    data = hf.extract_projection(payload, extract, args)
    def metrics(row):
        return {k: v for k, v in row.items() if k.split(".")[-1] in _METRICS and
                isinstance(v, (int, float)) and abs(v) < 100000000} if isinstance(row, dict) else {}
    if isinstance(data, list):
        return [metrics(row) for row in data]
    return metrics(data)


def coerce_args(action, args):
    out = {}
    for key, value in args.items():
        if key not in action["args"]:
            raise ValueError("Unknown site argument")
        kind = action["args"][key]["type"]
        try:
            if kind == "string":
                value = str(value)
            elif kind == "int":
                value = int(str(value))
            elif kind == "float":
                value = float(value)
            elif isinstance(value, str):
                value = json.loads(value)
            if kind in ("bool", "array", "object") and not isinstance(value, {"bool": bool, "array": list, "object": dict}[kind]):
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError(f"Expected {kind} for {key}") from None
        out[key] = value
    return out


def probe_site(spec, bg_fetch, tab_fetch):
    from urllib.parse import urlencode

    supplied = spec.get("actionSpec", {})
    if isinstance(spec.get("action"), dict):
        supplied = spec["action"]
    req = supplied.get("request", supplied) or spec
    url = req["url"]
    domain = hf.normalize_domain(url)
    if not domain or (spec.get("domain") and hf.normalize_domain(spec["domain"]) != domain):
        raise ValueError("Expected a matching endpoint domain")
    if req.get("query"):
        url += ("&" if "?" in url else "?") + urlencode(req["query"], doseq=True)
    event = dict(url=url, method=req.get("method", "GET"), request_body=req.get("body"),
                 request_headers=req.get("headers"), status=200, resource_type="fetch")
    values = {}
    sites = compile_samples([event], sample_args=values, allow_sensitive=bool(spec.get("allowSensitive")))
    if domain not in sites:
        raise ValueError("Endpoint excluded from probe")
    site = sites[domain]
    name, action = next(iter(site["actions"].items()))
    if isinstance(spec.get("action"), str):
        name = _field(spec["action"])
    if supplied.get("side_effect") == "write":
        action["side_effect"] = "write"
    elif spec.get("readSearch") and action["request"]["method"] == "POST" and urlparse(url).path.rstrip("/").endswith("/search"):
        action["side_effect"] = "read"
    auth = req.get("auth")
    if auth:
        if auth.get("kind") not in ("public", "chrome_session", "cookie_to_header", "page_signer"):
            raise ValueError("Unknown auth descriptor")
        action["request"]["auth"] = {"kind": auth["kind"], "bindings": [
            {"header": _field(b["header"]), "cookie": _field(b["cookie"])} for b in auth.get("bindings", [])
        ]}
    if supplied.get("request"):
        action.update(args=supplied.get("args", {}), contract=supplied.get("contract", action["contract"]))
        for field in ("url", "body", "query", "headers", "method"):
            if field in req:
                action["request"][field] = req[field]
        values = spec.get("sampleArgs", {})
    if hf.audit_adapter_for_secrets(action):
        raise ValueError("Probe failed secret audit")
    result = hf.probe_and_verify_action(domain, action, sample_args=values, bg_fetch_fn=bg_fetch, tab_fetch_fn=tab_fetch)
    result.pop("sample", None)
    for attempt in result.get("attempts", []):
        attempt.pop("reason", None)
    if not result["ok"] and not result.get("skipped"):
        result["reason"] = "No tier met the response contract"
    if result["ok"]:
        result["action_name"] = name
        site["actions"] = {name: result["action"]}
        if spec.get("save", True):
            result["saved_path"] = str(hf.save_adapter(site))
    return result


def heal_site(site, action=None, *, sites_dir=None, args=None, probe=None, relogin=None, rerecord=None, **transport):
    adapter = hf.load_adapter(site, sites_dir=sites_dir)
    if not adapter:
        return {"ok": False, "error": "Site not found"}
    domain = adapter["domain"]
    healed, failed, diagnostics = {}, {}, {}
    updated_actions = dict(adapter["actions"])
    changed = False
    for key, spec in adapter["actions"].items():
        if (action and key != action) or spec.get("side_effect") != "read":
            continue
        req_url = str((spec.get("request") or {}).get("url") or f"https://{domain}/")
        if callable(probe):
            result = probe(key, spec)
            level = "L2"
            if int(result.get("status") or 0) in (401, 403) and callable(relogin):
                login = relogin(req_url)
                if login is True or (isinstance(login, dict) and login.get("ok")):
                    result = probe(key, spec)
                    level = "L1"
            if result.get("ok"):
                healed[key] = {"tier": result.get("tier", spec.get("tier", "http")), "level": level, "steps": [level]}
                continue
            if result.get("drift_detected") and callable(rerecord):
                replacement = rerecord(domain, key)
                if isinstance(replacement, dict) and replacement.get("side_effect", "read") == "read":
                    candidate = {**adapter, "actions": {**updated_actions, key: replacement}}
                    if hf.audit_adapter_for_secrets(candidate):
                        raise ValueError("Re-recorded adapter failed secret audit")
                    updated_actions[key] = replacement
                    changed = True
                    healed[key] = {"tier": replacement.get("tier", "http"), "level": "L3", "steps": ["L3"]}
                    continue
                failed[key] = "Replacement failed verification"
                diagnostics[key] = {
                    "contract_diff": result.get("contract_diff") or hf.diff_contract(int(result.get("status") or 0), None, spec.get("contract"), reason=str(result.get("reason") or "Replacement failed verification")),
                    "reprobe_command": f"fmu learn {req_url}",
                    "prior_preserved": True,
                }
                continue
            failed[key] = result.get("reason", "Read failed")
            if result.get("drift_detected") or result.get("contract_diff"):
                diagnostics[key] = {
                    "contract_diff": result.get("contract_diff") or hf.diff_contract(int(result.get("status") or 0), None, spec.get("contract"), reason=str(result.get("reason") or "Read failed")),
                    "reprobe_command": f"fmu learn {req_url}",
                    "prior_preserved": True,
                }
            continue
        try:
            result = hf.run_site_action(site, key, args, sites_dir=sites_dir, auto_heal=True, relogin=relogin, **transport)
        except (OSError, ValueError) as exc:
            failed[key] = str(exc)
            continue
        if result["ok"]:
            steps = list(result.get("healing") or [])
            new_tier = result["tier"]
            if new_tier != spec.get("tier"):
                updated_actions[key] = {**spec, "tier": new_tier}
                changed = True
            healed[key] = {"tier": new_tier, "level": steps[-1] if steps else "L2", "steps": steps or ["L2"]}
        elif result.get("drift_detected"):
            diag = {
                "status": result.get("status"),
                "content_type": result.get("content_type", ""),
                "contract_diff": result.get("contract_diff") or {},
                "reprobe_command": result.get("reprobe_command") or f"fmu learn {req_url}",
                "prior_preserved": True,
            }
            if callable(rerecord):
                rec = rerecord() if not action else rerecord()
                replacement = rec.get(domain, {}).get("actions", {}).get(key) if isinstance(rec, dict) else None
                if replacement and replacement.get("side_effect") == "read":
                    checked = hf.probe_and_verify_action(
                        domain, replacement, sample_args=args,
                        bg_fetch_fn=transport.get("bg_fetch_fn"), tab_fetch_fn=transport.get("tab_fetch_fn"),
                    )
                    if checked["ok"]:
                        candidate = {**adapter, "actions": {**updated_actions, key: checked["action"]}}
                        if not hf.audit_adapter_for_secrets(candidate):
                            updated_actions[key] = checked["action"]
                            changed = True
                            healed[key] = {"tier": checked["tier"], "level": "L3", "steps": ["L3"]}
                            continue
                failed[key] = "Replacement failed verification"
                diagnostics[key] = diag
                continue
            failed[key] = result.get("reason", "Read failed")
            diagnostics[key] = diag
        else:
            failed[key] = result.get("reason", "Read failed")
    if changed:
        hf.save_adapter({**adapter, "actions": updated_actions}, sites_dir=sites_dir, merge=False, backup=True)
    out = {"ok": bool(healed) and not failed, "domain": domain, "healed": healed, "failed": failed}
    if diagnostics:
        out["diagnostics"] = diagnostics
    return out
