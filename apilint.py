#!/usr/bin/env python3
"""apilint - OpenAPI Specification Security Auditor.

Scans OpenAPI 3.x and Swagger 2.0 specifications for security issues:
missing authentication, sensitive data exposure, input validation gaps,
and API security best practices.

Zero dependencies. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional


__version__ = "1.0.0"


# ── Severity ────────────────────────────────────────────────────────────────

class Severity(Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {"error": 10, "warning": 5, "info": 1}[self.value]

    def __lt__(self, other):
        if not isinstance(other, Severity):
            return NotImplemented
        order = [Severity.INFO, Severity.WARNING, Severity.ERROR]
        return order.index(self) < order.index(other)


# ── Finding ─────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule: str
    severity: Severity
    path: str
    message: str
    fix: str
    detail: str = ""


# ── Rule Registry ───────────────────────────────────────────────────────────

@dataclass
class Rule:
    id: str
    name: str
    severity: Severity
    description: str

RULES: dict[str, Rule] = {}

def _rule(id: str, name: str, severity: Severity, description: str) -> str:
    RULES[id] = Rule(id=id, name=name, severity=severity, description=description)
    return id


# ── Rules ───────────────────────────────────────────────────────────────────

AL001 = _rule("AL001", "Unauthenticated endpoint", Severity.ERROR,
    "Endpoint has no security requirement and spec has no global security")
AL002 = _rule("AL002", "HTTP server URL", Severity.ERROR,
    "Server URL uses HTTP instead of HTTPS")
AL003 = _rule("AL003", "Sensitive data in query parameter", Severity.ERROR,
    "Sensitive data (password, token, secret, key, credential) passed via query string")
AL004 = _rule("AL004", "Missing request body schema", Severity.WARNING,
    "POST/PUT/PATCH endpoint has no request body schema for input validation")
AL005 = _rule("AL005", "Missing error responses", Severity.WARNING,
    "Endpoint is missing standard error responses (4xx/5xx)")
AL006 = _rule("AL006", "Basic auth used", Severity.WARNING,
    "HTTP Basic authentication is weak; prefer API keys, OAuth 2.0, or OIDC")
AL007 = _rule("AL007", "No rate limiting indicated", Severity.INFO,
    "No rate limiting headers (X-RateLimit-*) defined in responses")
AL008 = _rule("AL008", "Admin/internal endpoint exposed", Severity.WARNING,
    "Endpoint path suggests admin/internal functionality that may need extra protection")
AL009 = _rule("AL009", "Swagger 2.0 (outdated)", Severity.INFO,
    "Spec uses Swagger 2.0 format; consider upgrading to OpenAPI 3.x")
AL010 = _rule("AL010", "Missing response schema", Severity.INFO,
    "GET endpoint has no response schema defined")
AL011 = _rule("AL011", "Global security is empty", Severity.ERROR,
    "Global security array is defined but empty, disabling auth for all endpoints")
AL012 = _rule("AL012", "No API versioning in path", Severity.INFO,
    "No version prefix (v1, v2, etc.) found in any path; versioning helps manage breaking changes")
AL013 = _rule("AL013", "File upload without content type", Severity.WARNING,
    "File upload endpoint doesn't restrict content types")
AL014 = _rule("AL014", "Wildcard server URL", Severity.WARNING,
    "Server URL contains a wildcard or placeholder that could resolve to any host")
AL015 = _rule("AL015", "No security schemes defined", Severity.ERROR,
    "Spec defines no security schemes at all; API is completely open")
AL016 = _rule("AL016", "Missing CORS-related info", Severity.INFO,
    "No OPTIONS operations or CORS headers defined; CORS may be misconfigured")
AL017 = _rule("AL017", "Unbounded list endpoint", Severity.WARNING,
    "GET endpoint returning an array has no pagination parameters (limit, offset, page, cursor)")
AL018 = _rule("AL018", "Missing description on endpoint", Severity.INFO,
    "Endpoint has no description or summary; documentation gaps hinder security review")
AL019 = _rule("AL019", "Deprecated endpoint still present", Severity.INFO,
    "Endpoint is marked deprecated; consider removing or documenting timeline")
AL020 = _rule("AL020", "Path traversal risk in parameter", Severity.WARNING,
    "Path parameter accepting file paths or names without format/pattern constraint")


# ── YAML-lite Parser ────────────────────────────────────────────────────────
# Handles simple YAML common in OpenAPI specs. Falls back gracefully.

def _try_parse_yaml(text: str) -> Optional[dict]:
    """Best-effort YAML parser for OpenAPI specs. Handles common patterns."""
    # If it looks like JSON, don't bother
    stripped = text.strip()
    if stripped.startswith("{"):
        return None

    try:
        return _yaml_parse(text)
    except Exception:
        return None


def _yaml_parse(text: str) -> dict:
    """Simple recursive YAML parser for OpenAPI-style YAML."""
    lines = text.splitlines()
    result, _ = _yaml_parse_mapping(lines, 0, 0)
    return result


def _yaml_parse_mapping(lines: list[str], idx: int, indent: int) -> tuple[dict, int]:
    result = {}
    while idx < len(lines):
        line = lines[idx]

        # Skip empty lines and comments
        if not line.strip() or line.strip().startswith("#"):
            idx += 1
            continue

        # Calculate current indent
        current_indent = len(line) - len(line.lstrip())

        # If we've dedented past our level, return
        if current_indent < indent:
            return result, idx

        # Must be at our indent level
        if current_indent > indent:
            idx += 1
            continue

        stripped = line.strip()

        # Key: value pair
        m = re.match(r"^(\s*)(['\"]?[\w./${}*@#~\-]+['\"]?)\s*:\s*(.*)", line)
        if not m:
            idx += 1
            continue

        key = m.group(2).strip("'\"")
        value_str = m.group(3).strip()

        if value_str == "" or value_str.startswith("#"):
            # Value is a nested mapping or sequence on next lines
            next_idx = idx + 1
            # Find the indent of the next non-empty line
            while next_idx < len(lines) and (not lines[next_idx].strip() or lines[next_idx].strip().startswith("#")):
                next_idx += 1

            if next_idx < len(lines):
                next_indent = len(lines[next_idx]) - len(lines[next_idx].lstrip())
                if next_indent > current_indent:
                    next_stripped = lines[next_idx].strip()
                    if next_stripped.startswith("- "):
                        value, idx = _yaml_parse_sequence(lines, next_idx, next_indent)
                    else:
                        value, idx = _yaml_parse_mapping(lines, next_idx, next_indent)
                    result[key] = value
                    continue

            result[key] = None
            idx = next_idx
            continue

        elif value_str.startswith("["):
            # Inline array
            result[key] = _yaml_parse_inline_array(value_str)
            idx += 1

        elif value_str.startswith("{"):
            # Inline mapping
            result[key] = _yaml_parse_inline_mapping(value_str)
            idx += 1

        elif value_str.startswith("- "):
            # Sequence starting on same line as key (unusual but handle it)
            result[key] = [_yaml_scalar(value_str[2:].strip())]
            idx += 1

        else:
            result[key] = _yaml_scalar(value_str)
            idx += 1

    return result, idx


def _yaml_parse_sequence(lines: list[str], idx: int, indent: int) -> tuple[list, int]:
    result = []
    while idx < len(lines):
        line = lines[idx]

        if not line.strip() or line.strip().startswith("#"):
            idx += 1
            continue

        current_indent = len(line) - len(line.lstrip())
        if current_indent < indent:
            return result, idx

        stripped = line.strip()
        if not stripped.startswith("- "):
            if current_indent == indent:
                return result, idx
            idx += 1
            continue

        item_text = stripped[2:].strip()

        if not item_text or item_text.startswith("#"):
            # Complex item — parse as mapping
            next_idx = idx + 1
            while next_idx < len(lines) and (not lines[next_idx].strip() or lines[next_idx].strip().startswith("#")):
                next_idx += 1
            if next_idx < len(lines):
                next_indent = len(lines[next_idx]) - len(lines[next_idx].lstrip())
                if next_indent > current_indent:
                    item, idx = _yaml_parse_mapping(lines, next_idx, next_indent)
                    result.append(item)
                    continue
            result.append(None)
            idx = next_idx

        elif ":" in item_text and not item_text.startswith("{"):
            # Item is a mapping starting on the dash line: "- key: value"
            # Parse as inline key-value, check for continuation
            m = re.match(r"(['\"]?[\w./${}*@#~\-]+['\"]?)\s*:\s*(.*)", item_text)
            if m:
                item_key = m.group(1).strip("'\"")
                item_val = m.group(2).strip()
                item_dict = {item_key: _yaml_scalar(item_val) if item_val else None}

                # Check for additional keys at indent + 2
                next_idx = idx + 1
                while next_idx < len(lines):
                    nl = lines[next_idx]
                    if not nl.strip() or nl.strip().startswith("#"):
                        next_idx += 1
                        continue
                    nl_indent = len(nl) - len(nl.lstrip())
                    if nl_indent <= current_indent:
                        break
                    nl_m = re.match(r"^(\s*)(['\"]?[\w./${}*@#~\-]+['\"]?)\s*:\s*(.*)", nl)
                    if nl_m and nl_indent > current_indent:
                        nk = nl_m.group(2).strip("'\"")
                        nv = nl_m.group(3).strip()
                        item_dict[nk] = _yaml_scalar(nv) if nv else None
                        next_idx += 1
                    else:
                        break

                result.append(item_dict)
                idx = next_idx
            else:
                result.append(_yaml_scalar(item_text))
                idx += 1
        else:
            result.append(_yaml_scalar(item_text))
            idx += 1

    return result, idx


def _yaml_scalar(val: str) -> Any:
    """Parse a YAML scalar value."""
    if not val or val.startswith("#"):
        return None
    # Remove trailing comment
    for i, ch in enumerate(val):
        if ch == "#" and i > 0 and val[i-1] == " ":
            val = val[:i].strip()
            break

    val = val.strip()
    # Quoted strings
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    # Booleans
    if val.lower() in ("true", "yes", "on"):
        return True
    if val.lower() in ("false", "no", "off"):
        return False
    # Null
    if val.lower() in ("null", "~", ""):
        return None
    # Numbers
    try:
        if "." in val:
            return float(val)
        return int(val)
    except ValueError:
        pass
    return val


def _yaml_parse_inline_array(text: str) -> list:
    """Parse [a, b, c] inline arrays."""
    text = text.strip()
    if text == "[]":
        return []
    inner = text[1:-1].strip() if text.startswith("[") and text.endswith("]") else text
    if not inner:
        return []
    items = []
    for item in inner.split(","):
        items.append(_yaml_scalar(item.strip()))
    return items


def _yaml_parse_inline_mapping(text: str) -> dict:
    """Parse {a: b, c: d} inline mappings."""
    text = text.strip()
    if text == "{}":
        return {}
    inner = text[1:-1].strip() if text.startswith("{") and text.endswith("}") else text
    if not inner:
        return {}
    result = {}
    for pair in inner.split(","):
        if ":" in pair:
            k, v = pair.split(":", 1)
            result[k.strip().strip("'\"")] = _yaml_scalar(v.strip())
    return result


# ── Spec Loading ────────────────────────────────────────────────────────────

def load_spec(path: Path) -> dict:
    """Load an OpenAPI spec from JSON or YAML file."""
    content = path.read_text(encoding="utf-8", errors="replace")
    stripped = content.strip()

    # Try JSON first
    if stripped.startswith("{"):
        return json.loads(content)

    # Try YAML
    parsed = _try_parse_yaml(content)
    if parsed and isinstance(parsed, dict):
        return parsed

    # Last resort: try JSON anyway
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        pass

    raise ValueError(f"Could not parse {path} as JSON or YAML")


def load_spec_stdin() -> dict:
    """Load spec from stdin."""
    content = sys.stdin.read()
    stripped = content.strip()
    if stripped.startswith("{"):
        return json.loads(content)
    parsed = _try_parse_yaml(content)
    if parsed and isinstance(parsed, dict):
        return parsed
    return json.loads(content)


# ── Helpers ─────────────────────────────────────────────────────────────────

def _get(obj: Any, *keys: str, default: Any = None) -> Any:
    """Safe nested dict access."""
    for k in keys:
        if isinstance(obj, dict):
            obj = obj.get(k, default)
        else:
            return default
    return obj


def _is_openapi3(spec: dict) -> bool:
    return "openapi" in spec


def _is_swagger2(spec: dict) -> bool:
    return spec.get("swagger", "").startswith("2")


def _get_paths(spec: dict) -> dict:
    return spec.get("paths", {}) or {}


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}

SENSITIVE_PARAM_NAMES = {
    "password", "passwd", "pass", "secret", "token", "api_key", "apikey",
    "api-key", "access_token", "accesstoken", "auth_token", "authtoken",
    "credential", "credentials", "private_key", "privatekey", "session_id",
    "sessionid", "ssn", "credit_card", "creditcard", "card_number",
    "cardnumber", "cvv", "pin",
}

ADMIN_PATH_PATTERNS = [
    r"/admin(?:/|$)", r"/internal(?:/|$)", r"/debug(?:/|$)", r"/management(?:/|$)",
    r"/actuator(?:/|$)", r"/swagger-ui(?:/|$)", r"/api-docs(?:/|$)",
    r"/graphiql(?:/|$)", r"/console(?:/|$)",
    r"/configprops(?:/|$)", r"/heapdump(?:/|$)", r"/threaddump(?:/|$)",
    r"/_debug(?:/|$)", r"/__debug(?:/|$)", r"/phpinfo(?:/|$)", r"/elmah(?:/|$)",
]

FILE_PATH_PARAM_NAMES = {
    "file", "filename", "filepath", "file_path", "path", "dir",
    "directory", "folder", "name",
}


# ── Detectors ───────────────────────────────────────────────────────────────

def check_security_schemes(spec: dict) -> list[Finding]:
    """AL015: Check if any security schemes are defined at all."""
    findings = []

    if _is_openapi3(spec):
        components = spec.get("components", {}) or {}
        schemes = components.get("securitySchemes", {}) or {}
    else:
        schemes = spec.get("securityDefinitions", {}) or {}

    if not schemes:
        findings.append(Finding(
            rule=AL015,
            severity=RULES[AL015].severity,
            path="(spec)",
            message="No security schemes defined — API is completely open",
            fix="Add securitySchemes under components (OpenAPI 3.x) or securityDefinitions (Swagger 2.0).",
        ))

    return findings


def check_global_security(spec: dict) -> list[Finding]:
    """AL011: Check if global security is defined but empty."""
    findings = []
    security = spec.get("security")

    if security is not None and isinstance(security, list):
        if len(security) == 0:
            findings.append(Finding(
                rule=AL011,
                severity=RULES[AL011].severity,
                path="security",
                message="Global security array is empty — all endpoints are unauthenticated by default",
                fix="Add at least one security requirement to the global security array, or add per-endpoint security.",
            ))
        # Check for empty objects in security array: [{}]
        elif all(isinstance(s, dict) and len(s) == 0 for s in security):
            findings.append(Finding(
                rule=AL011,
                severity=RULES[AL011].severity,
                path="security",
                message="Global security contains only empty objects [{}] — effectively disables auth",
                fix="Replace empty security objects with actual security scheme references.",
            ))

    return findings


def check_servers(spec: dict) -> list[Finding]:
    """AL002, AL014: Check server URLs for HTTP and wildcards."""
    findings = []

    if _is_openapi3(spec):
        servers = spec.get("servers", []) or []
        for i, server in enumerate(servers):
            url = server.get("url", "") if isinstance(server, dict) else str(server)
            path = f"servers[{i}].url"

            if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                findings.append(Finding(
                    rule=AL002,
                    severity=RULES[AL002].severity,
                    path=path,
                    message=f"Server URL uses HTTP: {url}",
                    fix="Use HTTPS for all production server URLs.",
                    detail=url,
                ))

            if "*" in url or "{" in url:
                # Check for variable substitution that's too permissive
                variables = _get(server, "variables") or {}
                if isinstance(variables, dict):
                    for var_name, var_def in variables.items():
                        if isinstance(var_def, dict) and not var_def.get("enum"):
                            findings.append(Finding(
                                rule=AL014,
                                severity=RULES[AL014].severity,
                                path=path,
                                message=f"Server URL variable '{var_name}' has no enum constraint",
                                fix=f"Add an enum list to restrict allowed values for server variable '{var_name}'.",
                                detail=url,
                            ))
    else:
        # Swagger 2.0
        schemes = spec.get("schemes", [])
        if isinstance(schemes, list) and "http" in schemes:
            host = spec.get("host", "")
            if host and "localhost" not in host and "127.0.0.1" not in host:
                findings.append(Finding(
                    rule=AL002,
                    severity=RULES[AL002].severity,
                    path="schemes",
                    message="Spec allows HTTP scheme",
                    fix="Remove 'http' from schemes and use only 'https'.",
                ))

    return findings


def check_swagger_version(spec: dict) -> list[Finding]:
    """AL009: Flag Swagger 2.0 specs."""
    findings = []
    if _is_swagger2(spec):
        findings.append(Finding(
            rule=AL009,
            severity=RULES[AL009].severity,
            path="swagger",
            message=f"Swagger {spec.get('swagger', '2.0')} — consider upgrading to OpenAPI 3.x",
            fix="Use swagger2openapi or similar tool to convert to OpenAPI 3.x.",
        ))
    return findings


def check_api_versioning(spec: dict) -> list[Finding]:
    """AL012: Check for version prefix in paths."""
    findings = []
    paths = _get_paths(spec)
    if not paths:
        return findings

    has_version = any(
        re.search(r"/v\d+", p) for p in paths
    )
    if not has_version and len(paths) > 0:
        # Also check servers for version
        servers = spec.get("servers", []) or []
        server_versioned = any(
            re.search(r"/v\d+", s.get("url", "") if isinstance(s, dict) else str(s))
            for s in servers
        )
        base_path = spec.get("basePath", "")
        basepath_versioned = bool(re.search(r"/v\d+", base_path)) if base_path else False

        if not server_versioned and not basepath_versioned:
            findings.append(Finding(
                rule=AL012,
                severity=RULES[AL012].severity,
                path="paths",
                message="No API version prefix (v1, v2) found in paths or server URLs",
                fix="Add version prefix to paths (e.g., /v1/users) or server URL (e.g., https://api.example.com/v1).",
            ))

    return findings


def check_endpoints(spec: dict) -> list[Finding]:
    """Run per-endpoint checks: AL001, AL003-AL008, AL010, AL013, AL017-AL020."""
    findings = []
    paths = _get_paths(spec)

    # Determine if global security exists
    global_security = spec.get("security")
    has_global_security = (
        global_security is not None
        and isinstance(global_security, list)
        and len(global_security) > 0
        and not all(isinstance(s, dict) and len(s) == 0 for s in global_security)
    )

    # Get security scheme types for AL006
    if _is_openapi3(spec):
        sec_schemes = _get(spec, "components", "securitySchemes", default={}) or {}
    else:
        sec_schemes = spec.get("securityDefinitions", {}) or {}

    # Track for AL016 (CORS)
    has_options = False
    has_rate_limit_header = False

    for path_str, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        # AL008: Admin/internal endpoints
        path_lower = path_str.lower()
        for pattern in ADMIN_PATH_PATTERNS:
            if re.search(pattern, path_lower):
                findings.append(Finding(
                    rule=AL008,
                    severity=RULES[AL008].severity,
                    path=path_str,
                    message=f"Admin/internal endpoint: {path_str}",
                    fix="Ensure strong authentication and authorization. Consider removing from public spec or adding security requirements.",
                    detail=f"Matched pattern: {pattern}",
                ))
                break

        # Path-level parameters
        path_params = path_item.get("parameters", []) or []

        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue

            op_path = f"{method.upper()} {path_str}"

            if method == "options":
                has_options = True

            # AL001: Unauthenticated endpoint
            op_security = operation.get("security")
            if op_security is not None:
                # Operation explicitly sets security
                if isinstance(op_security, list) and len(op_security) == 0:
                    # Explicitly opted out: security: []
                    pass  # This is intentional — don't flag
                elif isinstance(op_security, list) and all(isinstance(s, dict) and len(s) == 0 for s in op_security):
                    findings.append(Finding(
                        rule=AL001,
                        severity=RULES[AL001].severity,
                        path=op_path,
                        message=f"Endpoint has empty security objects — effectively unauthenticated",
                        fix="Add a security requirement referencing a defined security scheme.",
                    ))
            elif not has_global_security:
                # No operation security and no global security
                findings.append(Finding(
                    rule=AL001,
                    severity=RULES[AL001].severity,
                    path=op_path,
                    message=f"No authentication required",
                    fix="Add a security requirement to this endpoint or set global security.",
                ))

            # AL003: Sensitive query parameters
            all_params = (path_params or []) + (operation.get("parameters", []) or [])
            for param in all_params:
                if not isinstance(param, dict):
                    continue
                p_in = param.get("in", "")
                p_name = (param.get("name", "") or "").lower()
                if p_in == "query" and p_name in SENSITIVE_PARAM_NAMES:
                    findings.append(Finding(
                        rule=AL003,
                        severity=RULES[AL003].severity,
                        path=op_path,
                        message=f"Sensitive parameter '{param.get('name')}' in query string",
                        fix="Move sensitive data to request body, headers (Authorization), or use OAuth tokens.",
                        detail=f"Parameter: {param.get('name')} (in: query)",
                    ))

                # AL020: Path traversal risk
                if p_in == "path" and p_name in FILE_PATH_PARAM_NAMES:
                    schema = param.get("schema", {}) or {}
                    if isinstance(schema, dict) and not schema.get("pattern") and not schema.get("format"):
                        findings.append(Finding(
                            rule=AL020,
                            severity=RULES[AL020].severity,
                            path=op_path,
                            message=f"Path parameter '{param.get('name')}' may accept file paths without validation",
                            fix=f"Add a pattern constraint (e.g., '^[a-zA-Z0-9_-]+$') to prevent path traversal.",
                            detail=f"Parameter: {param.get('name')} (in: path)",
                        ))

            # AL004: Missing request body schema (POST/PUT/PATCH)
            if method in ("post", "put", "patch"):
                has_body = False
                if _is_openapi3(spec):
                    rb = operation.get("requestBody")
                    if isinstance(rb, dict):
                        content = rb.get("content", {}) or {}
                        for ct, ct_def in content.items():
                            if isinstance(ct_def, dict) and ct_def.get("schema"):
                                has_body = True
                                break
                    # If no requestBody at all, flag
                else:
                    # Swagger 2.0: check for body parameter
                    for param in all_params:
                        if isinstance(param, dict) and param.get("in") == "body" and param.get("schema"):
                            has_body = True
                            break

                if not has_body and method != "delete":
                    findings.append(Finding(
                        rule=AL004,
                        severity=RULES[AL004].severity,
                        path=op_path,
                        message="No request body schema defined for write operation",
                        fix="Add a requestBody with a JSON schema to validate input and prevent injection.",
                    ))

                # AL013: File upload without content type restriction
                if _is_openapi3(spec):
                    rb = operation.get("requestBody", {}) or {}
                    content = rb.get("content", {}) if isinstance(rb, dict) else {}
                    if isinstance(content, dict):
                        for ct in content:
                            if ct in ("multipart/form-data", "application/octet-stream"):
                                ct_schema = _get(content, ct, "schema", default={}) or {}
                                if isinstance(ct_schema, dict):
                                    props = ct_schema.get("properties", {}) or {}
                                    for prop_name, prop_def in (props.items() if isinstance(props, dict) else []):
                                        if isinstance(prop_def, dict) and prop_def.get("format") == "binary":
                                            if not prop_def.get("contentMediaType") and not prop_def.get("x-content-type"):
                                                findings.append(Finding(
                                                    rule=AL013,
                                                    severity=RULES[AL013].severity,
                                                    path=op_path,
                                                    message=f"File upload field '{prop_name}' has no content type restriction",
                                                    fix="Add contentMediaType or validate uploaded file types server-side.",
                                                ))

            # AL005: Missing error responses
            responses = operation.get("responses", {}) or {}
            if isinstance(responses, dict):
                resp_codes = set(str(k) for k in responses.keys())
                has_4xx = any(c.startswith("4") for c in resp_codes) or "4XX" in resp_codes or "default" in resp_codes
                has_5xx = any(c.startswith("5") for c in resp_codes) or "5XX" in resp_codes or "default" in resp_codes

                if not has_4xx and not has_5xx and method != "options":
                    findings.append(Finding(
                        rule=AL005,
                        severity=RULES[AL005].severity,
                        path=op_path,
                        message="No error responses (4xx/5xx) defined",
                        fix="Add at least 400, 401, 403, 404, 500 responses with error schemas.",
                    ))
                elif not has_4xx and method != "options":
                    findings.append(Finding(
                        rule=AL005,
                        severity=Severity.INFO,
                        path=op_path,
                        message="No 4xx client error responses defined",
                        fix="Add 400 (Bad Request), 401 (Unauthorized), 403 (Forbidden), 404 (Not Found) responses.",
                    ))

                # AL010: Missing response schema for GET
                if method == "get":
                    for code, resp_def in responses.items():
                        if str(code).startswith("2") and isinstance(resp_def, dict):
                            has_schema = False
                            if _is_openapi3(spec):
                                content = resp_def.get("content", {}) or {}
                                if isinstance(content, dict):
                                    for ct_def in content.values():
                                        if isinstance(ct_def, dict) and ct_def.get("schema"):
                                            has_schema = True
                                            break
                            else:
                                has_schema = bool(resp_def.get("schema"))

                            if not has_schema:
                                findings.append(Finding(
                                    rule=AL010,
                                    severity=RULES[AL010].severity,
                                    path=f"{op_path} → {code}",
                                    message="Success response has no schema defined",
                                    fix="Add a schema to document the response structure and enable client validation.",
                                ))
                            break

                # Check for rate limit headers
                for code, resp_def in responses.items():
                    if isinstance(resp_def, dict):
                        headers = resp_def.get("headers", {}) or {}
                        if isinstance(headers, dict):
                            for h in headers:
                                if "ratelimit" in h.lower() or "rate-limit" in h.lower() or "x-rate" in h.lower():
                                    has_rate_limit_header = True
                                    break

            # AL017: Unbounded list endpoint
            if method == "get":
                # Check if response is an array
                is_list = False
                if isinstance(responses, dict):
                    for code, resp_def in responses.items():
                        if str(code).startswith("2") and isinstance(resp_def, dict):
                            if _is_openapi3(spec):
                                content = resp_def.get("content", {}) or {}
                                if isinstance(content, dict):
                                    for ct_def in content.values():
                                        schema = ct_def.get("schema", {}) if isinstance(ct_def, dict) else {}
                                        if isinstance(schema, dict) and schema.get("type") == "array":
                                            is_list = True
                            else:
                                schema = resp_def.get("schema", {}) or {}
                                if isinstance(schema, dict) and schema.get("type") == "array":
                                    is_list = True
                            break

                if is_list:
                    pagination_params = {"limit", "offset", "page", "per_page", "page_size",
                                         "pagesize", "cursor", "after", "before", "skip", "take"}
                    has_pagination = False
                    for param in all_params:
                        if isinstance(param, dict):
                            pname = (param.get("name", "") or "").lower()
                            if pname in pagination_params:
                                has_pagination = True
                                break

                    if not has_pagination:
                        findings.append(Finding(
                            rule=AL017,
                            severity=RULES[AL017].severity,
                            path=op_path,
                            message="List endpoint returns array with no pagination parameters",
                            fix="Add limit/offset or page/per_page query parameters to prevent unbounded responses.",
                        ))

            # AL018: Missing description
            if not operation.get("description") and not operation.get("summary"):
                findings.append(Finding(
                    rule=AL018,
                    severity=RULES[AL018].severity,
                    path=op_path,
                    message="Endpoint has no description or summary",
                    fix="Add a description or summary to document the endpoint's purpose and security requirements.",
                ))

            # AL019: Deprecated endpoint
            if operation.get("deprecated"):
                findings.append(Finding(
                    rule=AL019,
                    severity=RULES[AL019].severity,
                    path=op_path,
                    message="Endpoint is marked as deprecated",
                    fix="Document deprecation timeline and migration path. Consider removing from the spec.",
                ))

    # AL006: Basic auth
    for scheme_name, scheme_def in (sec_schemes.items() if isinstance(sec_schemes, dict) else []):
        if isinstance(scheme_def, dict):
            scheme_type = scheme_def.get("type", "").lower()
            if scheme_type == "http" and scheme_def.get("scheme", "").lower() == "basic":
                findings.append(Finding(
                    rule=AL006,
                    severity=RULES[AL006].severity,
                    path=f"securitySchemes.{scheme_name}",
                    message=f"Security scheme '{scheme_name}' uses HTTP Basic authentication",
                    fix="Use OAuth 2.0, API keys in headers, or bearer tokens for stronger authentication.",
                ))
            elif scheme_type == "basic":  # Swagger 2.0
                findings.append(Finding(
                    rule=AL006,
                    severity=RULES[AL006].severity,
                    path=f"securityDefinitions.{scheme_name}",
                    message=f"Security scheme '{scheme_name}' uses HTTP Basic authentication",
                    fix="Use OAuth 2.0, API keys in headers, or bearer tokens for stronger authentication.",
                ))

    # AL007: Rate limiting (spec-wide)
    if not has_rate_limit_header and len(paths) > 0:
        findings.append(Finding(
            rule=AL007,
            severity=RULES[AL007].severity,
            path="(spec)",
            message="No rate limiting headers (X-RateLimit-*) defined in any response",
            fix="Add X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset headers to responses.",
        ))

    # AL016: CORS
    if not has_options and len(paths) > 3:
        findings.append(Finding(
            rule=AL016,
            severity=RULES[AL016].severity,
            path="(spec)",
            message="No OPTIONS operations defined for CORS preflight",
            fix="If this is a browser-accessible API, document OPTIONS endpoints or CORS configuration.",
        ))

    return findings


# ── Scanner ─────────────────────────────────────────────────────────────────

def scan_spec(spec: dict, ignore_rules: set[str] = None,
              severity_filter: Optional[Severity] = None) -> list[Finding]:
    """Run all checks on an OpenAPI spec."""
    ignore_rules = ignore_rules or set()
    findings: list[Finding] = []

    checkers = [
        check_security_schemes,
        check_global_security,
        check_servers,
        check_swagger_version,
        check_api_versioning,
        check_endpoints,
    ]

    for checker in checkers:
        try:
            results = checker(spec)
            for f in results:
                if f.rule in ignore_rules:
                    continue
                if severity_filter and f.severity < severity_filter:
                    continue
                findings.append(f)
        except Exception:
            pass

    findings.sort(key=lambda f: (-f.severity.weight, f.path, f.rule))
    return findings


# ── Grading ─────────────────────────────────────────────────────────────────

def grade_findings(findings: list[Finding]) -> tuple[str, int]:
    if not findings:
        return "A+", 100

    penalty = sum(f.severity.weight for f in findings)
    score = max(0, 100 - penalty)

    if score >= 97:
        return "A+", score
    elif score >= 90:
        return "A", score
    elif score >= 80:
        return "B", score
    elif score >= 70:
        return "C", score
    elif score >= 60:
        return "D", score
    else:
        return "F", score


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


# ── Output: Text ────────────────────────────────────────────────────────────

COLORS = {
    "red": "\033[91m", "yellow": "\033[93m", "blue": "\033[94m",
    "green": "\033[92m", "gray": "\033[90m", "bold": "\033[1m",
    "reset": "\033[0m",
}

def _c(color: str, text: str, use_color: bool = True) -> str:
    if not use_color:
        return text
    return f"{COLORS.get(color, '')}{text}{COLORS['reset']}"


SEVERITY_ICONS = {Severity.ERROR: "❌", Severity.WARNING: "⚠️ ", Severity.INFO: "ℹ️ "}
SEVERITY_COLORS = {Severity.ERROR: "red", Severity.WARNING: "yellow", Severity.INFO: "blue"}


def format_text(findings: list[Finding], source: str, verbose: bool = False,
                use_color: bool = True) -> str:
    lines = []
    grade, score = grade_findings(findings)
    counts = summarize(findings)

    lines.append(f"apilint v{__version__} — OpenAPI Security Auditor")
    lines.append("")
    lines.append(f"Source: {source}")

    grade_color = "green" if score >= 90 else "yellow" if score >= 70 else "red"
    lines.append(f"Grade: {_c(grade_color, f'{grade} ({score}/100)', use_color)}")
    lines.append("")

    if not findings:
        lines.append(_c("green", "✓ No security issues detected.", use_color))
        return "\n".join(lines)

    for f in findings:
        icon = SEVERITY_ICONS[f.severity]
        color = SEVERITY_COLORS[f.severity]
        sev = f.severity.value.upper()

        lines.append(f"  {icon} [{_c(color, sev, use_color)}] {f.path}")
        lines.append(f"     {f.message}")

        if verbose:
            lines.append(f"     {_c('gray', f'Rule: {f.rule}', use_color)}")
            if f.detail:
                lines.append(f"     {_c('gray', f'Detail: {f.detail}', use_color)}")
            lines.append(f"     → {_c('green', f.fix, use_color)}")

        lines.append("")

    lines.append("─" * 60)
    parts = []
    if counts["error"]:
        parts.append(_c("red", f'{counts["error"]} error{"s" if counts["error"] != 1 else ""}', use_color))
    if counts["warning"]:
        parts.append(_c("yellow", f'{counts["warning"]} warning{"s" if counts["warning"] != 1 else ""}', use_color))
    if counts["info"]:
        parts.append(_c("blue", f'{counts["info"]} info', use_color))
    lines.append(f"Summary: {', '.join(parts)}")

    return "\n".join(lines)


# ── Output: JSON ────────────────────────────────────────────────────────────

def format_json(findings: list[Finding], source: str) -> str:
    grade, score = grade_findings(findings)
    counts = summarize(findings)

    data = {
        "version": __version__,
        "source": source,
        "grade": grade,
        "score": score,
        "summary": counts,
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity.value,
                "path": f.path,
                "message": f.message,
                "fix": f.fix,
                "detail": f.detail,
            }
            for f in findings
        ],
    }

    return json.dumps(data, indent=2)


# ── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="apilint",
        description="OpenAPI Specification Security Auditor — find security issues in your API specs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  apilint openapi.json                # Audit an OpenAPI spec
  apilint openapi.yaml --verbose      # Show fix suggestions
  apilint spec.json --json            # JSON output
  apilint spec.json --check B         # CI mode: exit 1 if grade < B
  apilint --severity warning spec.json  # Only warnings and errors
  apilint --ignore AL007,AL012 spec.json  # Skip rules
  apilint --list-rules                # List all rules
  cat spec.json | apilint -           # Read from stdin
""",
    )
    parser.add_argument("file", nargs="?", default=None,
                        help="OpenAPI spec file (JSON or YAML), or '-' for stdin")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show fix suggestions and details")
    parser.add_argument("--json", action="store_true",
                        help="Output as JSON")
    parser.add_argument("--check", nargs="?", const="B", default=None, metavar="GRADE",
                        help="CI mode: exit 1 if grade below GRADE (default: B)")
    parser.add_argument("--severity", "-s", choices=["error", "warning", "info"],
                        help="Minimum severity to report")
    parser.add_argument("--ignore", "-i", type=str, default="",
                        help="Comma-separated rule IDs to ignore (e.g., AL001,AL007)")
    parser.add_argument("--list-rules", action="store_true",
                        help="List all rules and exit")
    parser.add_argument("--version", action="version", version=f"apilint {__version__}")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")

    args = parser.parse_args()

    # List rules
    if args.list_rules:
        for r in sorted(RULES.values(), key=lambda r: r.id):
            sev = r.severity.value.upper()
            print(f"  {r.id:<8} [{sev:<7}] {r.name}")
            print(f"           {r.description}")
        print()
        sys.exit(0)

    if not args.file:
        parser.print_help()
        sys.exit(2)

    # Load spec
    try:
        if args.file == "-":
            spec = load_spec_stdin()
            source = "<stdin>"
        else:
            path = Path(args.file)
            if not path.is_file():
                print(f"Error: {path} not found", file=sys.stderr)
                sys.exit(2)
            spec = load_spec(path)
            source = str(path)
    except (json.JSONDecodeError, ValueError) as e:
        print(f"Error parsing spec: {e}", file=sys.stderr)
        sys.exit(2)

    # Parse options
    ignore_rules = set(args.ignore.split(",")) if args.ignore else set()
    severity_filter = {"error": Severity.ERROR, "warning": Severity.WARNING, "info": Severity.INFO}.get(args.severity)
    use_color = not args.no_color and sys.stdout.isatty() and not args.json

    # Scan
    findings = scan_spec(spec, ignore_rules, severity_filter)

    # Output
    if args.json:
        print(format_json(findings, source))
    else:
        print(format_text(findings, source, verbose=args.verbose, use_color=use_color))

    # CI mode
    if args.check is not None:
        grade, _ = grade_findings(findings)
        threshold = args.check.upper()
        grade_order = ["F", "D", "C", "B", "A", "A+"]
        if threshold not in grade_order:
            print(f"Error: invalid grade threshold '{threshold}'", file=sys.stderr)
            sys.exit(2)
        if grade_order.index(grade) < grade_order.index(threshold):
            sys.exit(1)
        sys.exit(0)


if __name__ == "__main__":
    main()
