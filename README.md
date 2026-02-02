# apilint

OpenAPI Specification Security Auditor — find security issues in your API specs before they reach production.

Checks OpenAPI 3.x and Swagger 2.0 specifications for authentication gaps, sensitive data exposure, input validation issues, and API security best practices. No dependencies, no npm, no Go — just Python.

## Features

- **20 security rules**: authentication, transport security, input validation, data exposure, best practices
- **OpenAPI 3.x + Swagger 2.0**: both versions supported
- **JSON + YAML**: parses both formats (built-in YAML parser, no PyYAML needed)
- **A-F grading** with 100-point scoring
- **CI mode**: `--check B` exits 1 if grade drops below threshold
- **JSON output** for automation
- **stdin support**: pipe specs directly from curl
- **Zero dependencies**: Python 3.9+ stdlib only, single file

## Installation

```bash
# Just download it
curl -O https://raw.githubusercontent.com/kriskimmerle/apilint/main/apilint.py
chmod +x apilint.py

# Or clone
git clone https://github.com/kriskimmerle/apilint.git
```

## Usage

```bash
# Audit an OpenAPI spec
python3 apilint.py openapi.json

# Show fix suggestions
python3 apilint.py openapi.yaml --verbose

# JSON output for automation
python3 apilint.py spec.json --json

# CI mode: fail if grade below B
python3 apilint.py spec.json --check B

# Pipe from curl
curl -s https://api.example.com/openapi.json | python3 apilint.py -

# Only errors and warnings
python3 apilint.py spec.json --severity warning

# Skip specific rules
python3 apilint.py spec.json --ignore AL007,AL012

# List all rules
python3 apilint.py --list-rules
```

## What It Checks

| Rule | Severity | What |
|------|----------|------|
| AL001 | ERROR | Unauthenticated endpoints (no security requirement) |
| AL002 | ERROR | HTTP server URLs (should be HTTPS) |
| AL003 | ERROR | Sensitive data in query parameters (passwords, tokens, keys) |
| AL004 | WARNING | Missing request body schema on POST/PUT/PATCH |
| AL005 | WARNING | Missing error responses (4xx/5xx) |
| AL006 | WARNING | HTTP Basic authentication (weak) |
| AL007 | INFO | No rate limiting headers defined |
| AL008 | WARNING | Admin/internal endpoints exposed |
| AL009 | INFO | Swagger 2.0 (outdated format) |
| AL010 | INFO | Missing response schema on GET |
| AL011 | ERROR | Global security array is empty (disables all auth) |
| AL012 | INFO | No API versioning in paths |
| AL013 | WARNING | File upload without content type restriction |
| AL014 | WARNING | Wildcard/unconstrained server URL variables |
| AL015 | ERROR | No security schemes defined at all |
| AL016 | INFO | No CORS/OPTIONS operations defined |
| AL017 | WARNING | Unbounded list endpoint (no pagination) |
| AL018 | INFO | Missing endpoint description/summary |
| AL019 | INFO | Deprecated endpoint still in spec |
| AL020 | WARNING | Path parameter accepting file paths without validation |

## Example Output

```
apilint v1.0.0 — OpenAPI Security Auditor

Source: openapi.json
Grade: F (0/100)

  ❌ [ERROR] POST /login
     Sensitive parameter 'password' in query string

  ❌ [ERROR] GET /users
     No authentication required

  ⚠️  [WARNING] GET /users
     List endpoint returns array with no pagination parameters

  ⚠️  [WARNING] POST /users
     No request body schema defined for write operation

  ℹ️  [INFO] paths
     No API version prefix (v1, v2) found in paths or server URLs

────────────────────────────────────────────────────────────
Summary: 2 errors, 2 warnings, 1 info
```

## CI Integration

```yaml
# GitHub Actions
- name: Audit API spec
  run: python3 apilint.py openapi.json --check B
```

## Why Not Spectral/Vacuum?

| | apilint | Spectral | vacuum |
|---|---|---|---|
| Language | Python | Node.js | Go |
| Dependencies | 0 | npm ecosystem | Go binary |
| Install | `curl` one file | `npm install` | Download binary |
| Security focus | Yes (primary) | General linting | General linting |
| Custom rules | Focused set | Extensible | Extensible |

apilint is for teams that want security-focused API spec auditing without adding Node.js or Go to their toolchain.

## License

MIT
