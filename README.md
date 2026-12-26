# viper-audit

Zero-dependency Node.js 22 red-team static & dynamic security auditor for GitHub repositories, HTTP APIs, and Cloudflare Workers.

## Features
- **Static Code Scanner (`static`)**: Detects shell injection, `eval`/`new Function`, unsafe Python deserialization (`pickle`/`yaml.load`), SQL string interpolation, wildcard+credentials CORS, non-constant-time secret comparisons, hardcoded secrets, unbounded Worker body reads, and prototype pollution patterns.
- **Dynamic HTTP Fuzzer (`http`)**: Probes live endpoints for missing security headers, arbitrary CORS origin reflection, malformed JSON 5xx crashes, stack-trace leakage, prototype pollution crashes, oversized payload DoS acceptance, and path traversal. SSRF-safe by default (blocks private/local IPs unless `--allow-local` is passed).
- **Issue-Ready Reporting**: Outputs clean Markdown (ready to paste into GitHub Issues) or structured `--json` with deterministic exit codes (`0` clean, `1` low/medium, `2` high/critical).

## Usage
```bash
# Static scan a local repository
node src/cli.mjs static ./my-repo

# Dynamic fuzz a live Cloudflare Worker or HTTP API
node src/cli.mjs http https://example.workers.dev/api

# Run both and emit JSON
node src/cli.mjs all ./my-repo https://example.workers.dev/api --json
```

## Tests
```bash
npm test
```
