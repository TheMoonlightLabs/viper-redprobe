const STACK_TRACE_PATTERNS = [
  /\bat\s+[A-Za-z0-9_$.]+\s+\([^)]+:\d+:\d+\)/,
  /Traceback \(most recent call last\):/,
  /ReferenceError:|TypeError:|SyntaxError:/,
  /\/Users\/|\/home\/|\/workspace\/|C:\\\\/,
];

function isPrivateHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h === '::1' || h === '[::1]' || h.endsWith('.local')) {
    return true;
  }
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (/^169\.254\./.test(h) || /^0\./.test(h)) return true;
  return false;
}

async function safeFetch(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...options,
      redirect: 'manual',
      signal: controller.signal,
    });
    const text = await res.text();
    return {
      ok: true,
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: text.slice(0, 8192),
    };
  } catch (err) {
    return {
      ok: false,
      error: err?.name === 'AbortError' ? 'timeout' : String(err?.message || err),
    };
  } finally {
    clearTimeout(timer);
  }
}

function hasStackTrace(body) {
  return STACK_TRACE_PATTERNS.some((re) => re.test(body));
}

export async function fuzzEndpoint(targetUrl, opts = {}) {
  const parsed = new URL(targetUrl);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`Unsupported protocol: ${parsed.protocol}`);
  }
  if (!opts.allowLocal && isPrivateHost(parsed.hostname)) {
    throw new Error(
      `Refusing to probe private/local host "${parsed.hostname}" without allowLocal=true`
    );
  }

  const timeoutMs = Number(opts.timeoutMs || 8000);
  const oversizeBytes = Number(opts.oversizeBytes || 256 * 1024);
  const findings = [];
  const probes = [];

  // 1. Baseline GET + Security Headers Audit
  const base = await safeFetch(targetUrl, { method: 'GET' }, timeoutMs);
  probes.push({ name: 'baseline_get', status: base.status ?? null, error: base.error ?? null });
  if (!base.ok) {
    findings.push({
      source: 'dynamic',
      id: 'HTTP_UNREACHABLE',
      severity: 'HIGH',
      title: 'Target endpoint unreachable during baseline probe',
      evidence: base.error,
      remediation: 'Verify service availability, TLS certificate, and DNS routing.',
    });
    return { target: targetUrl, probes, findings };
  }

  if (!base.headers['x-content-type-options']) {
    findings.push({
      source: 'dynamic',
      id: 'MISSING_XCTO',
      severity: 'LOW',
      title: 'Missing X-Content-Type-Options: nosniff header',
      evidence: `GET ${targetUrl} -> ${base.status}`,
      remediation: 'Add header "X-Content-Type-Options: nosniff" to all HTTP responses.',
    });
  }

  if (parsed.protocol === 'https:' && !base.headers['strict-transport-security']) {
    findings.push({
      source: 'dynamic',
      id: 'MISSING_HSTS',
      severity: 'LOW',
      title: 'Missing Strict-Transport-Security (HSTS) header on HTTPS endpoint',
      evidence: `GET ${targetUrl} -> ${base.status}`,
      remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains.',
    });
  }

  // 2. CORS Reflection & Wildcard+Credentials Probe
  const evilOrigin = 'https://evil-audit.example';
  const cors = await safeFetch(
    targetUrl,
    { method: 'GET', headers: { Origin: evilOrigin } },
    timeoutMs
  );
  probes.push({ name: 'cors_probe', status: cors.status ?? null });
  if (cors.ok) {
    const acao = cors.headers['access-control-allow-origin'] || '';
    const acac = (cors.headers['access-control-allow-credentials'] || '').toLowerCase();
    if (acao === evilOrigin && acac === 'true') {
      findings.push({
        source: 'dynamic',
        id: 'CORS_ORIGIN_REFLECTION_CREDS',
        severity: 'HIGH',
        title: 'Arbitrary Origin reflected in Access-Control-Allow-Origin with credentials',
        evidence: `ACAO=${acao}, ACAC=${acac}`,
        remediation: 'Validate Origin against a strict allowlist before reflecting it.',
      });
    } else if (acao === '*' && acac === 'true') {
      findings.push({
        source: 'dynamic',
        id: 'CORS_WILDCARD_CREDS',
        severity: 'HIGH',
        title: 'Wildcard Access-Control-Allow-Origin paired with Allow-Credentials: true',
        evidence: `ACAO=${acao}, ACAC=${acac}`,
        remediation: 'Never pair wildcard CORS with credentials.',
      });
    }
  }

  // 3. Malformed JSON & Error Leakage Probe
  const badJson = await safeFetch(
    targetUrl,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"broken": [1, 2, ',
    },
    timeoutMs
  );
  probes.push({ name: 'malformed_json', status: badJson.status ?? null });
  if (badJson.ok) {
    if (badJson.status >= 500) {
      findings.push({
        source: 'dynamic',
        id: 'UNHANDLED_MALFORMED_JSON_500',
        severity: 'MEDIUM',
        title: 'Malformed JSON body triggers HTTP 5xx server error',
        evidence: `POST malformed JSON -> HTTP ${badJson.status}`,
        remediation: 'Catch JSON parse errors and return HTTP 400 Bad Request.',
      });
    }
    if (hasStackTrace(badJson.body)) {
      findings.push({
        source: 'dynamic',
        id: 'ERROR_STACK_LEAK',
        severity: 'MEDIUM',
        title: 'Internal stack trace or filesystem path leaked in error response',
        evidence: badJson.body.slice(0, 160),
        remediation: 'Return generic error messages to clients and log stack traces server-side only.',
      });
    }
  }

  // 4. Prototype Pollution Payload Probe
  const protoRes = await safeFetch(
    targetUrl,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        __proto__: { viperPolluted: true },
        constructor: { prototype: { viperPolluted: true } },
      }),
    },
    timeoutMs
  );
  probes.push({ name: 'proto_pollution', status: protoRes.status ?? null });
  if (protoRes.ok && protoRes.status >= 500) {
    findings.push({
      source: 'dynamic',
      id: 'PROTO_PAYLOAD_500',
      severity: 'MEDIUM',
      title: 'Prototype pollution JSON payload caused HTTP 5xx crash',
      evidence: `POST __proto__ payload -> HTTP ${protoRes.status}`,
      remediation: 'Strip or reject __proto__, constructor, and prototype keys when parsing untrusted JSON.',
    });
  }

  // 5. Oversized Payload Bounds Probe
  const bigBody = JSON.stringify({ pad: 'A'.repeat(oversizeBytes) });
  const bigRes = await safeFetch(
    targetUrl,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: bigBody,
    },
    timeoutMs
  );
  probes.push({ name: 'oversize_body', status: bigRes.status ?? null, bytes: bigBody.length });
  if (bigRes.ok && bigRes.status >= 200 && bigRes.status < 300) {
    findings.push({
      source: 'dynamic',
      id: 'NO_BODY_SIZE_LIMIT',
      severity: 'MEDIUM',
      title: `Endpoint accepted oversized ${Math.round(bigBody.length / 1024)}KB POST body with HTTP ${bigRes.status}`,
      evidence: `POST ${bigBody.length} bytes -> HTTP ${bigRes.status}`,
      remediation: 'Enforce a strict request body byte limit and return HTTP 413 Payload Too Large.',
    });
  } else if (bigRes.ok && bigRes.status >= 500) {
    findings.push({
      source: 'dynamic',
      id: 'OVERSIZE_BODY_500',
      severity: 'MEDIUM',
      title: 'Oversized request body triggered HTTP 5xx instead of 413/400',
      evidence: `POST ${bigBody.length} bytes -> HTTP ${bigRes.status}`,
      remediation: 'Reject oversized payloads cleanly with HTTP 413 before parsing.',
    });
  }

  // 6. Path Traversal Probe
  const travUrl = new URL(targetUrl);
  travUrl.pathname = `${travUrl.pathname.replace(/\/$/, '')}/..%2f..%2fetc%2fpasswd`;
  const travRes = await safeFetch(travUrl.toString(), { method: 'GET' }, timeoutMs);
  probes.push({ name: 'path_traversal', status: travRes.status ?? null });
  if (travRes.ok && /root:x:0:0:/.test(travRes.body)) {
    findings.push({
      source: 'dynamic',
      id: 'PATH_TRAVERSAL_CONFIRMED',
      severity: 'CRITICAL',
      title: 'Confirmed path traversal exposing /etc/passwd',
      evidence: travRes.body.slice(0, 120),
      remediation: 'Canonicalize paths and enforce containment within a fixed root directory.',
    });
  }

  return {
    target: targetUrl,
    probes,
    findings,
  };
}
