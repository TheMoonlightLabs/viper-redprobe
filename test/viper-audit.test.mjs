import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { scanDirectory } from '../src/static-scanner.mjs';
import { fuzzEndpoint } from '../src/http-fuzzer.mjs';
import { formatMarkdownReport, exitCodeForFindings } from '../src/reporter.mjs';

test('static scanner detects critical & high vulnerabilities and respects file guards', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'viper-audit-test-'));
  try {
    await fs.writeFile(
      path.join(tmpDir, 'vuln.mjs'),
      `
import { execSync } from 'node:child_process';
export async function handle(request, userInput, sig, expected) {
  const data = await request.json();
  execSync(\`ls \${userInput}\`);
  if (sig === expected) return eval(data.expr);
}
`
    );

    await fs.writeFile(
      path.join(tmpDir, 'safe.mjs'),
      `
export async function handle(request) {
  const len = Number(request.headers.get('content-length') || 0);
  if (len > 4096) return new Response('Too Large', { status: 413 });
  const data = await request.json();
  return Response.json({ ok: true, size: Object.keys(data).length });
}
`
    );

    await fs.writeFile(
      path.join(tmpDir, 'vuln.py'),
      `
import subprocess, pickle
def run(cmd, blob):
    subprocess.run(cmd, shell=True)
    return pickle.loads(blob)
`
    );

    const res = await scanDirectory(tmpDir);
    assert.equal(res.filesScanned, 3);
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('JS_SHELL_INJECTION'));
    assert.ok(ids.has('JS_EVAL_EXEC'));
    assert.ok(ids.has('TIMING_UNSAFE_SECRET_CMP'));
    assert.ok(ids.has('UNBOUNDED_WORKER_BODY'));
    assert.ok(ids.has('PY_SHELL_TRUE'));
    assert.ok(ids.has('PY_UNSAFE_DESER'));

    // safe.mjs should NOT trigger UNBOUNDED_WORKER_BODY because it checks content-length
    const safeFindings = res.findings.filter((f) => f.file === 'safe.mjs');
    assert.equal(safeFindings.length, 0);
    assert.equal(exitCodeForFindings(res.findings), 2);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('http fuzzer blocks private hosts unless allowLocal=true', async () => {
  await assert.rejects(
    () => fuzzEndpoint('http://127.0.0.1:9999/'),
    /Refusing to probe private\/local host/
  );
});

test('http fuzzer detects CORS reflection, 500 stack leak, and missing body limit', async () => {
  const server = http.createServer((req, res) => {
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }

    if (req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        try {
          JSON.parse(body);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end(`SyntaxError: ${err.message}\n    at parse (/workspace/app/server.js:42:10)`);
        }
      });
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok' }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const report = await fuzzEndpoint(`http://127.0.0.1:${port}/api`, {
      allowLocal: true,
      oversizeBytes: 64 * 1024,
    });
    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('MISSING_XCTO'));
    assert.ok(ids.has('CORS_ORIGIN_REFLECTION_CREDS'));
    assert.ok(ids.has('UNHANDLED_MALFORMED_JSON_500'));
    assert.ok(ids.has('ERROR_STACK_LEAK'));
    assert.ok(ids.has('NO_BODY_SIZE_LIMIT'));

    const md = formatMarkdownReport(report);
    assert.match(md, /# viper-audit Security Report/);
    assert.match(md, /CORS_ORIGIN_REFLECTION_CREDS/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
