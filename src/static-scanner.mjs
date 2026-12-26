import fs from 'node:fs/promises';
import path from 'node:path';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '__pycache__',
  '.venv',
  'venv',
  'dist',
  'build',
  '.next',
  'coverage',
]);

const SCANNABLE_EXTS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
]);

export const STATIC_RULES = [
  {
    id: 'JS_EVAL_EXEC',
    severity: 'HIGH',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
    pattern: /\b(?:eval|new\s+Function)\s*\(/g,
    title: 'Dynamic code execution via eval() or new Function()',
    remediation: 'Replace dynamic code evaluation with static parsing or a strict allowlist.',
  },
  {
    id: 'JS_SHELL_INJECTION',
    severity: 'CRITICAL',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
    pattern: /\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{/g,
    title: 'Potential command injection via template literal in exec/execSync',
    remediation: 'Use execFile/spawnSync with an explicit argument array instead of shell interpolation.',
  },
  {
    id: 'PY_SHELL_TRUE',
    severity: 'CRITICAL',
    exts: ['.py'],
    pattern: /\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True/g,
    title: 'Python subprocess invoked with shell=True',
    remediation: 'Pass a list of arguments with shell=False to prevent command injection.',
  },
  {
    id: 'PY_UNSAFE_DESER',
    severity: 'CRITICAL',
    exts: ['.py'],
    pattern: /\b(?:pickle\.loads?|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader))/g,
    title: 'Unsafe deserialization (pickle or yaml.load without SafeLoader)',
    remediation: 'Use JSON or yaml.safe_load() for untrusted data.',
  },
  {
    id: 'SQL_INTERPOLATION',
    severity: 'HIGH',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py'],
    pattern: /(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{)/gi,
    title: 'Potential SQL injection via string interpolation',
    remediation: 'Use parameterized queries / prepared statements with bound parameters.',
  },
  {
    id: 'CORS_WILDCARD_CREDS',
    severity: 'HIGH',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py'],
    pattern: /Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"][\s\S]{0,200}Access-Control-Allow-Credentials['"]?\s*[:=]\s*['"]true['"]/gi,
    title: 'Dangerous CORS configuration: wildcard origin with credentials enabled',
    remediation: 'Restrict Access-Control-Allow-Origin to an explicit origin allowlist when credentials are enabled.',
  },
  {
    id: 'TIMING_UNSAFE_SECRET_CMP',
    severity: 'MEDIUM',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
    pattern: /\b(?:signature|sig|hmac|token|apiKey|api_key|secret)\s*===?\s*[a-zA-Z0-9_$.]+/g,
    title: 'Non-constant-time comparison on secret/signature/token',
    remediation: 'Use crypto.timingSafeEqual() (or subtle.verify) to prevent timing side-channels.',
  },
  {
    id: 'HARDCODED_SECRET',
    severity: 'CRITICAL',
    exts: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py'],
    pattern: /(?:ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g,
    title: 'Potential hardcoded secret or private key in source code',
    remediation: 'Remove secrets from source control and inject via environment variables / secret bindings.',
  },
  {
    id: 'UNBOUNDED_WORKER_BODY',
    severity: 'MEDIUM',
    exts: ['.js', '.mjs', '.cjs', '.ts'],
    pattern: /\bawait\s+request\.(?:json|text|arrayBuffer)\s*\(\s*\)/g,
    title: 'Unbounded request body read in Worker/Fetch handler',
    remediation: 'Check Content-Length and enforce a strict byte cap while streaming request.body before parsing.',
    fileGuard: (content) =>
      !/content-length|max_body|maxBody|MAX_BYTES|MAX_BODY|byteLength\s*>/i.test(content),
  },
  {
    id: 'PROTO_POLLUTION_KEY',
    severity: 'MEDIUM',
    exts: ['.js', '.mjs', '.cjs', '.ts'],
    pattern: /\[(?:key|k|prop)\]\s*=\s*(?:src|source|input|body|obj)\[(?:key|k|prop)\]/g,
    title: 'Potential prototype pollution in dynamic object key copy',
    remediation: 'Block __proto__, constructor, and prototype keys or use Object.create(null) / Map.',
    fileGuard: (content) => !/__proto__|Object\.hasOwn|hasOwnProperty/.test(content),
  },
];

async function walkFiles(dir, results = []) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await walkFiles(fullPath, results);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (SCANNABLE_EXTS.has(ext)) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

function getLineNumber(content, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

export async function scanDirectory(targetDir) {
  const absDir = path.resolve(targetDir);
  const files = await walkFiles(absDir);
  const findings = [];

  for (const filePath of files) {
    const ext = path.extname(filePath).toLowerCase();
    let content;
    try {
      const stat = await fs.stat(filePath);
      if (stat.size > 2 * 1024 * 1024) continue; // skip >2MB files
      content = await fs.readFile(filePath, 'utf8');
    } catch {
      continue;
    }

    const relPath = path.relative(absDir, filePath);
    for (const rule of STATIC_RULES) {
      if (!rule.exts.includes(ext)) continue;
      if (rule.fileGuard && !rule.fileGuard(content)) continue;

      rule.pattern.lastIndex = 0;
      let match;
      while ((match = rule.pattern.exec(content)) !== null) {
        const line = getLineNumber(content, match.index);
        const snippet = content
          .split('\n')[line - 1]
          ?.trim()
          .slice(0, 140);
        findings.push({
          source: 'static',
          id: rule.id,
          severity: rule.severity,
          file: relPath,
          line,
          title: rule.title,
          evidence: snippet,
          remediation: rule.remediation,
        });
        if (match[0].length === 0) rule.pattern.lastIndex++;
      }
    }
  }

  return {
    target: absDir,
    filesScanned: files.length,
    findings,
  };
}
