#!/usr/bin/env node
import { scanDirectory } from './static-scanner.mjs';
import { fuzzEndpoint } from './http-fuzzer.mjs';
import { formatMarkdownReport, exitCodeForFindings } from './reporter.mjs';

function parseArgs(argv) {
  const args = argv.slice(2);
  const flags = {
    json: false,
    allowLocal: false,
    oversizeBytes: 256 * 1024,
    timeoutMs: 8000,
  };
  const positional = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') flags.json = true;
    else if (a === '--allow-local') flags.allowLocal = true;
    else if (a === '--oversize-bytes' && args[i + 1]) {
      flags.oversizeBytes = Number(args[++i]);
    } else if (a === '--timeout-ms' && args[i + 1]) {
      flags.timeoutMs = Number(args[++i]);
    } else if (a === '-h' || a === '--help') {
      flags.help = true;
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}

function printUsage() {
  console.log(`Usage:
  viper-audit static <dir> [--json]
  viper-audit http <url> [--json] [--allow-local] [--oversize-bytes N] [--timeout-ms N]
  viper-audit all <dir> <url> [--json] [--allow-local]

Exit codes:
  0 = no findings
  1 = low/medium findings only
  2 = high or critical findings detected`);
}

async function main() {
  const { flags, positional } = parseArgs(process.argv);
  const [cmd, arg1, arg2] = positional;

  if (flags.help || !cmd) {
    printUsage();
    process.exit(0);
  }

  let report;
  if (cmd === 'static') {
    if (!arg1) throw new Error('Missing <dir> for static scan');
    report = await scanDirectory(arg1);
  } else if (cmd === 'http') {
    if (!arg1) throw new Error('Missing <url> for http fuzz');
    report = await fuzzEndpoint(arg1, flags);
  } else if (cmd === 'all') {
    if (!arg1 || !arg2) throw new Error('Usage: viper-audit all <dir> <url>');
    const [st, dy] = await Promise.all([
      scanDirectory(arg1),
      fuzzEndpoint(arg2, flags),
    ]);
    report = {
      target: `${st.target} + ${dy.target}`,
      filesScanned: st.filesScanned,
      probes: dy.probes,
      findings: [...st.findings, ...dy.findings],
    };
  } else {
    throw new Error(`Unknown command: ${cmd}`);
  }

  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatMarkdownReport(report));
  }

  process.exit(exitCodeForFindings(report.findings));
}

main().catch((err) => {
  console.error(`viper-audit error: ${err.message}`);
  process.exit(3);
});
