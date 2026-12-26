const SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

export function sortFindings(findings) {
  return [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
  );
}

export function summarizeCounts(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }
  return counts;
}

export function formatMarkdownReport(report) {
  const sorted = sortFindings(report.findings || []);
  const counts = summarizeCounts(sorted);
  const lines = [
    `# viper-audit Security Report`,
    '',
    `- **Target:** \`${report.target}\``,
    `- **Findings:** ${sorted.length} (CRITICAL: ${counts.CRITICAL}, HIGH: ${counts.HIGH}, MEDIUM: ${counts.MEDIUM}, LOW: ${counts.LOW})`,
    '',
  ];

  if (sorted.length === 0) {
    lines.push('No issues detected by automated checks.');
    return lines.join('\n');
  }

  for (const f of sorted) {
    const loc = f.file ? ` (\`${f.file}:${f.line}\`)` : '';
    lines.push(`### [${f.severity}] ${f.id}: ${f.title}${loc}`);
    if (f.evidence) lines.push(`- **Evidence:** \`${String(f.evidence).replace(/`/g, "'")}\``);
    if (f.remediation) lines.push(`- **Remediation:** ${f.remediation}`);
    lines.push('');
  }
  return lines.join('\n');
}

export function exitCodeForFindings(findings) {
  const hasHighOrCrit = findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  return hasHighOrCrit ? 2 : findings.length > 0 ? 1 : 0;
}
