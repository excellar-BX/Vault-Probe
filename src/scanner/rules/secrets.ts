export interface Finding {
  file: string
  line: number
  rule: string
  severity: 'critical' | 'high' | 'medium'
  message: string
  match: string
}

const SECRET_PATTERNS: { rule: string; severity: Finding['severity']; message: string; pattern: RegExp }[] = [
  {
    rule: 'hardcoded-api-key',
    severity: 'critical',
    message: 'Hardcoded API key detected',
    pattern: /(?:api[_-]?key|apikey)\s*[:=]\s*['"`]([a-zA-Z0-9_\-]{16,})['"`]/gi,
  },
  {
    rule: 'hardcoded-secret',
    severity: 'critical',
    message: 'Hardcoded secret or password',
    pattern: /(?:secret|password|passwd|pwd)\s*[:=]\s*['"`]([^'"`\s]{8,})['"`]/gi,
  },
  {
    rule: 'jwt-secret',
    severity: 'critical',
    message: 'JWT secret hardcoded in source',
    pattern: /jwt[_-]?secret\s*[:=]\s*['"`]([^'"`\s]{8,})['"`]/gi,
  },
  {
    rule: 'aws-key',
    severity: 'critical',
    message: 'AWS access key found',
    pattern: /AKIA[0-9A-Z]{16}/g,
  },
  {
    rule: 'supabase-service-key',
    severity: 'critical',
    message: 'Supabase service_role key exposed (never use server keys client-side)',
    pattern: /service[_-]?role[_-]?key\s*[:=]\s*['"`](eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)['"`]/gi,
  },
  {
    rule: 'private-key-block',
    severity: 'critical',
    message: 'Private key block found in source file',
    pattern: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g,
  },
]

export function scanForSecrets(filePath: string, content: string): Finding[] {
  const findings: Finding[] = []
  const lines = content.split('\n')

  for (const { rule, severity, message, pattern } of SECRET_PATTERNS) {
    lines.forEach((line, idx) => {
      pattern.lastIndex = 0
      const match = pattern.exec(line)
      if (match) {
        findings.push({
          file: filePath,
          line: idx + 1,
          rule,
          severity,
          message,
          match: line.trim().slice(0, 80),
        })
      }
    })
  }

  return findings
}
