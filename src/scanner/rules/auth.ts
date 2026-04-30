import type { Finding } from './secrets.js'

const AUTH_PATTERNS: { rule: string; severity: Finding['severity']; message: string; pattern: RegExp }[] = [
  {
    rule: 'disabled-auth',
    severity: 'critical',
    message: 'Auth check appears to be disabled or bypassed',
    pattern: /(?:auth|authentication|authorization|isAuthenticated|verifyToken)\s*(?:=\s*false|&&\s*false|\|\|\s*true)/gi,
  },
  {
    rule: 'cors-wildcard',
    severity: 'high',
    message: 'CORS wildcard (*) allows any origin to access your API',
    pattern: /(?:cors|origin)\s*[:(]\s*['"`]\*['"`]|Access-Control-Allow-Origin['"`: ]+\*/gi,
  },
  {
    rule: 'unvalidated-redirect',
    severity: 'medium',
    message: 'Redirect using user-supplied input — open redirect risk',
    pattern: /res\.redirect\s*\(\s*req\.(?:query|body|params)/gi,
  },
  {
    rule: 'eval-usage',
    severity: 'critical',
    message: 'eval() with dynamic input is a remote code execution risk',
    pattern: /eval\s*\(\s*(?:req\.|res\.|user\.|input|data|body|query|param)/gi,
  },
]

export function scanForAuthIssues(filePath: string, content: string): Finding[] {
  const findings: Finding[] = []
  const lines = content.split('\n')

  for (const { rule, severity, message, pattern } of AUTH_PATTERNS) {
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
