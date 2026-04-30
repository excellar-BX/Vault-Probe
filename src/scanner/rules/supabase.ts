import type { Finding } from './secrets.js'

const SUPABASE_PATTERNS: { rule: string; severity: Finding['severity']; message: string; pattern: RegExp }[] = [
  {
    rule: 'supabase-rls-bypass',
    severity: 'critical',
    message: 'Supabase query without RLS policy check — potential data leak',
    pattern: /supabase\.(?:from|rpc)\s*\([^)]*\)\s*\.select\s*\(\s*['"`]\*['"`]\s*\)/gi,
  },
  {
    rule: 'supabase-service-key-client',
    severity: 'critical',
    message: 'Supabase service_role key used in client-side code',
    pattern: /(?:SUPABASE_SERVICE_ROLE_KEY|serviceRoleKey)\s*[:=]/gi,
  },
  {
    rule: 'supabase-admin-api-client',
    severity: 'high',
    message: 'Supabase admin client exposed to client code',
    pattern: /createClient\s*\([^)]*serviceRole[^)]*\)/gi,
  },
]

export function scanForSupabaseIssues(filePath: string, content: string): Finding[] {
  const findings: Finding[] = []
  const lines = content.split('\n')

  for (const { rule, severity, message, pattern } of SUPABASE_PATTERNS) {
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
