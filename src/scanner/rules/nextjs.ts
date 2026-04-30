import type { Finding } from './secrets.js'

const NEXTJS_PATTERNS: { rule: string; severity: Finding['severity']; message: string; pattern: RegExp }[] = [
  {
    rule: 'nextjs-get-initial-props',
    severity: 'medium',
    message: 'getInitialProps is deprecated — use getServerSideProps or getStaticProps',
    pattern: /getInitialProps\s*\(/gi,
  },
  {
    rule: 'nextjs-public-api-key',
    severity: 'critical',
    message: 'API key exposed in public Next.js page/component',
    pattern: /NEXT_PUBLIC_[A-Z_]+\s*[:=]\s*['"`][^'"`\s]{16,}['"`]/gi,
  },
  {
    rule: 'nextjs-dangerously-set-innerhtml',
    severity: 'high',
    message: 'dangerouslySetInnerHTML — XSS risk if content is user-controlled',
    pattern: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html:/gi,
  },
  {
    rule: 'nextjs-client-side-secret',
    severity: 'critical',
    message: 'Secret exposed in client component (useClient)',
    pattern: /['"`]useClient['"`][\s\S]{0,500}(?:secret|password|api[_-]?key)\s*[:=]/gi,
  },
  {
    rule: 'nextjs-middleware-no-auth',
    severity: 'high',
    message: 'Next.js middleware without authentication check',
    pattern: /middleware\.(?:ts|js)[\s\S]{0,500}export\s+(?:const\s+)?middleware/gi,
  },
  {
    rule: 'nextjs-server-action-no-auth',
    severity: 'high',
    message: 'Server action without authentication/authorization check',
    pattern: /['"`]use server['"`][\s\S]{0,500}(?:export\s+(?:async\s+)?function|const\s+\w+\s*=\s*(?:async\s+)?\([^)]*\)\s*=>)/gi,
  },
  {
    rule: 'nextjs-unprotected-route',
    severity: 'high',
    message: 'Route handler without authentication middleware',
    pattern: /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\s*\([^)]*\)(?![\s\S]{0,300}(?:auth|session|token))/gi,
  },
]

export function scanForNextJsIssues(filePath: string, content: string): Finding[] {
  const findings: Finding[] = []
  const lines = content.split('\n')

  for (const { rule, severity, message, pattern } of NEXTJS_PATTERNS) {
    pattern.lastIndex = 0
    const matches = content.matchAll(pattern)
    
    for (const match of matches) {
      const matchText = match[0]
      const lineIndex = content.substring(0, match.index).split('\n').length - 1
      
      findings.push({
        file: filePath,
        line: lineIndex + 1,
        rule,
        severity,
        message,
        match: matchText.trim().slice(0, 80),
      })
    }
  }

  return findings
}
