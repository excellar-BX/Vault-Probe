import type { Finding } from './secrets.js'

const INJECTION_PATTERNS: { rule: string; severity: Finding['severity']; message: string; pattern: RegExp }[] = [
  {
    rule: 'sql-injection',
    severity: 'critical',
    message: 'SQL query built with string concatenation — injection risk',
    pattern: /(?:query|sql|execute)\s*\(\s*[`'"].*?\$\{|['"`]\s*\+\s*(?:req\.|user\.|input|id|name|email)/gi,
  },
  {
    rule: 'nosql-injection',
    severity: 'high',
    message: 'MongoDB query using unvalidated user input directly',
    pattern: /\.find(?:One)?\s*\(\s*(?:req\.(?:body|query|params)|user\.)/gi,
  },
  {
    rule: 'path-traversal',
    severity: 'critical',
    message: 'File path built from user input — directory traversal risk',
    pattern: /(?:readFile|writeFile|readdir|unlink|createReadStream)\s*\(.*?(?:req\.|user\.|params\.|query\.)/gi,
  },
  {
    rule: 'xss-innerhtml',
    severity: 'high',
    message: 'innerHTML with dynamic content — XSS risk',
    pattern: /\.innerHTML\s*=\s*(?!['"`]<)/g,
  },
  {
    rule: 'command-injection',
    severity: 'critical',
    message: 'Shell command built from user input — command injection risk',
    pattern: /(?:exec|execSync|spawn|spawnSync)\s*\(.*?(?:req\.|user\.|params\.|query\.|body\.)/gi,
  },
  {
    rule: 'prototype-pollution',
    severity: 'high',
    message: 'Object.assign or merge with user input may allow prototype pollution',
    pattern: /Object\.assign\s*\(\s*(?:{}|obj|target)\s*,\s*(?:req\.body|req\.query)/gi,
  },
]

export function scanForInjection(filePath: string, content: string): Finding[] {
  const findings: Finding[] = []
  const lines = content.split('\n')

  for (const { rule, severity, message, pattern } of INJECTION_PATTERNS) {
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
