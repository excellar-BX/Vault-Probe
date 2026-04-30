import { glob } from 'glob'
import { readFile } from 'fs/promises'
import { existsSync } from 'fs'
import { scanForSecrets, type Finding } from './rules/secrets.js'
import { scanForAuthIssues } from './rules/auth.js'
import { scanForInjection } from './rules/injection.js'
import { scanForSupabaseIssues } from './rules/supabase.js'
import { scanForNextJsIssues } from './rules/nextjs.js'

const IGNORED_DIRS = ['node_modules', '.git', 'dist', 'build', '.next', 'coverage', '.turbo']
const IGNORED_PATTERNS = ['**/generated/**', '**/prisma/**', '**/.prisma/**']
const SCANNABLE_EXTENSIONS = ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'py', 'go', 'env', 'json']

async function getGitignorePatterns(targetDir: string): Promise<string[]> {
  const gitignorePath = `${targetDir}/.gitignore`
  if (!existsSync(gitignorePath)) return []

  try {
    const content = await readFile(gitignorePath, 'utf-8')
    return content
      .split('\n')
      .map(line => line.trim())
      .filter(line => line && !line.startsWith('#'))
      .map(line => line.startsWith('/') ? line.slice(1) : line)
  } catch {
    return []
  }
}

export interface ScanResult {
  scannedFiles: number
  findings: Finding[]
  duration: number
}

export async function scanProject(targetDir: string): Promise<ScanResult> {
  const start = Date.now()

  const gitignorePatterns = await getGitignorePatterns(targetDir)
  const ignorePatterns = [
    ...IGNORED_DIRS.map(d => `**/${d}/**`),
    ...IGNORED_PATTERNS,
    ...gitignorePatterns.map(p => `**/${p}/**`),
  ]

  const pattern = `**/*.{${SCANNABLE_EXTENSIONS.join(',')}}`
  const files = await glob(pattern, {
    cwd: targetDir,
    absolute: true,
    ignore: ignorePatterns,
  })

  const allFindings: Finding[] = []

  for (const file of files) {
    try {
      const content = await readFile(file, 'utf-8')
      const relativePath = file.replace(targetDir + '/', '')

      // Check for .env.local file existence
      if (file.endsWith('.env.local') || file.includes('.env.local')) {
        allFindings.push({
          file: relativePath,
          line: 1,
          rule: 'env-local-exposed',
          severity: 'critical',
          message: '.env.local file detected — should never be committed to version control',
          match: file,
        })
      }

      allFindings.push(
        ...scanForSecrets(relativePath, content),
        ...scanForAuthIssues(relativePath, content),
        ...scanForInjection(relativePath, content),
        ...scanForSupabaseIssues(relativePath, content),
        ...scanForNextJsIssues(relativePath, content),
      )
    } catch {
      // skip unreadable files
    }
  }

  // deduplicate by file+line+rule
  const seen = new Set<string>()
  const unique = allFindings.filter(f => {
    const key = `${f.file}:${f.line}:${f.rule}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })

  // sort: critical first
  const order = { critical: 0, high: 1, medium: 2 }
  unique.sort((a, b) => order[a.severity] - order[b.severity])

  return {
    scannedFiles: files.length,
    findings: unique,
    duration: Date.now() - start,
  }
}
