import chalk from 'chalk'
import type { Finding } from './scanner/rules/secrets.js'
import type { ScanResult } from './scanner/index.js'
import type { ProbeResult } from './probe/index.js'

const SEVERITY_COLOR = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
}

const SEVERITY_BADGE = {
  critical: chalk.bgRed.white(' CRITICAL '),
  high: chalk.bgYellow.black(' HIGH     '),
  medium: chalk.bgCyan.black(' MEDIUM   '),
}

export function printBanner() {
  console.log()
  console.log(chalk.bold.cyan('  ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗'))
  console.log(chalk.bold.cyan('  ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝'))
  console.log(chalk.bold.cyan('  ██║   ██║███████║██║   ██║██║     ██║   '))
  console.log(chalk.bold.cyan('  ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║   '))
  console.log(chalk.bold.cyan('   ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║   '))
  console.log(chalk.bold.cyan('    ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  '))
  console.log(chalk.dim('  ██████╗ ██████╗  ██████╗ ██████╗ ███████╗'))
  console.log(chalk.dim('  ██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝'))
  console.log(chalk.dim('  ██████╔╝██████╔╝██║   ██║██████╔╝█████╗  '))
  console.log(chalk.dim('  ██╔═══╝ ██╔══██╗██║   ██║██╔══██╗██╔══╝  '))
  console.log(chalk.dim('  ██║     ██║  ██║╚██████╔╝██████╔╝███████╗'))
  console.log(chalk.dim('  ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝'))
  console.log()
  console.log(chalk.dim('  Find the leak before they do.'))
  console.log()
}

export function printScanResults(result: ScanResult, targetDir: string) {
  const { findings, scannedFiles, duration } = result

  console.log(chalk.bold(`\n  Scanned: ${chalk.cyan(targetDir)}`))
  console.log(chalk.dim(`  ${scannedFiles} files · ${duration}ms\n`))

  if (findings.length === 0) {
    console.log(chalk.green('  ✓ No issues found. Looking clean.\n'))
    return
  }

  const critical = findings.filter(f => f.severity === 'critical')
  const high = findings.filter(f => f.severity === 'high')
  const medium = findings.filter(f => f.severity === 'medium')

  console.log(
    `  ${chalk.red.bold(critical.length + ' critical')}  ` +
    `${chalk.yellow(high.length + ' high')}  ` +
    `${chalk.cyan(medium.length + ' medium')}\n`
  )

  let lastFile = ''

  for (const finding of findings) {
    if (finding.file !== lastFile) {
      console.log(`  ${chalk.bold.white(finding.file)}`)
      lastFile = finding.file
    }

    console.log(
      `    ${SEVERITY_BADGE[finding.severity]} ` +
      `${chalk.dim('line ' + finding.line)}  ` +
      `${finding.message}`
    )
    console.log(`    ${chalk.dim('→')} ${chalk.italic.dim(finding.match)}`)
    console.log(`    ${chalk.dim('rule:')} ${chalk.cyan(finding.rule)}\n`)
  }

  if (critical.length > 0) {
    console.log(chalk.red.bold('  ⚠ Fix critical issues before deploying.\n'))
  }
}

export function printProbeResults(results: ProbeResult[]) {
  console.log(chalk.bold('\n  Probe Results\n'))

  const vulnerable = results.filter(r => r.vulnerable)
  const clean = results.filter(r => !r.vulnerable)

  for (const result of results) {
    const icon = result.vulnerable ? chalk.red('✗') : chalk.green('✓')
    const label = result.vulnerable
      ? chalk.red.bold(result.check)
      : chalk.dim(result.check)

    console.log(`  ${icon}  ${label}`)
    console.log(`     ${chalk.dim(result.detail)}\n`)
  }

  console.log(
    `  ${chalk.red.bold(vulnerable.length + ' vulnerable')}  ` +
    `${chalk.green(clean.length + ' passed')}\n`
  )
}

export function printFindingSummary(findings: Finding[]) {
  if (findings.length === 0) return
  const critical = findings.filter(f => f.severity === 'critical').length
  const high = findings.filter(f => f.severity === 'high').length
  const medium = findings.filter(f => f.severity === 'medium').length
  console.log(
    chalk.dim(`\n  Summary: `) +
    chalk.red.bold(`${critical} critical `) +
    chalk.yellow(`${high} high `) +
    chalk.cyan(`${medium} medium`)
  )
  console.log()
}

export function outputJson(result: ScanResult, targetDir: string) {
  const output = {
    targetDir,
    scannedFiles: result.scannedFiles,
    duration: result.duration,
    findings: result.findings,
    summary: {
      critical: result.findings.filter(f => f.severity === 'critical').length,
      high: result.findings.filter(f => f.severity === 'high').length,
      medium: result.findings.filter(f => f.severity === 'medium').length,
    },
  }
  console.log(JSON.stringify(output, null, 2))
}

export function outputProbeJson(results: ProbeResult[]) {
  const output = {
    vulnerable: results.filter(r => r.vulnerable).length,
    passed: results.filter(r => !r.vulnerable).length,
    results,
  }
  console.log(JSON.stringify(output, null, 2))
}
