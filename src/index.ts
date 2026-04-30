#!/usr/bin/env node
import { Command } from 'commander'
import ora from 'ora'
import { resolve } from 'path'
import { scanProject } from './scanner/index.js'
import { runProbes } from './probe/index.js'
import {
  printBanner,
  printScanResults,
  printProbeResults,
  printFindingSummary,
  outputJson,
  outputProbeJson,
} from './reporter.js'

const program = new Command()

program
  .name('vaultprobe')
  .description('Find the leak before they do.')
  .version('0.1.0')

// ─── scan command ───────────────────────────────────────────────────────────
program
  .command('scan')
  .description('Scan a codebase for security issues')
  .argument('[dir]', 'Directory to scan', '.')
  .option('-q, --quiet', 'Only show critical findings')
  .option('--json', 'Output results as JSON for CI/CD')
  .action(async (dir: string, options: { quiet: boolean; json: boolean }) => {
    if (!options.json) printBanner()

    const targetDir = resolve(process.cwd(), dir)
    const spinner = ora({ text: 'Scanning codebase...', color: 'cyan', isEnabled: !options.json }).start()

    try {
      const result = await scanProject(targetDir)
      if (!options.json) spinner.succeed(`Scan complete`)

      const filtered = options.quiet
        ? { ...result, findings: result.findings.filter(f => f.severity === 'critical') }
        : result

      if (options.json) {
        outputJson(filtered, targetDir)
      } else {
        printScanResults(filtered, targetDir)
        printFindingSummary(filtered.findings)
      }

      const criticalCount = result.findings.filter(f => f.severity === 'critical').length
      process.exit(criticalCount > 0 ? 1 : 0)
    } catch (err) {
      if (!options.json) spinner.fail('Scan failed')
      console.error(err)
      process.exit(1)
    }
  })

// ─── probe command ───────────────────────────────────────────────────────────
program
  .command('probe')
  .description('Run live security probes against a running app')
  .requiredOption('-u, --url <url>', 'Base URL of your running app (e.g. http://localhost:3000)')
  .option('--json', 'Output results as JSON for CI/CD')
  .action(async (options: { url: string; json: boolean }) => {
    if (!options.json) printBanner()

    if (!options.json) {
      console.log(`\n  ${'⚠'.padEnd(2)} Only probe apps you own or have permission to test.\n`)

      const confirmed = await confirm('  Continue? (y/n) ')
      if (!confirmed) {
        console.log('  Aborted.\n')
        process.exit(0)
      }
    }

    const spinner = ora({ text: `Probing ${options.url}...`, color: 'cyan', isEnabled: !options.json }).start()

    try {
      const results = await runProbes(options.url)
      if (!options.json) spinner.succeed('Probe complete')

      if (options.json) {
        outputProbeJson(results)
      } else {
        printProbeResults(results)
      }

      const vulnCount = results.filter(r => r.vulnerable).length
      process.exit(vulnCount > 0 ? 1 : 0)
    } catch (err) {
      if (!options.json) spinner.fail('Probe failed')
      console.error(err)
      process.exit(1)
    }
  })

// ─── scan + probe in one shot ────────────────────────────────────────────────
program
  .command('check')
  .description('Scan code and probe a live URL in one command')
  .argument('[dir]', 'Directory to scan', '.')
  .requiredOption('-u, --url <url>', 'Base URL of your running app')
  .option('--json', 'Output results as JSON for CI/CD')
  .action(async (dir: string, options: { url: string; json: boolean }) => {
    if (!options.json) printBanner()

    const targetDir = resolve(process.cwd(), dir)

    const scanSpinner = ora({ text: 'Scanning codebase...', color: 'cyan', isEnabled: !options.json }).start()
    const scanResult = await scanProject(targetDir)
    if (!options.json) scanSpinner.succeed('Scan complete')

    if (options.json) {
      outputJson(scanResult, targetDir)
    } else {
      printScanResults(scanResult, targetDir)
    }

    const probeSpinner = ora({ text: `Probing ${options.url}...`, color: 'cyan', isEnabled: !options.json }).start()
    const probeResults = await runProbes(options.url)
    if (!options.json) probeSpinner.succeed('Probe complete')

    if (options.json) {
      outputProbeJson(probeResults)
    } else {
      printProbeResults(probeResults)
    }

    const criticalCount = scanResult.findings.filter(f => f.severity === 'critical').length
    const vulnCount = probeResults.filter(r => r.vulnerable).length
    process.exit(criticalCount > 0 || vulnCount > 0 ? 1 : 0)
  })

// ─── helpers ─────────────────────────────────────────────────────────────────
function confirm(question: string): Promise<boolean> {
  return new Promise(resolve => {
    process.stdout.write(question)
    process.stdin.setEncoding('utf8')
    process.stdin.once('data', data => {
      resolve(data.toString().trim().toLowerCase() === 'y')
    })
  })
}

program.parse()
