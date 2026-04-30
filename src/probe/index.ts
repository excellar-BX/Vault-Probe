import axios from 'axios'

export interface ProbeResult {
  url: string
  check: string
  vulnerable: boolean
  detail: string
  statusCode?: number
}

export async function runProbes(baseUrl: string): Promise<ProbeResult[]> {
  const results: ProbeResult[] = []
  const url = baseUrl.replace(/\/$/, '')

  // 1. CORS wildcard check
  try {
    const res = await axios.get(url, {
      headers: { Origin: 'https://evil.com' },
      validateStatus: () => true,
      timeout: 5000,
    })
    const acao = res.headers['access-control-allow-origin']
    results.push({
      url,
      check: 'CORS wildcard',
      vulnerable: acao === '*' || acao === 'https://evil.com',
      detail: acao
        ? `Access-Control-Allow-Origin: ${acao}`
        : 'No CORS header returned',
      statusCode: res.status,
    })
  } catch {
    results.push({ url, check: 'CORS wildcard', vulnerable: false, detail: 'Could not connect' })
  }

  // 2. Common exposed endpoints
  const sensitiveRoutes = [
    { path: '/api/users', label: 'User list exposed' },
    { path: '/api/admin', label: 'Admin endpoint exposed' },
    { path: '/.env', label: '.env file publicly accessible' },
    { path: '/config.json', label: 'Config file exposed' },
    { path: '/api/keys', label: 'Keys endpoint exposed' },
  ]

  for (const route of sensitiveRoutes) {
    try {
      const res = await axios.get(`${url}${route.path}`, {
        validateStatus: () => true,
        timeout: 4000,
      })
      const vulnerable = res.status === 200 && res.data && JSON.stringify(res.data).length > 10
      results.push({
        url: `${url}${route.path}`,
        check: route.label,
        vulnerable,
        detail: vulnerable
          ? `Returned HTTP ${res.status} with ${JSON.stringify(res.data).slice(0, 100)}`
          : `HTTP ${res.status} — not exposed`,
        statusCode: res.status,
      })
    } catch {
      results.push({
        url: `${url}${route.path}`,
        check: route.label,
        vulnerable: false,
        detail: 'No response',
      })
    }
  }

  // 3. Basic SQL injection probe
  const sqliPayload = `'OR'1'='1`
  try {
    const res = await axios.get(`${url}/api/users?id=${encodeURIComponent(sqliPayload)}`, {
      validateStatus: () => true,
      timeout: 4000,
    })
    const body = JSON.stringify(res.data || '').toLowerCase()
    const errorKeywords = ['syntax error', 'sql', 'mysql', 'sqlite', 'postgresql', 'unclosed']
    const leaksDbError = errorKeywords.some(k => body.includes(k))
    results.push({
      url: `${url}/api/users?id=...`,
      check: 'SQL injection probe',
      vulnerable: leaksDbError,
      detail: leaksDbError
        ? `DB error leaked in response: ${body.slice(0, 120)}`
        : 'No SQL error detected in response',
      statusCode: res.status,
    })
  } catch {
    results.push({
      url: `${url}/api/users`,
      check: 'SQL injection probe',
      vulnerable: false,
      detail: 'No response',
    })
  }

  // 4. Security headers check
  try {
    const res = await axios.get(url, { validateStatus: () => true, timeout: 4000 })
    const missing: string[] = []
    if (!res.headers['x-frame-options']) missing.push('X-Frame-Options')
    if (!res.headers['x-content-type-options']) missing.push('X-Content-Type-Options')
    if (!res.headers['strict-transport-security']) missing.push('Strict-Transport-Security')
    if (!res.headers['content-security-policy']) missing.push('Content-Security-Policy')
    results.push({
      url,
      check: 'Security headers',
      vulnerable: missing.length >= 2,
      detail: missing.length
        ? `Missing headers: ${missing.join(', ')}`
        : 'All key security headers present',
      statusCode: res.status,
    })
  } catch {
    results.push({ url, check: 'Security headers', vulnerable: false, detail: 'Could not connect' })
  }

  return results
}
