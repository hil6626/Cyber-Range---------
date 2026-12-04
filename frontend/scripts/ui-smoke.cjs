const { chromium } = require('playwright-core')
const fs = require('fs')

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
const BASE = 'http://127.0.0.1:5173'

async function main() {
  const browser = await chromium.launch({ executablePath: EDGE, headless: true })
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } })
  const errors = []
  page.on('pageerror', (e) => errors.push(`PAGEERROR ${e.message}`))
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`CONSOLE ${page.url()} ${m.text()}`) })

  await page.goto(`${BASE}/login`, { waitUntil: 'networkidle' })
  await page.fill('input[autocomplete="username"]', 'admin', { force: true })
  await page.fill('input[autocomplete="current-password"]', 'Admin@123456', { force: true })
  await page.click('button[type="submit"]', { force: true })
  await page.waitForURL('**/dashboard', { timeout: 15000 })
  const token = await page.evaluate(() => localStorage.getItem('cr_access_token'))
  if (!token) throw new Error('登录后未写入 token')

  const api = async (path) => page.evaluate(async ({ path, token }) => {
    const r = await fetch(`/api/v1${path}`, { headers: { Authorization: `Bearer ${token}` } })
    return { status: r.status, body: await r.json() }
  }, { path, token })

  const plans = await api('/agents/plans')
  const risks = await api('/blue/risks')
  const profiles = await api('/red/assets/profiles')
  const planId = plans.body?.data?.[0]?.plan_id
  const riskId = risks.body?.data?.items?.[0]?.id
  const profileId = profiles.body?.data?.items?.[0]?.profile_id

  const routes = [
    '/dashboard', '/delivery/live', '/ai/overview', '/ai/models', '/ai/local-models', '/ai/model-routing', '/ai/knowledge',
    '/ai/knowledge/github', '/ai/knowledge/source-search', '/ai/knowledge/review',
    '/ai/knowledge/history', '/ai/agent/config', '/tools/registry',
    '/red/overview', '/red/assets', '/red/assets/topology', '/red/assets/profiles',
    '/red/tasks', '/red/tasks/planner', '/red/attack-graph', '/red/capabilities', '/red/modules', '/red/sandbox', '/red/evidence',
    '/blue/overview', '/blue/risks', '/blue/remediation', '/blue/retest', '/blue/reports',
    '/system/users', '/system/roles', '/system/permissions', '/system/authorization',
    '/system/audit', '/system/notifications', '/system/config', '/system/storage', '/system/monitoring',
  ]
  if (profileId) routes.push(`/red/assets/profiles/${profileId}`)
  if (planId) routes.push(`/red/tasks/planner/${planId}`)
  if (riskId) routes.push(`/blue/risks/${riskId}`)

  const results = []
  for (const route of routes) {
    await page.goto(`${BASE}${route}`, { waitUntil: 'networkidle' })
    await page.waitForTimeout(400)
    const body = await page.locator('body').innerText()
    const placeholder = body.includes('页面建设中') || body.includes('开发中')
    results.push({ route, chars: body.length, placeholder, title: await page.title() })
  }

  fs.mkdirSync('artifacts', { recursive: true })
  await page.goto(`${BASE}/ai/knowledge/source-search`, { waitUntil: 'networkidle' })
  const searchInput = page.locator('input[placeholder*="spring"]')
  await searchInput.fill('file upload sql concat', { force: true })
  await page.locator('input[placeholder*="spring"]').press('Enter')
  await page.waitForTimeout(1200)
  const searchBody = await page.locator('body').innerText()
  results.push({ route: 'SEARCH_INTERACTION', chars: searchBody.length, placeholder: false,
    title: searchBody.includes('召回') ? 'search-ok' : 'search-no-meta' })

  if (planId) {
    await page.goto(`${BASE}/red/tasks/planner/${planId}`, { waitUntil: 'networkidle' })
    const viewSelect = page.locator('.ant-select').filter({ hasText: '分组树状队列' }).first()
    if (await viewSelect.count()) {
      await viewSelect.click({ force: true })
      await page.keyboard.press('ArrowDown')
      await page.keyboard.press('Enter')
      await page.waitForTimeout(600)
    }
    const flowRects = await page.locator('svg rect').count()
    results.push({ route: 'PLANNER_FLOW_INTERACTION', chars: flowRects, placeholder: false,
      title: flowRects > 0 ? 'flow-ok' : 'flow-empty' })
    await page.screenshot({ path: 'artifacts/planner.png', fullPage: true })
  } else {
    await page.goto(`${BASE}/red/tasks/planner`, { waitUntil: 'networkidle' })
    await page.screenshot({ path: 'artifacts/planner.png', fullPage: true })
  }
  await page.goto(`${BASE}/red/assets/topology`, { waitUntil: 'networkidle' })
  await page.screenshot({ path: 'artifacts/topology.png', fullPage: true })
  const topoNodes = await page.locator('svg circle').count()
  if (topoNodes > 1) {
    await page.locator('svg circle').nth(2).click({ force: true })
    await page.waitForTimeout(500)
    const drawerBody = await page.locator('body').innerText()
    results.push({ route: 'TOPOLOGY_DRAWER', chars: drawerBody.length, placeholder: false,
      title: drawerBody.includes('授权状态') && drawerBody.includes('端口与服务') ? 'topology-drawer-ok' : 'topology-drawer-missing' })
  }
  results.push({ route: 'TOPOLOGY_NODES', chars: topoNodes, placeholder: false,
    title: topoNodes > 0 ? 'topology-rendered' : 'topology-empty' })

  await page.goto(`${BASE}/red/attack-graph`, { waitUntil: 'networkidle' })
  await page.waitForTimeout(500)
  const agBody = await page.locator('body').innerText()
  const agTimeline = await page.locator('.ant-timeline-item').count()
  results.push({ route: 'ATTACK_GRAPH_STAGES', chars: agBody.length, placeholder: false,
    title: agBody.includes('入口') && agBody.includes('探测') && agTimeline > 0 ? 'attack-graph-ok' : 'attack-graph-missing' })
  await page.screenshot({ path: 'artifacts/attack-graph.png', fullPage: true })

  await page.goto(`${BASE}/ai/knowledge/github`, { waitUntil: 'networkidle' })
  const configBtn = page.locator('button:has-text("配置")').first()
  if (await configBtn.count()) {
    await configBtn.click({ force: true })
    await page.waitForTimeout(400)
    const cfgBody = await page.locator('body').innerText()
    results.push({ route: 'GITHUB_CONFIG', chars: cfgBody.length, placeholder: false,
      title: cfgBody.includes('文件白名单') && cfgBody.includes('自动同步') ? 'github-config-ok' : 'github-config-missing' })
    await page.keyboard.press('Escape')
  }

  await page.goto(`${BASE}/ai/local-models`, { waitUntil: 'networkidle' })
  await page.waitForTimeout(1500)
  const localModelsBody = await page.locator('body').innerText()
  results.push({ route: 'LOCAL_MODELS', chars: localModelsBody.length, placeholder: false,
    title: localModelsBody.includes('内嵌 Ollama 本地模型') && localModelsBody.includes('qwen2.5:3b') &&
      localModelsBody.includes('本机已安装模型') && localModelsBody.includes('可选择下载')
      ? 'local-models-ok' : 'local-models-missing' })
  await page.screenshot({ path: 'artifacts/local-models.png', fullPage: true })

  const probeBtn = page.locator('button:has-text("试运行")').first()
  if (await probeBtn.count()) {
    await probeBtn.click({ force: true })
    await page.waitForTimeout(500)
    const sendBtn = page.locator('button:has-text("发送并实测")').first()
    if (await sendBtn.count()) {
      await sendBtn.click({ force: true })
      await page.waitForTimeout(12000)
      const probeBody = await page.locator('body').innerText()
      results.push({ route: 'LOCAL_MODEL_PROBE', chars: probeBody.length, placeholder: false,
        title: probeBody.includes('真实返回') && probeBody.includes('tok/s') ? 'local-probe-ok' : 'local-probe-missing' })
      await page.screenshot({ path: 'artifacts/local-model-probe.png', fullPage: true })
      await page.keyboard.press('Escape')
    }
  }

  await page.goto(`${BASE}/red/capabilities`, { waitUntil: 'networkidle' })
  const capBody = await page.locator('body').innerText()
  const evalBtn = page.locator('button:has-text("试算执行判定")').first()
  if (await evalBtn.count()) {
    await evalBtn.click({ force: true })
    await page.waitForTimeout(900)
  }
  const capAfter = await page.locator('body').innerText()
  results.push({ route: 'CAPABILITY_POLICY', chars: capAfter.length, placeholder: false,
    title: capBody.includes('ALLOWED') && capBody.includes('CONTROLLED') &&
      capAfter.includes('CONTROLLED') && (capAfter.includes('允许') || capAfter.includes('拒绝'))
      ? 'capability-policy-ok' : 'capability-policy-missing' })
  await page.screenshot({ path: 'artifacts/capability-center.png', fullPage: true })

  await page.goto(`${BASE}/red/modules`, { waitUntil: 'networkidle' })
  const c2Tab = page.locator('.ant-tabs-tab:has-text("C2 行为模拟中心")').first()
  if (await c2Tab.count()) {
    await c2Tab.click({ force: true })
    await page.waitForTimeout(500)
  }
  const modBody = await page.locator('body').innerText()
  results.push({ route: 'SECURITY_MODULES', chars: modBody.length, placeholder: false,
    title: modBody.includes('仅监听 127.0.0.1') && modBody.includes('执行并归档证据') &&
      modBody.includes('样本实验室') && modBody.includes('审计与数字取证')
      ? 'security-modules-ok' : 'security-modules-missing' })
  await page.screenshot({ path: 'artifacts/security-modules.png', fullPage: true })

  const sampleTab = page.locator('.ant-tabs-tab:has-text("样本实验室")').first()
  if (await sampleTab.count()) {
    await sampleTab.click({ force: true })
    await page.waitForTimeout(300)
  }
  const moduleRun = page.locator('button:has-text("执行并归档证据")').first()
  if (await moduleRun.count()) {
    await moduleRun.click({ force: true })
    await page.waitForTimeout(1500)
  }
  const moduleAfter = await page.locator('body').innerText()
  results.push({ route: 'SECURITY_MODULE_EXEC', chars: moduleAfter.length, placeholder: false,
    title: moduleAfter.includes('"executed": false') ? 'security-module-exec-ok' : 'security-module-exec-missing' })
  await page.screenshot({ path: 'artifacts/security-module-exec.png', fullPage: true })

  await page.goto(`${BASE}/delivery/live`, { waitUntil: 'networkidle' })
  await page.waitForTimeout(1200)
  const liveBody = await page.locator('body').innerText()
  results.push({ route: 'LIVE_DELIVERY', chars: liveBody.length, placeholder: false,
    title: liveBody.includes('实时同步链路') && liveBody.includes('ONLINE') &&
      liveBody.includes('落地页面实时预览') && (await page.locator('iframe').count()) === 1
      ? 'live-delivery-ok' : 'live-delivery-missing' })
  await page.screenshot({ path: 'artifacts/live-delivery.png', fullPage: true })

  await page.goto(`${BASE}/system/audit`, { waitUntil: 'networkidle' })
  const auditBody = await page.locator('body').innerText()
  results.push({ route: 'AUDIT_EXPORT', chars: auditBody.length, placeholder: false,
    title: auditBody.includes('导出 CSV') && auditBody.includes('保留') ? 'audit-export-ok' : 'audit-export-missing' })

  console.log(JSON.stringify({ routes: results, errors, planId, riskId, profileId }, null, 2))
  await browser.close()
}

main().catch((e) => { console.error(e); process.exit(1) })
