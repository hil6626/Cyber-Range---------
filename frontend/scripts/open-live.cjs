// 打开可见 Edge 窗口，登录并停留在实时交付驾驶舱；进程常驻直到用户关闭。
const { chromium } = require('playwright-core')

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
const BASE = process.env.CR_BASE || 'http://127.0.0.1:5173'
const USER = process.env.CR_USER || 'admin'
const PASS = process.env.CR_PASS || 'Admin@123456'

async function main() {
  const browser = await chromium.launch({
    executablePath: EDGE,
    headless: false,
    args: ['--start-maximized', '--disable-features=Translate'],
  })
  const page = await browser.newPage({ viewport: null })
  await page.goto(`${BASE}/login`, { waitUntil: 'domcontentloaded' })
  await page.fill('input[autocomplete="username"]', USER)
  await page.fill('input[autocomplete="current-password"]', PASS)
  await page.click('button[type="submit"]')
  await page.waitForURL('**/dashboard', { timeout: 15000 })
  await page.goto(`${BASE}/delivery/live`, { waitUntil: 'domcontentloaded' })
  await page.waitForTimeout(1500)
  console.log(`LIVE_BROWSER_READY ${BASE}/delivery/live`)
  await new Promise(() => {})
}

main().catch((e) => { console.error(e); process.exit(1) })
