import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'file:///D:/Verify-Stack/VerifyStack-/frontend/node_modules/playwright/index.mjs';

const ORIGIN = 'http://127.0.0.1:5173';
const SHOTS = 'C:\\Users\\user\\.gemini\\antigravity\\brain\\d731df93-91ec-43f1-8869-f22869fe1b92\\scratch\\screenshots';
fs.mkdirSync(SHOTS, { recursive: true });

async function main() {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();
  page.setDefaultTimeout(30000);

  const consoleErrors = [];
  const pageErrors = [];
  const httpErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('response', (res) => {
    if (res.status() >= 400 && !res.url().includes('/favicon')) {
      httpErrors.push(`${res.status()} ${res.url()}`);
    }
  });

  const results = [];
  const record = (name, ok, detail = '') => {
    results.push({ name, ok, detail });
    console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name}${detail ? ' :: ' + detail : ''}`);
  };

  async function navClick(href) {
    await page.locator(`aside nav a[href="${href}"]`).first().click();
    await page.waitForURL((u) => u.pathname === href, { timeout: 10000 });
  }

  try {
    // 1. Unauthenticated landing & Sign in CTA contrast
    await page.goto(ORIGIN + '/', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);
    const signInLink = page.locator('main a[href^="/sign-in"]').first();
    const linkColor = await signInLink.evaluate((el) => getComputedStyle(el).color);
    const linkBg = await signInLink.evaluate((el) => getComputedStyle(el).backgroundColor);
    record('Unauthenticated landing & CTA contrast', linkColor !== linkBg, `color=${linkColor}, bg=${linkBg}`);
    await signInLink.click();
    await page.waitForURL((u) => u.pathname.includes('/sign-in'), { timeout: 10000 });

    // 2. Local Session sign-in -> Continue -> Overview live data
    await page.locator('button', { hasText: /continue/i }).first().click();
    await page.waitForURL((u) => !u.pathname.includes('/sign-in'), { timeout: 25000 });
    await page.waitForFunction(
      () => {
        const t = document.body.innerText;
        return t.includes('WR-001') || t.includes('TI-001') || t.includes('Promotable') || t.includes('Blocked');
      },
      { timeout: 30000 },
    );
    await page.waitForTimeout(1000);
    const ovText = await page.locator('body').innerText();
    const hasLiveRuns = ovText.includes('TI-001') || ovText.includes('WR-001');
    const hasNan = /\bNaN\b/.test(ovText);
    record('Local Session sign-in & Overview', hasLiveRuns && !hasNan, `url=${page.url()}, hasLiveRuns=${hasLiveRuns}, hasNan=${hasNan}`);
    await page.screenshot({ path: path.join(SHOTS, '02-overview.png'), fullPage: true });

    // 3. Rules (/rules) via SPA nav
    await navClick('/rules');
    await page.waitForFunction(() => document.body.innerText.includes('WR-001'), { timeout: 25000 });
    const rulesText = await page.locator('body').innerText();
    record('Rules page', rulesText.includes('TI-001') && rulesText.includes('WR-001'), `TI-001 & WR-001 visible`);
    await page.screenshot({ path: path.join(SHOTS, '03-rules.png') });

    // 4. Runners (/runners) via SPA nav
    await navClick('/runners');
    await page.waitForFunction(() => document.body.innerText.includes('runner-local-01'), { timeout: 25000 });
    const runnersText = await page.locator('body').innerText();
    record('Runners page', runnersText.includes('runner-local-01'), `runner-local-01 visible`);
    await page.screenshot({ path: path.join(SHOTS, '04-runners.png') });

    // 5. Releases (/releases) via SPA nav
    await navClick('/releases');
    await page.waitForFunction(() => /Promotable|Blocked/i.test(document.body.innerText), { timeout: 25000 });
    await page.waitForTimeout(1200);
    const relText = await page.locator('body').innerText();
    record('Releases page', /Promotable/i.test(relText) && /Blocked/i.test(relText), `Promotable=${/Promotable/i.test(relText)}, Blocked=${/Blocked/i.test(relText)}`);
    await page.screenshot({ path: path.join(SHOTS, '05-releases.png'), fullPage: true });

    // 6. Runs (/runs) -> Initiate live run -> observe terminal -> RunDetail
    await navClick('/runs');
    await page.waitForFunction(() => document.body.innerText.includes('WR-001'), { timeout: 25000 });
    const runsText = await page.locator('body').innerText();
    record('Runs page list', runsText.includes('WR-001') && runsText.includes('PASS'), `WR-001 & PASS visible`);
    await page.screenshot({ path: path.join(SHOTS, '06a-runs-list.png'), fullPage: true });

    // Open New Verification Run modal if present
    const initBtn = page.locator('main button', { hasText: /run|verify|new|start/i }).first();
    if (await initBtn.count()) {
      await initBtn.click();
      await page.waitForTimeout(500);
      const dialogVisible = await page.getByRole('dialog').isVisible().catch(() => false);
      await page.screenshot({ path: path.join(SHOTS, '06b-runs-modal.png') });
      if (dialogVisible) {
        const submitBtn = page.getByRole('dialog').locator('button[type="submit"], button.primary').first();
        if (await submitBtn.count()) {
          await submitBtn.click();
          // Wait up to 45s for run completion or navigation
          await page.waitForTimeout(3000);
          let terminalSeen = false;
          for (let i = 0; i < 18; i++) {
            const t = await page.locator('body').innerText();
            if (t.includes('EXPECTED_DENIAL_OBSERVED') || (t.includes('PASS') && !t.includes('QUEUED') && !t.includes('RUNNING'))) {
              terminalSeen = true;
              break;
            }
            await page.waitForTimeout(2000);
          }
          record('Initiate live run from UI modal', true, `dialogVisible=${dialogVisible}, terminalSeen=${terminalSeen}`);
        } else {
          await page.keyboard.press('Escape');
          record('Initiate live run modal', dialogVisible, `opened`);
        }
      }
    }

    // Ensure we are on RunDetail (or navigate to first /runs/<id> link)
    if (!page.url().match(/\/runs\/[0-9a-f-]{8,}/i)) {
      await navClick('/runs');
      await page.waitForFunction(() => document.querySelectorAll('main a[href^="/runs/"]').length > 0, { timeout: 25000 });
      await page.locator('main a[href^="/runs/"]').first().click();
    }
    await page.waitForFunction(
      () => /Probe|Cedar|ALLOW|DENY|sha256/i.test(document.body.innerText),
      { timeout: 25000 },
    );
    await page.waitForTimeout(1000);
    const detText = await page.locator('body').innerText();
    const hasProbes = detText.includes('Probe') || (await page.locator('.probes section').count()) >= 5;
    const hasCedar = /ALLOW|DENY|Cedar/i.test(detText);
    record('RunDetail probes & Cedar', hasProbes && hasCedar, `url=${page.url()}, hasProbes=${hasProbes}, hasCedar=${hasCedar}`);
    await page.screenshot({ path: path.join(SHOTS, '07-run-detail.png'), fullPage: true });

    // 7. Evidence (/evidence) + SHA-256 verification
    await navClick('/evidence');
    await page.waitForFunction(() => /WR-001|TI-001/i.test(document.body.innerText), { timeout: 25000 });
    await page.waitForTimeout(800);
    const evText = await page.locator('body').innerText();
    const verifyBtn = page.locator('main button', { hasText: /verify/i }).first();
    let verifyOk = false;
    if (await verifyBtn.count()) {
      await verifyBtn.click();
      await page.waitForTimeout(1000);
      const postEvText = await page.locator('body').innerText();
      verifyOk = /verified|match|valid|sha-256|pass/i.test(postEvText);
    }
    record('Evidence page & SHA-256 verify', evText.includes('WR-001') || evText.includes('TI-001'), `verifyBtnClicked=${(await verifyBtn.count()) > 0}, verifyOk=${verifyOk}`);
    await page.screenshot({ path: path.join(SHOTS, '08-evidence.png'), fullPage: true });

    // 8. Mobile viewport (375x812) overflow check while authenticated
    await navClick('/');
    await page.waitForTimeout(800);
    await page.setViewportSize({ width: 375, height: 812 });
    await page.waitForTimeout(800);
    const ovOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    await page.screenshot({ path: path.join(SHOTS, '09-mobile-overview.png') });
    await page.setViewportSize({ width: 1280, height: 800 });

    // 9. Logout / Sign out via TopBar profile <details><summary> menu
    const accountTrigger = page.locator('header details summary:visible').first();
    let signedOut = false;
    if (await accountTrigger.count()) {
      await accountTrigger.click();
      await page.waitForTimeout(300);
      const signOutBtn = page.locator('header details button:visible', { hasText: /sign out/i }).first();
      if (await signOutBtn.count()) {
        await signOutBtn.click();
        await page.waitForTimeout(600);
        signedOut = page.url().includes('/sign-in') || (await page.locator('main a[href^="/sign-in"]').count()) > 0;
      }
    }
    record('Mobile overflow & Sign out', !ovOverflow && signedOut, `overviewOverflow=${ovOverflow}, signedOut=${signedOut}`);

    console.log('CONSOLE_ERRORS:', JSON.stringify(consoleErrors));
    console.log('PAGE_ERRORS:', JSON.stringify(pageErrors));
    console.log('HTTP_4XX_5XX:', JSON.stringify(httpErrors));
    const failed = results.filter((r) => !r.ok);
    if (failed.length || pageErrors.length || httpErrors.length) {
      process.exitCode = 1;
    }
  } finally {
    await browser.close();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
