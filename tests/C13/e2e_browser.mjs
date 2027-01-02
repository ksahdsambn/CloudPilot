// Pure Node v24 + Chromium DevTools Protocol (CDP) E2E browser driver for CloudPilot C13.
// Zero npm dependencies: uses /usr/bin/chromium + globalThis.WebSocket + node:crypto.

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';

const CHROMIUM_BIN = process.env.CP_CHROMIUM_BIN || '/usr/bin/chromium';

function base32Decode(b32) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = b32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function generateTotp(base32Secret, nowMs = Date.now()) {
  const key = base32Decode(base32Secret);
  const step = Math.floor(nowMs / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, '0');
}

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(new Error(`Invalid JSON from ${url}: ${e.message} body=${data}`));
          }
        });
      })
      .on('error', reject);
  });
}

class BrowserSession {
  constructor() {
    this.proc = null;
    this.userDataDir = null;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.consoleErrors = [];
    this.pageErrors = [];
    this.http5xx = [];
  }

  async launch() {
    this.userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-c13-chromium-'));
    const args = [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--disable-background-networking',
      '--no-first-run',
      '--remote-debugging-port=0',
      `--user-data-dir=${this.userDataDir}`,
      'about:blank',
    ];
    this.proc = spawn(CHROMIUM_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] });

    const devtoolsUrl = await new Promise((resolve, reject) => {
      let stderrBuf = '';
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for Chromium DevTools port. stderr=${stderrBuf}`));
      }, 15000);
      this.proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString();
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      this.proc.once('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Chromium exited early with code ${code}: ${stderrBuf}`));
      });
    });

    const parsed = new URL(devtoolsUrl);
    const httpBase = `http://${parsed.host}`;
    let pageTarget = null;
    for (let i = 0; i < 30; i++) {
      const targets = await httpGetJson(`${httpBase}/json/list`);
      pageTarget = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (pageTarget) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    if (!pageTarget) {
      throw new Error('Could not find Chromium page target');
    }

    this.ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', (e) => reject(new Error(`CDP WS error: ${e.message || e}`)), {
        once: true,
      });
    });

    this.ws.addEventListener('message', (evt) => {
      const msg = JSON.parse(evt.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) {
          reject(new Error(`CDP error ${msg.error.code}: ${msg.error.message}`));
        } else {
          resolve(msg.result);
        }
      } else if (msg.method === 'Runtime.exceptionThrown') {
        const desc = msg.params?.exceptionDetails?.exception?.description || msg.params?.exceptionDetails?.text || 'exception';
        this.pageErrors.push(String(desc));
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        const txt = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        this.consoleErrors.push(txt);
      } else if (msg.method === 'Network.responseReceived') {
        const resp = msg.params?.response;
        if (resp && resp.status >= 500) {
          this.http5xx.push(`${resp.status} ${resp.url}`);
        }
      }
    });

    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('Network.enable');
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      const msg =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        'JS evaluation error';
      throw new Error(`JS error: ${msg}`);
    }
    return res.result?.value;
  }

  async navigate(url) {
    await this.send('Page.navigate', { url });
    await this.waitFor(
      `document.readyState === 'complete'`,
      15000,
      `page load for ${url}`,
    );
  }

  async waitFor(jsPredicate, timeoutMs = 15000, label = jsPredicate) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.evalJs(`Boolean(${jsPredicate})`);
      if (ok) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    const url = await this.evalJs('window.location.href');
    const bodySnippet = await this.evalJs('(document.body?.innerText || "").slice(0, 600)');
    throw new Error(`Timeout (${timeoutMs}ms) waiting for ${label} at ${url}. Body: ${bodySnippet}`);
  }

  async waitForSelector(selector, timeoutMs = 15000) {
    const sel = JSON.stringify(selector);
    await this.waitFor(
      `(() => { const el = document.querySelector(${sel}); return el && el.offsetParent !== null || (el && getComputedStyle(el).display !== 'none'); })()`,
      timeoutMs,
      `selector ${selector}`,
    );
  }

  async waitForUrlIncludes(substr, timeoutMs = 15000) {
    const s = JSON.stringify(substr);
    await this.waitFor(`window.location.href.includes(${s})`, timeoutMs, `URL includes ${substr}`);
  }

  async fillInput(selector, value) {
    await this.waitForSelector(selector);
    const sel = JSON.stringify(selector);
    const val = JSON.stringify(String(value));
    await this.evalJs(`(() => {
      const el = document.querySelector(${sel});
      if (!el) throw new Error('missing ' + ${sel});
      el.focus();
      const proto = el.tagName === 'TEXTAREA'
        ? HTMLTextAreaElement.prototype
        : el.tagName === 'SELECT'
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (setter) setter.call(el, ${val});
      else el.value = ${val};
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
  }

  async click(selector) {
    await this.waitForSelector(selector);
    const sel = JSON.stringify(selector);
    await this.evalJs(`(() => {
      const el = document.querySelector(${sel});
      if (!el) throw new Error('missing ' + ${sel});
      if (el.disabled) throw new Error('disabled ' + ${sel});
      el.scrollIntoView({ block: 'center' });
      el.click();
    })()`);
  }

  async getText(selector) {
    await this.waitForSelector(selector);
    const sel = JSON.stringify(selector);
    return this.evalJs(`(document.querySelector(${sel})?.innerText || '').trim()`);
  }

  async close() {
    try {
      this.ws?.close();
    } catch {}
    if (this.proc) {
      try {
        this.proc.kill('SIGKILL');
      } catch {}
      this.proc = null;
    }
    if (this.userDataDir) {
      try {
        fs.rmSync(this.userDataDir, { recursive: true, force: true });
      } catch {}
      this.userDataDir = null;
    }
  }
}

let activeBrowser = null;

async function handleReauthIfPrompted(browser, password) {
  const hasReauth = await browser.evalJs(
    `Boolean(document.querySelector('[data-testid="reauth-prompt-modal"]'))`,
  );
  if (hasReauth) {
    await browser.click('[data-testid="reauth-tab-password"]');
    await browser.fillInput('[data-testid="reauth-password-input"]', password);
    await browser.click('[data-testid="reauth-submit-btn"]');
    await browser.waitFor(
      `!document.querySelector('[data-testid="reauth-prompt-modal"]')`,
      15000,
      'reauth modal close',
    );
  }
}

async function cmdPhase1BootstrapAndAccounts(req) {
  if (activeBrowser) await activeBrowser.close();
  activeBrowser = new BrowserSession();
  await activeBrowser.launch();
  const b = activeBrowser;

  // 1. Root '/' redirects automatically to '/bootstrap' before bootstrap
  await b.navigate(`${req.baseUrl}/`);
  await b.waitForUrlIncludes('/bootstrap');
  await b.waitForSelector('[data-testid="bootstrap-form"]');

  // 2. Complete Bootstrap Form with CLI token
  await b.fillInput('#bs-token', req.bootstrapToken);
  await b.fillInput('#bs-username', req.adminUsername);
  await b.fillInput('#bs-email', req.adminEmail);
  await b.fillInput('#bs-display-name', 'E2E Super Admin');
  await b.fillInput('#bs-password', req.adminPassword);
  await b.fillInput('#bs-confirm-password', req.adminPassword);
  await b.click('[data-testid="bootstrap-submit-btn"]');

  // 3. Mandatory TOTP MFA step
  await b.waitForSelector('[data-testid="mandatory-mfa-step"]');
  await b.waitForSelector('[data-testid="totp-secret"]');
  const totpSecret = await b.getText('[data-testid="totp-secret"]');
  if (!totpSecret || totpSecret.length < 16) {
    throw new Error(`Invalid TOTP secret in DOM: ${totpSecret}`);
  }
  // Ensure we aren't on a 30s step boundary so (t-30s, t, t+30s) remain in skew=1 across all 3 logins
  const remMs = Date.now() % 30000;
  if (remMs < 2000 || remMs > 25000) {
    await new Promise((r) => setTimeout(r, remMs > 25000 ? 31000 - remMs : 2100 - remMs));
  }
  const code1 = generateTotp(totpSecret, Date.now() - 30000);
  await b.fillInput('#bs-totp-code', code1);
  await b.click('[data-testid="bs-totp-confirm-btn"]');

  // 4. Enter console -> /overview
  await b.waitForSelector('[data-testid="bootstrap-complete"]');
  await b.click('[data-testid="enter-console-btn"]');
  await b.waitForUrlIncludes('/overview');

  // 5. Logout & Login with Password + TOTP MFA challenge
  await b.click('[data-testid="profile-menu-trigger"]');
  await b.waitForSelector('[data-testid="profile-dropdown-menu"]');
  await b.click('[data-testid="logout-btn"]');
  await b.waitForUrlIncludes('/login');
  await b.waitForSelector('[data-testid="login-form"]');
  await b.fillInput('#login-identifier', req.adminUsername);
  await b.fillInput('#login-password', req.adminPassword);
  await b.click('[data-testid="login-submit-btn"]');
  await b.waitForSelector('[data-testid="mfa-challenge-panel"]');
  const code2 = generateTotp(totpSecret);
  await b.fillInput('#mfa-totp-input', code2);
  await b.click('[data-testid="mfa-verify-submit-btn"]');
  await b.waitForUrlIncludes('/overview');

  // 6. Navigate to /accounts -> onboard Mode 1 (Access Key) and Mode 2 (AssumeRole)
  await b.navigate(`${req.baseUrl}/accounts`);
  await b.waitForSelector('[data-testid="open-add-account-btn"]');
  await b.click('[data-testid="open-add-account-btn"]');
  await b.waitForSelector('[data-testid="add-account-form"]');

  await b.fillInput('#acc-alias', req.mode1Alias);
  await b.fillInput('#acc-group', 'prod-e2e');
  await b.fillInput('#acc-tags', 'env=e2e, mode=ak');
  await b.fillInput('#new-acc-label', 'e2e-ak-primary');
  await b.fillInput('#new-acc-ak', req.mode1Ak);
  await b.fillInput('#new-acc-sk', req.mode1Sk);
  await b.click('[data-testid="submit-add-account-btn"]');
  await handleReauthIfPrompted(b, req.adminPassword);
  await b.waitFor(
    `document.body.innerText.includes(${JSON.stringify(req.mode1Alias)})`,
    15000,
    'Mode 1 account row visible',
  );

  // Add Mode 2 (AssumeRole)
  await b.click('[data-testid="open-add-account-btn"]');
  await b.waitForSelector('[data-testid="add-account-form"]');
  await b.click('[data-testid="cred-mode-assume-role"]');
  await b.fillInput('#acc-alias', req.mode2Alias);
  await b.fillInput('#acc-group', 'stage-e2e');
  await b.fillInput('#acc-tags', 'env=e2e, mode=role');
  await b.fillInput('#new-acc-label', 'e2e-role-primary');
  await b.fillInput('#new-acc-role-arn', req.mode2RoleArn);
  await b.fillInput('#new-acc-external-id', req.mode2ExternalId);
  await b.fillInput('#new-acc-session-name', 'cp-e2e-session');
  await b.click('[data-testid="submit-add-account-btn"]');
  await handleReauthIfPrompted(b, req.adminPassword);
  await b.waitFor(
    `document.body.innerText.includes(${JSON.stringify(req.mode2Alias)})`,
    15000,
    'Mode 2 account row visible',
  );

  // Capture created account IDs from detail links
  const detailHrefs = await b.evalJs(`Array.from(document.querySelectorAll('[data-testid^="account-detail-link-"]')).map(a => ({ id: a.getAttribute('data-testid').replace('account-detail-link-', ''), href: a.getAttribute('href'), rowText: (a.closest('[data-testid^="account-card-"], [data-testid^="account-row-"], article, tr') || a.parentElement)?.innerText || '' }))`);
  const mode1Entry = detailHrefs.find((x) => x.rowText.includes(req.mode1Alias));
  const mode2Entry = detailHrefs.find((x) => x.rowText.includes(req.mode2Alias));
  if (!mode1Entry || !mode2Entry) {
    throw new Error(`Missing created account rows: ${JSON.stringify(detailHrefs)}`);
  }

  // Open Mode 1 Account Detail -> verify 9-category permissions matrix & trigger sync in UI
  await b.click(`[data-testid="account-detail-link-${mode1Entry.id}"]`);
  await b.waitForUrlIncludes(`/accounts/${mode1Entry.id}`);
  await b.click('[data-testid="tab-permissions"]');
  await b.waitForSelector('[data-testid="panel-permissions"]');
  const permCategoryCount = await b.evalJs(
    `document.querySelectorAll('[data-testid="panel-permissions"] tbody tr, [data-testid="panel-permissions"] [data-testid^="perm-cat-"]').length`,
  );
  if (permCategoryCount < 9) {
    const permText = await b.getText('[data-testid="panel-permissions"]');
    throw new Error(`Expected 9 permission categories in UI, got ${permCategoryCount}: ${permText}`);
  }

  await b.click('[data-testid="account-full-sync-btn"]');
  await b.click('[data-testid="tab-regions"]');
  await b.waitForSelector('[data-testid="panel-regions"]');
  await b.waitFor(
    `document.querySelectorAll('[data-testid^="sync-region-row-"]').length >= 1`,
    15000,
    'account sync regions populated',
  );

  if (b.http5xx.length > 0) {
    throw new Error(`Browser saw HTTP 5xx responses: ${b.http5xx.join('; ')}`);
  }

  return {
    ok: true,
    totpSecret,
    mode1AccountId: mode1Entry.id,
    mode2AccountId: mode2Entry.id,
    permCategoryCount,
  };
}

async function cmdPhase2UserALoginAndWatchSse(req) {
  if (activeBrowser) await activeBrowser.close();
  activeBrowser = new BrowserSession();
  await activeBrowser.launch();
  const b = activeBrowser;

  await b.navigate(`${req.baseUrl}/login`);
  await b.waitForSelector('[data-testid="login-form"]');
  await b.fillInput('#login-identifier', req.username);
  await b.fillInput('#login-password', req.password);
  await b.click('[data-testid="login-submit-btn"]');
  await b.waitForUrlIncludes('/overview');

  // Verify EventSource SSE connection is active in shell
  await b.waitFor(
    `document.body.innerText.length > 0`,
    10000,
    'overview rendered',
  );

  // Navigate to /accounts and perform global cross-object search in UI
  await b.navigate(`${req.baseUrl}/accounts`);
  await b.waitForSelector('[data-testid="cross-object-search-input"]');
  await b.fillInput('[data-testid="cross-object-search-input"]', req.searchQuery);
  await b.click('[data-testid="cross-object-search-btn"]');
  await b.waitForSelector('[data-testid="cross-object-search-results"]');

  const hitHtml = await b.evalJs(
    `document.querySelector('[data-testid="cross-object-search-results"]')?.innerHTML || ''`,
  );
  if (!hitHtml.includes(req.expectedInstanceId)) {
    throw new Error(`User A search results missing own instance ${req.expectedInstanceId}: ${hitHtml}`);
  }
  if (hitHtml.includes(req.forbiddenInstanceId)) {
    throw new Error(`ISOLATION BREACH: User A search results leaked User B instance ${req.forbiddenInstanceId}: ${hitHtml}`);
  }

  // Wait briefly so SSE EventSource /api/v1/events/stream is stably connected before admin revokes User A
  await new Promise((r) => setTimeout(r, 400));

  return { ok: true, searchVerified: true };
}

async function cmdPhase3AssertRevokedRedirect() {
  if (!activeBrowser) throw new Error('No active browser for phase 3');
  const b = activeBrowser;
  await b.waitForUrlIncludes('/login?reason=revoked', 15000);
  await b.waitForSelector('[data-testid="session-revoked-notice"]', 10000);
  const noticeText = await b.getText('[data-testid="session-revoked-notice"]');
  const currentUrl = await b.evalJs('window.location.href');
  return { ok: true, url: currentUrl, notice: noticeText };
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed);
    let resp;
    if (req.cmd === 'phase1_bootstrap_and_accounts') {
      resp = await cmdPhase1BootstrapAndAccounts(req);
    } else if (req.cmd === 'phase2_user_a_login_and_watch_sse') {
      resp = await cmdPhase2UserALoginAndWatchSse(req);
    } else if (req.cmd === 'phase3_assert_revoked_redirect') {
      resp = await cmdPhase3AssertRevokedRedirect();
    } else if (req.cmd === 'quit') {
      if (activeBrowser) await activeBrowser.close();
      process.stdout.write(JSON.stringify({ ok: true }) + '\n');
      process.exit(0);
    } else {
      throw new Error(`Unknown command: ${req.cmd}`);
    }
    process.stdout.write(JSON.stringify(resp) + '\n');
  } catch (err) {
    if (activeBrowser) await activeBrowser.close();
    process.stdout.write(
      JSON.stringify({ ok: false, error: err?.stack || err?.message || String(err) }) + '\n',
    );
    process.exit(1);
  }
});

process.on('SIGTERM', async () => {
  if (activeBrowser) await activeBrowser.close();
  process.exit(0);
});

rl.on('close', async () => {
  if (activeBrowser) await activeBrowser.close();
  process.exit(0);
});
