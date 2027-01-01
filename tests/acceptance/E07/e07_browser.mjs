// Pure Node v24 + Chromium DevTools Protocol (CDP) driver for Stage E07 UI acceptance tests.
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

const KEY_INFO = {
  Tab: { code: 'Tab', keyCode: 9 },
  Enter: { code: 'Enter', keyCode: 13, text: '\r' },
  Space: { code: 'Space', keyCode: 32, text: ' ', key: ' ' },
  ' ': { code: 'Space', keyCode: 32, text: ' ', key: ' ' },
  Escape: { code: 'Escape', keyCode: 27 },
  ArrowDown: { code: 'ArrowDown', keyCode: 40 },
  ArrowUp: { code: 'ArrowUp', keyCode: 38 },
  ArrowLeft: { code: 'ArrowLeft', keyCode: 37 },
  ArrowRight: { code: 'ArrowRight', keyCode: 39 },
  Home: { code: 'Home', keyCode: 36 },
  End: { code: 'End', keyCode: 35 },
};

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
    this.httpErrors = [];
    this.activeFault = null;
    this.activeHold = null;
    this.heldRequests = [];
    this.loadWaiters = [];
  }

  async launch(width = 1440, height = 900, mobile = false) {
    this.userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-e07-chromium-'));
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
    this.chromiumPid = this.proc.pid || null;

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
    for (let i = 0; i < 40; i++) {
      const targets = await httpGetJson(`${httpBase}/json/list`);
      pageTarget = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (pageTarget) break;
      await new Promise((r) => setTimeout(r, 50));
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
        const desc =
          msg.params?.exceptionDetails?.exception?.description ||
          msg.params?.exceptionDetails?.text ||
          'exception';
        this.pageErrors.push(String(desc));
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        const txt = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        this.consoleErrors.push(txt);
      } else if (msg.method === 'Network.responseReceived') {
        const resp = msg.params?.response;
        if (resp && resp.status >= 500) {
          this.http5xx.push(`${resp.status} ${resp.url}`);
        }
        if (resp && resp.status >= 400) {
          this.httpErrors.push(`${resp.status} ${resp.url}`);
        }
      } else if (msg.method === 'Fetch.requestPaused') {
        this.handleRequestPaused(msg.params).catch(() => {});
      } else if (msg.method === 'Page.loadEventFired') {
        const waiters = this.loadWaiters.splice(0);
        for (const fn of waiters) fn();
      }
    });

    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('Network.enable');
    await this.setViewport(width, height, mobile);
  }

  async handleRequestPaused(params) {
    const reqId = params.requestId;
    const url = params.request?.url || '';
    const method = params.request?.method || 'GET';
    const h = this.activeHold;
    if (
      h &&
      url.includes(h.urlIncludes) &&
      (!h.method || h.method.toUpperCase() === method.toUpperCase())
    ) {
      this.heldRequests.push({ requestId: reqId, url, method });
      return;
    }
    const f = this.activeFault;
    if (
      f &&
      f.remaining !== 0 &&
      url.includes(f.urlIncludes) &&
      (!f.method || f.method.toUpperCase() === method.toUpperCase())
    ) {
      if (typeof f.remaining === 'number' && f.remaining > 0) {
        f.remaining -= 1;
      }
      const bodyStr = typeof f.body === 'string' ? f.body : JSON.stringify(f.body || {});
      await this.send('Fetch.fulfillRequest', {
        requestId: reqId,
        responseCode: f.status || 500,
        responseHeaders: [
          { name: 'Content-Type', value: 'application/json' },
          { name: 'X-Request-Id', value: 'req_e07_injected_fault' },
        ],
        body: Buffer.from(bodyStr, 'utf8').toString('base64'),
      });
      return;
    }
    await this.send('Fetch.continueRequest', { requestId: reqId });
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async setViewport(width = 1440, height = 900, mobile = false) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: mobile ? 2 : 1,
      mobile: Boolean(mobile),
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

  waitForLoadEvent(timeoutMs = 15000) {
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, timeoutMs);
      this.loadWaiters.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async navigate(url) {
    const target = new URL(url);
    const useSpa = await this.evalJs(`(() => {
      try {
        return window.location.origin === ${JSON.stringify(target.origin)}
          && Boolean(document.querySelector('[data-testid="primary-sidebar"]'));
      } catch {
        return false;
      }
    })()`);
    if (useSpa) {
      const targetPath = target.pathname + target.search + target.hash;
      await this.evalJs(`(() => {
        window.history.pushState({}, '', ${JSON.stringify(targetPath)});
        window.dispatchEvent(new PopStateEvent('popstate'));
      })()`);
      await this.waitFor(
        `window.location.pathname === ${JSON.stringify(target.pathname)} || window.location.pathname === '/403'`,
        10000,
        `SPA navigation to ${target.pathname}`,
      );
      return;
    }

    for (let attempt = 0; attempt < 3; attempt++) {
      const loaded = this.waitForLoadEvent(15000);
      await this.send('Page.navigate', { url });
      await loaded;
      await this.waitFor(`document.readyState === 'complete'`, 15000, `page load for ${url}`);
      const curHref = await this.evalJs('window.location.href');
      if (!String(curHref || '').startsWith('chrome-error://')) {
        return;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  async reload() {
    const loaded = this.waitForLoadEvent(15000);
    await this.send('Page.reload', { ignoreCache: false });
    await loaded;
    await this.waitFor(`document.readyState === 'complete'`, 15000, 'page reload complete');
  }

  async waitFor(jsPredicate, timeoutMs = 30000, label = jsPredicate) {
    let retriedChunk = false;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.evalJs(`Boolean(${jsPredicate})`);
      if (ok) return true;
      if (!retriedChunk) {
        const chunkErr = this.consoleErrors.some(
          (e) =>
            String(e).includes('Failed to fetch dynamically imported module') ||
            String(e).includes('Unable to preload CSS'),
        );
        if (chunkErr) {
          retriedChunk = true;
          this.consoleErrors = this.consoleErrors.filter(
            (e) =>
              !String(e).includes('Failed to fetch dynamically imported module') &&
              !String(e).includes('Unable to preload CSS'),
          );
          await this.reload();
        }
      }
      await new Promise((r) => setTimeout(r, 40));
    }
    const url = await this.evalJs('window.location.href');
    const bodySnippet = await this.evalJs('(document.body?.innerText || "").slice(0, 700)');
    throw new Error(
      `Timeout (${timeoutMs}ms) waiting for ${label} at ${url}. pageErrors=${JSON.stringify(this.pageErrors)} consoleErrors=${JSON.stringify(this.consoleErrors)} httpErrors=${JSON.stringify(this.httpErrors.slice(-10))} Body: ${bodySnippet}`,
    );
  }

  async waitForSelector(selector, timeoutMs = 30000) {
    const sel = JSON.stringify(selector);
    const pred = `(() => { const el = document.querySelector(${sel}); return Boolean(el && (el.offsetParent !== null || getComputedStyle(el).position === 'fixed' || getComputedStyle(el).display !== 'none')); })()`;
    await this.waitFor(pred, timeoutMs, `selector ${selector}`);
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
    await this.waitFor(
      `(() => { const el = document.querySelector(${sel}); return Boolean(el && !el.disabled); })()`,
      20000,
      `enabled ${selector}`,
    );
    await this.evalJs(`(() => {
      const el = document.querySelector(${sel});
      if (!el) throw new Error('missing ' + ${sel});
      if (el.disabled) throw new Error('disabled ' + ${sel});
      el.scrollIntoView({ block: 'center', inline: 'center' });
      el.click();
    })()`);
  }

  async dispatchKey(key, opts = {}) {
    const info = KEY_INFO[key] || { code: key, keyCode: 0 };
    const resolvedKey = info.key || key;
    const modifiers = (opts.altKey ? 1 : 0) | (opts.ctrlKey ? 2 : 0) | (opts.shiftKey ? 8 : 0);
    await this.send('Input.dispatchKeyEvent', {
      type: 'keyDown',
      key: resolvedKey,
      code: info.code,
      windowsVirtualKeyCode: info.keyCode,
      nativeVirtualKeyCode: info.keyCode,
      modifiers,
      ...(info.text ? { text: info.text, unmodifiedText: info.text } : {}),
    });
    await this.send('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key: resolvedKey,
      code: info.code,
      windowsVirtualKeyCode: info.keyCode,
      nativeVirtualKeyCode: info.keyCode,
      modifiers,
    });
  }

  async setFault(fault) {
    if (!fault) {
      this.activeFault = null;
      if (!this.activeHold) {
        await this.send('Fetch.disable').catch(() => {});
      }
      return;
    }
    this.activeFault = fault;
    await this.send('Fetch.enable', {
      patterns: [{ urlPattern: '*', requestStage: 'Request' }],
    });
  }

  async holdRequests(urlIncludes, method = null) {
    this.activeFault = null;
    this.heldRequests = [];
    this.activeHold = { urlIncludes, method };
    await this.send('Fetch.enable', {
      patterns: [{ urlPattern: `*${urlIncludes}*`, requestStage: 'Request' }],
    });
  }

  async releaseHeld() {
    this.activeHold = null;
    const held = this.heldRequests.splice(0);
    for (const item of held) {
      await this.send('Fetch.continueRequest', { requestId: item.requestId }).catch(() => {});
    }
    if (!this.activeFault) {
      await this.send('Fetch.disable').catch(() => {});
    }
    return held.length;
  }

  async login(baseUrl, username, password, totpSecret = null) {
    // Unload current page first so any active EventSource SSE socket closes cleanly
    await this.send('Page.navigate', { url: 'about:blank' }).catch(() => {});
    await this.send('Network.clearBrowserCookies').catch(() => {});
    await this.evalJs('try { localStorage.clear(); sessionStorage.clear(); } catch {}').catch(() => {});
    await this.navigate(`${baseUrl}/login`);
    await this.waitForSelector('[data-testid="login-form"]');
    await this.fillInput('#login-identifier', username);
    await this.fillInput('#login-password', password);
    await this.click('[data-testid="login-submit-btn"]');
    if (totpSecret) {
      await this.waitFor(
        `document.querySelector('#mfa-totp-input') !== null || window.location.href.includes('/overview')`,
        30000,
        'MFA challenge or overview',
      );
      const hasMfa = await this.evalJs(`Boolean(document.querySelector('#mfa-totp-input'))`);
      if (hasMfa) {
        const code = generateTotp(totpSecret);
        await this.fillInput('#mfa-totp-input', code);
        await this.click('[data-testid="mfa-verify-submit-btn"]');
      }
    }
    await this.waitFor(`window.location.href.includes('/overview')`, 30000, 'login redirect to /overview');
    await this.waitFor(
      `(document.body?.innerText || '').trim().length > 20`,
      20000,
      'overview content rendered',
    );
  }

  async close() {
    try {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        await this.send('Browser.close').catch(() => {});
        this.ws.close();
      }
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

async function handleCmd(req) {
  switch (req.cmd) {
    case 'launch': {
      if (activeBrowser) await activeBrowser.close();
      activeBrowser = new BrowserSession();
      await activeBrowser.launch(req.width || 1440, req.height || 900, Boolean(req.mobile));
      return {
        ok: true,
        userDataDir: activeBrowser.userDataDir,
        chromiumPid: activeBrowser.chromiumPid,
      };
    }
    case 'set_viewport': {
      await activeBrowser.setViewport(req.width || 1440, req.height || 900, Boolean(req.mobile));
      return { ok: true };
    }
    case 'navigate': {
      await activeBrowser.navigate(req.url);
      return { ok: true };
    }
    case 'reload': {
      await activeBrowser.reload();
      return { ok: true };
    }
    case 'login': {
      await activeBrowser.login(req.baseUrl, req.username, req.password, req.totpSecret || null);
      return { ok: true };
    }
    case 'wait_for': {
      await activeBrowser.waitFor(req.expr, req.timeoutMs || 30000, req.label || req.expr);
      return { ok: true };
    }
    case 'wait_for_selector': {
      await activeBrowser.waitForSelector(req.selector, req.timeoutMs || 30000);
      return { ok: true };
    }
    case 'fill': {
      await activeBrowser.fillInput(req.selector, req.value);
      return { ok: true };
    }
    case 'click': {
      await activeBrowser.click(req.selector);
      return { ok: true };
    }
    case 'eval': {
      const value = await activeBrowser.evalJs(req.expr);
      return { ok: true, value: value === undefined ? null : value };
    }
    case 'dispatch_key': {
      await activeBrowser.dispatchKey(req.key, req.opts || {});
      return { ok: true };
    }
    case 'set_fault': {
      await activeBrowser.setFault(req.fault || null);
      return { ok: true };
    }
    case 'hold_requests': {
      await activeBrowser.holdRequests(req.urlIncludes, req.method || null);
      return { ok: true };
    }
    case 'release_held': {
      const released = await activeBrowser.releaseHeld();
      return { ok: true, released };
    }
    case 'drain_diagnostics': {
      const consoleErrors = activeBrowser.consoleErrors.splice(0);
      const pageErrors = activeBrowser.pageErrors.splice(0);
      const http5xx = activeBrowser.http5xx.splice(0);
      return { ok: true, consoleErrors, pageErrors, http5xx };
    }
    case 'quit': {
      if (activeBrowser) {
        await activeBrowser.close();
        activeBrowser = null;
      }
      return { ok: true, quit: true };
    }
    default:
      throw new Error(`Unknown browser RPC cmd: ${req.cmd}`);
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed);
    const resp = await handleCmd(req);
    process.stdout.write(JSON.stringify(resp) + '\n');
    if (resp.quit) {
      process.exit(0);
    }
  } catch (err) {
    if (activeBrowser) await activeBrowser.close();
    process.stdout.write(
      JSON.stringify({ ok: false, error: err?.stack || err?.message || String(err) }) + '\n',
    );
    process.exit(1);
  }
});

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, async () => {
    if (activeBrowser) await activeBrowser.close();
    process.exit(0);
  });
}

rl.on('close', async () => {
  if (activeBrowser) await activeBrowser.close();
  process.exit(0);
});
