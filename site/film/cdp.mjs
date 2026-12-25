// The little of the Chrome DevTools Protocol that capture.mjs and render.mjs need.
import { spawn } from 'node:child_process'; import { mkdtempSync, rmSync } from 'node:fs'; import { tmpdir } from 'node:os';
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export async function browser() {
  const dir = mkdtempSync(tmpdir() + '/film-'), port = 9900 + (process.pid % 90), base = `http://127.0.0.1:${port}`;
  const ch = spawn('google-chrome', ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`, '--hide-scrollbars', '--mute-audio', '--allow-file-access-from-files', '--force-color-profile=srgb', '--no-first-run', '--disable-extensions', '--disable-background-timer-throttling', '--disable-backgrounding-occluded-windows', '--disable-renderer-backgrounding', 'about:blank'], { stdio: 'ignore' });
  const close = () => { ch.kill(); try { rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {} };
  let up; for (let i = 0; i < 80 && !up; i++) { await sleep(150); up = await fetch(base + '/json/version').then((r) => r.ok).catch(() => false); }
  if (!up) { close(); throw new Error('google-chrome did not start'); }
  const page = async () => {
    // A window of its own: Chrome does not draw tabs that are behind another one.
    const { webSocketDebuggerUrl } = await fetch(base + '/json/version').then((r) => r.json()), root = new WebSocket(webSocketDebuggerUrl); await new Promise((r) => (root.onopen = r));
    const id = await new Promise((r) => { root.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id === 1) r(m.result.targetId); }; root.send(JSON.stringify({ id: 1, method: 'Target.createTarget', params: { url: 'about:blank', newWindow: true } })); }); root.close();
    const ws = new WebSocket(`${base.replace('http', 'ws')}/devtools/page/${id}`); await new Promise((r) => (ws.onopen = r)); let n = 0; const wait = new Map();
    ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id) { const w = wait.get(m.id); wait.delete(m.id); m.error ? w[1](new Error(m.error.message)) : w[0](m.result); } if (m.method === 'Runtime.exceptionThrown') console.error('PAGE', m.params.exceptionDetails.exception?.description); };
    const cmd = (method, params = {}) => new Promise((a, b) => { wait.set(++n, [a, b]); ws.send(JSON.stringify({ id: n, method, params })); });
    await cmd('Runtime.enable'); await cmd('Page.enable');
    return {
      cmd,
      size: (width, height, deviceScaleFactor = 1) => cmd('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor, mobile: false }),
      go: (url) => cmd('Page.navigate', { url }),
      eval: async (expression) => { const r = await cmd('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description); return r.result.value; },
      shot: async (format = 'jpeg', quality = 95) => Buffer.from((await cmd('Page.captureScreenshot', { format, ...(format === 'jpeg' ? { quality } : {}), optimizeForSpeed: true })).data, 'base64'),
    };
  };
  return { page, close };
}
