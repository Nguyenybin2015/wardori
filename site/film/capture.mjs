// node film/capture.mjs — photographs the dashboard (mock server on 5303, sample data) at 2x and records where its parts are.
//   cd web && PORT=5303 node mock/server.mjs     writes film/shots/*.png and film/shots/rects.js
import { mkdirSync, writeFileSync } from 'node:fs';
import { browser, sleep } from './cdp.mjs';
const B = 'http://127.0.0.1:5303', OUT = new URL('./shots/', import.meta.url).pathname, W = 1440, H = 900;
mkdirSync(OUT, { recursive: true });
const b = await browser(), p = await b.page(), rects = {};
const boxes = (sel) => p.eval(`(${((s) => Object.fromEntries(Object.entries(s).map(([k, [q, t, up]]) => {
  let e = [...document.querySelectorAll(q)].find((x) => !t || x.textContent.toLowerCase().includes(t.toLowerCase())); if (up) e = e?.closest(up);
  const r = e?.getBoundingClientRect(); return [k, r ? [r.x, r.y, r.width, r.height].map((v) => Math.round(v * 10) / 10) : null];
}))).toString()})(${JSON.stringify(sel)})`);
const shot = async (name, sel = {}) => { writeFileSync(OUT + name + '.png', await p.shot('png')); rects[name] = await boxes(sel); console.log(name, rects[name], await p.eval('location.pathname+" h="+document.documentElement.scrollHeight')); };
const click = (q, t = '') => p.eval(`[...document.querySelectorAll(${JSON.stringify(q)})].find(e=>e.textContent.toLowerCase().includes(${JSON.stringify(t.toLowerCase())}))?.click()`);
try {
  await p.size(W, H, 2); await p.cmd('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'light' }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
  await p.go(B); await sleep(1200);
  await p.eval(`(async()=>{const set=(e,v)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,v);e.dispatchEvent(new Event('input',{bubbles:true}))};for(const e of document.querySelectorAll('form input'))set(e,e.type==='password'?'x12345678':'admin@example.com');document.querySelector('form').requestSubmit();await new Promise(r=>setTimeout(r,1200))})()`);
  await p.go(B + '/'); await sleep(1300);
  await shot('overview', { navIssues: ['nav a, header a, aside a', 'Issues'], h1: ['h1'], first: ['main section'], second: ['main section:nth-of-type(2)'], hero: ['.hero'], count: ['.hero-n'], bar: ['.sevbar'], sevs: ['.hero-sev ul'], kev: ['.facts .alarm'], chart: ['.cols .panel'], env: ['main select'] });
  if (process.argv[2]) console.log(await p.eval(`document.querySelector('main').outerHTML.replace(/<path[^>]*>/g,'').slice(0,9000)`));
  await p.go(B + '/issues'); await sleep(1300);
  await shot('issues', { row: ['main a', 'Rapid Stream'], tr: ['main a', 'Rapid Stream', 'tr'], score: ['main a', 'rapid stream', 'tr'], top: ['main tbody tr'], tags: ['main tbody tr:nth-child(3) .signals'], head: ['thead'], count: ['.count'], h1: ['h1'] });
  if (process.argv[2]) console.log(await p.eval(`document.querySelector('main').outerHTML.replace(/<path[^>]*>/g,'').slice(0,5000)`));
  await click('main a', 'Rapid Stream'); await sleep(1200);
  await shot('detail', { why: ['.why'], big: ['.score-big'], meter: ['.meter'], table: ['.why table'], r1: ['.why tr:nth-child(1)'], r2: ['.why tr:nth-child(2)'], r3: ['.why tr:nth-child(3)'], r4: ['.why tr:nth-child(4)'], r5: ['.why tr:nth-child(5)'], r6: ['.why tr:nth-child(6)'], side: ['.detail-side'], crumb: ['.back'], cmd: ['.cmd'], fix: ['.detail-main .sec'], deps: ['.deps', '', '.sec'], ignore: ['.page-head button, main button', 'Ignore'], h1: ['h1'] });
  await click('main button', 'Ignore'); await sleep(500);
  await shot('ignore', { dialog: ['dialog, [role=dialog]'], reason: ['dialog textarea, [role=dialog] textarea'], until: ['dialog input, [role=dialog] input'], submit: ['dialog button[type=submit], [role=dialog] button[type=submit]'] });
  // Fill the dialog in, then submit it: the film types the reason by uncovering this picture.
  await p.eval(`(()=>{const f=(e,v)=>{Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e),'value').set.call(e,v);e.dispatchEvent(new Event('input',{bubbles:true}))};f(document.querySelector('dialog textarea,[role=dialog] textarea'),'Staging only. Upgrade planned for January.');f(document.querySelector('dialog input,[role=dialog] input'),'2027-01-31')})()`);
  await sleep(300); await shot('ignore-filled', { submit: ['dialog button.primary, [role=dialog] button.primary'] });
  await click('button', 'Ignore issue'); await sleep(900); await shot('ignored', { notice: ['.notice'], nav: ['nav a, aside a', 'Settings'] });
  await p.go(B + '/settings'); await sleep(1300); await shot('settings', { nav: ['nav a, aside a', 'Settings'], access: ['.subnav a', 'Access'] });
  await p.go(B + '/settings/access'); await sleep(1300);
  await shot('access', { h1: ['h1'], table: ['main table'], tr1: ['main tbody tr'], tr2: ['main tbody tr:nth-child(2)'], tr3: ['main tbody tr:nth-child(3)'], tr4: ['main tbody tr:nth-child(4)'], tr5: ['main tbody tr:nth-child(5)'], role1: ['main tbody tr:nth-child(1) td:nth-child(2)'], scope1: ['main tbody tr:nth-child(1) .scope'], role2: ['main tbody tr:nth-child(2) td:nth-child(2)'], scope2: ['main tbody tr:nth-child(2) .scope'], role3: ['main tbody tr:nth-child(3) td:nth-child(2)'], scope3: ['main tbody tr:nth-child(3) .scope'], role4: ['main tbody tr:nth-child(4) td:nth-child(2)'], scope4: ['main tbody tr:nth-child(4) .scope'], role5: ['main tbody tr:nth-child(5) td:nth-child(2)'], scope5: ['main tbody tr:nth-child(5) .scope'], btn: ['main button'] });
  if (process.argv[2]) console.log(await p.eval(`document.querySelector('main').outerHTML.replace(/<path[^>]*>/g,'').slice(0,7000)`));
  writeFileSync(OUT + 'rects.js', '// Element boxes in CSS px at 1440x900, written by capture.mjs\nwindow.RECTS = ' + JSON.stringify(rects, null, 1) + ';\n');
} finally { b.close(); }
