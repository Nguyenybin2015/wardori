/* The film. World units are CSS px; one camera looks at one flat world: stone, terminal, dashboard, terminal, stone. */
const $ = (id) => document.getElementById(id), R = window.RECTS, NS = 'http://www.w3.org/2000/svg';
const TERM = { x: 0, y: 0 }, DASH = { x: 2350, y: 0 }, FIX = { x: 4700, y: 0 };
const SA = { x: -1980, y: 60, s: 11.6 }, SB = { x: 6900, y: 40, s: 8.2 };
const put = (el, x, y) => { el.style.left = x + 'px'; el.style.top = y + 'px'; };

/* ---------- stone and ground ---------- */
for (const [id, S] of [['stoneA', SA], ['stoneB', SB]]) {
  const e = $(id); put(e, S.x, S.y); e.setAttribute('viewBox', '0 0 64 64'); e.setAttribute('width', 64 * S.s); e.setAttribute('height', 64 * S.s);
  // The mark's stone, with the groove the line is cut into.
  e.innerHTML = '<path fill="#2F6E7E" d="M14 17L37.5 2L51 12.5L56 62L8 62Z"/><path fill="#1F5361" d="M37.5 2L51 12.5L56 62L32 62L32 26Z"/><path class="groove" fill="#143d48" d="M13.1 23.78L21.34 43.52L30.96 25.6L33.04 25.6L42.66 43.52L51.9 21.4L53.17 33.94L44.41 54.9L41.96 54.9L32 36.34L22.04 54.9L19.59 54.9L11.52 35.59Z"/>';
}
put($('groundA'), -3600, SA.y + 60.5 * SA.s); put($('groundB'), 6100, SB.y + 60.5 * SB.s);
put($('titleA'), -1190, 190); put($('subA'), -1180, 500);
put($('titleB'), 7470, 90); put($('repoB'), 7480, 350); put($('instB'), 6950, 690);
$('hills').innerHTML = [[0, 700, 520], [900, 560, 420], [1500, 740, 640], [2300, 600, 460], [2900, 690, 620], [3700, 540, 440], [4300, 720, 560]]
  .map(([x, y, w]) => `<path fill="#0f2a33" d="M${x} 1080L${x + w * .12} ${y + 90}L${x + w * .5} ${y}L${x + w * .5} 1080Z"/><path fill="#0d252d" d="M${x + w * .5} ${y}L${x + w * .82} ${y + 60}L${x + w} 1080L${x + w * .5} 1080Z"/>`).join('');

/* ---------- terminals: real output of wardori 0.1.0 on a small sample project; ⋮ marks cut lines ---------- */
const CURL = 'curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh', COLS = 80, CH = 30 * 1233 / 2048, LH = 42, PX = 56, PY = 44;
const P = '<u class="p">$</u> ';
const scan = [
  ['cmd', 'install'], ['cmd2'],
  'Ready. Run: wardori scan .',
  ['cmd', 'scan'],
  'Scanning shop...',
  '<b>Wardori 0.1.0</b>  shop  2.3s',
  '',
  '<b>DEPENDENCIES</b>  <u class="d">27 (2 critical, 10 high, 12 medium, 3 low)</u>',
  '   660  <u class="hi">HIGH</u>      CVE-2024-45590  body-parser 1.19.0<u class="g"> -> 1.20.3</u>',
  '   605  <u class="hi">HIGH</u>      CVE-2022-24999  qs 6.7.0<u class="g"> -> 6.7.3</u>',
  '   590  <u class="hi">HIGH</u>      CVE-2024-45296  path-to-regexp 0.1.7<u class="g"> -> 0.1.13</u>',
  '   <u class="d">⋮</u>',
  '<b>CODE</b>  <u class="d">1 (1 critical)</u>',
  '   680  <u class="cr">CRITICAL</u>  server.js:7  <u class="d">wdr-js-command-injection</u>',
  '                  OS command injection through child_process',
  '',
  '<b>28 findings:</b>  <u class="cr">3 critical</u>  <u class="hi">10 high</u>  <u class="me">12 medium</u>  <u class="lo">3 low</u>',
  '27 fixable by an upgrade | 52 packages checked',
  '13 finding(s) violate the policy',
];
const fix = [
  ['cmd', 'fix'],
  'Automatic:',
  ...[['body-parser', '1.19.0', '1.20.9', 3], ['express', '4.17.1', '4.20.0', 2], ['lodash', '4.17.4', '4.18.0', 9], ['minimist', '1.2.0', '1.2.6', 2], ['path-to-regexp', '0.1.7', '0.1.13', 3], ['qs', '6.7.0', '6.16.1', 5], ['serve-static', '1.14.1', '1.16.0', 1]]
    .map(([n, a, b, k]) => `  npm  ${n.padEnd(14)}  ${`${a} -> ${b}`.padEnd(16)}  ${k} issue(s)  <u class="d">package-lock.json</u>`),
  'Needs a manual change:',
  '  npm  cookie  0.4.0 -> 0.7.0    1 issue(s)  <u class="d">package-lock.json</u>',
  '  npm  send    0.17.1 -> 0.19.0  1 issue(s)  <u class="d">package-lock.json</u>',
];
const fill = (el, lines) => { el.innerHTML = lines.map((l) => (typeof l === 'string' ? `<div class="o">${l}</div>` : `<div class="${l.join(' ')}">${l[0] === 'cmd' ? P : ''}<span></span></div>`)).join(''); return [...el.children]; };
put($('term1'), TERM.x, TERM.y); put($('term2'), FIX.x, FIX.y);
const L1 = fill($('term1'), scan), L2 = fill($('term2'), fix);
$('term1').style.height = '888px'; $('term2').style.height = PY * 2 + fix.length * LH + 'px';
const typed = { install: 0, scan: 0, fix: 0, reason: 0, score: 0 };
const cell = (T, row, col, w = 1, h = 34, dy = 4) => [T.x + PX + col * CH, T.y + PY + row * LH + dy, w * CH, h];

/* ---------- dashboard ---------- */
put($('dash'), DASH.x, DASH.y);
const SCREENS = ['overview', 'issues', 'detail', 'ignore', 'ignored', 'settings', 'access'];
const cover = (n, r, cls = '') => `<i id="${n}" class="${cls}" style="left:${r[0]}px;top:${r[1]}px;width:${r[2]}px;height:${r[3]}px"></i>`;
const D = R.detail, pad = (r, l, t, a, b) => [r[0] - l, r[1] - t, r[2] + l + a, r[3] + t + b];
$('dash').innerHTML = SCREENS.map((n) => `<div class="scr" id="s-${n}">${`<img src="shots/${n}.png">`}</div>`).join('');
$('s-detail').innerHTML += [1, 2, 3, 4, 5].map((i) => cover('r' + i, pad(D['r' + i], 2, i > 1 ? 1 : 0, 2, i === 5 ? 6 : -1), 'why')).join('')
  + cover('mt', pad(D.meter, 1, 1, 1, 1), 'why') + '<i id="track"></i>' + `<div id="num" style="left:${D.big[0]}px;top:${D.big[1]}px;width:86px;height:44px"></div>`;
Object.assign($('track').style, { left: D.meter[0] + 'px', top: D.meter[1] + 'px', width: D.meter[2] + 'px', height: '6px', borderRadius: '3px', background: '#35606c' });
const I = R.ignore; // inner parts of the filled-in dialog, uncovered as if typed
for (const [id, r] of [['reason', I.reason], ['until', I.until]]) {
  $('s-ignore').innerHTML += cover('f-' + id, r); const s = $('f-' + id).style; s.backgroundImage = 'url(shots/ignore-filled.png)'; s.backgroundPosition = `-${r[0]}px -${r[1]}px`;
}

/* ---------- camera ---------- */
const cam = { x: -1035, y: 470, z: .94, rx: 0, ry: 0, rz: 0, sy: 540 };
const camCss = () => `translate(960px, ${cam.sy}px) perspective(2600px) rotateX(${cam.rx}deg) rotateY(${cam.ry}deg) rotateZ(${cam.rz}deg) scale(${cam.z}) translate(${-cam.x}px, ${-cam.y}px)`;
let M; const proj = ([x, y]) => { const p = M.transformPoint(new DOMPoint(x, y)); return [p.x / p.w, p.y / p.w]; };

/* ---------- the ward line: the 13 corners of the W, able to become any bar ---------- */
const W = [[13.1, 23.78], [21.34, 43.52], [30.96, 25.6], [33.04, 25.6], [42.66, 43.52], [51.9, 21.4], [53.17, 33.94], [44.41, 54.9], [41.96, 54.9], [32, 36.34], [22.04, 54.9], [19.59, 54.9], [11.52, 35.59]];
const asW = (S) => W.map(([x, y]) => [S.x + x * S.s, S.y + y * S.s]);
const asBar = ([x, y, w, h]) => W.map(([a], i) => [x + w * (i === 0 || i === 12 ? 0 : i === 5 || i === 6 ? 1 : (a - 11.52) / 41.65), i < 6 ? y : y + h]);
const inDash = (r) => [DASH.x + r[0], DASH.y + r[1], r[2], r[3]];
const lines = [], line = { k: 0, cut: 0 }; // each state: { pts: () => world points, light: 0 or 1 }
const ptrs = [], ptr = { k: 0, o: 0, press: 0, ring: 0 };
const mix = (a, b, p) => a + (b - a) * p;

function render() {
  const css = camCss(); M = new DOMMatrix(css); $('world').style.transform = css;
  $('hills').style.transform = `translate(${-300 - (cam.x + 960) * .22}px, ${cam.sy - 540 + (450 - cam.y) * .12}px)`;
  // terminals
  const shown = '$ ' + CURL.slice(0, Math.round(typed.install));
  L1[0].lastChild.textContent = shown.slice(2, COLS); L1[1].lastChild.textContent = shown.slice(COLS);
  L1[3].lastChild.textContent = 'wardori scan .'.slice(0, Math.round(typed.scan)); L2[0].lastChild.textContent = 'wardori fix .'.slice(0, Math.round(typed.fix));
  // score and dialog
  $('num').textContent = Math.round(typed.score);
  $('f-reason').style.clipPath = `inset(0 ${(1 - typed.reason) * 74}% 0 0)`;
  if (typed.reason === 0) $('f-reason').style.clipPath = 'inset(0 100% 0 0)';
  // line
  const i = Math.min(Math.floor(line.k), lines.length - 1), j = Math.min(i + 1, lines.length - 1), p = line.k - i;
  const a = lines[i].pts().map(proj), b = lines[j].pts().map(proj), q = a.map((v, n) => [mix(v[0], b[n][0], p), mix(v[1], b[n][1], p)]);
  const light = mix(lines[i].light, lines[j].light, p), str = q.map((v) => v.map((c) => c.toFixed(2)).join()).join(' ');
  $('ondark').setAttribute('points', str); $('onlight').setAttribute('points', str);
  $('ondark').style.opacity = 1 - light; $('onlight').style.opacity = light;
  const xs = q.map((v) => v[0]), x0 = Math.min(...xs), x1 = Math.max(...xs), c = line.cut >= 1 ? '' : `polygon(0 0, ${mix(x0, x1 + 60, line.cut)}px 0, ${mix(x0 - 60, x1, line.cut)}px 1080px, 0 1080px)`;
  for (const e of document.querySelectorAll('#line')) e.style.clipPath = c;
  // pointer
  if (ptrs.length) {
    const m = Math.min(Math.floor(ptr.k), ptrs.length - 1), n = Math.min(m + 1, ptrs.length - 1), A = proj(ptrs[m]), B = proj(ptrs[n]), f = ptr.k - m;
    $('ptr').style.transform = `translate(${mix(A[0], B[0], f)}px, ${mix(A[1], B[1], f) - Math.sin(f * Math.PI) * 26}px)`;
    $('ptr').style.opacity = ptr.o; $('arrow').setAttribute('transform', `scale(${1.15 - ptr.press * .2})`);
    $('ring').setAttribute('r', 10 + ptr.ring * 46); $('ring').setAttribute('opacity', ptr.ring > 0 && ptr.ring < 1 ? 1 - ptr.ring : 0);
  }
}

/* ---------- score of the film ---------- */
const tl = gsap.timeline({ paused: true, defaults: { ease: 'power3.inOut' } });
const move = (t, d, o, ease = 'power3.inOut') => tl.to(cam, { duration: d, ease, ...o }, t);
const lineTo = (t, d, pts, light = 0, ease = 'power3.inOut') => { lines.push({ pts, light }); if (lines.length > 1) tl.to(line, { k: lines.length - 1, duration: d, ease }, t); };
const bar = (r) => () => asBar(r);
const point = (t, d, x, y) => { ptrs.push([DASH.x + x, DASH.y + y]); if (ptrs.length > 1) tl.to(ptr, { k: ptrs.length - 1, duration: d, ease: 'power2.inOut' }, t); };
const click = (t) => { tl.to(ptr, { press: 1, duration: .1, ease: 'power2.out' }, t - .1).to(ptr, { press: 0, duration: .2, ease: 'power2.out' }, t).fromTo(ptr, { ring: 0 }, { ring: 1, duration: .5, ease: 'power2.out', immediateRender: false }, t); };
const caption = (t0, t1, text) => {
  const e = document.createElement('div'); e.className = 'cap'; e.textContent = text; $('caps').append(e);
  tl.fromTo(e, { y: 26, opacity: 0 }, { y: 0, opacity: 1, duration: .45, ease: 'power3.out' }, t0).to(e, { y: -16, opacity: 0, duration: .25, ease: 'power2.in' }, t1 - .25);
};
const type = (t, d, key, n) => tl.to(typed, { [key]: n, duration: d, ease: 'none' }, t);
const show = (t, els, gap = .09) => tl.set(els, { opacity: 1, stagger: gap }, t);
let current = 'overview';
const goTo = (t, name) => { tl.set('#s-' + name, { autoAlpha: 1 }, t).set('#s-' + current, { autoAlpha: 0 }, t); current = name; };
const onlyDuring = (sel, a, b) => { if (a > 0) tl.set(sel, { visibility: 'visible' }, a); if (b) tl.set(sel, { visibility: 'hidden' }, b); };

gsap.set('.scr', { autoAlpha: 0 }); gsap.set('#s-overview', { autoAlpha: 1 }); gsap.set('.term .o', { opacity: 0 }); gsap.set(L1[3], { opacity: 0 });
gsap.set('#band', { y: 200 }); gsap.set(['#dash', '#term1', '#term2', '#stoneB', '#groundB', '#titleB', '#repoB', '#instB'], { visibility: 'hidden' });
gsap.set('.dash .scr', { position: 'absolute', inset: 0 }); gsap.set('#f-until', { opacity: 0 });

// 1. Stone: the line cuts the W, the name follows.
lineTo(0, 0, () => asW(SA));
move(0, 1.6, { z: 1 }, 'power2.out');
tl.to(line, { cut: 1, duration: .95, ease: 'power2.inOut' }, .35);
tl.from('#titleA .name', { yPercent: 105, duration: .8, ease: 'power4.out' }, 1);
tl.from('#subA', { y: 30, opacity: 0, duration: .6, ease: 'power3.out' }, 1.45);
// 2. Terminal: the line leaves the stone, leads the camera, and becomes the cursor.
let t = 3.3;
onlyDuring('#term1', t, 15.5);
lineTo(t, .75, bar([-1000, 830, 1300, 10]), 0, 'power3.in');
move(t + .1, 1.35, { x: 800, y: 225, z: 1.16, sy: 440, ry: 7, rx: 4 }); onlyDuring('#stoneA,#titleA,#subA,#groundA', 0, t + 1.6);
tl.to(['#titleA', '#subA'], { opacity: 0, duration: .35, ease: 'none' }, t);
tl.to('#band', { y: 0, duration: .7, ease: 'power3.out' }, t + .7);
lineTo(t + .75, .7, () => { const n = Math.round(typed.install) + 2; return asBar(cell(TERM, n >= COLS ? 1 : 0, n % COLS)); }, 0, 'power3.out');
t = 4.7; caption(t, 7.35, 'Install with one line'); type(t + .1, 1.15, 'install', CURL.length);
move(t + .3, 1.6, { ry: -4, rx: 3 }, 'sine.inOut');
show(6.45, L1[2]); show(6.75, L1[3]);
lineTo(6.75, .12, () => asBar(cell(TERM, 3, 2 + Math.round(typed.scan))), 0, 'none');
caption(7.4, 9.9, 'Scan a project'); type(7.4, .6, 'scan', 14);
show(8.3, L1[4]); lineTo(8.25, .1, bar(cell(TERM, 5, 0)), 0, 'none');
move(8.6, 1.5, { x: 790, y: 545, z: 1.13, ry: 0, rx: 2 });
show(8.95, L1.slice(5), .075); lineTo(8.95, .95, bar(cell(TERM, 19, 0)), 0, 'none');
lineTo(10.05, .7, bar(cell(TERM, 13, 3, 52, 6, 38)));
caption(9.95, 12.35, 'Dependencies and your own code, one report');
lineTo(12.2, .65, bar(cell(TERM, 17, 0, 24, 6, 38)));
move(12.1, .9, { x: 700, y: 600, z: 1.3, ry: -5, rx: 3 });
caption(12.4, 14.5, '27 of 28 fixable by an upgrade');
// 3a. Overview: the line runs ahead to the dashboard and measures the severity bar.
t = 14.3; onlyDuring('#dash', t, 43.6);
lineTo(t, .6, bar([900, 802, 2100, 8]), 0, 'power3.in');
move(t + .05, 1.3, { x: DASH.x + 720, y: 452, z: .97, ry: -12, rx: 7, rz: 1 });
const O = R.overview;
lineTo(t + .6, .75, bar([DASH.x + 200, 908, 1240, 8]), 0, 'power3.out');
tl.to('#sample', { opacity: 1, duration: .4 }, t + 1.2);
caption(15.4, 17.65, 'All projects on your own dashboard');
move(16.7, 1.2, { x: DASH.x + 690, y: 178, z: 2.02, ry: 3, rx: 2, rz: 0 });
lineTo(16.9, 1, bar(inDash([O.bar[0], 180, O.bar[2], 7])), 1);
caption(17.7, 19.75, '101 open issues, by severity');
// 3b. Issues.
point(0, 0, 760, 330); tl.to(ptr, { o: 1, duration: .25 }, 19.1);
move(19.25, 1, { x: DASH.x + 640, y: 400, z: 1.06, ry: 8, rx: 5 }); point(19.2, 1.05, 105, 137); click(20.4); goTo(20.45, 'issues');
const Q = R.issues, rowBox = (r, h) => bar(inDash([r[0], r[1] + 1, r[2], h ?? r[3] - 1]));
lineTo(20.5, .7, rowBox(Q.head));
lines[lines.length - 1].light = 1;
move(20.65, 1.1, { x: DASH.x + 826, y: 395, z: 1.56, ry: -3, rx: 3 });
caption(20.6, 24.1, 'Ranked by score, highest first');
lineTo(21.5, .4, rowBox(Q.top), 1); lineTo(22.05, .4, rowBox([Q.top[0], Q.top[1] + 71, Q.top[2], 97]), 1); lineTo(22.6, .45, rowBox(Q.tr), 1);
move(22.45, 1, { x: DASH.x + 694, y: 452, z: 2.08, ry: -4 }); point(22.5, .9, 792, 460); click(24); goTo(24.05, 'detail');
// 3c. Detail: the line becomes the meter while the score adds up.
move(24.1, 1.2, { x: DASH.x + 1222, y: 294, z: 2.36, ry: -7, rx: 3 });
tl.to(ptr, { o: 0, duration: .25 }, 24.25);
const meter = () => asBar(inDash([D.meter[0], D.meter[1], Math.max(4, D.meter[2] * typed.score / 1000), 6]));
lineTo(24.03, .8, meter, 0, 'power3.out');
caption(24.4, 29.1, 'CVE-2023-44487: every point explained');
let sum = 0; [525, 150, 141, 50, 100].forEach((v, i) => { sum += v; const at = 25.3 + i * .5; tl.to('#r' + (i + 1), { opacity: 0, duration: .25, ease: 'power1.out' }, at).to(typed, { score: sum, duration: .42, ease: 'power2.out' }, at); });
move(29, 1.15, { x: DASH.x + 640, y: 214, z: 1.86, ry: 4, rx: 3 });
lineTo(29, 1.1, bar(inDash([D.cmd[0] + 11, D.cmd[1] + 7, 250, 30])), 1);
caption(29.15, 31.6, 'With the command that fixes it');
tl.set(['#mt', '#track'], { opacity: 0 }, 29).set(ptr, { o: 0 }, 29); point(24.9, .5, 980, 330);
tl.to(ptr, { o: 1, duration: .25 }, 31.1);
move(31.35, .95, { x: DASH.x + 960, y: 250, z: 1.4, ry: 0, rx: 3 }); point(31.2, .95, D.ignore[0] + 38, D.ignore[1] + 20); click(32.35); goTo(32.4, 'ignore');
lineTo(31.5, .8, bar(inDash([D.ignore[0], D.ignore[1] + 38, D.ignore[2], 5])), 1);
move(32.5, 1, { x: DASH.x + 720, y: 452, z: 1.94, ry: 3, rx: 2 });
lineTo(32.55, .9, bar(inDash([I.reason[0], I.reason[1] + I.reason[3] - 1, I.reason[2], 5])), 1);
caption(31.7, 37.4, 'Or ignore it, with a reason and an end date');
type(33.4, 1.1, 'reason', 1);
lineTo(34.55, .4, bar(inDash([I.until[0], I.until[1] + I.until[3] - 1, I.until[2], 5])), 1); tl.set('#f-until', { opacity: 1 }, 34.95);
const sb = R['ignore-filled'].submit; point(34.7, .8, sb[0] + 60, sb[1] + 22); click(35.95); goTo(36, 'ignored');
// 3d. Access.
const N = R.settings, A = R.access;
lineTo(35.98, .6, bar(inDash([R.ignored.notice[0], R.ignored.notice[1] + R.ignored.notice[3], R.ignored.notice[2], 5])), 1);
move(36.05, .95, { x: DASH.x + 560, y: 330, z: 1.3, ry: 7, rx: 4 });
point(36.4, .8, 104, N.nav[1] + 22); click(37.35); goTo(37.4, 'settings');
point(37.5, .5, 330, N.access[1] + 18); click(38.1); goTo(38.15, 'access');
move(38.2, 1.1, { x: DASH.x + 872, y: 300, z: 1.66, ry: -4, rx: 3 }); tl.to(ptr, { o: 0, duration: .25 }, 38.5);
caption(37.5, 42, 'Access per team, project and environment');
const scope = (r) => bar(inDash([r[0] - 6, r[1] - 3, r[2] + 12, 26]));
lineTo(37.36, .4, bar(inDash(N.access)), 1, 'power3.out'); lineTo(38.3, .9, scope(A.scope1), 1); lineTo(39.75, .4, scope(A.scope2), 1); lineTo(40.6, .4, scope(A.scope4), 1);
// 4. Fix.
t = 41.9; onlyDuring('#term2', t, 47.9); tl.to('#sample', { opacity: 0, duration: .3 }, t);
lineTo(t, .55, bar([DASH.x + 1300, 480, 1700, 8]), 0, 'power3.in');
move(t + .05, 1.25, { x: FIX.x + 760, y: 318, z: 1.16, ry: 6, rx: 4 });
lineTo(t + .55, .65, () => asBar(cell(FIX, 0, 2 + Math.round(typed.fix))), 0, 'power3.out');
caption(42.8, 47.15, 'Plan the upgrades. Add --pr for a pull request');
type(43.2, .5, 'fix', 13); show(44, L2.slice(1), .07); lineTo(44, .8, bar(cell(FIX, 12, 0)), 0, 'none');
move(43.9, 1.1, { y: 318, ry: -3, rx: 2 }, 'sine.inOut');
lineTo(45, .6, bar(cell(FIX, 1, 0, 10, 6, 38)));
// 5. The line cuts the stone again.
t = 47; onlyDuring('#stoneB,#groundB,#titleB,#repoB,#instB', t);
lineTo(t, .55, bar([FIX.x + 900, 700, 1900, 8]), 0, 'power3.in');
move(t + .05, 1.25, { x: 7770, y: 420, z: 1, ry: 0, rx: 0, sy: 540 });
tl.to('#band', { y: 200, duration: .5, ease: 'power2.in' }, t);
lineTo(t + .55, .85, () => asW(SB), 0, 'power3.out');
tl.from('#titleB .name', { yPercent: 105, duration: .7, ease: 'power4.out' }, t + 1);
tl.from('#repoB', { y: 24, opacity: 0, duration: .5, ease: 'power3.out' }, t + 1.25);
tl.from('#instB', { y: 24, opacity: 0, duration: .5, ease: 'power3.out' }, t + 1.4);
tl.to({}, { duration: .01 }, 51.5);

const PACE = 1.03; // the cues above play this much faster
window.film = { duration: 51.5 / PACE, seek(s) { tl.time(Math.min(s * PACE, 51.5)); render(); } };
window.ready = Promise.all([document.fonts.load("650 44px 'Instrument Sans'"), document.fonts.load("30px 'DejaVu Sans Mono'"), ...[...document.images].map((i) => i.decode())]).then(() => film.seek(+(location.hash.match(/t=([\d.]+)/)?.[1] ?? 0)));
