const COMMAND = 'curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh';
const LINE = [[118, 233], [208, 442], [320, 260], [432, 442], [520, 233]]; // centre of the ward line, in stone units
const NOISE = ['#a9bfc1', '#a9bfc1', '#7fa3a9', '#7fa3a9', '#e0245e', '#f0692a', '#e3b02b'];
const LICHEN = '#d3e66a';
const RANKS = [1, .84, .66, .5, .36]; // bar lengths of the ranked list, longest first
const PER_BAR = 12;                      // findings it takes to make one entry

function copyButton(root) {
  const button = root.querySelector('.copy-button'), status = root.querySelector('.status'), code = root.querySelector('.install code');
  let timer;
  button.hidden = false;
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(COMMAND);
      button.textContent = 'Copied';
      status.textContent = 'Copied. Paste it in a terminal, then run wardori scan .';
    } catch {
      getSelection().selectAllChildren(code);
      status.textContent = 'Selected. Press Ctrl+C or Cmd+C to copy.';
    }
    clearTimeout(timer);
    timer = setTimeout(() => { button.textContent = 'Copy'; status.textContent = ''; }, 6000);
  });
}

// Findings drift in from the left and stop where they meet the line. Behind the stone
// they come out as entries of one short ranked list.
function createNoise(root) {
  const canvas = root.querySelector('canvas'), stone = root.querySelector('.stone'), copy = root.querySelector('.lead');
  const ctx = canvas.getContext('2d');
  const rand = (a, b) => a + Math.random() * (b - a);
  let width, height, unit, points, lengths, onStone, textEdge, list, flecks = [], chips = [], bars = [], caught = 0;

  const at = (d) => {
    let i = 0;
    while (i < lengths.length - 1 && d > lengths[i]) d -= lengths[i++];
    const [a, b] = [points[i], points[i + 1]], t = d / lengths[i];
    return { x: a[0] + (b[0] - a[0]) * t, y: a[1] + (b[1] - a[1]) * t, angle: Math.atan2(b[1] - a[1], b[0] - a[0]) };
  };
  const spawn = (fleck = {}, x = rand(-160, -10)) => {
    const d = rand(.02, .98) * onStone, end = at(d);
    return Object.assign(fleck, {
      d, end, x, from: x, y0: end.y + rand(-.3, .24) * height, speed: rand(.055, .12) * width + 24, size: rand(3, 8) * (width < 600 ? .8 : 1),
      phase: rand(0, 6.3), spin: rand(-1.6, 1.6), turn: rand(0, 6.3), color: NOISE[Math.floor(Math.random() * NOISE.length)], hit: 0,
    });
  };
  const resize = () => {
    const box = canvas.getBoundingClientRect(), s = stone.getBoundingClientRect(), dpr = Math.min(devicePixelRatio, 1.5);
    width = box.width; height = box.height; unit = s.width / 640;
    canvas.width = width * dpr; canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    points = LINE.map(([x, y]) => [s.left - box.left + x * unit, s.top - box.top + y * unit]);
    lengths = points.slice(1).map((p, i) => Math.hypot(p[0] - points[i][0], p[1] - points[i][1]));
    onStone = lengths.reduce((a, b) => a + b);
    const left = points[4][0] + 38 * unit, room = width - left - 24;
    list = room > 70 && { left, top: points[4][1] + 6 * unit, long: Math.min(room, 150), gap: 22 * unit, thick: 8 * unit };
    textEdge = width < 900 ? 0 : copy.getBoundingClientRect().right - box.left;
    flecks = Array.from({ length: width < 600 ? 34 : 72 }, () => spawn({}, rand(-.15, .5) * points[0][0]));
  };
  const shard = (x, y, size, turn, color, alpha) => {
    const c = Math.cos(turn) * size, s = Math.sin(turn) * size;
    ctx.globalAlpha = alpha; ctx.fillStyle = color;
    ctx.beginPath(); ctx.moveTo(x + c, y + s); ctx.lineTo(x - s * .55, y + c * .55); ctx.lineTo(x - c * .8, y - s * .8); ctx.lineTo(x + s * .4, y - c * .4); ctx.fill();
  };
  // A new entry takes its rank; everything below it moves down one.
  const enter = () => {
    const rank = Math.floor(Math.random() * Math.min(5, bars.length + 1));
    for (const b of bars) if (b.rank >= rank) b.rank++;
    bars.push({ rank, y: rank, long: 0, alpha: 0 });
  };
  const step = (dt, lit) => {
    for (const f of flecks) {
      if (f.hit) { f.hit += dt * 2.6; if (f.hit > 2) spawn(f); continue; }
      f.x += f.speed * dt; f.turn += f.spin * dt; f.phase += dt;
      if (f.x < f.end.x) continue;
      if (!lit) { spawn(f); continue; }
      f.hit = 1;
      if (++caught % PER_BAR === 0) enter();
    }
    for (const b of bars) {
      const ease = 1 - Math.exp(-4 * dt);
      b.y += (b.rank - b.y) * ease; b.long += (RANKS[Math.min(b.rank, 4)] - b.long) * ease; b.alpha += ((b.rank < 5) - b.alpha) * ease;
    }
    bars = bars.filter((b) => b.rank < 5 || b.alpha > .02);
    for (const c of chips) { c.life -= dt; c.vy += 900 * dt; c.x += c.vx * dt; c.y += c.vy * dt; c.turn += c.spin * dt; }
    chips = chips.filter((c) => c.life > 0);
  };
  const draw = () => {
    ctx.clearRect(0, 0, width, height);
    for (const f of flecks) {
      if (f.hit) {
        const p = f.hit - 1; // turned to the line's direction, then absorbed
        shard(f.end.x, f.end.y, f.size * (1.8 - p * 1.8), f.end.angle, '#f4fbc4', 1 - p);
        continue;
      }
      const p = Math.min(1, Math.max(0, (f.x - f.from) / (f.end.x - f.from))), loose = 1 - p * p * p;
      const y = f.end.y + (f.y0 - f.end.y) * loose + Math.sin(f.phase * 1.3) * 16 * loose;
      const quiet = f.x < textEdge ? .3 : Math.min(1, .3 + (f.x - textEdge) / 90);
      shard(f.x, y, f.size, f.turn, f.color, quiet * Math.min(1, (f.x + 10) / 60 + .2));
    }
    if (list) {
      ctx.fillStyle = LICHEN;
      for (const b of bars) { ctx.globalAlpha = b.alpha; ctx.fillRect(list.left, list.top + b.y * list.gap, b.long * list.long, list.thick); }
    }
    for (const c of chips) shard(c.x, c.y, c.size, c.turn, c.color, Math.min(1, c.life * 3));
  };
  // Stone chips that fall from the point where the line is being cut.
  const chip = (progress) => {
    const p = at(progress * onStone);
    for (let i = 0; i < 2 && chips.length < 60; i++) chips.push({ x: p.x, y: p.y, vx: rand(-90, 150), vy: rand(-240, -40), size: rand(2, 6) * Math.max(.7, unit), turn: rand(0, 6), spin: rand(-8, 8), life: rand(.4, .9), color: ['#83b9c4', '#4b8593', '#2a5b68'][i % 3] });
  };
  return { resize, step, draw, chip };
}

export function init({ gsap, ScrollTrigger, root, mm }) {
  copyButton(root);
  const noise = createNoise(root), $ = (s) => root.querySelector(s);
  const cut = $('.cut'), lit = $('.lit');

  mm.add('(prefers-reduced-motion: reduce)', () => {
    const still = () => { noise.resize(); for (let i = 0; i < 700; i++) noise.step(1 / 30, true); noise.draw(); };
    const observer = new ResizeObserver(still);
    observer.observe(root);
    return () => observer.disconnect();
  });

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    let ready = false, before = 0;
    gsap.set([cut, lit], { animation: 'none', strokeDashoffset: 1000 });
    const head = { p: 0 };
    gsap.timeline({ delay: .15 })
      .to(cut, { strokeDashoffset: 0, duration: 1.15, ease: 'power1.inOut' }, 0)
      .to(head, { p: 1, duration: 1.15, ease: 'power1.inOut', onUpdate: () => noise.chip(head.p) }, 0)
      .to(lit, { strokeDashoffset: 0, duration: .95, ease: 'power2.inOut', onComplete: () => { ready = true; } }, .85);

    const observer = new ResizeObserver(noise.resize);
    observer.observe(root);
    noise.resize();

    const tick = (now) => {
      const dt = Math.min(.05, now - before); before = now;
      noise.step(dt, ready); noise.draw();
    };
    // Only the visible hero costs anything; a hidden tab gets no ticks at all.
    const watcher = new IntersectionObserver(([entry]) => {
      gsap.ticker.remove(tick);
      if (entry.isIntersecting) gsap.ticker.add(tick);
    });
    watcher.observe(root);

    // The camera rises: the sky stays, the ground comes up over the stone and becomes the next section.
    const scroll = gsap.timeline({ defaults: { ease: 'none' }, scrollTrigger: { trigger: root, start: 'top top', end: 'bottom top', scrub: true } });
    const depths = [['.sky', 30, 4], ['.far', 24, 8], ['.near', 16, 13], ['.front', 9, 20], ['.fore', -9, 34]];
    for (const [layer, percent] of depths) scroll.to($(layer), { yPercent: percent }, 0);

    const moves = depths.map(([layer, , shift]) => [gsap.quickTo($(layer), 'x', { duration: .9, ease: 'power3' }), shift]);
    const point = (event) => {
      if (event.pointerType !== 'mouse') return;
      for (const [move, shift] of moves) move((.5 - event.clientX / innerWidth) * shift);
    };
    root.addEventListener('pointermove', point);

    return () => {
      observer.disconnect(); watcher.disconnect(); gsap.ticker.remove(tick);
      root.removeEventListener('pointermove', point);
    };
  });
}
