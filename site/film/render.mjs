// Legacy 50-second v0.1.0 film renderer; writes to film/out/ so it does not overwrite public/demo.mp4.
// node film/render.mjs 3.5 12 24.2 …   stills only, into film/out/ (git-ignored)
import { spawn } from 'node:child_process'; import { mkdirSync, writeFileSync } from 'node:fs'; import { once } from 'node:events';
import { browser } from './cdp.mjs';
const FPS = 30, TABS = 3, POSTER = 23, here = new URL('./', import.meta.url), at = process.argv.slice(2).map(Number);
const b = await browser();
const open = async () => { const p = await b.page(); await p.size(1920, 1080); await p.go(new URL('film.html', here).href); for (let ok = false; !ok;) ok = await p.eval('window.ready ? ready.then(() => true) : new Promise(r => setTimeout(r, 100, false))').catch(() => false); return p; };
const frame = async (p, t, ...a) => { await p.eval(`film.seek(${t})`); return p.shot(...a); };
try {
  if (at.length) {
    mkdirSync(new URL('out/', here), { recursive: true }); const p = await open();
    for (const t of at) writeFileSync(new URL(`out/${t.toFixed(2).padStart(5, '0')}.jpg`, here), await frame(p, t, 'jpeg', 90));
  } else {
    mkdirSync(new URL('out/', here), { recursive: true });
    const tabs = []; for (let i = 0; i < TABS; i++) tabs.push(await open());
    const total = Math.round((await tabs[0].eval('film.duration')) * FPS);
    const ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', FPS, '-c:v', 'mjpeg', '-i', '-', '-vf', 'format=gbrp,scale=out_range=tv:out_color_matrix=bt709:flags=bicubic+accurate_rnd+full_chroma_int,format=yuv420p', '-c:v', 'libx264', '-preset', 'slow', '-crf', '19', '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-color_range', 'tv', '-movflags', '+faststart', new URL('out/legacy-demo.mp4', here).pathname], { stdio: ['pipe', 'inherit', 'inherit'] });
    const done = once(ff, 'exit');
    for (let f = 0; f < total; f += TABS) {
      const set = await Promise.all(tabs.map((p, i) => (f + i < total ? frame(p, (f + i) / FPS, 'jpeg', 96) : null)));
      for (const x of set) if (x && !ff.stdin.write(x)) await once(ff.stdin, 'drain');
      if (f % 150 === 0) console.log(`${f}/${total}`);
    }
    ff.stdin.end(); const [code] = await done; if (code) throw new Error('ffmpeg failed');
    const ps = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-i', '-', '-vf', 'scale=1600:-2:flags=lanczos', '-q:v', '4', new URL('out/legacy-demo-poster.jpg', here).pathname], { stdio: ['pipe', 'inherit', 'inherit'] });
    ps.stdin.end(await frame(tabs[0], POSTER, 'png')); await once(ps, 'exit');
  }
} finally { b.close(); }
