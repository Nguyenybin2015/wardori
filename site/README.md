# Landing page

Vite and GSAP, no framework. `npm ci && npm run dev`, or `npm run build` for `dist/`. Every push to `main` that
changes this directory publishes it to GitHub Pages (`.github/workflows/pages.yml`).

Each section is `src/sections/<name>.{html,css,js}`. The HTML holds the finished state: with JavaScript off or
reduced motion on, everything stays readable. `src/base.css` holds colours and type.

`public/demo.mp4` and `public/demo-poster.jpg` currently hold the 24-second v0.6.0 promo animation (rendered
externally and committed directly). `film/film.js`, `film/capture.mjs`, and `film/render.mjs` are the legacy
50-second v0.1.0 renderer (needs Chrome and ffmpeg); it writes to `film/out/legacy-demo.mp4` and
`film/out/legacy-demo-poster.jpg` (git-ignored) so running it does not overwrite the current homepage promo:

    (cd ../web && npm run build && PORT=5303 node mock/server.mjs) &   # sample data
    node film/capture.mjs && node film/render.mjs

`seo.mjs` holds the address of the site, titles and structured data; `404.html` needs the same path. The link
preview `public/og.png` is a 1200x630 screenshot of `film/og.html`.
