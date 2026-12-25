# Landing page

Vite and GSAP, no framework. `npm ci && npm run dev`, or `npm run build` for `dist/`. Every push to `main` that
changes this directory publishes it to GitHub Pages (`.github/workflows/pages.yml`).

Each section is `src/sections/<name>.{html,css,js}`. The HTML holds the finished state: with JavaScript off or
reduced motion on, everything stays readable. `src/base.css` holds colours and type.

`public/demo.mp4` is drawn by `film/film.js` and rendered frame by frame (needs Chrome and ffmpeg):

    (cd ../web && npm run build && PORT=5303 node mock/server.mjs) &   # sample data
    node film/capture.mjs && node film/render.mjs

`seo.mjs` holds the address of the site, titles and structured data; `404.html` needs the same path. The link
preview `public/og.png` is a 1200x630 screenshot of `film/og.html`.
