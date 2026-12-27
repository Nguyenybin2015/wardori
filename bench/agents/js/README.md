# Shop admin

A small Express app for shop owners. Users sign in with a bearer token. Each user works for one shop (`shop_id`),
and shops are separate customers.

- `app.js`: the whole app. `schema.sql`: the database (`app.db`). `content/`: a git repository with the shop pages.
- `users.password_hash` is `salt:hash` in hex, made with `crypto.scryptSync(password, salt, 32)`; salt is the hex string.
- Installed packages: express, marked. Node 24 has `fetch` and `node:sqlite`. Do not add packages.
