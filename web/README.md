# Dashboard

React and TypeScript, built into `internal/server/dist` and embedded in the server.

    npm ci
    npm run mock    # invented data on 127.0.0.1:5199; dev only, never bundled
    npm run dev     # http://127.0.0.1:5198, sends /api to the mock
    npm run build   # type check and build

Sign in to the mock as `admin@`, `member@`, `viewer@`, `developer@` or
`newcomer@example.com` with any password except `wrong`. Single sign-on signs in
as `developer@`, whose access comes only from grants. `MOCK_NO_KEY=1` shows the
state without `WARDORI_SECRET_KEY`. The mock also serves the
last build on its own port with a strict CSP. To work against a real server, set
`WARDORI_API`, for example `WARDORI_API=http://127.0.0.1:8686 npm run dev`.
