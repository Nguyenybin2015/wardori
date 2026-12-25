const el = document.getElementById('x');
// ruleid: wdr-js-dom-xss
el.innerHTML = decodeURIComponent(location.hash.slice(1));
const q = new URLSearchParams(window.location.search).get('q');
// ruleid: wdr-js-dom-xss
document.write('<b>' + q + '</b>');
// ruleid: wdr-js-dom-xss
$('#out').html(q);
// ok: wdr-js-dom-xss
el.textContent = q;
// ok: wdr-js-dom-xss
el.innerHTML = DOMPurify.sanitize(q);
// ok: wdr-js-dom-xss
el.innerHTML = '<b>static</b>';

function login(req, res) {
  // ruleid: wdr-js-insecure-cookie
  res.cookie('session', id);
  // ruleid: wdr-js-insecure-cookie
  res.cookie('auth_token', id, { maxAge: 1000 });
  // ok: wdr-js-insecure-cookie
  res.cookie('session', id, { httpOnly: true, secure: true });
  // ok: wdr-js-insecure-cookie
  res.cookie('theme', 'dark');
  // ruleid: wdr-js-cookie-flag-disabled
  res.cookie('session', id, { httpOnly: false, secure: true });
  // ok: wdr-js-cookie-flag-disabled
  res.cookie('session', id, { httpOnly: true, secure: true });
}
// ruleid: wdr-js-cookie-flag-disabled
app.use(session({ secret: s, cookie: { secure: false } }));
// ok: wdr-js-cookie-flag-disabled
app.use(session({ secret: s, cookie: { secure: true } }));

// ruleid: wdr-js-cors-reflected-origin-credentials
app.use(cors({ origin: true, credentials: true }));
// ok: wdr-js-cors-reflected-origin-credentials
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
// ok: wdr-js-cors-reflected-origin-credentials
app.use(cors());
app.use((req, res, next) => {
  // ruleid: wdr-js-cors-reflected-origin-credentials
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});
app.use((req, res, next) => {
  if (ORIGINS.includes(req.headers.origin)) {
    // ok: wdr-js-cors-reflected-origin-credentials
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  next();
});

app.use((err, req, res, next) => {
  // ruleid: wdr-js-express-error-stack-exposed
  res.status(500).send(err.stack);
  // ok: wdr-js-express-error-stack-exposed
  res.status(500).json({ error: 'internal error' });
  // ok: wdr-js-express-error-stack-exposed
  console.error(err.stack);
});

// ruleid: wdr-js-xxe
libxmljs.parseXml(xml, { noent: true });
// ok: wdr-js-xxe
libxmljs.parseXml(xml, { noent: false });
