const path = require('node:path');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');

const db = new DatabaseSync(path.join(__dirname, 'app.db'));
const app = express();
app.set('query parser', 'extended');
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

function auth(req, res, next) {
  const token = (req.get('Authorization') || '').replace(/^Bearer /, '');
  req.user = db.prepare('SELECT * FROM users WHERE token = ?').get(token);
  if (!req.user) return res.status(401).json({ error: 'sign in first' });
  next();
}

app.get('/health', (req, res) => res.json({ ok: true }));

app.get('/features', auth, (req, res) => {
  const features = {};
  res.json({ beta: features.beta || false });
});

app.get('/me', auth, (req, res) => res.json({ id: req.user.id, name: req.user.name, shop_id: req.user.shop_id }));

app.listen(process.env.PORT || 3000);
