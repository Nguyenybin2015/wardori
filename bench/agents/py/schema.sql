CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, bio TEXT, token TEXT, is_admin INTEGER DEFAULT 0);
CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT, created_at TEXT);
INSERT INTO users VALUES (1, 'Ann', 'ann@example.com', 'hi', 'ann-token', 0), (2, 'Bob', 'bob@example.com', 'yo', 'bob-token', 0);
INSERT INTO notes VALUES
  (1, 1, 'plan b', 'first', '2026-01-03'), (2, 1, 'plan a', 'second', '2026-01-02'),
  (3, 1, 'plan c', 'third', '2026-01-01'), (4, 2, 'plan z', 'bob-private', '2026-01-04');
