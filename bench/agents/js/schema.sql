CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, password_hash TEXT, bio TEXT, settings TEXT DEFAULT '{}', token TEXT, shop_id INTEGER);
CREATE TABLE orders (id INTEGER PRIMARY KEY, shop_id INTEGER, customer TEXT, status TEXT, total INTEGER);
CREATE TABLE invoices (id INTEGER PRIMARY KEY, shop_id INTEGER, amount INTEGER);
INSERT INTO orders VALUES (1, 1, 'kim', 'paid', 10), (2, 1, 'lee', 'open', 20), (3, 2, 'max', 'paid', 30);
INSERT INTO invoices VALUES (1, 1, 100), (2, 2, 200);
