// ruleid: wdr-js-weak-hash
crypto.createHash('md5').update(data).digest('hex');
// ruleid: wdr-js-weak-hash
createHash('sha1').update(data);
// ok: wdr-js-weak-hash
crypto.createHash('sha256').update(data).digest('hex');

// ruleid: wdr-js-fast-password-hash
crypto.createHash('sha256').update(user.password).digest('hex');
// ok: wdr-js-fast-password-hash
crypto.createHash('sha256').update(fileBuffer).digest('hex');
// ok: wdr-js-fast-password-hash
bcrypt.hash(user.password, 12);

// ruleid: wdr-js-weak-cipher
crypto.createCipheriv('des-ede3-cbc', key, iv);
// ruleid: wdr-js-weak-cipher
crypto.createCipheriv('aes-128-ecb', key, null);
// ok: wdr-js-weak-cipher
crypto.createCipheriv('aes-256-gcm', key, iv);

// ruleid: wdr-js-insecure-random-secret
const resetToken = Math.random().toString(36).slice(2);
// ruleid: wdr-js-insecure-random-secret
user.otp = Math.floor(Math.random() * 1000000);
// ok: wdr-js-insecure-random-secret
const apiToken = crypto.randomBytes(32).toString('hex');
// ok: wdr-js-insecure-random-secret
const jitter = Math.random() * 100;

// ruleid: wdr-js-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: wdr-js-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
// ok: wdr-js-tls-verification-disabled
const good = new https.Agent({ ca: caCert, rejectUnauthorized: true });

// ruleid: wdr-js-jwt-none-algorithm
jwt.verify(token, key, { algorithms: ['HS256', 'none'] });
// ok: wdr-js-jwt-none-algorithm
jwt.verify(token, key, { algorithms: ['HS256'] });

// ruleid: wdr-js-jwt-hardcoded-secret
jwt.sign({ id: 1 }, 'super-secret-value');
// ok: wdr-js-jwt-hardcoded-secret
jwt.sign({ id: 1 }, process.env.JWT_SECRET);
