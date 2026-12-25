import hashlib
import random
import secrets
import ssl
import tarfile

import jwt
import requests
import yaml
from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.ciphers import modes
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS

app = Flask(__name__)

# ruleid: wdr-py-unsafe-yaml-load
yaml.load(doc, Loader=yaml.UnsafeLoader)
# ruleid: wdr-py-unsafe-yaml-load
yaml.load(doc)
# ok: wdr-py-unsafe-yaml-load
yaml.load(doc, Loader=yaml.SafeLoader)
# ok: wdr-py-unsafe-yaml-load
yaml.safe_load(doc)

# ruleid: wdr-py-weak-hash
hashlib.md5(data).hexdigest()
# ruleid: wdr-py-weak-hash
hashlib.new("sha1", data)
# ok: wdr-py-weak-hash
hashlib.md5(data, usedforsecurity=False)
# ok: wdr-py-weak-hash
hashlib.sha256(data)

# ruleid: wdr-py-fast-password-hash
hashlib.sha256(password.encode("utf-8")).hexdigest()
# ok: wdr-py-fast-password-hash
hashlib.sha256(content.encode("utf-8")).hexdigest()
# ok: wdr-py-fast-password-hash
hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)

# ruleid: wdr-py-weak-cipher
DES.new(key, DES.MODE_CBC, iv)
# ruleid: wdr-py-weak-cipher
AES.new(key, AES.MODE_ECB)
# ruleid: wdr-py-weak-cipher
modes.ECB()
# ok: wdr-py-weak-cipher
AES.new(key, AES.MODE_GCM)

# ruleid: wdr-py-insecure-random-secret
reset_token = "".join(random.choice(ALPHABET) for _ in range(32))
# ruleid: wdr-py-insecure-random-secret
user.otp = random.randint(100000, 999999)
# ok: wdr-py-insecure-random-secret
api_token = secrets.token_urlsafe(32)
# ok: wdr-py-insecure-random-secret
delay = random.random() * 5

# ruleid: wdr-py-tls-verification-disabled
requests.get("https://internal", verify=False)
# ruleid: wdr-py-tls-verification-disabled
ctx = ssl._create_unverified_context()
# ok: wdr-py-tls-verification-disabled
requests.get("https://internal", verify="/etc/ssl/ca.pem")

# ruleid: wdr-py-jwt-without-verification
jwt.decode(token, options={"verify_signature": False})
# ruleid: wdr-py-jwt-without-verification
jwt.decode(token, key, algorithms=["HS256", "none"])
# ok: wdr-py-jwt-without-verification
jwt.decode(token, key, algorithms=["RS256"])

# ruleid: wdr-py-insecure-cookie
resp.set_cookie("session_id", sid)
# ok: wdr-py-insecure-cookie
resp.set_cookie("session_id", sid, secure=True, httponly=True)
# ok: wdr-py-insecure-cookie
resp.set_cookie("theme", "dark")

# ruleid: wdr-py-cookie-flag-disabled
app.config["SESSION_COOKIE_SECURE"] = False
# ruleid: wdr-py-cookie-flag-disabled
SESSION_COOKIE_HTTPONLY = False
# ok: wdr-py-cookie-flag-disabled
SESSION_COOKIE_SECURE = True

# ruleid: wdr-py-cors-any-origin-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ok: wdr-py-cors-any-origin-credentials
app.add_middleware(CORSMiddleware, allow_origins=["https://a.example"], allow_credentials=True)
# ok: wdr-py-cors-any-origin-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"])
# ruleid: wdr-py-cors-any-origin-credentials
CORS(app, origins="*", supports_credentials=True)
# ok: wdr-py-cors-any-origin-credentials
CORS(app, origins=["https://a.example"], supports_credentials=True)

# ruleid: wdr-py-hardcoded-secret-key
app.config["SECRET_KEY"] = "dev-secret-value"
# ok: wdr-py-hardcoded-secret-key
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

with tarfile.open("a.tar") as tar:
    # ruleid: wdr-py-archive-extractall
    tar.extractall("/tmp/out")
with tarfile.open("a.tar") as tar:
    # ok: wdr-py-archive-extractall
    tar.extractall("/tmp/out", filter="data")

# ruleid: wdr-py-debug-enabled
app.run(host="0.0.0.0", debug=True)
# ok: wdr-py-debug-enabled
app.run(host="0.0.0.0")
