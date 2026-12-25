package fixtures

import (
	"crypto/aes"
	"crypto/des"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"math/rand"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

func hashes(data []byte, password string) {
	// ruleid: wdr-go-weak-hash
	md5.Sum(data)
	// ok: wdr-go-weak-hash
	sha256.Sum256(data)
	// ruleid: wdr-go-fast-password-hash
	sha256.Sum256([]byte(password))
	// ok: wdr-go-fast-password-hash
	sha256.Sum256([]byte(document))
	// ok: wdr-go-fast-password-hash
	bcrypt.GenerateFromPassword([]byte(password), 12)
	// ruleid: wdr-go-weak-cipher
	des.NewCipher(key)
	// ok: wdr-go-weak-cipher
	aes.NewCipher(key)
}

func random() {
	// ruleid: wdr-go-insecure-random-secret
	resetToken := fmt.Sprintf("%x", rand.Int63())
	// ok: wdr-go-insecure-random-secret
	delay := rand.Intn(100)
}

func tlsConfig() {
	// ruleid: wdr-go-tls-skip-verify
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: wdr-go-tls-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
}

func claims(raw string) {
	// ruleid: wdr-go-jwt-unverified
	jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	// ok: wdr-go-jwt-unverified
	jwt.ParseWithClaims(raw, jwt.MapClaims{}, keyFunc, jwt.WithValidMethods([]string{"RS256"}))
}

func cookies(w http.ResponseWriter) {
	// ruleid: wdr-go-insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id})
	// ok: wdr-go-insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Secure: true, HttpOnly: true})
	// ok: wdr-go-insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
}

func cors(w http.ResponseWriter, r *http.Request) {
	// ruleid: wdr-go-cors-reflected-origin-credentials
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func strictCors(w http.ResponseWriter, r *http.Request) {
	if trusted[r.Header.Get("Origin")] {
		// ok: wdr-go-cors-reflected-origin-credentials
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}
