package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWTAuthenticatorVerifiesTokenAndMapsRoles(t *testing.T) {
	privateKey, serverURL := newJWKSFixture(t)

	authenticator, err := NewAuthenticator(Config{
		Mode: ModeJWT,
		JWT: JWTConfig{
			Issuer:   serverURL,
			Audience: "api",
			JWKSURL:  serverURL + "/.well-known/jwks.json",
		},
	})
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}

	token := signJWT(t, privateKey, serverURL, "api")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)

	user, err := authenticator.sources[0].Authenticate(req)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if user.ID != "3b326958-909b-466e-bdfc-75562baf6670" {
		t.Fatalf("unexpected user id: %s", user.ID)
	}
	if user.Role != "user" {
		t.Fatalf("unexpected role: %s", user.Role)
	}
	if len(user.Roles) != 1 || user.Roles[0] != "user" {
		t.Fatalf("unexpected roles: %#v", user.Roles)
	}
	if user.Provider != "google" {
		t.Fatalf("unexpected provider: %s", user.Provider)
	}
}

func TestJWTAuthenticatorRejectsWrongAudience(t *testing.T) {
	privateKey, serverURL := newJWKSFixture(t)

	authenticator, err := NewAuthenticator(Config{
		Mode: ModeJWT,
		JWT: JWTConfig{
			Issuer:   serverURL,
			Audience: "api",
			JWKSURL:  serverURL + "/.well-known/jwks.json",
		},
	})
	if err != nil {
		t.Fatalf("new authenticator: %v", err)
	}

	token := signJWT(t, privateKey, serverURL, "other-audience")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)

	if _, err := authenticator.sources[0].Authenticate(req); err == nil {
		t.Fatal("expected invalid token error")
	}
}

func TestTrustedHeadersMapsRolesHeader(t *testing.T) {
	source := &trustedHeaderSource{config: TrustedHeadersConfig{
		UserIDHeader:    "X-User-Id",
		UserRoleHeader:  "X-User-Role",
		UserRolesHeader: "X-User-Roles",
		UserEmailHeader: "X-User-Email",
		IssuerHeader:    "X-User-Issuer",
		AudienceHeader:  "X-User-Audience",
		ProviderHeader:  "X-User-Provider",
	}}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-User-Id", "u-123")
	req.Header.Set("X-User-Roles", "user, admin")
	req.Header.Set("X-User-Email", "test@example.com")
	req.Header.Set("X-User-Issuer", "http://localhost:8080")
	req.Header.Set("X-User-Audience", "api")
	req.Header.Set("X-User-Provider", "google")

	user, err := source.Authenticate(req)
	if err != nil {
		t.Fatalf("authenticate trusted headers: %v", err)
	}
	if user.Role != "user" {
		t.Fatalf("unexpected primary role: %s", user.Role)
	}
	if len(user.Roles) != 2 || user.Roles[1] != "admin" {
		t.Fatalf("unexpected roles: %#v", user.Roles)
	}
	if user.Provider != "google" {
		t.Fatalf("unexpected provider: %s", user.Provider)
	}
}

func newJWKSFixture(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	kid := "auth-manager-dev-rs256-key-1"
	jwks := map[string]any{
		"keys": []map[string]any{jwkFromPublicKey(&privateKey.PublicKey, kid)},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(server.Close)

	return privateKey, server.URL
}

func signJWT(t *testing.T, privateKey *rsa.PrivateKey, issuer, audience string) string {
	t.Helper()

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "3b326958-909b-466e-bdfc-75562baf6670",
			Audience:  jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			NotBefore: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        "e840d6f2-ffa3-453d-a7c7-94be6f78909f",
		},
		Email:    "mamine.aissaoui1@gmail.com",
		Role:     "user",
		Roles:    []string{"user"},
		Provider: "google",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "auth-manager-dev-rs256-key-1"
	token.Header["typ"] = "JWT"

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	if !strings.Contains(tokenString, ".") {
		t.Fatal("signed token is malformed")
	}
	return tokenString
}

func jwkFromPublicKey(publicKey *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"kid": kid,
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(publicKey.E)).Bytes()),
	}
}

func TestTokenSummaryNormalizesAudienceArray(t *testing.T) {
	summary, err := tokenSummary(strings.Join([]string{
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1","typ":"JWT"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"http://localhost:8080","aud":["api"]}`)),
		"sig",
	}, "."))
	if err != nil {
		t.Fatalf("token summary: %v", err)
	}
	if summary.Iss != "http://localhost:8080" {
		t.Fatalf("unexpected issuer: %s", summary.Iss)
	}
	if len(summary.Aud) != 1 || summary.Aud[0] != "api" {
		t.Fatalf("unexpected audience: %#v", summary.Aud)
	}
}

func TestWithUserRoundTrip(t *testing.T) {
	ctx := WithUser(context.Background(), User{ID: "abc"})
	user, ok := UserFrom(ctx)
	if !ok || user.ID != "abc" {
		t.Fatalf("unexpected context user: %#v %v", user, ok)
	}
}
