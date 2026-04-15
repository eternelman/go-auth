package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

const (
	ModeJWT            = "jwt"
	ModeTrustedHeaders = "trusted_headers"
	ModeHybrid         = "hybrid"
)

type JWTConfig struct {
	Issuer   string
	Audience string
	JWKSURL  string
}

type TrustedHeadersConfig struct {
	UserIDHeader    string
	UserRoleHeader  string
	UserRolesHeader string
	UserEmailHeader string
	IssuerHeader    string
	AudienceHeader  string
	ProviderHeader  string
}

type Config struct {
	Mode           string
	JWT            JWTConfig
	TrustedHeaders TrustedHeadersConfig
}

type Claims struct {
	jwt.RegisteredClaims
	Email    string   `json:"email,omitempty"`
	Role     string   `json:"role,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	Provider string   `json:"provider,omitempty"`
}

type Verifier interface {
	Name() string
	Verify(ctx context.Context, token string) (*Claims, error)
}

type IdentitySource interface {
	Name() string
	Authenticate(r *http.Request) (*User, error)
}

type jwksVerifier struct {
	name   string
	issuer string
	aud    string
	kf     keyfunc.Keyfunc
}

type Authenticator struct {
	sources []IdentitySource
}

type MultiVerifier = Authenticator

type jwtSource struct {
	verifiers []Verifier
}

type trustedHeaderSource struct {
	config TrustedHeadersConfig
}

type ctxKey int

type User struct {
	ID       string
	Role     string
	Roles    []string
	Email    string
	Issuer   string
	Audience []string
	Provider string
	Source   string
}

const userKey ctxKey = 1

const (
	jwtClockSkew          = 30 * time.Second
	jwksRefreshInterval   = 15 * time.Minute
	jwksHTTPTimeout       = 10 * time.Second
	jwksRefreshWaitMax    = 5 * time.Second
	jwksUnknownKIDRefresh = time.Minute
)

var (
	ErrNoCredentials     = errors.New("no credentials")
	ErrInvalidCredential = errors.New("invalid credentials")
)

type sourceError struct {
	source string
	kind   error
	err    error
}

func (e *sourceError) Error() string {
	if e == nil {
		return ""
	}
	if e.err == nil {
		return e.source
	}
	if e.source == "" {
		return e.err.Error()
	}
	return fmt.Sprintf("%s: %v", e.source, e.err)
}

func (e *sourceError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.kind
}

func WithUser(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey).(User)
	return u, ok
}

func invalidSource(source string, err error) error {
	return &sourceError{source: source, kind: ErrInvalidCredential, err: err}
}

func noCredentialSource(source string, err error) error {
	return &sourceError{source: source, kind: ErrNoCredentials, err: err}
}

func NormalizeIssuer(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/")
}

func DeriveJWKSURL(issuer string) string {
	issuer = NormalizeIssuer(issuer)
	if issuer == "" {
		return ""
	}
	return issuer + "/.well-known/jwks.json"
}

func (j *jwksVerifier) Name() string {
	return j.name
}

func (j *jwksVerifier) Verify(ctx context.Context, tokenStr string) (*Claims, error) {
	parser := jwt.NewParser(
		jwt.WithIssuer(j.issuer),
		jwt.WithAudience(j.aud),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(jwtClockSkew),
	)

	token, err := parser.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if !isAsymmetricSigningMethod(t.Method) {
			return nil, fmt.Errorf("unexpected signing method %q", t.Method.Alg())
		}
		return j.kf.Keyfunc(t)
	})
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("invalid token")
	}
	if claims, ok := token.Claims.(*Claims); ok {
		return claims, nil
	}
	return nil, errors.New("invalid claims")
}

func isAsymmetricSigningMethod(method jwt.SigningMethod) bool {
	if method == nil {
		return false
	}
	switch method.(type) {
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS, *jwt.SigningMethodECDSA, *jwt.SigningMethodEd25519:
		return true
	default:
		return false
	}
}

func NewAuthenticator(cfg Config) (*Authenticator, error) {
	var sources []IdentitySource
	switch cfg.Mode {
	case ModeJWT:
		source, err := newJWTSource(cfg.JWT)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	case ModeTrustedHeaders:
		sources = append(sources, &trustedHeaderSource{config: cfg.TrustedHeaders})
	case ModeHybrid:
		sources = append(sources, &trustedHeaderSource{config: cfg.TrustedHeaders})
		source, err := newJWTSource(cfg.JWT)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	default:
		return nil, fmt.Errorf("unsupported auth mode %q", cfg.Mode)
	}

	if len(sources) == 0 {
		return nil, errors.New("no auth sources configured")
	}

	return &Authenticator{sources: sources}, nil
}

func NewMultiVerifier(cfg Config) (*MultiVerifier, error) {
	return NewAuthenticator(cfg)
}

func newJWTSource(cfg JWTConfig) (*jwtSource, error) {
	verifier, err := newJWKSVerifier(cfg)
	if err != nil {
		return nil, err
	}
	return &jwtSource{verifiers: []Verifier{verifier}}, nil
}

func newJWKSVerifier(cfg JWTConfig) (*jwksVerifier, error) {
	override := keyfunc.Override{
		HTTPTimeout:      jwksHTTPTimeout,
		RateLimitWaitMax: jwksRefreshWaitMax,
		RefreshInterval:  jwksRefreshInterval,
		RefreshUnknownKID: rate.NewLimiter(
			rate.Every(jwksUnknownKIDRefresh),
			1,
		),
		RefreshErrorHandlerFunc: func(rawURL string) func(ctx context.Context, err error) {
			return func(ctx context.Context, err error) {
				log.Printf("[auth] jwks refresh failed: provider=auth-manager url=%s error=%v", rawURL, err)
			}
		},
	}

	kf, err := keyfunc.NewDefaultOverrideCtx(context.Background(), []string{cfg.JWKSURL}, override)
	if err != nil {
		return nil, fmt.Errorf("jwks verifier setup failed: %w", err)
	}

	return &jwksVerifier{
		name:   "auth-manager",
		issuer: cfg.Issuer,
		aud:    cfg.Audience,
		kf:     kf,
	}, nil
}

func (s *jwtSource) Name() string {
	return "jwt"
}

func (s *jwtSource) Authenticate(r *http.Request) (*User, error) {
	token, err := bearerToken(r.Header.Get("Authorization"))
	if err != nil {
		if errors.Is(err, ErrNoCredentials) {
			return nil, noCredentialSource(s.Name(), err)
		}
		return nil, invalidSource(s.Name(), err)
	}

	failures := make([]string, 0, len(s.verifiers))
	for _, verifier := range s.verifiers {
		claims, verifyErr := verifier.Verify(r.Context(), token)
		if verifyErr == nil {
			user, mapErr := userFromClaims(claims, verifier.Name(), s.Name())
			if mapErr != nil {
				return nil, invalidSource(s.Name(), mapErr)
			}
			return user, nil
		}
		failures = append(failures, fmt.Sprintf("%s=%v", verifier.Name(), verifyErr))
	}
	logTokenDebugSummary(token)

	return nil, invalidSource(s.Name(), errors.New(strings.Join(failures, "; ")))
}

func (s *trustedHeaderSource) Name() string {
	return "trusted_headers"
}

func (s *trustedHeaderSource) Authenticate(r *http.Request) (*User, error) {
	userID := strings.TrimSpace(r.Header.Get(s.config.UserIDHeader))
	if userID == "" {
		return nil, noCredentialSource(s.Name(), errors.New("trusted identity headers not present"))
	}

	roles := parseRolesHeader(r.Header.Get(s.config.UserRolesHeader))
	role := strings.TrimSpace(r.Header.Get(s.config.UserRoleHeader))
	if role == "" && len(roles) > 0 {
		role = roles[0]
	}

	provider := strings.TrimSpace(r.Header.Get(s.config.ProviderHeader))
	if provider == "" {
		provider = "trusted-gateway"
	}

	return &User{
		ID:       userID,
		Role:     role,
		Roles:    roles,
		Email:    strings.TrimSpace(r.Header.Get(s.config.UserEmailHeader)),
		Issuer:   strings.TrimSpace(r.Header.Get(s.config.IssuerHeader)),
		Audience: parseAudienceHeader(r.Header.Get(s.config.AudienceHeader)),
		Provider: provider,
		Source:   s.Name(),
	}, nil
}

func bearerToken(authz string) (string, error) {
	if strings.TrimSpace(authz) == "" {
		return "", ErrNoCredentials
	}
	parts := strings.Fields(authz)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("invalid Authorization header format")
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", errors.New("empty bearer token")
	}
	return token, nil
}

func userFromClaims(claims *Claims, provider, source string) (*User, error) {
	if claims == nil {
		return nil, errors.New("missing claims")
	}
	userID := strings.TrimSpace(claims.Subject)
	if userID == "" {
		return nil, errors.New("missing subject claim")
	}

	audience := make([]string, 0, len(claims.Audience))
	for _, aud := range claims.Audience {
		value := strings.TrimSpace(aud)
		if value != "" {
			audience = append(audience, value)
		}
	}

	roles := normalizeStringList(claims.Roles)
	role := strings.TrimSpace(claims.Role)
	if role == "" && len(roles) > 0 {
		role = roles[0]
	}

	return &User{
		ID:       userID,
		Role:     role,
		Roles:    roles,
		Email:    strings.TrimSpace(claims.Email),
		Issuer:   strings.TrimSpace(claims.Issuer),
		Audience: audience,
		Provider: strings.TrimSpace(claims.Provider),
		Source:   source,
	}, nil
}

func parseAudienceHeader(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value != "" {
			values = append(values, value)
		}
	}
	return values
}

func parseRolesHeader(raw string) []string {
	return normalizeStringList(parseAudienceHeader(raw))
}

func normalizeStringList(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			result = append(result, value)
		}
	}
	return result
}

type tokenDebugSummary struct {
	Alg string   `json:"alg,omitempty"`
	Kid string   `json:"kid,omitempty"`
	Typ string   `json:"typ,omitempty"`
	Iss string   `json:"iss,omitempty"`
	Aud []string `json:"aud,omitempty"`
}

func logTokenDebugSummary(token string) {
	summary, err := tokenSummary(token)
	if err != nil {
		log.Printf("[auth] token summary unavailable: %v", err)
		return
	}
	log.Printf("[auth] token summary: alg=%s kid=%s typ=%s iss=%s aud=%s", summary.Alg, summary.Kid, summary.Typ, summary.Iss, strings.Join(summary.Aud, ","))
}

func tokenSummary(token string) (*tokenDebugSummary, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, errors.New("token does not contain header and claims segments")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode header: %w", err)
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("unmarshal header: %w", err)
	}

	var claims struct {
		Iss string      `json:"iss"`
		Aud interface{} `json:"aud"`
	}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}

	return &tokenDebugSummary{
		Alg: header.Alg,
		Kid: header.Kid,
		Typ: header.Typ,
		Iss: claims.Iss,
		Aud: normalizeAudience(claims.Aud),
	}, nil
}

func normalizeAudience(raw interface{}) []string {
	switch value := raw.(type) {
	case string:
		if strings.TrimSpace(value) == "" {
			return nil
		}
		return []string{strings.TrimSpace(value)}
	case []interface{}:
		result := make([]string, 0, len(value))
		for _, item := range value {
			if text, ok := item.(string); ok {
				text = strings.TrimSpace(text)
				if text != "" {
					result = append(result, text)
				}
			}
		}
		return result
	default:
		return nil
	}
}

func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, source := range a.sources {
			user, err := source.Authenticate(r)
			if err == nil && user != nil {
				next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), *user)))
				return
			}
			if err == nil || errors.Is(err, ErrNoCredentials) {
				continue
			}
			log.Printf("[auth] authentication failed: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	})
}
