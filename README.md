# Auth Package

This package provides reusable JWT and trusted-header authentication for services in this repository.

## What it validates

- Bearer JWT signature against a JWKS endpoint
- `iss` claim against the configured issuer
- `aud` claim against the configured audience
- token expiration and not-before timestamps
- asymmetric signing algorithms only

## Supported claims

- `sub`
- `email`
- `role`
- `roles`
- `provider`

## Import path

```go
import "thumbgen/auth"
```

## Example

```go
authenticator, err := auth.NewAuthenticator(auth.Config{
	Mode: auth.ModeJWT,
	JWT: auth.JWTConfig{
		Issuer:   "http://localhost:8080",
		Audience: "api",
		JWKSURL:  "http://localhost:8080/.well-known/jwks.json",
	},
})
if err != nil {
	return err
}

r.Use(authenticator.Middleware)
```

After middleware runs, retrieve the authenticated user from the request context:

```go
user, ok := auth.UserFrom(r.Context())
```

## Build

Compile only the library package:

```bash
go build ./auth
```

Run the auth package tests:

```bash
go test ./auth
```

Compile the full billing service:

```bash
go build ./...
```
