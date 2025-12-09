package authress

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// CreateJWT creates and signs a JWT token with the given algorithm, private key, header, and claims.
// This is a public API for creating JWTs, useful for CLI tools and testing.
//
// Parameters:
//   - alg: The signing algorithm (e.g., "rs256", "es256", "eddsa", "hs256")
//   - key: The private key to sign with (type depends on algorithm)
//   - header: Additional header claims (will be merged with standard "alg" and "typ")
//   - claims: The JWT claims to include in the payload
//
// Returns the signed JWT as a string, or an error if signing fails.
func CreateJWT(alg string, key crypto.PrivateKey, header map[string]any, claims map[string]any) (string, error) {
	builder := newJWTBuilder(alg, key, claims)

	// Merge additional header fields
	for k, v := range header {
		builder.setHeader(k, v)
	}

	return builder.signAndBuild()
}

// NewJWTBuilder creates a new JWT builder with the specified algorithm and private key.
// Use this for more control over JWT creation with a fluent API.
func NewJWTBuilder(alg string, key crypto.PrivateKey) *JWTBuilder {
	return &JWTBuilder{
		alg:    alg,
		key:    key,
		header: map[string]any{"alg": alg, "typ": "JWT"},
		claims: make(map[string]any),
	}
}

// JWTBuilder provides a fluent API for building and signing JWTs.
type JWTBuilder struct {
	alg    string
	key    crypto.PrivateKey
	header map[string]any
	claims map[string]any
}

// SetClaim sets a claim in the JWT payload.
func (b *JWTBuilder) SetClaim(key string, value any) *JWTBuilder {
	b.claims[key] = value
	return b
}

// SetHeader sets a header field in the JWT header.
func (b *JWTBuilder) SetHeader(key string, value any) *JWTBuilder {
	b.header[key] = value
	return b
}

// SetKID sets the Key ID (kid) header field.
func (b *JWTBuilder) SetKID(kid string) *JWTBuilder {
	b.header["kid"] = kid
	return b
}

// SetSubject sets the subject (sub) claim.
func (b *JWTBuilder) SetSubject(sub string) *JWTBuilder {
	b.claims["sub"] = sub
	return b
}

// SetIssuer sets the issuer (iss) claim.
func (b *JWTBuilder) SetIssuer(iss string) *JWTBuilder {
	b.claims["iss"] = iss
	return b
}

// SetAudience sets the audience (aud) claim.
// For a single audience, pass a string. For multiple audiences, pass a slice of strings.
func (b *JWTBuilder) SetAudience(aud any) *JWTBuilder {
	b.claims["aud"] = aud
	return b
}

// SetExpiration sets the expiration time (exp) claim.
func (b *JWTBuilder) SetExpiration(exp int64) *JWTBuilder {
	b.claims["exp"] = exp
	return b
}

// SetIssuedAt sets the issued at (iat) claim.
func (b *JWTBuilder) SetIssuedAt(iat int64) *JWTBuilder {
	b.claims["iat"] = iat
	return b
}

// SetNotBefore sets the not before (nbf) claim.
func (b *JWTBuilder) SetNotBefore(nbf int64) *JWTBuilder {
	b.claims["nbf"] = nbf
	return b
}

// Build signs the JWT and returns it as a string.
func (b *JWTBuilder) Build() (string, error) {
	headerJSON, err := json.Marshal(b.header)
	if err != nil {
		return "", err
	}
	headerEncoded := base64.RawURLEncoding.EncodeToString(headerJSON)

	claimsJSON, err := json.Marshal(b.claims)
	if err != nil {
		return "", err
	}
	claimsEncoded := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signingInput := fmt.Sprintf("%s.%s", headerEncoded, claimsEncoded)

	signature, err := signData([]byte(signingInput), b.alg, b.key)
	if err != nil {
		return "", err
	}
	signatureEncoded := base64.RawURLEncoding.EncodeToString(signature)

	return fmt.Sprintf("%s.%s", signingInput, signatureEncoded), nil
}
