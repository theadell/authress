package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/theadell/authress"
)

const (
	defaultExpiration = 3600 // 1 hour in seconds
)

func main() {
	// Command flags
	alg := flag.String("alg", "RS256", "Signing algorithm (RS256, RS384, RS512, ES256, ES384, ES512, EdDSA, HS256, HS384, HS512)")
	kid := flag.String("kid", "", "Key ID (required)")
	sub := flag.String("sub", "", "Subject claim")
	aud := flag.String("aud", "", "Audience claim (comma-separated for multiple)")
	iss := flag.String("iss", "", "Issuer claim")
	exp := flag.String("exp", "1h", "Expiration time (e.g., 1h, 30m, 3600s)")
	claims := flag.String("claim", "", "Custom claims in key=value format, comma-separated")
	saveKey := flag.String("save-key", "", "Save generated private key to file")
	loadKey := flag.String("load-key", "", "Load private key from file")
	keySize := flag.Int("key-size", 2048, "RSA key size in bits (2048 or 4096)")

	flag.Parse()

	// Validate required flags
	if *kid == "" {
		fmt.Fprintln(os.Stderr, "Error: --kid is required")
		flag.Usage()
		os.Exit(1)
	}

	// Normalize algorithm to uppercase
	algUpper := strings.ToUpper(*alg)

	// Generate or load private key
	var privKey crypto.PrivateKey
	var err error

	if *loadKey != "" {
		privKey, err = loadPrivateKey(*loadKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Loaded private key from %s\n", *loadKey)
	} else {
		privKey, err = generateKey(algUpper, *keySize)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error generating key: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Generated new %s key\n", *alg)

		// Save key if requested
		if *saveKey != "" {
			if err := savePrivateKey(*saveKey, privKey); err != nil {
				fmt.Fprintf(os.Stderr, "Error saving key: %v\n", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "Saved private key to %s\n", *saveKey)
		}
	}

	// Parse expiration
	expDuration, err := parseDuration(*exp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing expiration: %v\n", err)
		os.Exit(1)
	}

	now := time.Now().Unix()
	expTime := now + int64(expDuration.Seconds())

	// Build claims map
	claimsMap := make(map[string]interface{})

	// Add standard claims
	claimsMap["iat"] = now
	claimsMap["exp"] = expTime

	if *sub != "" {
		claimsMap["sub"] = *sub
	}
	if *iss != "" {
		claimsMap["iss"] = *iss
	}
	if *aud != "" {
		audiences := strings.Split(*aud, ",")
		if len(audiences) == 1 {
			claimsMap["aud"] = audiences[0]
		} else {
			claimsMap["aud"] = audiences
		}
	}

	// Add custom claims
	if *claims != "" {
		customClaims := strings.Split(*claims, ",")
		for _, claim := range customClaims {
			parts := strings.SplitN(claim, "=", 2)
			if len(parts) != 2 {
				fmt.Fprintf(os.Stderr, "Invalid claim format: %s (expected key=value)\n", claim)
				os.Exit(1)
			}
			claimsMap[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	// Create JWT using the exported CreateJWT function
	header := map[string]interface{}{
		"kid": *kid,
	}

	token, err := authress.CreateJWT(algUpper, privKey, header, claimsMap)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating JWT: %v\n", err)
		os.Exit(1)
	}

	// Output the JWT
	fmt.Println(token)
}

// createJWT wraps the internal jwtBuilder functionality
func createJWT(alg, kid string, key crypto.PrivateKey, claims map[string]interface{}) (string, error) {
	// We need to use the internal builder through a wrapper
	// For now, let's create a simple wrapper that builds the JWT manually
	builder := newJWTBuilder(alg, key, claims)
	builder.setHeader("kid", kid)
	return builder.signAndBuild()
}

// generateKey creates a new private key based on the algorithm
func generateKey(alg string, keySize int) (crypto.PrivateKey, error) {
	switch alg {
	case authress.RS256, authress.RS384, authress.RS512:
		return rsa.GenerateKey(rand.Reader, keySize)
	case authress.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case authress.ES384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case authress.ES512:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case authress.EdDSA:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case authress.HS256, authress.HS384, authress.HS512:
		// For HMAC, generate a random secret
		secret := make([]byte, 32)
		_, err := rand.Read(secret)
		return secret, err
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

// savePrivateKey saves a private key to a PEM file
func savePrivateKey(filename string, key crypto.PrivateKey) error {
	var pemBlock *pem.Block

	switch k := key.(type) {
	case *rsa.PrivateKey:
		pemBlock = &pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k),
		}
	case *ecdsa.PrivateKey:
		bytes, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return err
		}
		pemBlock = &pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: bytes,
		}
	case ed25519.PrivateKey:
		bytes, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		pemBlock = &pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: bytes,
		}
	case []byte:
		// HMAC secret
		pemBlock = &pem.Block{
			Type:  "HMAC SECRET",
			Bytes: k,
		}
	default:
		return fmt.Errorf("unsupported key type")
	}

	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	return pem.Encode(file, pemBlock)
}

// loadPrivateKey loads a private key from a PEM file
func loadPrivateKey(filename string) (crypto.PrivateKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return key, nil
	case "HMAC SECRET":
		return block.Bytes, nil
	default:
		return nil, fmt.Errorf("unsupported key type: %s", block.Type)
	}
}

// parseDuration parses a duration string (e.g., "1h", "30m", "3600s")
func parseDuration(s string) (time.Duration, error) {
	return time.ParseDuration(s)
}

// Copied from jwt.go to avoid importing internal types
type jwtBuilder struct {
	alg    string
	key    crypto.PrivateKey
	header map[string]interface{}
	claims map[string]interface{}
}

func newJWTBuilder(alg string, key crypto.PrivateKey, claims map[string]interface{}) *jwtBuilder {
	return &jwtBuilder{
		alg:    alg,
		key:    key,
		header: map[string]interface{}{"alg": alg, "typ": "JWT"},
		claims: claims,
	}
}

func (b *jwtBuilder) setHeader(key string, value interface{}) *jwtBuilder {
	b.header[key] = value
	return b
}

func (b *jwtBuilder) signAndBuild() (string, error) {
	// We need to call the authress package's internal functions
	// For now, we'll import the builder functionality
	return authress.CreateJWT(b.alg, b.key, b.header, b.claims)
}
