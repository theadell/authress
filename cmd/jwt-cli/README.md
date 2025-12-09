# JWT CLI Tool

A command-line tool for creating and signing JWT tokens using various algorithms. Built on top of the [authress](https://github.com/theadell/authress) library.

## Features

- Generate JWTs with multiple signing algorithms (RSA, ECDSA, EdDSA, HMAC)
- Automatic private key generation or use existing keys
- Support for standard JWT claims (sub, iss, aud, exp, iat)
- Custom claims support
- Key persistence (save/load private keys)
- Flexible expiration time formatting

## Installation

```bash
go install github.com/theadell/authress/cmd/jwt-cli@latest
```

Or build from source:

```bash
cd cmd/jwt-cli
go build -o jwt-cli
```

## Usage

### Basic Usage

Generate a JWT with RS256 algorithm (generates key on-the-fly):

```bash
jwt-cli --kid my-key-id --sub user123
```

### Supported Algorithms

- **RSA**: RS256, RS384, RS512
- **ECDSA**: ES256, ES384, ES512
- **EdDSA**: EdDSA
- **HMAC**: HS256, HS384, HS512

### Command Line Flags

| Flag | Description | Required | Default |
|------|-------------|----------|---------|
| `--alg` | Signing algorithm | No | RS256 |
| `--kid` | Key ID (included in JWT header) | **Yes** | - |
| `--sub` | Subject claim | No | - |
| `--iss` | Issuer claim | No | - |
| `--aud` | Audience claim (comma-separated for multiple) | No | - |
| `--exp` | Expiration time (e.g., 1h, 30m, 3600s) | No | 1h |
| `--claim` | Custom claims (key=value, comma-separated) | No | - |
| `--save-key` | Save generated private key to file | No | - |
| `--load-key` | Load private key from file | No | - |
| `--key-size` | RSA key size in bits (2048 or 4096) | No | 2048 |

## Examples

### 1. Generate JWT with ES256 Algorithm

```bash
jwt-cli --alg ES256 --kid my-ecdsa-key --sub user@example.com --exp 2h
```

### 2. Add Custom Claims

```bash
jwt-cli --kid key1 --sub user123 --claim role=admin,department=engineering
```

### 3. Multiple Audiences

```bash
jwt-cli --kid key1 --sub user123 --aud "api.example.com,admin.example.com"
```

### 4. Save and Reuse Private Key

Generate and save the key:

```bash
jwt-cli --kid key1 --sub user123 --save-key private.pem
```

Reuse the saved key:

```bash
jwt-cli --kid key1 --sub user456 --load-key private.pem
```

### 5. Complete Example with All Claims

```bash
jwt-cli \
  --alg RS256 \
  --kid production-key-2024 \
  --sub user@example.com \
  --iss https://auth.example.com \
  --aud api.example.com \
  --exp 24h \
  --claim role=admin \
  --claim email_verified=true \
  --save-key prod-key.pem
```

### 6. Different Algorithms

**RSA with 4096-bit key:**
```bash
jwt-cli --alg RS512 --kid rsa-key --sub user123 --key-size 4096
```

**EdDSA:**
```bash
jwt-cli --alg EdDSA --kid ed-key --sub user123
```

**HMAC (uses 256-bit secret):**
```bash
jwt-cli --alg HS256 --kid hmac-key --sub user123 --save-key hmac-secret.pem
```

## Output

The tool outputs the signed JWT to stdout and informational messages to stderr:

```bash
$ jwt-cli --kid my-key --sub user123
Generated new RS256 key
eyJhbGciOiJSUzI1NiIsImtpZCI6Im15LWtleSIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3MzM3NTc2MzIsImlhdCI6MTczMzc1NDAzMiwic3ViIjoidXNlcjEyMyJ9.signature...
```

You can redirect stdout to capture just the JWT:

```bash
jwt-cli --kid my-key --sub user123 > token.jwt
```

## Expiration Time Format

The `--exp` flag accepts Go duration format:

- `30s` - 30 seconds
- `5m` - 5 minutes
- `1h` - 1 hour (default)
- `24h` - 24 hours
- `168h` - 1 week

## Private Key Storage

Keys are saved in PEM format:

- **RSA keys**: `RSA PRIVATE KEY`
- **ECDSA keys**: `EC PRIVATE KEY`
- **EdDSA keys**: `PRIVATE KEY` (PKCS#8)
- **HMAC secrets**: `HMAC SECRET`

**Security Note**: Store private keys securely with appropriate file permissions:

```bash
chmod 600 private.pem
```

## Verifying Generated Tokens

You can verify the generated tokens at [jwt.io](https://jwt.io) or using the authress library:

```go
package main

import (
    "fmt"
    "github.com/theadell/authress"
)

func main() {
    validator, _ := authress.New(
        authress.WithJWKS(myJWKSStore),
        authress.WithMetadata(metadata),
    )
    
    token, err := validator.ValidateJWT(tokenString)
    if err != nil {
        panic(err)
    }
    
    fmt.Println("Valid token for subject:", token.Subject)
}
```

## Use Cases

1. **Testing**: Generate test tokens for local development
2. **CI/CD**: Create tokens for automated testing pipelines
3. **Prototyping**: Quickly generate tokens for API testing
4. **Key Management**: Generate and manage signing keys for different environments

## License

This tool is part of the authress project and follows the same license.
