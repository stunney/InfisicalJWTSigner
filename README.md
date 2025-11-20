# Infisical JWT Signer for Go

This Go library provides a simple interface for signing and managing JWTs using cryptographic keys stored securely in [Infisical's Key Management Service (KMS)](https://infisical.com/docs/kms). It handles the connection to Infisical, key generation, JWT signing, and public key retrieval for verification.

## Licensing

This software is released under a dual-license model.

*   **Commercial Use**: Commercial usage of any kind is strictly prohibited unless a commercial license is acquired from the copyright holder. Please see `LICENSE.md` for full terms.
*   **Non-Commercial Use**: For non-commercial purposes, the software is licensed under the Creative Commons Attribution-NonCommercial 4.0 International License (`LICENSE-CC-BY-NC-4.0.md`).

Please review the license files carefully before using this software.

## Configuration

The library is configured using environment variables. The following variables must be set before using the library:

*   `ENV`: The environment in Infisical (e.g., `dev`, `staging`, `prod`).
*   `infisical_url`: The URL of your Infisical instance (e.g., `https://app.infisical.com`).
*   `INFISICAL_UNIVERSAL_AUTH_CLIENT_ID`: Your Infisical Universal Auth Client ID. This is a UUID.
*   `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET`: Your Infisical Universal Auth Client Secret.
*   `infisical_project_id_kms`: The Infisical Project ID where the KMS keys are stored. This looks like a UUID and NOT a friendly name!

## Usage

### Initialization

First, load the secrets manager using the environment variables. You need to specify which environment variable holds the Project ID for your KMS project.

```go
import (
    "log"
    "github.com/stunney/InfisicalJWTSigner"
)

func main() {
    // Initialize the manager for the KMS project
    kmsManager, err := infisical_jwt_go.LoadInfisicalSecretsManagerFromEnvVars(infisical_jwt_go.ENV_VAR_INFISICAL_PROJID_KMS)
    if err != nil {
        log.Fatalf("Failed to initialize Infisical Secrets Manager: %v", err)
    }
    
    // ... use KMS functions
}
```

### Ensuring a Key Pair Exists

The library can create a new ECDSA key pair in Infisical KMS if one with the specified name doesn't already exist. This is useful for ensuring your application has the necessary signing key on startup.

```go
keyName := "my-jwt-signing-key"
// Get or Create the key pair
err := secretsManager.EnsureJWTKeyPair(keyName)
if err != nil {
    log.Fatalf("Failed to ensure JWT key pair exists: %v", err)
}
log.Printf("Key pair '%s' is ready.", keyName)
```

### Signing a JWT

Create a standard `jwt.Token` and then use the `SignJWT` method to sign it with the key stored in Infisical.

```go
import (
    "time"
    "github.com/golang-jwt/jwt/v5"
)

// Create a new token object
claims := jwt.MapClaims{
    "sub": "1234567890",
    "name": "John Doe",
    "iat": time.Now().Unix(),
    "exp": time.Now().Add(time.Hour * 24).Unix(),
}
token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)

// Sign the token using the key in Infisical
keyName := "my-jwt-signing-key"
signedToken, err := secretsManager.SignJWT(keyName, token)
if err != nil {
    log.Fatalf("Failed to sign JWT: %v", err)
}

log.Printf("Signed JWT: %s", signedToken)
```

### Retrieving the Public Key for Verification

To allow other services to verify the signed JWTs, you can retrieve the public key in JWK (JSON Web Key) format.

```go
keyName := "my-jwt-signing-key"
claims := &MyCustomClaims{} // You define this yourself if you need extensions to the standard JWT fields, otherwise just use jwt.RegisteredClaims or jwt.Claims

// tokenString is the base64 encoded JWT likely acquired from HTTP header

err := (*j.secrets).ValidateToken(keyName, tokenString, claims)
if err != nil {
    return nil, err
}

log.Printf("Public Key (JWK): %s", jwkJSON)

// You can now expose this JWK via a public endpoint (e.g., /.well-known/jwks.json)
// for verifiers to use.
```

### Retrieving a Secret

The library can also be used to retrieve general secrets from an Infisical project.

```go
// Note: You would typically initialize a separate manager for a different project ID
secretValue, err := secretsManager.GetSecret("DATABASE_URL")
if err != nil {
    log.Fatalf("Failed to retrieve secret: %v", err)
}
log.Printf("Retrieved secret value.")
```
