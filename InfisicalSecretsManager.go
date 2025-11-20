package infisical_jwt_go

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math/big"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	infisical "github.com/infisical/go-sdk"
)

const ENV_VAR_INFISICAL_URL = "infisical_url"
const ENV_VAR_INFISICAL_MACHINE_TOKEN_CLIENT_ID = "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"
const ENV_VAR_INFISICAL_MACHINE_TOKEN_CLIENT_SECRET = "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"

const ENV_VAR_INFISICAL_PROJID_SECRETS string = "infisical_project_id_secrets"
const ENV_VAR_INFISICAL_PROJID_KMS string = "infisical_project_id_kms"

type InfisicalSecretsManager struct {
	client       infisical.InfisicalClientInterface
	machinecreds infisical.MachineIdentityCredential
	environment  string
	project      string
}

func LoadInfisicalSecretsManagerFromEnvVars(envVar string) (*InfisicalSecretsManager, error) {
	projId := os.Getenv(envVar)
	if projId == "" {
		return nil, errors.New("retrieving infisical project id")
	}
	environment := os.Getenv("ENV")
	if environment == "" {
		return nil, errors.New("env var 'ENV' is empty or not set")
	}

	clientID := os.Getenv(ENV_VAR_INFISICAL_MACHINE_TOKEN_CLIENT_ID)
	if clientID == "" {
		return nil, errors.New("env var 'INFISICAL_UNIVERSAL_AUTH_CLIENT_ID' is empty or not set")
	}

	clientSecret := os.Getenv(ENV_VAR_INFISICAL_MACHINE_TOKEN_CLIENT_SECRET)
	if clientSecret == "" {
		return nil, errors.New("env var 'ENV_VAR_INFISICAL_MACHINE_TOKEN_CLIENT_SECRET' is empty or not set")
	}
	url := os.Getenv(ENV_VAR_INFISICAL_URL)
	if url == "" {
		return nil, errors.New("env var 'ENV_VAR_INFISICAL_URL' is empty or not set")
	}

	mgr, err := NewInfisicalSecretsManager(url, environment, projId, clientID, clientSecret)
	if err != nil {
		slog.Error("could not connect to secrets manager")
		return nil, err
	}
	return mgr, nil
}

func NewInfisicalSecretsManager(infisical_url, environment, projectId, clientId, clientSecret string) (*InfisicalSecretsManager, error) {
	mgr := InfisicalSecretsManager{
		environment: environment,
		project:     projectId,
	}
	err := mgr.initConnection(infisical_url, clientId, clientSecret)
	if err != nil {
		return nil, err
	}
	return &mgr, nil
}

func (s *InfisicalSecretsManager) initConnection(url, clientId, clientSecret string) error {
	s.client = infisical.NewInfisicalClient(context.Background(), infisical.Config{
		SiteUrl:          url,  // Optional, default is https://app.infisical.com
		AutoTokenRefresh: true, // Wether or not to let the SDK handle the access token lifecycle. Defaults to true if not specified.
	})
	if s.client == nil {
		return errors.New("could not create infisical client")
	}

	creds, err := s.client.Auth().UniversalAuthLogin(clientId, clientSecret)
	if err != nil {
		return err
	}
	s.machinecreds = creds
	return nil
}

func (s *InfisicalSecretsManager) GetSecret(name string) (string, error) {
	secret, err := s.client.Secrets().Retrieve(infisical.RetrieveSecretOptions{
		SecretKey:   name,
		ProjectID:   s.project,
		Environment: s.environment,
	})
	if err != nil {
		return "", err
	}
	return secret.SecretValue, nil
}

func (s *InfisicalSecretsManager) GetJWTVerifierPublicKey(keyName string) (*ecdsa.PublicKey, error) {
	getOpts1 := infisical.KmsGetKeyByNameOptions{
		KeyName:   keyName,
		ProjectId: s.project,
	}

	response, err := s.client.Kms().Keys().GetByName(getOpts1)
	if err != nil {
		return nil, err
	}

	// Try to retrieve the key metadata (including public key) from Infisical KMS
	getOpts := infisical.KmsGetPublicKeyOptions{KeyId: response.KeyId}

	publicKeyString, err := s.client.Kms().Signing().GetPublicKey(getOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to get key from KMS: %w", err)
	}

	publicKeyDER, err := base64.StdEncoding.DecodeString(publicKeyString)
	if err != nil {
		return nil, err
	}
	var pubKeyAny any

	// 3. Parse the DER-encoded public key into a Go crypto.PublicKey
	pubKeyAny, err = x509.ParsePKIXPublicKey(publicKeyDER)
	if err != nil {
		slog.Error("Failed to parse public key (DER): ", err.Error(), "")

		// // As a fallback, you could try parsing it as a PEM block if the SDK wraps it.
		// block, _ := pem.Decode(publicKeyDER)

		// if block != nil {
		// 	pubKeyAny2, err2 := x509.ParsePKIXPublicKey(block.Bytes)
		// 	if err2 != nil {
		// 		slog.Error("Failed to parse public key (DER and PEM): ", err, "")
		// 	}
		// 	pubKeyAny = pubKeyAny2
		// }
	}

	// 4. Type assertion to get the specific *ecdsa.PublicKey
	ecdsaPubKey, ok := pubKeyAny.(*ecdsa.PublicKey)
	if !ok {
		log.Fatalf("Public key is not of type ECDSA")
	}

	return ecdsaPubKey, nil
}

func (s *InfisicalSecretsManager) DeleteKey(keyID string) error {
	delOpts := infisical.KmsDeleteKeyOptions{KeyId: keyID}
	_, err := s.client.Kms().Keys().Delete(delOpts)
	if err != nil {
		return err
	}

	return nil
}

const (
	// These constants are all around JWT token signing and verification.
	// If you find any magic strings in the codebase, look HERE to replace them!
	EncryptionAlgorithm string = "ECC_NIST_P256"

	// "RSASSA_PSS_SHA_512", "RSASSA_PSS_SHA_384","RSASSA_PSS_SHA_256","RSASSA_PKCS1_V1_5_SHA_512","RSASSA_PKCS1_V1_5_SHA_384","RSASSA_PKCS1_V1_5_SHA_256","ECDSA_SHA_512","ECDSA_SHA_384","ECDSA_SHA_256"
	SigningAlgorithm string = "ECDSA_SHA_256"

	KeyUsage string = "sign-verify"
)

// Generate and store ECDSA key pair if not present in Infisical
func (s *InfisicalSecretsManager) EnsureJWTKeyPair(keyName string) error {
	// Check if public and private keys already exist

	getOpts := infisical.KmsGetKeyByNameOptions{
		KeyName:   keyName,
		ProjectId: s.project,
	}

	_, err := s.client.Kms().Keys().GetByName(getOpts)
	if err != nil {
		// delOpts := infisical.KmsDeleteKeyOptions{KeyId: response.KeyId}
		// _, err = s.client.Kms().Keys().Delete(delOpts)
		// if err != nil {
		// 	return err
		// }
		errMsg := err.Error()

		if strings.Contains(errMsg, "Key with name") && strings.Contains(errMsg, "not found") {
			createOpts := infisical.KmsCreateKeyOptions{
				Name:                keyName,
				ProjectId:           s.project,
				EncryptionAlgorithm: EncryptionAlgorithm,
				KeyUsage:            KeyUsage,
				Description:         "JWT signing key",
			}
			_, err = s.client.Kms().Keys().Create(createOpts)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// Sign a JWT using the stored ECDSA private key
func (s *InfisicalSecretsManager) SignJWT(keyName string, token *jwt.Token) (string, error) {
	// Retrieve private key PEM from Infisical

	getKeyByNameOpts := infisical.KmsGetKeyByNameOptions{
		KeyName:   keyName,
		ProjectId: s.project,
	}

	getKeyByNameResp, err := s.client.Kms().Keys().GetByName(getKeyByNameOpts)
	if err != nil {
		return "", fmt.Errorf("failed to get key from KMS: %w", err)
	}

	signingString, err := token.SigningString()
	if err != nil {
		return "", fmt.Errorf("failed to generate signing input: %w", err)
	}

	hash := sha256.New()
	hash.Write([]byte(signingString))
	digest := hash.Sum(nil)

	// Prepare KMS sign call. Use KeyId = keyName (adjust if your KMS expects an ID instead of name)
	signOpts := infisical.KmsSignDataOptions{
		KeyId: getKeyByNameResp.KeyId,
		// Per API requirements, the digest must be base64 encoded.
		Data:             base64.StdEncoding.EncodeToString(digest),
		SigningAlgorithm: SigningAlgorithm,
		IsDigest:         true,
	}

	// Call Infisical KMS to sign the digest
	signatureBytes, err := s.client.Kms().Signing().SignData(signOpts)
	if err != nil {
		return "", fmt.Errorf("kms sign failed: %w", err)
	}

	// The signature from the KMS is in ASN.1 DER format.
	// The jwt-go library expects a raw concatenation of r and s.
	// We need to convert it.
	r, ss, err := unmarshalEcdsaSignature(signatureBytes)
	if err != nil {
		return "", fmt.Errorf("failed to unmarshal ECDSA signature: %w", err)
	}

	// Get the curve from the public key to determine the key size
	pubKey, err := s.GetJWTVerifierPublicKey(keyName)
	if err != nil {
		return "", fmt.Errorf("failed to get public key for curve info: %w", err)
	}

	curveBits := pubKey.Curve.Params().BitSize
	keyBytes := curveBits / 8
	if curveBits%8 > 0 {
		keyBytes++
	}

	// Create the raw signature by concatenating r and s, padded to the key size.
	rawSignature := make([]byte, 2*keyBytes)
	rBytes := r.Bytes()
	sBytes := ss.Bytes()

	// Pad r and s to the key size
	copy(rawSignature[keyBytes-len(rBytes):keyBytes], rBytes)
	copy(rawSignature[2*keyBytes-len(sBytes):], sBytes)

	// The signature is NOT base64 encoded. The library will handle it.
	return strings.Join([]string{signingString, base64.RawURLEncoding.EncodeToString(rawSignature)}, "."), nil
}

func (s *InfisicalSecretsManager) ValidateToken(keyName, tokenString string, claims jwt.Claims) error {
	fx := func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.GetJWTVerifierPublicKey(keyName)
	}

	_, err := jwt.ParseWithClaims(tokenString, claims, fx)

	if err != nil {
		return fmt.Errorf("token parsing failed: %w", err)
	}

	return nil
}

// unmarshalEcdsaSignature parses an ASN.1 DER-encoded ECDSA signature.
func unmarshalEcdsaSignature(sig []byte) (r, s *big.Int, err error) {
	// ecdsa.UnmarshalSignature is only available in Go 1.15+.
	// This custom implementation provides compatibility for older Go versions.
	var ecdsaSig struct {
		R, S *big.Int
	}
	if _, err := asn1.Unmarshal(sig, &ecdsaSig); err != nil {
		return nil, nil, fmt.Errorf("failed to unmarshal ASN.1 signature: %w", err)
	}
	if ecdsaSig.R == nil || ecdsaSig.S == nil {
		return nil, nil, errors.New("invalid ASN.1 signature format")
	}
	return ecdsaSig.R, ecdsaSig.S, nil
}
