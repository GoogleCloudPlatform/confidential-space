package signedcontainer

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

const (
	// criticalType is the value of `critical.type` in a simple signing format payload specified in
	// https://github.com/sigstore/cosign/blob/main/specs/SIGNATURE_SPEC.md#simple-signing
	criticalType = "cosign container image signature"
	// publicKey is the key of the public key for signature verification attached to the cosign-generated payload.
	publicKey = "dev.cosignproject.cosign/pub"
	// sigAlgURL is the key of the signing algorithm attached to the cosign-generated payload.
	sigAlgURL = "dev.cosignproject.cosign/sigalg"
)

type signingAlgorithm int

const (
	// Unspecified signing algorithm.
	unspecified = 0
	// RSASSA-PSS with a SHA256 digest.
	rsassaPssSha256 = 1
	// RSASSA-PKCS1 v1.5 with a SHA256 digest.
	rsasaaPkcs1v15Sha256 = 2
	// ECDSA on the P-256 Curve with a SHA256 digest.
	ecdsaP256Sha256 = 3
)

func (s signingAlgorithm) string() string {
	switch s {
	case unspecified:
		return "SIGNING_ALGORITHM_UNSPECIFIED"
	case rsassaPssSha256:
		return "RSASSA_PSS_SHA256"
	case rsasaaPkcs1v15Sha256:
		return "RSASSA_PKCS1V15_SHA256"
	case ecdsaP256Sha256:
		return "ECDSA_P256_SHA256"
	}

	return "SIGNING_ALGORITHM_UNSPECIFIED"
}

var unpaddedEncoding = base64.RawStdEncoding

// Payload follows the simple signing format specified in
// https://github.com/sigstore/cosign/blob/main/specs/SIGNATURE_SPEC.md#simple-signing
type Payload struct {
	Critical Critical       `json:"critical"`
	Optional map[string]any `json:"optional"` // Optional represents optional metadata about the image, and its value shouldn't contain any "=" signs.
}

// Critical contains data critical to correctly evaluating the validity of a signature.
type Critical struct {
	Identity Identity `json:"identity"`
	Image    Image    `json:"image"`
	Type     string   `json:"type"`
}

// Identity identifies the claimed identity of the image.
type Identity struct {
	// This field is ignored for cosign semantics as it does not contain either a tag or digest for the image.
	DockerReference string `json:"docker-reference"`
}

// Image identifies the container image this signature applies to.
type Image struct {
	DockerManifestDigest string `json:"docker-manifest-digest"`
}

// verificationPayload decodes only the fields verifySignature reads.
// encoding/json skips unknown optional annotations without allocating them.
type verificationPayload struct {
	Critical Critical              `json:"critical"`
	Optional *verificationOptional `json:"optional"`
}

type verificationOptional struct {
	PublicKey optionalString `json:"dev.cosignproject.cosign/pub"`
	SigAlg    optionalString `json:"dev.cosignproject.cosign/sigalg"`
}

// optionalString holds the last JSON value decoded into it if that value is a
// string. Other values clear it like a failed map[string]any .(string) assertion.
type optionalString struct {
	value string
	ok    bool
}

func (s *optionalString) UnmarshalJSON(data []byte) error {
	*s = optionalString{}
	if len(data) == 0 || data[0] != '"' {
		return nil
	}
	if err := json.Unmarshal(data, &s.value); err != nil {
		return err
	}
	s.ok = true
	return nil
}

// PublicKey retrieves the PEM-encoded public key from the `optional` field of the payload.
func (p *Payload) PublicKey() ([]byte, error) {
	key, ok := p.Optional[publicKey].(string)
	if !ok {
		return nil, fmt.Errorf("public key not found in the Optional field of payload: %v", p)
	}
	return decodePublicKey(key)
}

func decodePublicKey(encodedKey string) ([]byte, error) {
	// Decode the unpadded base64 encoding public key.
	publicKeyBytes, err := unpaddedEncoding.DecodeString(encodedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key string as base64 [%v]: %v", encodedKey, err)
	}

	// Check if the retrieved public key is PEM formatted.
	if block, _ := pem.Decode(publicKeyBytes); block == nil {
		return nil, errors.New("could not decode public key bytes as PEM")
	}
	return publicKeyBytes, nil
}

var signingAlgorithmValue = map[string]signingAlgorithm{
	"SIGNING_ALGORITHM_UNSPECIFIED": unspecified,
	"RSASSA_PSS_SHA256":             rsassaPssSha256,
	"RSASSA_PKCS1V15_SHA256":        rsasaaPkcs1v15Sha256,
	"ECDSA_P256_SHA256":             ecdsaP256Sha256,
}

func parseSigningAlgorithm(alg string) (signingAlgorithm, error) {
	algVal, ok := signingAlgorithmValue[alg]
	if !ok || algVal == unspecified {
		return unspecified, fmt.Errorf("unsupported signing algorithm: %s", alg)
	}
	return algVal, nil
}

// UnmarshalAndValidate unmarshals a payload from JSON and performs checks on the payload.
func UnmarshalAndValidate(data []byte) (*Payload, error) {
	var pl Payload
	if err := json.Unmarshal(data, &pl); err != nil {
		return nil, err
	}
	if pl.Critical.Type != criticalType {
		return nil, fmt.Errorf("unknown critical type for Cosign signature payload: %s", pl.Critical.Type)
	}
	return &pl, nil
}

func unmarshalVerificationPayload(data []byte) (*verificationPayload, error) {
	var pl verificationPayload
	if err := json.Unmarshal(data, &pl); err != nil {
		return nil, err
	}
	if pl.Critical.Type != criticalType {
		return nil, fmt.Errorf("unknown critical type for Cosign signature payload: %s", pl.Critical.Type)
	}
	return &pl, nil
}
