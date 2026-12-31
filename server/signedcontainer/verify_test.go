package signedcontainer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/confidential-space/server/signedcontainer/internal/convert"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
)

const (
	// Generate a ECDSA public key by following these steps:
	// 1. Generate a ECDSA private key using:
	// openssl ecparam -name prime256v1 -genkey -noout -out ec_private.pem
	// 2. Extract a public key from the private key using:
	// openssl ec -in private.pem -pubout -out ec_public.pem
	ecdsaPubKey = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMLdxI5u7ON+1QzJ+njeahioIRU/V
gqLf36SUAhbJ/Qnof5HkiJfXB/cBawuddv9JfNFL4nXLNZTHfz4uBrPduw==
-----END PUBLIC KEY-----`

	// Generate a RSA public key by following these steps:
	// 1. Generate a RSA private key using:
	// openssl genrsa -out rsa_private.pem 2048
	// 2. Extract a public key from the private key using:
	// openssl rsa -in rsa_private.pem -pubout -out rsa_public.pem
	rsaPubKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtXmc2Ir66Wq0D2eO6+fK
I7SKJ85N6/FTsBW+i/KHQaecmpAmaatqqoSzmQ+34Ibpe6UPH+MlI19cwEYP/8Vk
MbMII9mM460jdLPUvhigJthv5nHm1htN+WPG9BiQuDkktWhOdJgZFbWtHXCEMW38
zZH6FDsnvuTW9oPDjEKNB7CpWnpbZNx50pTb2mMQZBW75W0mYuw4h++fo5Z7EpWm
N8Fg2TK/2Qu4KUSSdu8yYiZTn97AMNjoAiNFjRwWw7G+O2rOcMhuU2Gt8eieXyFm
JI6E7jgZRHtW6VddCLbchgJAXtbNOkV5cG2GLyoXq6sVJ61F70tx5VB54665SgNU
JwIDAQAB
-----END PUBLIC KEY-----`

	payloadFmt = `{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":"sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"},"type":"cosign container image signature"},"optional":{"dev.cosignproject.cosign/pub": "%s","dev.cosignproject.cosign/sigalg": "%s"}}`

	validImageDigest = "sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"
)

// base64-encoded signatures over byte slices of the corresponding payloads:
var base64Sigs = map[signingAlgorithm]string{
	// openssl dgst -sign ec_private.pem -sha256 | base64
	ecdsaP256Sha256: "MEUCIDWVapx3r93lFmKRR3v2AzYUui2Pdur3AYSYkiicZKcEAiEAj3GC2+1JdRXxypXrUmTqtFrPxneCY3jQAdqoCDmjVx0=",
	// openssl dgst -sign rsa_private.pem -sha256 | base64
	rsasaaPkcs1v15Sha256: "PxShLjtQfmju/mKLtHJ5gsX1M8nlkEv2uYpKuNvVeANSrH3Px4hAOw302G2YLPaLRMcsBnLKIVL4lHr0FqqDQluVj/eJJ+PHvcmSltbLhCvw2f1ZTjt/NcgThfL5gpywgAHVXSYESettaCezWsPvRlyf6vypKMbnaO8D6gWX96hAiAFdHbTnVlpQ5rBjbyErx5NkyZhaGPOqXk6FAtZDHFy7Cg+vaq9wItZzp/7+JC7dEIRQel9xSKYUKIG4W563Q/7i8DGMg+rETOxgpBR9oco3QNev7YIuDUd++Dk3M/Wv9b1u6I9aqBdVe86TU+5Ur2nyNxw9chzhNmtdu5zTyA==",
	// openssl dgst -sign rsa_private.pem -sigopt rsa_padding_mode:pss -sha256 | base64
	rsassaPssSha256: "egqyxSJnAqS/GJ0ryeL2RXz2xCl53ynSt2Nk09VjP20IffO3uAjMsfneJOQjOljJRzMknsp4S0yr7E+6pBIi9x3Qkcs+KTpUNMpEAtXhn/qloE1SUx/j7uTUSQBkaxnlQvwrmMup+PChDNL6aRRfzEiV/rmywAicWCS4kLtHXNFOcV3emd1t3Vzp00ywfGFKjTzFnJlyxsLjO+uEsYlpUWjGaJ4n2f0wOthEGHH02wVEYNHS5wEYpu0GbcaL7C3pdBsYfpQHZWhHTNcalLBASbQ5ienMn17ZDm0bXplEbtjd2hj+xFIy0iKD39YV94vtsA0yjIkRSiXHVCWEKKWIUA==",
}

func decodedSig(t *testing.T, alg signingAlgorithm) []byte {
	t.Helper()

	sigBytes, err := encoding.DecodeString(base64Sigs[alg])
	if err != nil {
		t.Fatalf("encoding.DecodeString(%q) failed: %v", alg.string(), err)
	}

	return sigBytes
}

// CreateTestContainerImageSignature creates a valid container image signature.
func testSig(t *testing.T) (*ImageSignature, *VerifiedSignature) {
	t.Helper()
	// base64-encoded signature over the given payload:
	// openssl dgst -sign ec_private.pem -sha256 | base64
	base64Sig := "MEUCIDWVapx3r93lFmKRR3v2AzYUui2Pdur3AYSYkiicZKcEAiEAj3GC2+1JdRXxypXrUmTqtFrPxneCY3jQAdqoCDmjVx0="
	sigBytes, err := base64.StdEncoding.DecodeString(base64Sig)
	if err != nil {
		t.Fatalf("Error decoding base64 signature (%s): %v", base64Sig, err)
	}
	testPayloadFmt := `{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":"sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"},"type":"cosign container image signature"},"optional":{"dev.cosignproject.cosign/pub": "%s","dev.cosignproject.cosign/sigalg": "%s"}}`

	keyData := []byte(ecdsaPubKey)
	encodedPubKey := base64.RawStdEncoding.EncodeToString(keyData)

	keyID, err := ComputeKeyID(keyData)
	if err != nil {
		t.Fatal(err)
	}

	sigAlg := "ECDSA_P256_SHA256"

	return &ImageSignature{
			Payload:   []byte(fmt.Sprintf(testPayloadFmt, encodedPubKey, sigAlg)),
			Signature: sigBytes,
		}, &VerifiedSignature{
			KeyID:     keyID,
			Signature: base64.StdEncoding.EncodeToString(sigBytes),
			Alg:       sigAlg,
		}
}

func TestVerify(t *testing.T) {
	invalidSignature := &ImageSignature{
		Payload:   []byte("invalid payload"),
		Signature: []byte("invalid signature"),
	}
	validImageSig, validVerifiedSig := testSig(t)

	testCases := []struct {
		name                     string
		imageDigest              string
		containerImageSignatures []*ImageSignature
		expectedSignatures       []*VerifiedSignature
		numExpectedErrors        int
	}{
		{
			name:                     "valid signatures",
			imageDigest:              validImageDigest,
			containerImageSignatures: []*ImageSignature{validImageSig},
			expectedSignatures:       []*VerifiedSignature{validVerifiedSig},
			numExpectedErrors:        0,
		},
		{
			name:                     "empty list of signatures",
			imageDigest:              validImageDigest,
			containerImageSignatures: []*ImageSignature{},
			expectedSignatures:       nil,
			numExpectedErrors:        0,
		},
		{
			name:                     "nil signatures",
			imageDigest:              validImageDigest,
			containerImageSignatures: nil,
			expectedSignatures:       nil,
			numExpectedErrors:        0,
		},
		{
			name:                     "invalid signatures",
			imageDigest:              validImageDigest,
			containerImageSignatures: []*ImageSignature{invalidSignature},
			expectedSignatures:       nil,
			numExpectedErrors:        1,
		},
		{
			name:                     "valid, invalid, and nil signatures",
			imageDigest:              validImageDigest,
			containerImageSignatures: []*ImageSignature{validImageSig, invalidSignature, nil},
			expectedSignatures:       []*VerifiedSignature{validVerifiedSig},
			numExpectedErrors:        2,
		},
		{
			name:                     "mismatched image digest",
			imageDigest:              "sha256:845f77fab71033404f4cfceaa1ddb27b70c3551ceb22a5e7f4498cdda6c9daea",
			containerImageSignatures: []*ImageSignature{validImageSig},
			expectedSignatures:       nil,
			numExpectedErrors:        1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			results, err := Verify(tc.imageDigest, tc.containerImageSignatures)
			if err != nil {
				t.Fatalf("Verify(%v, %v) returned error: %v", tc.imageDigest, tc.containerImageSignatures, err)
			}

			verifiedSigs := results.Verified
			verifyErrors := results.Errors

			if len(verifyErrors) != tc.numExpectedErrors {
				t.Errorf("Verify(%v, %v) did not return number of expected partial errors, got %d, want %d", tc.imageDigest, tc.containerImageSignatures, len(verifyErrors), tc.numExpectedErrors)
			}
			if diff := cmp.Diff(verifiedSigs, tc.expectedSignatures, protocmp.Transform()); diff != "" {
				t.Errorf("Verify(%v, %v) returned unexpected signatures diff (-want +got):\n%s", tc.imageDigest, tc.containerImageSignatures, diff)
			}
		})
	}
}

func TestVerifyWithTooManySignatures(t *testing.T) {
	signatures := make([]*ImageSignature, maxSignatureCount+1)
	_, err := Verify("sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba", signatures)
	if err == nil {
		t.Errorf("Verify did not return expected error, got nil, but want error")
	}
}

func TestVerifySignature(t *testing.T) {
	testCases := []struct {
		name      string
		publicKey string
		sigAlg    signingAlgorithm
	}{
		{
			name:      "ECDSA",
			publicKey: ecdsaPubKey,
			sigAlg:    ecdsaP256Sha256,
		},
		{
			name:      "RSASSAPKCS1V15",
			publicKey: rsaPubKey,
			sigAlg:    rsasaaPkcs1v15Sha256,
		},
		{
			name:      "RSASSAPSS",
			publicKey: rsaPubKey,
			sigAlg:    rsassaPssSha256,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encodedPubKey := unpaddedEncoding.EncodeToString([]byte(tc.publicKey))
			signature := &ImageSignature{
				Payload:   []byte(fmt.Sprintf(payloadFmt, encodedPubKey, tc.sigAlg.string())),
				Signature: decodedSig(t, tc.sigAlg),
			}
			if _, err := verifySignature(validImageDigest, signature); err != nil {
				t.Errorf("verifySignature() failed: %v", err)
			}
		})
	}
}

func TestVerifySignatureRejectsInvalidPayloadFields(t *testing.T) {
	image := `"image":{"docker-manifest-digest":"` + validImageDigest + `"}`
	pub := `"dev.cosignproject.cosign/pub":"` + unpaddedEncoding.EncodeToString([]byte(ecdsaPubKey)) + `"`
	sigAlg := `"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"`
	testCases := []struct {
		name    string
		payload string
		wantErr string
	}{
		{"wrong_critical_type", `{"critical":{` + image + `,"type":"invalid type"},"optional":{` + pub + `,` + sigAlg + `}}`, "failed to unmarshal payload"},
		{"missing_critical_type", `{"critical":{` + image + `},"optional":{` + pub + `,` + sigAlg + `}}`, "failed to unmarshal payload"},
		{"empty_docker_manifest_digest", `{"critical":{"image":{"docker-manifest-digest":""},"type":"` + criticalType + `"},"optional":{` + pub + `,` + sigAlg + `}}`, "empty docker manifest digest"},
		{"missing_docker_manifest_digest", `{"critical":{"image":{},"type":"` + criticalType + `"},"optional":{` + pub + `,` + sigAlg + `}}`, "empty docker manifest digest"},
		{"missing_optional", `{` + verificationCriticalJSON + `}`, "public key not found"},
		{"null_optional", `{` + verificationCriticalJSON + `,"optional":null}`, "public key not found"},
		{"missing_public_key", `{` + verificationCriticalJSON + `,"optional":{` + sigAlg + `}}`, "public key not found"},
		{"null_public_key", `{` + verificationCriticalJSON + `,"optional":{"dev.cosignproject.cosign/pub":null,` + sigAlg + `}}`, "public key not found"},
		{"missing_signing_algorithm", `{` + verificationCriticalJSON + `,"optional":{` + pub + `}}`, "signing algorithm not found"},
		{"null_signing_algorithm", `{` + verificationCriticalJSON + `,"optional":{` + pub + `,"dev.cosignproject.cosign/sigalg":null}}`, "signing algorithm not found"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sig := &ImageSignature{Payload: []byte(tc.payload), Signature: decodedSig(t, ecdsaP256Sha256)}
			if _, err := verifySignature(validImageDigest, sig); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("verifySignature(%s) err = %v, want error containing %q", tc.payload, err, tc.wantErr)
			}
		})
	}
}

func TestVerifySignatureWithInvalidDigest(t *testing.T) {
	invalidDigest := "sha256:be2784b34b8243d0fc6b3422a358200a769ffcd51f976128982b2af51d5ca69b"
	expectErr := "payload docker manifest digest does not match the running workload image digest"

	testCases := []struct {
		name      string
		publicKey string
		sigAlg    signingAlgorithm
	}{
		{
			name:      "ECDSA",
			publicKey: ecdsaPubKey,
			sigAlg:    ecdsaP256Sha256,
		},
		{
			name:      "RSASSAPKCS1V15",
			publicKey: rsaPubKey,
			sigAlg:    rsasaaPkcs1v15Sha256,
		},
		{
			name:      "RSASSAPSS",
			publicKey: rsaPubKey,
			sigAlg:    rsassaPssSha256,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encodedPubKey := unpaddedEncoding.EncodeToString([]byte(tc.publicKey))
			signature := &ImageSignature{
				Payload:   []byte(fmt.Sprintf(payloadFmt, encodedPubKey, tc.sigAlg.string())),
				Signature: decodedSig(t, tc.sigAlg),
			}
			if _, err := verifySignature(invalidDigest, signature); !strings.Contains(err.Error(), expectErr) {
				t.Errorf("VerifyContainerImageSignature() failed: got error [%v], but want error [%v]", err.Error(), expectErr)
			}
		})
	}
}

func TestVerifySignatureWithInvalidSignature(t *testing.T) {
	expectErr := "invalid signature"

	invalidSig, err := encoding.DecodeString("aGVsbG8gd29ybGQ=") // base64-encoded "hello world"
	if err != nil {
		t.Fatalf("encoding.DecodeString() failed: %v", err)
	}

	testCases := []struct {
		name      string
		publicKey string
		sigAlg    signingAlgorithm
	}{
		{
			name:      "ECDSA",
			publicKey: ecdsaPubKey,
			sigAlg:    ecdsaP256Sha256,
		},
		{
			name:      "RSASSAPKCS1V15",
			publicKey: rsaPubKey,
			sigAlg:    rsasaaPkcs1v15Sha256,
		},
		{
			name:      "RSASSAPSS",
			publicKey: rsaPubKey,
			sigAlg:    rsassaPssSha256,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encodedPubKey := unpaddedEncoding.EncodeToString([]byte(tc.publicKey))
			signature := &ImageSignature{
				Payload:   []byte(fmt.Sprintf(payloadFmt, encodedPubKey, tc.sigAlg.string())),
				Signature: []byte(invalidSig),
			}
			if _, err := verifySignature(validImageDigest, signature); !strings.Contains(err.Error(), expectErr) {
				t.Errorf("VerifyContainerImageSignature() failed: got error [%v], but want error [%v]", err.Error(), expectErr)
			}
		})
	}
}

func TestVerifySignatureWithBadPubKey(t *testing.T) {
	mismatchedECDSA := `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjzUXn0HNOwGfmR/EwrMb59sb+z
RXTSpMYm8DiHgBlQuUIuchvO4F2IrweKJjc0hh7eEn9NdCegVey/namk9cEA==
-----END PUBLIC KEY-----`

	mismatchedRSA := `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7JhFuEtpszV1fOmjB5wb
Rb+vnKCjsrFuhq8ZUYwrourC3H8YKDl/FYo+ZIPXxBcQzY18WeOUt90SgvTfLsF0
AJ0pgfkJsm/9zr2kw4bPJXmboXhUiun8DoqoeTHwpdjDU7hUMFLgP/2v3EBCu68l
Ew4Hcd6VPrlPiDQarZprPN9fWUxAQmf3Z4YLDdc90GSYKCXjjUjCwvC+qTK/RGQN
Bgqrd61r4M7EZFfHukkK+iBivR/pL1yNeGFWJdeEXx9f0M/vfLkev65d2yyV136d
M1ro14r+fRG7ml15zJmlPKTU2mPVgcFDlEntp3urZqAXRqnAUaNf+NF5YiLo4EQX
SQIDAQAB
-----END PUBLIC KEY-----`

	testCases := []struct {
		name      string
		publicKey string
		sigAlg    signingAlgorithm
		expectErr string
	}{
		{
			name:      "ECDSA with mismatched key",
			publicKey: mismatchedECDSA,
			sigAlg:    ecdsaP256Sha256,
			expectErr: "invalid signature",
		},
		{
			name:      "RSASSA_PKCS1V15_SHA256 with mismatched key",
			publicKey: mismatchedRSA,
			sigAlg:    rsasaaPkcs1v15Sha256,
			expectErr: "invalid signature",
		},
		{
			name:      "RSASSA_PSS_SHA256 with mismatched key",
			publicKey: mismatchedRSA,
			sigAlg:    rsassaPssSha256,
			expectErr: "invalid signature",
		},
		{
			name:      "ECDSA with RSA key",
			publicKey: rsaPubKey,
			sigAlg:    ecdsaP256Sha256,
			expectErr: "public key is not an ECDSA public key",
		},
		{
			name:      "RSASSA_PKCS1V15_SHA256 with ECDSA key",
			publicKey: ecdsaPubKey,
			sigAlg:    rsasaaPkcs1v15Sha256,
			expectErr: "public key is not a RSA public key",
		},
		{
			name:      "RSASSA_PSS_SHA256 with ECDSA key",
			publicKey: ecdsaPubKey,
			sigAlg:    rsassaPssSha256,
			expectErr: "public key is not a RSA public key",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encodedPubKey := unpaddedEncoding.EncodeToString([]byte(tc.publicKey))
			signature := &ImageSignature{
				Payload:   []byte(fmt.Sprintf(payloadFmt, encodedPubKey, tc.sigAlg.string())),
				Signature: decodedSig(t, tc.sigAlg),
			}
			if _, err := verifySignature(validImageDigest, signature); !strings.Contains(err.Error(), tc.expectErr) {
				t.Errorf("VerifyContainerImageSignature() failed: got error [%v], but want error [%v]", err.Error(), tc.expectErr)
			}
		})
	}
}

func TestCreatePublicKeysetHandle(t *testing.T) {
	testCases := []struct {
		name      string
		publicKey string
		sigAlg    signingAlgorithm
		wantPass  bool
	}{
		{
			name:      "RSASSA_PKCS1V15_SHA256 createPublicKeyset",
			publicKey: rsaPubKey,
			sigAlg:    rsasaaPkcs1v15Sha256,
			wantPass:  true,
		},
		{
			name:      "RSASSA_PSS_SHA256 createPublicKeyset",
			publicKey: rsaPubKey,
			sigAlg:    rsassaPssSha256,
			wantPass:  true,
		},
		{
			name:      "ECDSA_P256_SHA256 createPublicKeyset",
			publicKey: ecdsaPubKey,
			sigAlg:    ecdsaP256Sha256,
			wantPass:  true,
		},
		{
			name:      "createPublicKeyset failed with unspecified signing algorithm",
			publicKey: rsaPubKey,
			sigAlg:    unspecified,
			wantPass:  false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := createPublicKeysetHandle([]byte(tc.publicKey), tc.sigAlg)
			if got := err == nil; got != tc.wantPass {
				t.Errorf("createPublicKeysetHandle() = %v, but want %v, err %v", got, tc.wantPass, err)
			}
		})
	}
}

func TestComputeKeyID(t *testing.T) {
	testCases := []struct {
		name      string
		publicKey []byte
		wantKeyID string
		wantPass  bool
	}{
		{
			name:      "succeeds",
			publicKey: []byte(ecdsaPubKey),
			wantKeyID: "0f13e0b97bd5b669cd5b36ff31211d42f9478adffe4b3131d24b5b75a6bbf630",
			wantPass:  true,
		},
		{
			name:      "compute nil public key",
			publicKey: nil,
			wantKeyID: "",
			wantPass:  false,
		},
		{
			name:      "compute non PEM public key",
			publicKey: []byte("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMLdxI5u7ON+1QzJ+njeahioIRU/VgqLf36SUAhbJ/Qnof5HkiJfXB/cBawuddv9JfNFL4nXLNZTHfz4uBrPduw=="),
			wantKeyID: "",
			wantPass:  false,
		},
		{
			name:      "trailing data in PEM",
			publicKey: []byte(ecdsaPubKey + "trailing data"),
			wantKeyID: "",
			wantPass:  false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gotKeyID, err := ComputeKeyID(tc.publicKey)
			if err != nil && tc.wantPass {
				t.Errorf("ComputeKeyID() did not return expected error for test case %v, got %v, but want nil", tc.name, err)
			}
			if gotKeyID != tc.wantKeyID {
				t.Errorf("ComputeKeyID() did not return expected public key ID for test case %v, got %v, but want %v", tc.name, gotKeyID, tc.wantKeyID)
			}
		})
	}
}

func TestComputeKeyIDRejectsOversizedPEM(t *testing.T) {
	pemBytes := []byte(strings.Repeat("\n", convert.MaxPublicKeyPEMSize) + ecdsaPubKey)
	if _, err := ComputeKeyID(pemBytes); err == nil {
		t.Errorf("ComputeKeyID(%d bytes) err = nil, want error", len(pemBytes))
	}
}

func TestVerifySignatureRejectsOversizedSignature(t *testing.T) {
	sig, _ := testSig(t)
	sig.Signature = make([]byte, maxSignatureSize+1)
	_, err := verifySignature(validImageDigest, sig)
	if err == nil {
		t.Fatalf("verifySignature(%d-byte signature) err = nil, want error", len(sig.Signature))
	}
	if want := "signature exceeds"; !strings.Contains(err.Error(), want) {
		t.Errorf("verifySignature(%d-byte signature) err = %q, want it to contain %q", len(sig.Signature), err, want)
	}
}

func TestVerifySignatureRejectsOversizedPublicKeyBeforeDecode(t *testing.T) {
	// '!' is not valid base64, so only a check made before decoding rejects this key on size.
	encodedKey := strings.Repeat("!", unpaddedEncoding.EncodedLen(convert.MaxPublicKeyPEMSize+1))
	sig := &ImageSignature{
		Payload:   []byte(fmt.Sprintf(payloadFmt, encodedKey, "ECDSA_P256_SHA256")),
		Signature: decodedSig(t, ecdsaP256Sha256),
	}
	_, err := verifySignature(validImageDigest, sig)
	if err == nil {
		t.Fatalf("verifySignature(%d-byte encoded key) err = nil, want error", len(encodedKey))
	}
	if want := "public key exceeds"; !strings.Contains(err.Error(), want) {
		t.Errorf("verifySignature(%d-byte encoded key) err = %q, want it to contain %q", len(encodedKey), err, want)
	}
}

func TestVerifySignatureWithLargeCustomAnnotation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKIXPublicKey() failed: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	wantKeyID, err := ComputeKeyID(pubPEM)
	if err != nil {
		t.Fatalf("ComputeKeyID() failed: %v", err)
	}
	payload := []byte(`{"critical":{"image":{"docker-manifest-digest":"` + validImageDigest + `"},"type":"` + criticalType + `"},"optional":{` +
		`"custom/large":[{}` + strings.Repeat(`,{}`, 1<<18-1) + `],` +
		`"dev.cosignproject.cosign/pub":"` + unpaddedEncoding.EncodeToString(pubPEM) + `",` +
		`"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"}}`)
	digest := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1() failed: %v", err)
	}

	got, err := verifySignature(validImageDigest, &ImageSignature{Payload: payload, Signature: signature})
	if err != nil {
		t.Fatalf("verifySignature() failed: %v", err)
	}
	if got.KeyID != wantKeyID {
		t.Errorf("verifySignature() KeyID = %q, want %q", got.KeyID, wantKeyID)
	}
}

func TestVerifyEmptyImageDigestNoSignatures(t *testing.T) {
	testCases := []struct {
		name       string
		signatures []*ImageSignature
	}{
		{name: "nil_signatures", signatures: nil},
		{name: "empty_signatures", signatures: []*ImageSignature{}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Verify("", tc.signatures)
			if err != nil {
				t.Fatalf("Verify(%q, %v) err = %v, want nil", "", tc.signatures, err)
			}
			if diff := cmp.Diff(&VerifyResult{}, got); diff != "" {
				t.Errorf("Verify(%q, %v) mismatch (-want +got):\n%s", "", tc.signatures, diff)
			}
		})
	}
}

func TestVerifyEmptyImageDigestRejectsEmptyDigestSignature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKIXPublicKey() failed: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	payload := []byte(`{"critical":{"image":{"docker-manifest-digest":""},"type":"` + criticalType + `"},"optional":{` +
		`"dev.cosignproject.cosign/pub":"` + unpaddedEncoding.EncodeToString(pubPEM) + `",` +
		`"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"}}`)
	digest := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1() failed: %v", err)
	}
	sig := &ImageSignature{Payload: payload, Signature: signature}

	got, err := Verify("", []*ImageSignature{sig})
	if err != nil {
		t.Fatalf("Verify(%q, [empty-digest sig]) err = %v, want nil", "", err)
	}
	if len(got.Verified) != 0 {
		t.Errorf("Verify(%q, [empty-digest sig]) Verified = %v, want empty", "", got.Verified)
	}
	if len(got.Errors) != 1 {
		t.Fatalf("Verify(%q, [empty-digest sig]) len(Errors) = %d, want 1", "", len(got.Errors))
	}
	if want := "workload image digest is empty"; got.Errors[0].Error() != want {
		t.Errorf("Verify(%q, [empty-digest sig]) Errors[0] = %q, want %q", "", got.Errors[0], want)
	}
}

func TestVerifyEmptyImageDigestRejectsValidSignature(t *testing.T) {
	validSig, _ := testSig(t)

	got, err := Verify("", []*ImageSignature{validSig})
	if err != nil {
		t.Fatalf("Verify(%q, [valid sig]) err = %v, want nil", "", err)
	}
	if len(got.Verified) != 0 {
		t.Errorf("Verify(%q, [valid sig]) Verified = %v, want empty", "", got.Verified)
	}
	if len(got.Errors) != 1 {
		t.Fatalf("Verify(%q, [valid sig]) len(Errors) = %d, want 1", "", len(got.Errors))
	}
	if want := "workload image digest is empty"; got.Errors[0].Error() != want {
		t.Errorf("Verify(%q, [valid sig]) Errors[0] = %q, want %q", "", got.Errors[0], want)
	}
}
