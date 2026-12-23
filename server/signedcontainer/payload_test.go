package signedcontainer

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const pubKey = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCNEi/TiRoeS29nnSCTGX61+Z/3
6mKZmEoC81cFAYSV5f+K6oR7dwqz14wCJSNleCLLGHYfGSeWIimcfzwK6Ar93RJm
+k1wjGBmAZawd1AkIWRAXW7TzRPbO30xSpcnQ1M1bZTyjXioEDkCuB0DLpHj2gc7
q/hY7zZO8rnRN1xzTwIDAQAB
-----END PUBLIC KEY-----`

var (
	encodedPublicKey = unpaddedEncoding.EncodeToString([]byte(pubKey))
	testPayload      = &Payload{
		Critical: Critical{
			Identity: Identity{
				DockerReference: "us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base",
			},
			Image: Image{
				DockerManifestDigest: "sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba",
			},
			Type: criticalType,
		},
	}
)

func TestUnmarshalPayload(t *testing.T) {
	testCases := []struct {
		name         string
		payloadBytes []byte
		wantPayload  *Payload
		wantPass     bool
	}{
		{
			name:         "valid format",
			payloadBytes: []byte(`{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":"sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"},"type":"cosign container image signature"},"optional":null}`),
			wantPayload:  testPayload,
			wantPass:     true,
		},
		{
			name:         "invalid format",
			payloadBytes: []byte(`{"invalid payload format": "invalid"}`),
			wantPayload:  nil,
			wantPass:     false,
		},
		{
			name:         "invalid critical type",
			payloadBytes: []byte(`{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":"sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"},"type":"invalid type"},"optional":null}`),
			wantPayload:  nil,
			wantPass:     false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gotPayload, err := UnmarshalAndValidate(tc.payloadBytes)
			if got := err == nil; got != tc.wantPass {
				t.Errorf("UnmarshalPayload() did not return expected error, got %v, but want %v", got, tc.wantPass)
			}
			if !cmp.Equal(gotPayload, tc.wantPayload) {
				t.Errorf("UnmarshalPayload() did not return expected payload, got %v, but want %v", gotPayload, tc.wantPayload)
			}
		})
	}
}

func TestPublicKey(t *testing.T) {
	invalidPEMKey := unpaddedEncoding.EncodeToString([]byte("invalid pem key"))
	testCases := []struct {
		name          string
		annotations   map[string]any
		wantPublicKey []byte
		wantPass      bool
	}{
		{
			name:          "cosign payload PublicKey() success",
			annotations:   map[string]any{publicKey: encodedPublicKey},
			wantPublicKey: []byte(pubKey), // PEM-encoded byte slide of public key
			wantPass:      true,
		},
		{
			name:          "cosign payload PublicKey() failed with no public key found",
			annotations:   nil,
			wantPublicKey: nil,
			wantPass:      false,
		},
		{
			name:          "cosign payload PublicKey() failed with invalid base64 encoded public key",
			annotations:   map[string]any{publicKey: "invalid base64 encoded public key"},
			wantPublicKey: nil,
			wantPass:      false,
		},
		{
			name:          "cosign payload PublicKey() failed with invalid PEM formatted public key",
			annotations:   map[string]any{publicKey: invalidPEMKey},
			wantPublicKey: nil,
			wantPass:      false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			testPayload.Optional = tc.annotations
			gotPublicKey, err := testPayload.PublicKey()
			if err != nil && tc.wantPass {
				t.Errorf("PublicKey() did not return expected error for test case %v: got %v, but want nil", tc.name, err)
			}
			if !bytes.Equal(gotPublicKey, tc.wantPublicKey) {
				t.Errorf("PublicKey() did not return expected key for test case %v: got %v, but want %v", tc.name, gotPublicKey, tc.wantPublicKey)
			}
		})
	}
}

func TestSigAlg(t *testing.T) {
	testCases := []struct {
		alg      string
		expected signingAlgorithm
	}{
		{
			alg:      "RSASSA_PSS_SHA256",
			expected: rsassaPssSha256,
		},
		{
			alg:      "RSASSA_PKCS1V15_SHA256",
			expected: rsasaaPkcs1v15Sha256,
		},
		{
			alg:      "ECDSA_P256_SHA256",
			expected: ecdsaP256Sha256,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.alg, func(t *testing.T) {
			gotSigAlg, err := parseSigningAlgorithm(tc.alg)
			if err != nil {
				t.Errorf("SigAlg() returned error %v", err)
			}
			if gotSigAlg != tc.expected {
				t.Errorf("SigAlg() did not return expected algoithm: got %v, but want %v", gotSigAlg, tc.expected)
			}
		})
	}

}

func TestSigAlgError(t *testing.T) {

	testCases := []struct {
		name     string
		alg      string
		expected signingAlgorithm
	}{
		{
			name:     "cosign payload SigAlg() failed with empty signing algorithm",
			alg:      "",
			expected: unspecified,
		},
		{
			name:     "cosign payload SigAlg() failed with unsupported signing algorithm",
			alg:      "unsupported signing algorithm",
			expected: unspecified,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gotSigAlg, err := parseSigningAlgorithm(tc.alg)
			if err == nil {
				t.Error("SigAlg() returned successfully, expected error", err)
			}
			if gotSigAlg != tc.expected {
				t.Errorf("SigAlg() did not return expected algoithm: got %v, want %v", gotSigAlg, tc.expected)
			}
		})
	}
}

const verificationCriticalJSON = `"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":"sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"},"type":"cosign container image signature"}`

func TestUnmarshalVerificationPayloadOptional(t *testing.T) {
	pub := `"dev.cosignproject.cosign/pub":"` + encodedPublicKey + `"`
	sigAlg := `"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"`
	both := &verificationOptional{
		PublicKey: optionalString{value: encodedPublicKey, ok: true},
		SigAlg:    optionalString{value: "ECDSA_P256_SHA256", ok: true},
	}

	testCases := []struct {
		name     string
		optional string
		want     *verificationOptional
		wantErr  bool
	}{
		{
			name:     "unknown_fields_skipped",
			optional: `,"optional":{"custom":{"nested":[1,"}",{"k":null}]},` + pub + `,` + sigAlg + `}`,
			want:     both,
		},
		{
			name:     "non_string_values_not_found",
			optional: `,"optional":{"dev.cosignproject.cosign/pub":{"k":"v"},"dev.cosignproject.cosign/sigalg":123}`,
			want:     &verificationOptional{},
		},
		{
			name:     "duplicate_key_last_value_wins",
			optional: `,"optional":{` + pub + `,"dev.cosignproject.cosign/pub":null,` + sigAlg + `}`,
			want:     &verificationOptional{SigAlg: both.SigAlg},
		},
		{
			name:     "duplicate_optional_objects_merge",
			optional: `,"optional":{` + pub + `},"optional":{` + sigAlg + `}`,
			want:     both,
		},
		{
			name:     "later_null_optional_clears",
			optional: `,"optional":{` + pub + `,` + sigAlg + `},"optional":null`,
		},
		{
			name: "missing_optional",
		},
		{
			name:     "non_object_optional",
			optional: `,"optional":["not","an","object"]`,
			wantErr:  true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := unmarshalVerificationPayload([]byte(`{` + verificationCriticalJSON + tc.optional + `}`))
			if (err != nil) != tc.wantErr {
				t.Fatalf("unmarshalVerificationPayload() err = %v, wantErr = %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if diff := cmp.Diff(tc.want, got.Optional, cmp.AllowUnexported(optionalString{})); diff != "" {
				t.Errorf("unmarshalVerificationPayload() Optional diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestUnmarshalVerificationPayloadSkipsUnknownOptionalFieldsWithoutAllocating(t *testing.T) {
	// Keys fit the 32-byte stack buffer encoding/json uses to fold field names.
	// Each longer unknown key costs one short-lived heap buffer.
	var manyKeys strings.Builder
	for i := 0; i < 1<<15; i++ {
		manyKeys.WriteString(`,"k` + strconv.Itoa(i) + `":0`)
	}

	testCases := []struct {
		name    string
		unknown string
	}{
		{
			name:    "large_array",
			unknown: `,"custom/large":[{}` + strings.Repeat(`,{}`, 1<<18-1) + `]`,
		},
		{
			name:    "many_distinct_keys",
			unknown: manyKeys.String(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{` + verificationCriticalJSON + `,"optional":{"dev.cosignproject.cosign/pub":"` + encodedPublicKey + `"` + tc.unknown + `,"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"}}`)
			var unmarshalErr error
			allocs := testing.AllocsPerRun(5, func() {
				if _, err := unmarshalVerificationPayload(raw); err != nil {
					unmarshalErr = err
				}
			})
			if unmarshalErr != nil {
				t.Fatalf("unmarshalVerificationPayload() failed: %v", unmarshalErr)
			}
			t.Logf("%d-byte payload: %v allocs/run", len(raw), allocs)
			if allocs > 100 {
				t.Errorf("unmarshalVerificationPayload() of %d-byte payload: %v allocs/run, want <= 100", len(raw), allocs)
			}
		})
	}
}
