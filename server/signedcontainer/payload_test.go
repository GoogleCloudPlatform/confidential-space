package signedcontainer

import (
	"bytes"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/confidential-space/server/signedcontainer/internal/convert"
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

func TestUnmarshalAndValidateRejectsEmptyDigest(t *testing.T) {
	testCases := []struct {
		name    string
		payload []byte
	}{
		{
			name:    "empty_docker_manifest_digest",
			payload: []byte(`{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":""},"type":"cosign container image signature"},"optional":null}`),
		},
		{
			name:    "missing_docker_manifest_digest",
			payload: []byte(`{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{},"type":"cosign container image signature"},"optional":null}`),
		},
	}

	const wantErr = "empty docker manifest digest in Cosign signature payload"
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := UnmarshalAndValidate(tc.payload)
			if got != nil {
				t.Errorf("UnmarshalAndValidate(%s) = %v, want nil", tc.payload, got)
			}
			if err == nil || err.Error() != wantErr {
				t.Errorf("UnmarshalAndValidate(%s) err = %v, want %q", tc.payload, err, wantErr)
			}
		})
	}
}

func TestUnmarshalVerificationPayloadRejectsEmptyDigest(t *testing.T) {
	testCases := []struct {
		name    string
		payload []byte
	}{
		{
			name:    "empty_docker_manifest_digest",
			payload: []byte(`{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":""},"type":"cosign container image signature"},"optional":null}`),
		},
		{
			name:    "missing_docker_manifest_digest",
			payload: []byte(`{"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{},"type":"cosign container image signature"},"optional":null}`),
		},
	}

	const wantErr = "empty docker manifest digest in Cosign signature payload"
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := unmarshalVerificationPayload(tc.payload)
			if got != nil {
				t.Errorf("unmarshalVerificationPayload(%s) = %v, want nil", tc.payload, got)
			}
			if err == nil || err.Error() != wantErr {
				t.Errorf("unmarshalVerificationPayload(%s) err = %v, want %q", tc.payload, err, wantErr)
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

func TestParseSigningAlgorithm(t *testing.T) {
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
				t.Errorf("parseSigningAlgorithm(%q) returned error %v", tc.alg, err)
			}
			if gotSigAlg != tc.expected {
				t.Errorf("parseSigningAlgorithm(%q) = %v, want %v", tc.alg, gotSigAlg, tc.expected)
			}
		})
	}
}

func TestParseSigningAlgorithmError(t *testing.T) {
	testCases := []struct {
		name     string
		alg      string
		expected signingAlgorithm
	}{
		{
			name:     "empty_signing_algorithm",
			alg:      "",
			expected: unspecified,
		},
		{
			name:     "unsupported_signing_algorithm",
			alg:      "unsupported signing algorithm",
			expected: unspecified,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gotSigAlg, err := parseSigningAlgorithm(tc.alg)
			if err == nil {
				t.Errorf("parseSigningAlgorithm(%q) err = nil, want error", tc.alg)
			}
			if gotSigAlg != tc.expected {
				t.Errorf("parseSigningAlgorithm(%q) = %v, want %v", tc.alg, gotSigAlg, tc.expected)
			}
		})
	}
}

func TestPublicKeyRejectsOversizedKeyBeforeDecode(t *testing.T) {
	// '!' is not valid base64, so only a check made before decoding rejects this key on size.
	encodedKey := strings.Repeat("!", unpaddedEncoding.EncodedLen(convert.MaxPublicKeyPEMSize+1))
	p := &Payload{Optional: map[string]any{publicKey: encodedKey}}
	_, err := p.PublicKey()
	if err == nil {
		t.Fatalf("p.PublicKey(%d-byte encoded key) err = nil, want error", len(encodedKey))
	}
	if strings.Contains(err.Error(), "base64") {
		t.Errorf("p.PublicKey(%d-byte encoded key) err = %q, want a size error raised before base64 decoding", len(encodedKey), err)
	}
}

const verificationCriticalJSON = `"critical":{"identity":{"docker-reference":"us-docker.pkg.dev/confidential-space-images-dev/cs-cosign-tests/base"},"image":{"docker-manifest-digest":"sha256:9494e567c7c44e8b9f8808c1658a47c9b7979ef3cceef10f48754fc2706802ba"},"type":"cosign container image signature"}`

func TestUnmarshalVerificationPayloadOptional(t *testing.T) {
	pub := `"dev.cosignproject.cosign/pub":"` + encodedPublicKey + `"`
	sigAlg := `"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"`
	pubVal := encodedPublicKey
	sigAlgVal := "ECDSA_P256_SHA256"
	both := &verificationOptional{PublicKey: &pubVal, SigAlg: &sigAlgVal}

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
			name:     "non_string_pub",
			optional: `,"optional":{"dev.cosignproject.cosign/pub":{"k":"v"},` + sigAlg + `}`,
			wantErr:  true,
		},
		{
			name:     "non_string_sigalg",
			optional: `,"optional":{` + pub + `,"dev.cosignproject.cosign/sigalg":123}`,
			wantErr:  true,
		},
		{
			name:     "duplicate_key_last_value_wins",
			optional: `,"optional":{` + pub + `,"dev.cosignproject.cosign/pub":null,` + sigAlg + `}`,
			want:     &verificationOptional{SigAlg: &sigAlgVal},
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
			name:     "non_object_optional_array",
			optional: `,"optional":["not","an","object"]`,
			wantErr:  true,
		},
		{
			name:     "non_object_optional_number",
			optional: `,"optional":123`,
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
			if diff := cmp.Diff(tc.want, got.Optional); diff != "" {
				t.Errorf("unmarshalVerificationPayload() Optional diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestUnmarshalVerificationPayloadSkipsUnknownOptionalFieldsWithoutAllocating(t *testing.T) {
	const numElements = 1 << 18
	raw := []byte(`{` + verificationCriticalJSON + `,"optional":{"dev.cosignproject.cosign/pub":"` + encodedPublicKey + `","custom/large":[{}` + strings.Repeat(`,{}`, numElements-1) + `],"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"}}`)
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
	// Decoding into map[string]any allocates > numElements objects; skipping
	// unknown fields must stay far below that even in unoptimized (-c dbg) builds.
	const maxAllocs = 1000
	if allocs > maxAllocs {
		t.Errorf("unmarshalVerificationPayload() of %d-byte payload: %v allocs/run, want <= %d", len(raw), allocs, maxAllocs)
	}
}

func BenchmarkUnmarshalVerificationPayload(b *testing.B) {
	raw := []byte(`{` + verificationCriticalJSON + `,"optional":{"dev.cosignproject.cosign/pub":"` + encodedPublicKey + `","custom/large":[{}` + strings.Repeat(`,{}`, 1<<18-1) + `],"dev.cosignproject.cosign/sigalg":"ECDSA_P256_SHA256"}}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := unmarshalVerificationPayload(raw); err != nil {
			b.Fatalf("unmarshalVerificationPayload() failed: %v", err)
		}
	}
}

func TestPayloadErrorsOmitUntrustedValues(t *testing.T) {
	const untrustedMarker = "untrusted-input-marker"
	const untrustedNumber = "31337313373133731337"
	unknownType := []byte(`{"critical":{"type":"` + untrustedMarker + `"}}`)
	testCases := []struct {
		name      string
		call      func() error
		untrusted string
		wantInErr string
	}{
		{
			name: "unknown_critical_type",
			call: func() error {
				_, err := UnmarshalAndValidate(unknownType)
				return err
			},
			untrusted: untrustedMarker,
			wantInErr: "unknown critical type",
		},
		{
			name: "overflowing_number_in_optional",
			call: func() error {
				_, err := UnmarshalAndValidate([]byte(`{"optional":{"k":` + untrustedNumber + `e1000}}`))
				return err
			},
			untrusted: untrustedNumber,
			wantInErr: "invalid Cosign signature payload JSON",
		},
		{
			name: "syntax_error",
			call: func() error {
				_, err := UnmarshalAndValidate([]byte("~"))
				return err
			},
			untrusted: "~",
			wantInErr: "invalid Cosign signature payload JSON",
		},
		{
			name: "verification_unknown_critical_type",
			call: func() error {
				_, err := unmarshalVerificationPayload(unknownType)
				return err
			},
			untrusted: untrustedMarker,
			wantInErr: "unknown critical type",
		},
		{
			name: "verification_syntax_error",
			call: func() error {
				_, err := unmarshalVerificationPayload([]byte("~"))
				return err
			},
			untrusted: "~",
			wantInErr: "invalid Cosign signature payload JSON",
		},
		{
			name: "verification_non_string_public_key",
			call: func() error {
				_, err := unmarshalVerificationPayload([]byte(`{` + verificationCriticalJSON + `,"optional":{"dev.cosignproject.cosign/pub":123}}`))
				return err
			},
			untrusted: "verificationOptional",
			wantInErr: "invalid Cosign signature payload JSON",
		},
		{
			name: "missing_public_key",
			call: func() error {
				payload := &Payload{Critical: Critical{Identity: Identity{DockerReference: untrustedMarker}, Type: criticalType}}
				_, err := payload.PublicKey()
				return err
			},
			untrusted: untrustedMarker,
			wantInErr: "public key not found",
		},
		{
			name: "invalid_base64_public_key",
			call: func() error {
				_, err := decodePublicKey("!!!" + untrustedMarker)
				return err
			},
			untrusted: untrustedMarker,
			wantInErr: "failed to decode public key string as base64",
		},
		{
			name: "unsupported_sig_alg",
			call: func() error {
				_, err := parseSigningAlgorithm(untrustedMarker)
				return err
			},
			untrusted: untrustedMarker,
			wantInErr: "unsupported signing algorithm",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatal("err = nil, want error")
			}
			if strings.Contains(err.Error(), tc.untrusted) {
				t.Errorf("err = %q, must not contain untrusted input %q", err, tc.untrusted)
			}
			if !strings.Contains(err.Error(), tc.wantInErr) {
				t.Errorf("err = %q, want substring %q", err, tc.wantInErr)
			}
		})
	}
}
