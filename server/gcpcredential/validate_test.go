package gcpcredential

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/ioutil"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"
)

const testAudience = "testaud"
const testKeyID = "testkid"

type jwkInfo = map[string]any

// Generates and returns an RSA256 private key and associated JWK.
func testRSASigner(t *testing.T, keyID string) (*rsa.PrivateKey, JWK) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Error generating test key: %v", err)
	}

	jwk := JWK{
		Alg: "RS256",
		Kid: keyID,
		N:   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}

	return key, jwk
}

// Generates and returns a JWT token with the provided claims, audience, and signed by the provided key.
func testGCPCredential(t *testing.T, claims *emailClaims, aud, keyID string, signer *rsa.PrivateKey) string {
	t.Helper()

	return testSignedToken(t, jwt.MapClaims{
		"aud":            aud,
		"iss":            "accounts.google.com",
		"exp":            time.Now().Unix() + 60,
		"email":          claims.Email,
		"email_verified": claims.EmailVerified,
	}, keyID, signer)
}

func testSignedToken(t *testing.T, jwtClaims jwt.MapClaims, keyID string, signer *rsa.PrivateKey) string {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwtClaims)
	token.Header = map[string]any{
		"kid": keyID,
		"alg": "RS256",
	}
	tokenString, err := token.SignedString(signer)
	if err != nil {
		t.Fatalf("Error generating token for %v: %v", jwtClaims, err)
	}

	return tokenString
}

type jwkFetcher struct {
	jwkFunc func(req *http.Request) *http.Response
}

func (t *jwkFetcher) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.jwkFunc(req), nil
}

func jwkFetchFunc(t *testing.T, jwks *JWKS) func(req *http.Request) *http.Response {
	t.Helper()
	return func(req *http.Request) *http.Response {
		respBytes, err := json.Marshal(jwks)
		if err != nil {
			t.Fatalf("Unable to marshal server response: %v", err)
		}

		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       ioutil.NopCloser(bytes.NewBuffer(respBytes)),
		}
	}
}

func TestValidateWithMultipleSigners(t *testing.T) {
	signerA, jwkA := testRSASigner(t, testKeyID+"A")
	signerB, jwkB := testRSASigner(t, testKeyID+"B")
	jwks := &JWKS{[]JWK{jwkA, jwkB}}

	want := []Credential{
		{Email: "tokenA@test.com"},
		{Email: "tokenB@test.com"},
	}
	testTokens := []string{
		testGCPCredential(t, &emailClaims{Email: want[0].Email, EmailVerified: true}, testAudience, testKeyID+"A", signerA),
		testGCPCredential(t, &emailClaims{Email: want[1].Email, EmailVerified: true}, testAudience, testKeyID+"B", signerB),
	}

	// Returns a hardcoded JWK for token validation.
	validatorClient := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}

	// Validate.
	got, err := Validate(t.Context(), validatorClient, testTokens, testAudience)
	if err != nil {
		t.Fatalf("Validate error %v", err)
	}

	if !slices.Equal(got, want) {
		t.Errorf("Validate() = %v, want %v", got, want)
	}

	// ValidateWithJWKS.
	got, err = ValidateWithJWKS(jwks, testTokens, testAudience)
	if err != nil {
		t.Fatalf("ValidateWithJWKS error %v", err)
	}

	if !slices.Equal(got, want) {
		t.Errorf("ValidateWithJWKS() = %v, want %v", got, want)
	}
}

func TestValidateFailsWithInvalidToken(t *testing.T) {
	_, jwk := testRSASigner(t, testKeyID)
	jwks := &JWKS{[]JWK{jwk}}

	// Returns a hardcoded JWK for token validation.
	validatorClient := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}

	// Validate.
	if _, err := Validate(t.Context(), validatorClient, []string{"fake.test.token"}, testAudience); err == nil {
		t.Errorf("Validate returned successfully, expected error")
	}

	// ValidateWithJWKS.
	if _, err := ValidateWithJWKS(jwks, []string{"fake.test.token"}, testAudience); err == nil {
		t.Errorf("ValidateWithJWKS returned successfully, expected error")
	}
}

func TestValidateFailsWithOversizedToken(t *testing.T) {
	signer, jwk := testRSASigner(t, testKeyID)
	jwks := &JWKS{[]JWK{jwk}}

	// Correctly signed, so the token is only rejected because of its size.
	claims := &emailClaims{Email: strings.Repeat("a", maxTokenLen) + "@test.com", EmailVerified: true}
	tokens := []string{testGCPCredential(t, claims, testAudience, testKeyID, signer)}

	// Returns a hardcoded JWK for token validation.
	validatorClient := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}
	validatorOpts := []idtoken.ClientOption{
		option.WithoutAuthentication(),
		option.WithHTTPClient(validatorClient),
	}

	if creds, err := Validate(t.Context(), validatorClient, tokens, testAudience); err == nil {
		t.Errorf("Validate with a %d byte token returned %d credentials and no error, want error", len(tokens[0]), len(creds))
	}

	if creds, err := ValidateWithOptions(t.Context(), tokens, testAudience, validatorOpts); err == nil {
		t.Errorf("ValidateWithOptions with a %d byte token returned %d credentials and no error, want error", len(tokens[0]), len(creds))
	}

	if creds, err := ValidateWithJWKS(jwks, tokens, testAudience); err == nil {
		t.Errorf("ValidateWithJWKS with a %d byte token returned %d credentials and no error, want error", len(tokens[0]), len(creds))
	}
}

func TestValidation(t *testing.T) {
	signer, jwk := testRSASigner(t, testKeyID)
	jwks := &JWKS{[]JWK{jwk}}

	// Returns a hardcoded JWK for token validation.
	validatorClient := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}

	testcases := []struct {
		name        string
		tokenClaims []*emailClaims
		want        []Credential
	}{
		{
			name: "Valid tokens",
			tokenClaims: []*emailClaims{
				&emailClaims{Email: "goodtoken@test.com", EmailVerified: true},
				&emailClaims{Email: "alsoagoodtoken@test.com", EmailVerified: true},
			},
			want: []Credential{
				{Email: "goodtoken@test.com"},
				{Email: "alsoagoodtoken@test.com"},
			},
		},
		{
			name: "No email claim",
			tokenClaims: []*emailClaims{
				&emailClaims{Email: "goodtoken@test.com", EmailVerified: true},
				&emailClaims{Email: "", EmailVerified: true},
			},
			want: []Credential{
				{Email: "goodtoken@test.com"},
			},
		},
		{
			name: "Email unverified",
			tokenClaims: []*emailClaims{
				&emailClaims{Email: "goodtoken@test.com", EmailVerified: true},
				&emailClaims{Email: "badtoken@test.com", EmailVerified: false},
			},
			want: []Credential{
				{Email: "goodtoken@test.com"},
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			tokens := make([]string, len(tc.tokenClaims))
			for i, claims := range tc.tokenClaims {
				tokens[i] = testGCPCredential(t, claims, testAudience, testKeyID, signer)
			}

			// Validate.
			got, err := Validate(t.Context(), validatorClient, tokens, testAudience)
			if err != nil {
				t.Fatalf("Validate error %v", err)
			}

			if !slices.Equal(got, tc.want) {
				t.Errorf("Validate() = %v, want %v", got, tc.want)
			}

			// ValidateWithJWKS.
			got, err = ValidateWithJWKS(jwks, tokens, testAudience)
			if err != nil {
				t.Fatalf("ValidateWithJWKS error %v", err)
			}

			if !slices.Equal(got, tc.want) {
				t.Errorf("ValidateWithJWKS() = %v, want %v", got, tc.want)
			}

		})
	}
}

func TestValidateWithECDSASigner(t *testing.T) {
	// Create ECDSA signing key and JWK.
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Error generating ECDSA signing key: %v", err)
	}

	jwks := &JWKS{[]JWK{
		{
			Alg: "ES256",
			Kid: testKeyID,
			X:   base64.RawURLEncoding.EncodeToString(signer.X.Bytes()),
			Y:   base64.RawURLEncoding.EncodeToString(signer.Y.Bytes()),
		},
	}}

	// Create ECDSA-signed token.
	want := []Credential{{Email: "tokenA@test.com"}}

	jwtClaims := jwt.MapClaims{
		"aud":            testAudience,
		"iss":            "accounts.google.com",
		"exp":            time.Now().Unix() + 60,
		"email":          want[0].Email,
		"email_verified": true,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwtClaims)
	token.Header = map[string]any{
		"kid": testKeyID,
		"alg": "ES256",
	}

	tokenString, err := token.SignedString(signer)
	if err != nil {
		t.Fatalf("Error generating token: %v", err)
	}

	testTokens := []string{tokenString}

	// Returns a hardcoded JWK for token validation.
	validatorClient := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}

	// Validate.
	got, err := Validate(t.Context(), validatorClient, testTokens, testAudience)
	if err != nil {
		t.Fatalf("Validate error %v", err)
	}

	if !slices.Equal(got, want) {
		t.Errorf("Validate() = %v, want %v", got, want)
	}

	// ValidateWithJWKS.
	got, err = ValidateWithJWKS(jwks, testTokens, testAudience)
	if err != nil {
		t.Fatalf("ValidateWithJWKS error %v", err)
	}

	if !slices.Equal(got, want) {
		t.Errorf("ValidateWithJWKS() = %v, want %v", got, want)
	}
}

func TestValidateWithOptions(t *testing.T) {
	signerA, jwkA := testRSASigner(t, testKeyID+"A")
	signerB, jwkB := testRSASigner(t, testKeyID+"B")
	jwks := &JWKS{[]JWK{jwkA, jwkB}}

	want := []Credential{
		{Email: "tokenA@test.com"},
		{Email: "tokenB@test.com"},
	}
	testTokens := []string{
		testGCPCredential(t, &emailClaims{Email: want[0].Email, EmailVerified: true}, testAudience, testKeyID+"A", signerA),
		testGCPCredential(t, &emailClaims{Email: want[1].Email, EmailVerified: true}, testAudience, testKeyID+"B", signerB),
	}

	// Returns a hardcoded JWK for token validation.
	validatorClient := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}
	validatorOpts := []idtoken.ClientOption{
		option.WithoutAuthentication(),
		option.WithHTTPClient(validatorClient),
	}

	got, err := ValidateWithOptions(t.Context(), testTokens, testAudience, validatorOpts)
	if err != nil {
		t.Fatalf("ValidateWithOptions(%v, %q, %v) returned an unexpected error: %v", testTokens, testAudience, validatorOpts, err)
	}

	if !slices.Equal(got, want) {
		t.Errorf("ValidateWithOptions() = %v, want %v", got, want)
	}
}

func TestValidatorReuseCachesCertificates(t *testing.T) {
	signer, jwk := testRSASigner(t, testKeyID)
	fetchJWKS := jwkFetchFunc(t, &JWKS{[]JWK{jwk}})
	fetches := 0
	client := &http.Client{Transport: &jwkFetcher{func(req *http.Request) *http.Response {
		fetches++
		resp := fetchJWKS(req)
		resp.Header.Set("Cache-Control", "max-age=3600")
		return resp
	}}}
	v, err := NewValidator(t.Context(), option.WithoutAuthentication(), option.WithHTTPClient(client))
	if err != nil {
		t.Fatalf("NewValidator() failed: %v", err)
	}
	tokenA := testGCPCredential(t, &emailClaims{Email: "tokenA@test.com", EmailVerified: true}, testAudience, testKeyID, signer)
	tokenB := testGCPCredential(t, &emailClaims{Email: "tokenB@test.com", EmailVerified: true}, testAudience, testKeyID, signer)

	gotA, err := v.Validate(t.Context(), []string{tokenA}, testAudience)
	if err != nil {
		t.Fatalf("Validate(tokenA) failed: %v", err)
	}
	gotB, err := v.Validate(t.Context(), []string{tokenB}, testAudience)
	if err != nil {
		t.Fatalf("Validate(tokenB) failed: %v", err)
	}

	if diff := cmp.Diff([]Credential{{Email: "tokenA@test.com"}}, gotA, cmp.AllowUnexported(Instance{})); diff != "" {
		t.Errorf("Validate(tokenA) diff (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]Credential{{Email: "tokenB@test.com"}}, gotB, cmp.AllowUnexported(Instance{})); diff != "" {
		t.Errorf("Validate(tokenB) diff (-want +got):\n%s", diff)
	}
	if fetches != 1 {
		t.Errorf("Validate(tokenA) + Validate(tokenB) JWKS fetches = %d, want 1", fetches)
	}
}

func TestValidatorNotCreatedByNewValidatorFails(t *testing.T) {
	signer, _ := testRSASigner(t, testKeyID)
	token := testGCPCredential(t, &emailClaims{Email: "vm@test.com", EmailVerified: true}, testAudience, testKeyID, signer)

	testcases := []struct {
		name string
		v    *Validator
	}{
		{name: "nil", v: nil},
		{name: "zero_value", v: &Validator{}},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.v.Validate(t.Context(), []string{token}, testAudience); err == nil {
				t.Errorf("(%s).Validate(token) = (%v, nil), want error", tc.name, got)
			}
		})
	}
}

func TestNewInstance(t *testing.T) {
	testcases := []struct {
		name          string
		id            uint64
		projectNumber uint64
		wantErr       bool
	}{
		{name: "valid", id: 7123456789012345678, projectNumber: 123456789012},
		{name: "zero_id", id: 0, projectNumber: 123456789012, wantErr: true},
		{name: "zero_project_number", id: 7123456789012345678, projectNumber: 0, wantErr: true},
		{name: "both_zero", id: 0, projectNumber: 0, wantErr: true},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewInstance(tc.id, tc.projectNumber)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NewInstance(%d, %d) = %v, nil; want error", tc.id, tc.projectNumber, got)
				}
				if got != (Instance{}) {
					t.Errorf("NewInstance(%d, %d) returned non-zero Instance %v on error", tc.id, tc.projectNumber, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewInstance(%d, %d) unexpected error: %v", tc.id, tc.projectNumber, err)
			}
			if !got.IsValid() || got.ID() != tc.id || got.ProjectNumber() != tc.projectNumber {
				t.Errorf("NewInstance(%d, %d) = (valid=%v, id=%d, project=%d), want (valid=true, id=%d, project=%d)", tc.id, tc.projectNumber, got.IsValid(), got.ID(), got.ProjectNumber(), tc.id, tc.projectNumber)
			}
		})
	}
}

func TestParseCredential(t *testing.T) {
	wantInstance, err := NewInstance(7123456789012345678, 123456789012)
	if err != nil {
		t.Fatalf("NewInstance() unexpected error: %v", err)
	}

	testcases := []struct {
		name    string
		claims  map[string]any
		want    Credential
		wantOK  bool
		wantErr bool
	}{
		{
			name: "full_format_token",
			claims: map[string]any{
				"email":          "vm@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id":    "7123456789012345678",
						"instance_name":  "test-instance",
						"project_id":     "test-project",
						"project_number": float64(123456789012),
						"zone":           "us-central1-a",
					},
				},
			},
			want:   Credential{Email: "vm@test.com", Instance: wantInstance},
			wantOK: true,
		},
		{
			name: "no_google_claim",
			claims: map[string]any{
				"email":          "impersonated@test.com",
				"email_verified": true,
			},
			want:   Credential{Email: "impersonated@test.com"},
			wantOK: true,
		},
		{
			name: "google_without_compute_engine",
			claims: map[string]any{
				"email":          "org@test.com",
				"email_verified": true,
				"google": map[string]any{
					"organization_number": float64(987654321),
				},
			},
			want:   Credential{Email: "org@test.com"},
			wantOK: true,
		},
		{
			name: "compute_engine_null",
			claims: map[string]any{
				"email":          "null@test.com",
				"email_verified": true,
				"google":         map[string]any{"compute_engine": nil},
			},
			want:   Credential{Email: "null@test.com"},
			wantOK: true,
		},
		{
			name: "missing_email",
			claims: map[string]any{
				"email_verified": true,
			},
			wantOK: false,
		},
		{
			name: "unverified_email",
			claims: map[string]any{
				"email":          "unverified@test.com",
				"email_verified": false,
			},
			wantOK: false,
		},
		{
			name: "project_number_only_compute_engine",
			claims: map[string]any{
				"email":          "redacted@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"project_number": float64(123456789012),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "incomplete_compute_engine_unverified_email",
			claims: map[string]any{
				"email":          "unverified-redacted@test.com",
				"email_verified": false,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"project_number": float64(123456789012),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "empty_compute_engine_object",
			claims: map[string]any{
				"email":          "empty@test.com",
				"email_verified": true,
				"google":         map[string]any{"compute_engine": map[string]any{}},
			},
			wantErr: true,
		},
		{
			name: "zero_instance_id",
			claims: map[string]any{
				"email":          "zero-id@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id":    "0",
						"project_number": float64(123456789012),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "numeric_instance_id",
			claims: map[string]any{
				"email":          "num-id@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id":    float64(7123456789012345678),
						"project_number": float64(123456789012),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "missing_project_number",
			claims: map[string]any{
				"email":          "no-proj@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id": "7123456789012345678",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "zero_project_number",
			claims: map[string]any{
				"email":          "zero-proj@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id":    "7123456789012345678",
						"project_number": float64(0),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "string_project_number",
			claims: map[string]any{
				"email":          "str-proj@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id":    "7123456789012345678",
						"project_number": "123456789012",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "non_object_google_claim",
			claims: map[string]any{
				"email":          "bad-google@test.com",
				"email_verified": true,
				"google":         "not-an-object",
			},
			wantErr: true,
		},
		{
			name: "non_string_email_claim",
			claims: map[string]any{
				"email":          12345,
				"email_verified": true,
			},
			wantErr: true,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := parseCredential(tc.claims)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidClaims) {
					t.Fatalf("parseCredential(%v) = (%v, %v, %v), want error matching %v", tc.claims, got, ok, err, ErrInvalidClaims)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCredential(%v) unexpected error: %v", tc.claims, err)
			}
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("parseCredential(%v) = (%v, %v), want (%v, %v)", tc.claims, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func allValidators() []struct {
	name     string
	validate func(t *testing.T, jwk JWK, tokens []string) ([]Credential, error)
} {
	return []struct {
		name     string
		validate func(t *testing.T, jwk JWK, tokens []string) ([]Credential, error)
	}{
		{
			name: "Validate",
			validate: func(t *testing.T, jwk JWK, tokens []string) ([]Credential, error) {
				t.Helper()
				jwks := &JWKS{[]JWK{jwk}}
				client := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}
				return Validate(t.Context(), client, tokens, testAudience)
			},
		},
		{
			name: "ValidateWithOptions",
			validate: func(t *testing.T, jwk JWK, tokens []string) ([]Credential, error) {
				t.Helper()
				jwks := &JWKS{[]JWK{jwk}}
				client := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}
				opts := []idtoken.ClientOption{
					option.WithoutAuthentication(),
					option.WithHTTPClient(client),
				}
				return ValidateWithOptions(t.Context(), tokens, testAudience, opts)
			},
		},
		{
			name: "ValidateWithJWKS",
			validate: func(t *testing.T, jwk JWK, tokens []string) ([]Credential, error) {
				t.Helper()
				jwks := &JWKS{[]JWK{jwk}}
				return ValidateWithJWKS(jwks, tokens, testAudience)
			},
		},
		{
			name: "Validator.Validate",
			validate: func(t *testing.T, jwk JWK, tokens []string) ([]Credential, error) {
				t.Helper()
				jwks := &JWKS{[]JWK{jwk}}
				client := &http.Client{Transport: &jwkFetcher{jwkFetchFunc(t, jwks)}}
				v, err := NewValidator(t.Context(), option.WithoutAuthentication(), option.WithHTTPClient(client))
				if err != nil {
					t.Fatalf("NewValidator() failed: %v", err)
				}
				return v.Validate(t.Context(), tokens, testAudience)
			},
		},
	}
}

func TestValidateReturnsInstance(t *testing.T) {
	wantInstance, err := NewInstance(7123456789012345678, 123456789012)
	if err != nil {
		t.Fatalf("NewInstance() unexpected error: %v", err)
	}

	for _, v := range allValidators() {
		t.Run(v.name, func(t *testing.T) {
			signer, jwk := testRSASigner(t, testKeyID)
			vmToken := testSignedToken(t, jwt.MapClaims{
				"aud":            testAudience,
				"iss":            "accounts.google.com",
				"exp":            time.Now().Unix() + 60,
				"email":          "vm@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{
						"instance_id":    "7123456789012345678",
						"instance_name":  "test-instance",
						"project_id":     "test-project",
						"project_number": 123456789012,
						"zone":           "us-central1-a",
					},
				},
			}, testKeyID, signer)
			noGoogleToken := testGCPCredential(t, &emailClaims{Email: "impersonated@test.com", EmailVerified: true}, testAudience, testKeyID, signer)
			want := []Credential{
				{Email: "vm@test.com", Instance: wantInstance},
				{Email: "impersonated@test.com"},
			}

			got, err := v.validate(t, jwk, []string{vmToken, noGoogleToken})
			if err != nil {
				t.Fatalf("%s(vm and impersonated tokens) unexpected error: %v", v.name, err)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%s(vm and impersonated tokens) = %v, want %v", v.name, got, want)
			}
			if !got[0].Instance.IsValid() {
				t.Errorf("%s(vm token).Instance.IsValid() = false, want true", v.name)
			}
			if got[1].Instance.IsValid() {
				t.Errorf("%s(impersonated token).Instance.IsValid() = true, want false", v.name)
			}
		})
	}
}

func TestValidateRejectsIncompleteComputeEngineClaim(t *testing.T) {
	for _, v := range allValidators() {
		t.Run(v.name, func(t *testing.T) {
			signer, jwk := testRSASigner(t, testKeyID)
			token := testSignedToken(t, jwt.MapClaims{
				"aud":            testAudience,
				"iss":            "accounts.google.com",
				"exp":            time.Now().Unix() + 60,
				"email":          "bad@test.com",
				"email_verified": true,
				"google": map[string]any{
					"compute_engine": map[string]any{},
				},
			}, testKeyID, signer)

			got, err := v.validate(t, jwk, []string{token})
			if !errors.Is(err, ErrInvalidClaims) {
				t.Fatalf("%s(empty compute_engine claim) = (%v, %v), want error matching %v", v.name, got, err, ErrInvalidClaims)
			}
		})
	}
}

func TestValidateNonClaimsErrorsNotErrInvalidClaims(t *testing.T) {
	signer, jwk := testRSASigner(t, testKeyID)
	wrongSigner, _ := testRSASigner(t, testKeyID)

	testcases := []struct {
		name  string
		token string
	}{
		{
			name:  "bad_signature",
			token: testGCPCredential(t, &emailClaims{Email: "vm@test.com", EmailVerified: true}, testAudience, testKeyID, wrongSigner),
		},
		{
			name:  "wrong_audience",
			token: testGCPCredential(t, &emailClaims{Email: "vm@test.com", EmailVerified: true}, "other-audience", testKeyID, signer),
		},
		{
			name:  "oversized_token",
			token: testGCPCredential(t, &emailClaims{Email: strings.Repeat("a", maxTokenLen) + "@test.com", EmailVerified: true}, testAudience, testKeyID, signer),
		},
	}

	for _, v := range allValidators() {
		t.Run(v.name, func(t *testing.T) {
			for _, tc := range testcases {
				t.Run(tc.name, func(t *testing.T) {
					got, err := v.validate(t, jwk, []string{tc.token})
					if err == nil {
						t.Fatalf("%s(%s) = (%v, nil), want error", v.name, tc.name, got)
					}
					if errors.Is(err, ErrInvalidClaims) {
						t.Errorf("%s(%s) returned error %v matching %v, want non-claims error", v.name, tc.name, err, ErrInvalidClaims)
					}
				})
			}
		})
	}
}

func TestParseClaims(t *testing.T) {
	expectedClaims := &emailClaims{
		Email:         "test@googleserviceaccount.com",
		EmailVerified: true,
	}

	payload := &idtoken.Payload{
		Claims: map[string]any{
			"email":          expectedClaims.Email,
			"email_verified": expectedClaims.EmailVerified,
		},
	}

	claims, err := parseEmailClaims(payload.Claims)
	if err != nil {
		t.Fatalf("parseClaims returned error %v", err)
	}

	if diff := cmp.Diff(claims, expectedClaims); diff != "" {
		t.Errorf("parseClaims(payload) = %v, want %v", claims, expectedClaims)
	}
}
