package gcpcredential

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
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

	now := time.Now().Unix()

	jwtClaims := jwt.MapClaims{
		"aud":            aud,
		"iss":            "accounts.google.com",
		"exp":            now + 60,
		"email":          claims.Email,
		"email_verified": claims.EmailVerified,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwtClaims)
	token.Header = map[string]any{
		"kid": keyID,
		"alg": "RS256",
	}
	tokenString, err := token.SignedString(signer)
	if err != nil {
		t.Fatalf("Error generating token for %v: %v", claims, err)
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
	got, err := Validate(context.Background(), validatorClient, testTokens, testAudience)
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
