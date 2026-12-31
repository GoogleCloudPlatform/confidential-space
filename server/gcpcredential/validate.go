// Package gcpcredential contains functions to validate Google-issued ID tokens.
package gcpcredential

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"math/big"
	"net/http"
	"time"

	
	

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"
)

const googleCAURL = "https://pki.goog/roots.pem"

// See https://pki.goog/faq/#connecting-to-google for more information about Google CAs.
func defaultHTTPClient() (*http.Client, error) {
	resp, err := http.Get(googleCAURL)
	if err != nil {
		return nil, fmt.Errorf("Unable to retrieve Google CAs: %v", err)
	}

	bodyBytes, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("Unable to read response body: %v", err)
	}

	certs := x509.NewCertPool()
	if !certs.AppendCertsFromPEM(bodyBytes) {
		return nil, errors.New("failed to parse Google CA certificates")
	}

	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certs,
				MinVersion: tls.VersionTLS13,
			},
		},
	}, nil
}

// Validate validates each of the provided tokens and returns the credentials
// that have a verified email, in input order. Tokens whose claims are
// unreadable or have an incomplete google.compute_engine claim return an error
// matching ErrInvalidClaims before verified-email filtering; otherwise, tokens
// without a verified email are omitted. If an http.Client is provided, it is
// used to initialize the idtoken validation client.
func Validate(ctx context.Context, client *http.Client, tokens []string, expectedAudience string) ([]Credential, error) {
	if client == nil {
		var err error
		client, err = defaultHTTPClient()
		if err != nil {
			return nil, err
		}
	}

	validatorOptions := []idtoken.ClientOption{
		option.WithoutAuthentication(),
		option.WithHTTPClient(client),
	}

	return ValidateWithOptions(ctx, tokens, expectedAudience, validatorOptions)
}

// ValidateWithOptions validates each of the provided tokens using opts and
// returns the credentials that have a verified email, in input order. Tokens
// whose claims are unreadable or have an incomplete google.compute_engine claim
// return an error matching ErrInvalidClaims before verified-email filtering;
// otherwise, tokens without a verified email are omitted.
func ValidateWithOptions(ctx context.Context, tokens []string, expectedAudience string, opts []idtoken.ClientOption) ([]Credential, error) {
	v, err := NewValidator(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return v.Validate(ctx, tokens, expectedAudience)
}

// Validator validates Google-issued ID tokens. It caches fetched public
// certificates according to their HTTP cache headers. Reuse one Validator
// across requests to avoid refetching them. A Validator is safe for concurrent
// use.
type Validator struct {
	validator *idtoken.Validator
}

// NewValidator returns a Validator that fetches public certificates using
// opts.
func NewValidator(ctx context.Context, opts ...idtoken.ClientOption) (*Validator, error) {
	v, err := idtoken.NewValidator(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating ID token validator: %v", err)
	}
	return &Validator{validator: v}, nil
}

// Validate validates each of the provided tokens and returns the credentials
// that have a verified email, in input order. Tokens whose claims are
// unreadable or have an incomplete google.compute_engine claim return an error
// matching ErrInvalidClaims before verified-email filtering. Otherwise tokens
// without a verified email are omitted. It returns an error if v was not
// created by NewValidator.
func (v *Validator) Validate(ctx context.Context, tokens []string, expectedAudience string) ([]Credential, error) {
	if v == nil || v.validator == nil {
		return nil, errors.New("gcpcredential: Validator is nil or not created by NewValidator")
	}

	validator := func(token string) (map[string]any, error) {
		payload, err := v.validator.Validate(ctx, token, expectedAudience)
		if err != nil {
			return nil, err
		}

		return payload.Claims, nil
	}

	return validateAndParse(tokens, validator)
}

// JWK is a subset of the JSON Web Key (JWK) format.
type JWK struct {
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	E   string `json:"e"`
	N   string `json:"n"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// JWKS is a subset of the JSON Web Key Set (JWKSet) format.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

func rsaPubKey(key JWK) (*rsa.PublicKey, error) {
	decodedN, err := base64.RawURLEncoding.DecodeString(key.N)
	if err != nil {
		return nil, err
	}
	decodedE, err := base64.RawURLEncoding.DecodeString(key.E)
	if err != nil {
		return nil, err
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(decodedN),
		E: int(new(big.Int).SetBytes(decodedE).Int64()),
	}, nil
}

func ecdsaPubKey(key JWK) (*ecdsa.PublicKey, error) {
	decodedX, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, err
	}
	decodedY, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return nil, err
	}

	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(decodedX),
		Y:     new(big.Int).SetBytes(decodedY),
	}, nil
}

// ValidateWithJWKS validates the provided tokens using the provided public keys
// and returns the credentials that have a verified email, in input order.
// Tokens whose claims are unreadable or have an incomplete google.compute_engine
// claim return an error matching ErrInvalidClaims before verified-email
// filtering; otherwise, tokens without a verified email are omitted. It is the
// caller's responsibility to retrieve and provide Google's JWKs
// (https://www.googleapis.com/oauth2/v3/certs).
func ValidateWithJWKS(jwks *JWKS, tokens []string, expectedAudience string) ([]Credential, error) {
	// For JWT validation - finds the JWK that corresponds to the tokens Key ID and parses it into its respective key type.
	keyFunc := func(token *jwt.Token) (any, error) {
		kid, ok := token.Header["kid"]
		if !ok {
			return nil, fmt.Errorf("token missing Key ID")
		}

		for _, k := range jwks.Keys {
			if kid == k.Kid {
				alg, ok := token.Header["alg"]
				if !ok {
					return nil, errors.New("no signing algorithm specified in token")
				}

				switch alg {
				case "RS256":
					return rsaPubKey(k)
				case "ES256":
					return ecdsaPubKey(k)
				default:
					return nil, fmt.Errorf("unsupported signing algorithm %v, expext RS256 or ES256", alg)
				}
			}
		}

		return nil, errors.New("no matching key found")
	}

	// Validates a Google-issued ID token per guidance at https://developers.google.com/identity/sign-in/web/backend-auth#verify-the-integrity-of-the-id-token.
	validator := func(token string) (map[string]any, error) {
		// Check the signature.
		claims := jwt.MapClaims{}
		_, err := jwt.ParseWithClaims(token, claims, keyFunc)
		if err != nil {
			return nil, err
		}

		// Check the audience.
		audience := claims["aud"]
		if audience != expectedAudience {
			return nil, fmt.Errorf("unexpected audience: %v, token %s", audience, token)
		}

		// Check the issuer.
		issuer := claims["iss"]
		if issuer != "accounts.google.com" && issuer != "https://accounts.google.com" {
			return nil, fmt.Errorf("invalid issuer: %v, token %s", issuer, token)
		}

		// Check the expiration.
		// Numbers need to be converted to float64 first to avoid panicking (https://stackoverflow.com/a/29690346).
		exp, ok := claims["exp"].(float64)
		if !ok {
			return nil, errors.New("unable to convert exp claim to float64")
		}

		if time.Now().Unix() > int64(exp) {
			return nil, errors.New("token is expired")
		}

		return claims, nil
	}

	return validateAndParse(tokens, validator)
}

// ErrInvalidClaims is returned when an ID token passes signature, audience,
// issuer, and expiration validation, but its email, email_verified, or
// google.compute_engine claims are unreadable or incomplete.
var ErrInvalidClaims = errors.New("invalid ID token claims")

// Credential is the identity that a validated Google ID token asserts.
type Credential struct {
	// Email is the verified email of the service account.
	Email string
	// Instance is the Compute Engine VM that the token was issued to. It is
	// the zero Instance if the token has no google.compute_engine claim.
	Instance Instance
}

// Instance identifies a Compute Engine VM by its instance ID and project
// number. It is comparable. The zero Instance identifies no VM.
type Instance struct {
	id, projectNumber uint64
}

// NewInstance returns the Instance with the given instance ID and project
// number. It returns an error if either is zero.
func NewInstance(id, projectNumber uint64) (Instance, error) {
	if id == 0 || projectNumber == 0 {
		return Instance{}, fmt.Errorf("instance ID %d and project number %d must both be nonzero", id, projectNumber)
	}
	return Instance{id: id, projectNumber: projectNumber}, nil
}

// IsValid reports whether i identifies a VM.
func (i Instance) IsValid() bool {
	return i != Instance{}
}

// ID returns the Compute Engine instance ID, or 0 for the zero Instance.
func (i Instance) ID() uint64 {
	return i.id
}

// ProjectNumber returns the Compute Engine project number, or 0 for the zero Instance.
func (i Instance) ProjectNumber() uint64 {
	return i.projectNumber
}

type validationFunc func(token string) (map[string]any, error)

// maxTokenLen is the largest ID token, in bytes, that is passed to a validator.
// Google-issued ID tokens carry a small, fixed set of claims and are around
// 1 KB, so valid tokens stay far below this limit.
const maxTokenLen = 16 * 1024

func validateAndParse(tokens []string, validator validationFunc) ([]Credential, error) {
	var creds []Credential
	for i, token := range tokens {
		// Check the size before parsing: the validators split the whole token.
		if len(token) > maxTokenLen {
			return nil, fmt.Errorf("Error validating token in position %v: token is %d bytes, the limit is %d", i, len(token), maxTokenLen)
		}

		claims, err := validator(token)
		if err != nil {
			return nil, fmt.Errorf("Error validating token in position %v: %v", i, err)
		}

		cred, ok, err := parseCredential(claims)
		if err != nil {
			return nil, fmt.Errorf("validating token at position %d: %w", i, err)
		}
		if !ok {
			fmt.Printf("ID token in position %v has no verified email claim\n", i)
			continue
		}

		creds = append(creds, cred)
	}

	return creds, nil
}

// parseCredential converts the claims of a verified ID token into a
// Credential. It reports false if the token asserts no verified email.
func parseCredential(claims map[string]any) (Credential, bool, error) {
	c, err := parseEmailClaims(claims)
	if err != nil {
		return Credential{}, false, fmt.Errorf("%w: %v", ErrInvalidClaims, err)
	}
	var instance Instance
	if ce := c.Google.ComputeEngine; ce != nil {
		instance, err = NewInstance(ce.InstanceID, ce.ProjectNumber)
		if err != nil {
			return Credential{}, false, fmt.Errorf("%w: google.compute_engine claim: %v", ErrInvalidClaims, err)
		}
	}
	if c.Email == "" || !c.EmailVerified {
		return Credential{}, false, nil
	}
	return Credential{Email: c.Email, Instance: instance}, true, nil
}

// parseEmailClaims re-encodes the JWT claims map as JSON to decode it into emailClaims.
func parseEmailClaims(mapClaims map[string]any) (*emailClaims, error) {
	data, err := json.Marshal(mapClaims)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}
	claims := &emailClaims{}
	if err = json.Unmarshal(data, claims); err != nil {
		return nil, fmt.Errorf("failed to unmarshal claims: %w", err)
	}
	return claims, nil
}

// The subset of claims we care about in Google-issued OpenID tokens.
// Full claims documented at:
//
//	https://cloud.google.com/compute/docs/instances/verifying-instance-identity#payload
//	https://developers.google.com/identity/protocols/oauth2/openid-connect
type emailClaims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Google        struct {
		ComputeEngine *struct {
			InstanceID uint64 `json:"instance_id,string"`
			// project_number passes through float64 in map[string]any, which is
			// exact for integers up to 2^53 (far above GCP project numbers).
			ProjectNumber uint64 `json:"project_number"`
		} `json:"compute_engine"`
	} `json:"google"`
}
