// Package cnsa is the single source for Talos's CNSA-2.0-aligned
// algorithm choices. Talos controls both ends of every surface here
// (derived JWTs, admin mTLS, internal TLS), so the future-first rule
// resolves to the CNSA algorithm only, with no standard fallback and
// no middle parameter set.
package cnsa

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// SignatureAlgorithm is the only JOSE signing algorithm Talos offers
// or accepts: ML-DSA-87 (FIPS 204, AKP JWK per RFC 9964), pure
// signatures only.
const SignatureAlgorithm = "ML-DSA-87"

// JOSEAlgorithm is SignatureAlgorithm as a go-jose algorithm.
const JOSEAlgorithm = jose.MLDSA87

// SignatureParameters returns the ML-DSA-87 parameter set.
func SignatureParameters() mldsa.Parameters { return mldsa.MLDSA87() }

// GenerateSigningKey generates a new ML-DSA-87 signing key.
func GenerateSigningKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(SignatureParameters())
}

// IsSigningKey reports whether key is an ML-DSA-87 public or private
// key. Every other key type or parameter set is rejected fail-closed.
func IsSigningKey(key any) bool {
	switch k := key.(type) {
	case *mldsa.PublicKey:
		return k != nil && k.Parameters() == SignatureParameters()
	case *mldsa.PrivateKey:
		return k != nil && k.PublicKey().Parameters() == SignatureParameters()
	default:
		return false
	}
}

// InternalTLSGroups is the only key-establishment group offered on
// Klawu-controlled TLS (admin mTLS, CLI client): pure ML-KEM-1024.
func InternalTLSGroups() []tls.CurveID { return []tls.CurveID{tls.MLKEM1024} }

// TransitionalTLSGroups is for internal peers whose TLS stack cannot
// do pure ML-KEM-1024 yet (for example Redis/OpenSSL): pure ML-KEM-1024
// first, SecP384r1MLKEM1024 transitional hybrid second. Nothing weaker
// is offered.
func TransitionalTLSGroups() []tls.CurveID {
	return []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024}
}

var (
	// ErrNoLeafCertificate is returned when a certificate has no leaf.
	ErrNoLeafCertificate = errors.New("certificate has no leaf")
	// ErrLeafNotMLDSA87 is returned when a leaf key is not ML-DSA-87.
	ErrLeafNotMLDSA87 = errors.New("leaf certificate public key is not ML-DSA-87")
)

// ValidateLeafCertificate fails closed unless cert's leaf public key
// is ML-DSA-87. Internal peers (core, marketplace-data,
// marketplace-control) require Talos to serve and present ML-DSA-87
// leaves over pure ML-KEM-1024, and Talos requires the same of them.
func ValidateLeafCertificate(cert tls.Certificate) error {
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return ErrNoLeafCertificate
		}
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse leaf certificate: %w", err)
		}
		leaf = parsed
	}
	if !IsSigningKey(leaf.PublicKey) {
		return ErrLeafNotMLDSA87
	}
	return nil
}
