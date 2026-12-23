package cmd

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/go-jose/go-jose/v4"
	"github.com/spf13/cobra"
)

// newJWKCmd creates the jwk command group for generating JWK/JWKS files.
func newJWKCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "jwk",
		Short: "Generate JSON Web Keys (JWK/JWKS)",
		Long: `Generate cryptographic keys in JSON Web Key (JWK) format.
Supports ML-DSA-44 (derived-token signing) and HMAC algorithms.
Classical EdDSA/ECDSA/RSA generation was removed in the PQ Phase 1
pass: derived JWTs are ML-DSA-44 only.`,
	}

	cmd.AddCommand(newJWKGenerateCmd())
	cmd.AddCommand(newGetJWKSCmd())

	return cmd
}

// newJWKGenerateCmd creates the generate command with subcommands for each algorithm.
func newJWKGenerateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a new JWK key",
		Long:  `Generate a new cryptographic key in JWK format for signing or encryption.`,
	}

	cmd.AddCommand(newJWKGenerateMLDSACmd())
	cmd.AddCommand(newJWKGenerateHMACCmd())

	return cmd
}

// Common flags for all key generation commands.
type jwkGenerateFlags struct {
	kid        string
	use        string
	output     string
	publicOnly bool
	jwks       bool
}

// newJWKGenerateMLDSACmd creates the command for generating ML-DSA-44 keys.
func newJWKGenerateMLDSACmd() *cobra.Command {
	var flags jwkGenerateFlags

	cmd := &cobra.Command{
		Use:     "ml-dsa-44",
		Aliases: []string{"mldsa"},
		Short:   "Generate an ML-DSA-44 key pair",
		Long: `Generate an ML-DSA-44 key pair (FIPS 204) as an AKP JWK (RFC 9964).
This is the derived-token signing key format Talos loads from
credentials.derived_tokens.jwt.signing_keys.urls.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				return errors.Wrap(err, "generate ML-DSA-44 key pair")
			}
			key := jose.JSONWebKey{
				Key:       priv,
				Algorithm: string(jose.MLDSA44),
				Use:       cmpUse(flags.use),
			}
			if err := setKeyID(&key, flags.kid); err != nil {
				return err
			}
			if flags.publicOnly {
				key = key.Public()
			}
			return outputJWK(cmd, key, flags)
		},
	}

	cmd.Example = `  # Generate with auto-generated key ID
  {{ .CommandPath }} -o signing-key.json

  # Generate with custom key ID, as JWKS for signing_keys.urls
  {{ .CommandPath }} --kid prod-signing-1 --jwks -o signing-key.jwks.json

  # Generate public key only
  {{ .CommandPath }} --public-only -o public-key.json`

	addJWKGenerateFlags(cmd, &flags)
	addPublicOnlyFlag(cmd, &flags)
	return cmd
}

// newJWKGenerateHMACCmd creates the command for generating HMAC secrets.
func newJWKGenerateHMACCmd() *cobra.Command {
	var flags jwkGenerateFlags
	var bits int

	cmd := &cobra.Command{
		Use:   "hmac",
		Short: "Generate an HMAC secret key",
		Long: `Generate a symmetric HMAC secret key.
Default size is 512 bits. Minimum is 256 bits.
Algorithm is determined by key size: 256→HS256, 384→HS384, ≥512→HS512.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if bits%8 != 0 {
				return errors.Errorf("key size must be a multiple of 8, got %d", bits)
			}
			if bits < 256 {
				return errors.Errorf("key size %d is below minimum of 256 bits", bits)
			}

			secret := make([]byte, bits/8)
			if _, err := rand.Read(secret); err != nil {
				return errors.Wrap(err, "generate random secret")
			}

			alg := "HS256"
			if bits == 384 {
				alg = "HS384"
			} else if bits >= 512 {
				alg = "HS512"
			}
			key := jose.JSONWebKey{
				Key:       secret,
				Algorithm: alg,
				Use:       cmpUse(flags.use),
			}
			if err := setKeyID(&key, flags.kid); err != nil {
				return err
			}
			return outputJWK(cmd, key, flags)
		},
	}

	cmd.Example = `  # Generate 512-bit HMAC secret (default)
  {{ .CommandPath }} -o hmac-secret.json

  # Generate 256-bit HMAC secret
  {{ .CommandPath }} --bits 256 -o hmac-256.json

  # Generate with custom key ID
  {{ .CommandPath }} --kid signing-secret-1 -o hmac-key.json`

	addJWKGenerateFlags(cmd, &flags)
	cmd.Flags().IntVar(&bits, "bits", 512, "Key size in bits (default 512, minimum 256)")
	return cmd
}

func cmpUse(use string) string {
	if use == "" {
		return "sig"
	}
	return use
}

// addJWKGenerateFlags adds flags shared by all key generation commands.
func addJWKGenerateFlags(cmd *cobra.Command, flags *jwkGenerateFlags) {
	cmd.Flags().StringVar(&flags.kid, "kid", "", "Key ID (RFC 7638 JWK thumbprint used if not provided)")
	cmd.Flags().StringVar(&flags.use, "use", "", "Key usage: 'sig' for signing, 'enc' for encryption (default: sig)")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "Output file (writes to stdout if not specified)")
	cmd.Flags().BoolVar(&flags.jwks, "jwks", false, "Output as JWKS (JSON Web Key Set)")
}

// addPublicOnlyFlag adds the --public-only flag to asymmetric key generation commands.
func addPublicOnlyFlag(cmd *cobra.Command, flags *jwkGenerateFlags) {
	cmd.Flags().BoolVar(&flags.publicOnly, "public-only", false, "Output public key only")
}

// setKeyID sets the Key ID on the JWK. If not provided in flags, it assigns
// the RFC 7638 JWK thumbprint (SHA-256, base64url without padding).
func setKeyID(key *jose.JSONWebKey, flagKID string) error {
	if flagKID != "" {
		key.KeyID = flagKID
		return nil
	}
	if secret, ok := key.Key.([]byte); ok {
		// go-jose does not thumbprint symmetric keys; compute the RFC 7638
		// oct thumbprint directly: SHA-256 of {"k":...,"kty":"oct"}.
		canonical := fmt.Sprintf(`{"k":%q,"kty":"oct"}`, base64.RawURLEncoding.EncodeToString(secret))
		sum := sha256.Sum256([]byte(canonical))
		key.KeyID = base64.RawURLEncoding.EncodeToString(sum[:])
		return nil
	}
	tp, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return errors.Wrap(err, "compute thumbprint key ID")
	}
	key.KeyID = base64.RawURLEncoding.EncodeToString(tp)
	return nil
}

// newGetJWKSCmd creates the command for fetching the server's JWKS.
func newGetJWKSCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "get",
		Short:        "Fetch the server's JSON Web Key Set (JWKS)",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			serverAddr, err := cmd.Flags().GetString("endpoint")
			if err != nil {
				return errors.Wrap(err, "read endpoint flag")
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()

			resp, httpResp, err := newSDKClient(ctx, serverAddr).ApiKeysAPI.
				GetJwks(ctx).
				Execute()
			if httpResp != nil {
				defer httpResp.Body.Close()
			}
			if err != nil {
				return errors.Wrap(err, "fetch JWKS")
			}

			jwksJSON, err := json.MarshalIndent(resp.GetJwks(), "", "  ")
			if err != nil {
				return errors.Wrap(err, "format JWKS")
			}

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(jwksJSON))

			return nil
		},
	}

	return cmd
}

// outputJWK writes the JWK to the specified output (stdout or file).
func outputJWK(cmd *cobra.Command, key jose.JSONWebKey, flags jwkGenerateFlags) error {
	var jsonBytes []byte
	var err error

	if flags.jwks {
		jsonBytes, err = json.MarshalIndent(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}, "", "  ")
		if err != nil {
			return errors.Wrap(err, "marshal JWKS")
		}
	} else {
		jsonBytes, err = json.MarshalIndent(key, "", "  ")
		if err != nil {
			return errors.Wrap(err, "marshal JWK")
		}
	}

	if flags.output != "" {
		if err := os.WriteFile(flags.output, jsonBytes, 0o600); err != nil {
			return errors.Wrapf(err, "write to file %s", flags.output)
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "JWK written to %s\n", flags.output)
	} else {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(jsonBytes))
	}

	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Key ID: %s\n", key.KeyID)
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Algorithm: %s\n", key.Algorithm)

	return nil
}
