package cmd

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/go-jose/go-jose/v4"
	"github.com/spf13/cobra"

	"github.com/ory/talos/internal/cnsa"
)

// newJWKCmd creates the jwk command group for generating JWK/JWKS files.
func newJWKCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "jwk",
		Short: "Generate JSON Web Keys (JWK/JWKS)",
		Long: `Generate cryptographic keys in JSON Web Key (JWK) format.
Derived JWTs are ML-DSA-87 only, so this generates ML-DSA-87 keys
only. There is no HMAC or classical key generation.`,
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

// newJWKGenerateMLDSACmd creates the command for generating ML-DSA-87 keys.
func newJWKGenerateMLDSACmd() *cobra.Command {
	var flags jwkGenerateFlags

	cmd := &cobra.Command{
		Use:     "ml-dsa-87",
		Aliases: []string{"mldsa"},
		Short:   "Generate an ML-DSA-87 key pair",
		Long: `Generate an ML-DSA-87 key pair (FIPS 204) as an AKP JWK (RFC 9964).
This is the derived-token signing key format Talos loads from
credentials.derived_tokens.jwt.signing_keys.urls.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, err := cnsa.GenerateSigningKey()
			if err != nil {
				return errors.Wrap(err, "generate ML-DSA-87 key pair")
			}
			key := jose.JSONWebKey{
				Key:       priv,
				Algorithm: cnsa.SignatureAlgorithm,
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

func cmpUse(use string) string {
	if use == "" {
		return "sig"
	}
	return use
}

// addJWKGenerateFlags adds flags shared by all key generation commands.
func addJWKGenerateFlags(cmd *cobra.Command, flags *jwkGenerateFlags) {
	cmd.Flags().StringVar(&flags.kid, "kid", "", "Key ID (SHA-512 JWK thumbprint used if not provided)")
	cmd.Flags().StringVar(&flags.use, "use", "", "Key usage: 'sig' for signing, 'enc' for encryption (default: sig)")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "Output file (writes to stdout if not specified)")
	cmd.Flags().BoolVar(&flags.jwks, "jwks", false, "Output as JWKS (JSON Web Key Set)")
}

// addPublicOnlyFlag adds the --public-only flag to asymmetric key generation commands.
func addPublicOnlyFlag(cmd *cobra.Command, flags *jwkGenerateFlags) {
	cmd.Flags().BoolVar(&flags.publicOnly, "public-only", false, "Output public key only")
}

// setKeyID sets the Key ID on the JWK. If not provided in flags, it
// assigns the SHA-512 JWK thumbprint (base64url without padding).
// Talos is internal-only, so the kid uses the CNSA hash rather than
// the RFC 7638 SHA-256 thumbprint.
func setKeyID(key *jose.JSONWebKey, flagKID string) error {
	if flagKID != "" {
		key.KeyID = flagKID
		return nil
	}
	tp, err := key.Thumbprint(crypto.SHA512)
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
