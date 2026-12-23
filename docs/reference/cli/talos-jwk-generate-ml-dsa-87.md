---
id: talos-jwk-generate-ml-dsa-87
title: talos jwk generate ml-dsa-87
description: talos jwk generate ml-dsa-87
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos jwk generate ml-dsa-87

Generate an ML-DSA-87 key pair

### Synopsis

Generate an ML-DSA-87 key pair (FIPS 204) as an AKP JWK (RFC 9964). This is the derived-token
signing key format Talos loads from credentials.derived_tokens.jwt.signing_keys.urls.

```
talos jwk generate ml-dsa-87 [flags]
```

### Examples

```
  # Generate with auto-generated key ID
  talos jwk generate ml-dsa-87 -o signing-key.json

  # Generate with custom key ID, as JWKS for signing_keys.urls
  talos jwk generate ml-dsa-87 --kid prod-signing-1 --jwks -o signing-key.jwks.json

  # Generate public key only
  talos jwk generate ml-dsa-87 --public-only -o public-key.json
```

### Options

```
  -h, --help[=true|false]          help for ml-dsa-87
      --jwks[=true|false]          Output as JWKS (JSON Web Key Set)
      --kid string                 Key ID (RFC 7638 JWK thumbprint used if not provided)
  -o, --output string              Output file (writes to stdout if not specified)
      --public-only[=true|false]   Output public key only
      --use string                 Key usage: 'sig' for signing, 'enc' for encryption (default: sig)
```

### Options inherited from parent commands

```
      --config string     config file (default is $HOME/.talos.yaml or ./config.yaml)
  -e, --endpoint string   HTTP server base URL including scheme, e.g. http://host:port (for client commands) (default "http://localhost:4420")
      --tls-ca string     CA bundle PEM file to verify the server certificate (for client commands; env TALOS_TLS_CA_FILE)
      --tls-cert string   client certificate PEM file for mTLS to the server (for client commands; env TALOS_TLS_CERT_FILE)
      --tls-key string    client private key PEM file for mTLS to the server (for client commands; env TALOS_TLS_KEY_FILE)
```

### See also

- [talos jwk generate](talos-jwk-generate) Generate a new JWK key
