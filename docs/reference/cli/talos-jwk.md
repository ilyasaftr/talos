---
id: talos-jwk
title: talos jwk
description: talos jwk
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos jwk

Generate JSON Web Keys (JWK/JWKS)

### Synopsis

Generate cryptographic keys in JSON Web Key (JWK) format. Supports ML-DSA-44 (derived-token signing)
and HMAC algorithms. Classical EdDSA/ECDSA/RSA generation was removed in the PQ Phase 1 pass:
derived JWTs are ML-DSA-44 only.

### Options

```
  -h, --help[=true|false]   help for jwk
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

- [talos](talos) High-performance multi-network API key service
- [talos jwk generate](talos-jwk-generate) - Generate a new JWK key
- [talos jwk get](talos-jwk-get) - Fetch the server's JSON Web Key Set (JWKS)
