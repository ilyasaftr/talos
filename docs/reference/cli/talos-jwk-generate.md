---
id: talos-jwk-generate
title: talos jwk generate
description: talos jwk generate
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos jwk generate

Generate a new JWK key

### Synopsis

Generate a new cryptographic key in JWK format for signing or encryption.

### Options

```
  -h, --help[=true|false]   help for generate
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

- [talos jwk](talos-jwk) Generate JSON Web Keys (JWK/JWKS)
- [talos jwk generate hmac](talos-jwk-generate-hmac) - Generate an HMAC secret key
- [talos jwk generate ml-dsa-44](talos-jwk-generate-ml-dsa-44) - Generate an ML-DSA-44 key pair
