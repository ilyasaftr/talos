---
id: talos-serve-public
title: talos serve public
description: talos serve public
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos serve public

Run only the public-facing endpoints

### Synopsis

Runs only the public-facing endpoints (currently: proof-of-possession self-revocation).

This mode is designed to sit on the public network with no admin privileges. It does not expose any
verification, issuance, or admin lifecycle endpoints. Verification is admin-only and must be reached
through 'talos serve admin'.

Cache configuration is read from the config file (cache.type, cache.ttl, etc.).

```
talos serve public [flags]
```

### Examples

```
  talos serve public
```

### Options

```
  -h, --help[=true|false]   help for public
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

- [talos serve](talos-serve) Start the Ory Talos server (all-in-one mode)
