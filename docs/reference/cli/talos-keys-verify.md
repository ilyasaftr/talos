---
id: talos-keys-verify
title: talos keys verify
description: talos keys verify
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos keys verify

Verify a credential (API key or token)

### Synopsis

Verifies a credential against the server. Checks if the credential is active, not expired, and not
revoked.

```
talos keys verify [credential] [flags]
```

### Options

```
      --format string           Set the output format. One of table, json, yaml, json-pretty, jsonpath and jsonpointer. (default "table")
  -h, --help[=true|false]       help for verify
      --no-cache[=true|false]   Bypass verification cache (sends Cache-Control: no-cache header)
  -q, --quiet[=true|false]      Be quiet with output printing.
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

- [talos keys](talos-keys) Manage API keys
