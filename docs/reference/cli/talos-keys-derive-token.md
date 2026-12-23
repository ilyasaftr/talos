---
id: talos-keys-derive-token
title: talos keys derive-token
description: talos keys derive-token
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos keys derive-token

Derive a new derived token from an existing API key

### Synopsis

Derives a new short-lived derived token from an existing opaque API key. The output will be a JWT or
Macaroon token.

```
talos keys derive-token [api-key-token] [flags]
```

### Options

```
      --algorithm string     Algorithm for derived token (jwt or macaroon) (default "jwt")
      --claims string        Custom claims as JSON (e.g., '{"user_ip":"192.168.1.1","request_id":"abc123"}'). Reserved claims like iss, sub, exp cannot be overridden.
      --format string        Set the output format. One of table, json, yaml, json-pretty, jsonpath and jsonpointer. (default "table")
  -h, --help[=true|false]    help for derive-token
  -q, --quiet[=true|false]   Be quiet with output printing.
      --ttl string           Token time-to-live duration (default "1h")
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
