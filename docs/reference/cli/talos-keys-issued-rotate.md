---
id: talos-keys-issued-rotate
title: talos keys issued rotate
description: talos keys issued rotate
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos keys issued rotate

Rotate an issued API key (revokes old key, creates new one)

```
talos keys issued rotate [key-id] [flags]
```

### Options

```
      --format string                            Set the output format. One of table, json, yaml, json-pretty, jsonpath and jsonpointer. (default "table")
  -h, --help[=true|false]                        help for rotate
      --metadata string                          JSON metadata for the rotated key
      --name string                              New name for the rotated API key
      --never-expire-acknowledged[=true|false]   Acknowledge that --ttl 0s creates a never-expire key
  -q, --quiet[=true|false]                       Be quiet with output printing.
      --scopes string                            Comma-separated list of scopes for the rotated key
      --ttl string                               New TTL from now (e.g., 2160h); 0s means never-expire and requires --never-expire-acknowledged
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

- [talos keys issued](talos-keys-issued) Manage issued API keys
