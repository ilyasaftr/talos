---
id: talos-keys-imported-import
title: talos keys imported import
description: talos keys imported import
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos keys imported import

Import an external API key

```
talos keys imported import [name] [flags]
```

### Options

```
      --actor string               Actor ID (required)
      --allowed-cidrs string       Comma-separated CIDR ranges for IP restriction (e.g., '10.0.0.0/8,192.168.0.0/16')
      --format string              Set the output format. One of table, json, yaml, json-pretty, jsonpath and jsonpointer. (default "table")
  -h, --help[=true|false]          help for import
      --metadata string            JSON metadata for the imported key
  -q, --quiet[=true|false]         Be quiet with output printing.
      --rate-limit-quota int       Maximum requests allowed per window (0 = no limit)
      --rate-limit-window string   Rate limit window duration (e.g., 60s, 5m)
      --raw-key string             The raw key string to import (required)
      --scopes string              Comma-separated list of scopes
      --ttl string                 Time-to-live duration (e.g., '24h', '8760h'); use '0s' for never-expire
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

- [talos keys imported](talos-keys-imported) Manage imported API keys
