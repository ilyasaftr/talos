---
id: talos-keys-imported-list
title: talos keys imported list
description: talos keys imported list
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos keys imported list

List imported API keys

```
talos keys imported list [flags]
```

### Options

```
      --actor string         Filter by actor ID
      --format string        Set the output format. One of table, json, yaml, json-pretty, jsonpath and jsonpointer. (default "table")
  -h, --help[=true|false]    help for list
      --page-size int32      Number of items per page (default: 50, max: 1000)
      --page-token string    Cursor token for pagination
  -q, --quiet[=true|false]   Be quiet with output printing.
      --status string        Filter by status (KEY_STATUS_ACTIVE, KEY_STATUS_REVOKED, KEY_STATUS_EXPIRED)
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
