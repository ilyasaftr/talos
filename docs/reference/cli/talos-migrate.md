---
id: talos-migrate
title: talos migrate
description: talos migrate
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos migrate

Database migration tools

### Synopsis

Run database migrations for the API Key service

### Options

```
  -h, --help[=true|false]   help for migrate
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
- [talos migrate down](talos-migrate-down) - Rollback migrations
- [talos migrate force](talos-migrate-force) - Force set migration version (use with caution)
- [talos migrate status](talos-migrate-status) - Show migration status
- [talos migrate up](talos-migrate-up) - Run all pending migrations
