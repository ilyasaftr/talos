---
id: talos-migrate-status
title: talos migrate status
description: talos migrate status
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos migrate status

Show migration status

### Synopsis

Display the current database migration status.

Shows:

- Current migration version
- Latest migration version available in this binary
- Whether the database is in a dirty state

With --block, the command polls the database every second and only returns once all bundled
migrations have been applied. Use this to gate a rollout on another process (such as the primary
cluster) finishing 'migrate up'.

```
talos migrate status [flags]
```

### Examples

```
  # Show the migration status
  talos migrate status --database "sqlite3://./data/talos.db"

  # Block until all migrations have been applied
  talos migrate status --block --database "sqlite3://./data/talos.db"
```

### Options

```
      --block[=true|false]   Block until all migrations have been applied
      --database string      database DSN (overrides DB_DSN)
  -h, --help[=true|false]    help for status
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

- [talos migrate](talos-migrate) Database migration tools
