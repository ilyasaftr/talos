---
id: talos-migrate-up
title: talos migrate up
description: talos migrate up
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos migrate up

Run all pending migrations

### Synopsis

Apply all pending migrations to the database.

The database connection string can be provided via:

- DB_DSN environment variable
- --database flag (overrides DB_DSN)

```
talos migrate up [flags]
```

### Examples

```
  # SQLite
  talos migrate up --database "sqlite3://./data/talos.db"

  # PostgreSQL (commercial)
  export DB_DSN="postgres://user:pass@localhost:5432/talos?sslmode=disable"
  talos migrate up

  # MySQL (commercial)
  talos migrate up --database "mysql://user:pass@tcp(localhost:3306)/talos"

  # CockroachDB (commercial)
  talos migrate up --database "cockroach://user:pass@localhost:5432/talos?sslmode=disable"
```

### Options

```
      --database string     database DSN (overrides DB_DSN)
  -h, --help[=true|false]   help for up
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
