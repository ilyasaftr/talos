---
id: talos-serve-admin
title: talos serve admin
description: talos serve admin
---

<!--
This file is auto-generated.

To improve this file please make your change against the appropriate "./cmd/*.go" file.
-->

## talos serve admin

Run only the admin endpoints

### Synopsis

Runs only the admin endpoints for API key and network management.

This mode is designed for internal tools, CI/CD, and operator workflows. It exposes the full
read/write management surface: API key creation, rotation, revocation, verification, network
management, and signing-key management.

Authentication: configure serve.http.tls (cert_file, key_file, client_ca_file, allowed_peers,
verify_only_peers) to require mTLS peer certificates on this listener. Peers in allowed_peers get
full admin access; peers in verify_only_peers may only call the verify and batch-verify endpoints;
every other peer is rejected. Partial TLS configuration fails startup.

WARNING: without serve.http.tls this command serves unauthenticated admin endpoints over plaintext
HTTP and logs a startup warning. In that mode you are responsible for placing it behind a trusted
network boundary that authenticates and authorizes every admin request (for example, an IAM proxy,
mTLS gateway, or a reverse proxy with internal-only routing).

Never expose this server to the public internet. The metrics/health listener (serve.metrics, default
port 4422) always stays plaintext for healthchecks and Prometheus; keep it off public interfaces.

```
talos serve admin [flags]
```

### Examples

```
  talos serve admin
```

### Options

```
  -h, --help[=true|false]   help for admin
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
