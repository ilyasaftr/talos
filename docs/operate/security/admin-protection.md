---
title: Admin protection
---

Ory Talos can authenticate admin callers itself with **built-in mTLS peer authentication**
(`serve.http.tls.*`). Without that configuration the admin surface (`/v2alpha1/admin/*`) is served
over plaintext HTTP **without any built-in authentication or authorization**, Talos logs a loud
startup warning, and you must place the admin server behind a trusted proxy or network boundary that
authenticates and authorizes every request before it reaches Ory Talos.

Pick one of the deployment patterns below before sending admin traffic to an Ory Talos instance.

:::warning

Never expose `talos serve admin` directly to the public internet. In plaintext mode, any request
that reaches the admin endpoints is treated as authorized.

:::

## Built-in mTLS peer authentication

Configure `serve.http.tls` on the admin listener:

```yaml
serve:
  http:
    tls:
      cert_file: /etc/internal-pki/talos.crt
      key_file: /etc/internal-pki/talos.key
      client_ca_file: /etc/internal-pki/ca-bundle.crt
      allowed_peers: ["core-backend"]
      verify_only_peers: ["marketplace-data"]
```

The same settings are available as `SERVE_HTTP_TLS_CERT_FILE`, `SERVE_HTTP_TLS_KEY_FILE`,
`SERVE_HTTP_TLS_CLIENT_CA_FILE`, `SERVE_HTTP_TLS_ALLOWED_PEERS`, and
`SERVE_HTTP_TLS_VERIFY_ONLY_PEERS` (peer lists are comma-separated).

- The listener requires TLS 1.3 and a client certificate issued by a CA in the `client_ca_file`
  bundle. The bundle may contain more than one CA, so peers issued by any of them can connect.
- The peer identity is the first non-localhost DNS SAN of the verified client certificate (CN
  fallback), matched case-insensitively. Identity headers are never trusted.
- `allowed_peers` may call every route. `verify_only_peers` may only
  `POST /v2alpha1/admin/apiKeys:verify` and `POST /v2alpha1/admin/apiKeys:batchVerify`. Every other
  peer is rejected with `403`, and a valid certificate from a trusted CA grants nothing by itself:
  listing a peer is mandatory.
- Partial TLS configuration (for example peer lists without the certificate files, or files without
  any peer) fails startup instead of falling back to plaintext. The settings are immutable and
  require a restart to change.
- The metrics/health listener (`serve.metrics`, default port 4422) always stays plaintext so
  container healthchecks and Prometheus scrapers keep working. Keep it off public interfaces.
- Configure TLS only on the admin (or all-in-one) listener. A `serve public` process sharing the
  same configuration would also require client certificates, which breaks anonymous self-service
  callers.

Operators use the Talos CLI with a client certificate of an allowed peer:

```shell
talos --endpoint https://talos:4420 \
  --tls-cert /etc/internal-pki/operator.crt \
  --tls-key /etc/internal-pki/operator.key \
  --tls-ca /etc/internal-pki/ca-bundle.crt \
  keys issue my-key --actor user:1 --scopes read
```

`TALOS_TLS_CERT_FILE`, `TALOS_TLS_KEY_FILE`, and `TALOS_TLS_CA_FILE` provide the same values via the
environment. The endpoint host must match a SAN on the server certificate.

## Deployment patterns without built-in mTLS

### Ory Network

Place Ory Talos behind an Ory Network deployment configured with API token policies or session-based
authorization for the admin paths. The Ory Network gateway authenticates and authorizes the caller,
then forwards only allowed requests. No extra infrastructure required.

### Reverse proxy with mTLS

Run a reverse proxy (Envoy, NGINX, HAProxy, Caddy) in front of `talos serve admin` and require
client certificates from every caller.

- Issue a private CA-signed client certificate to each operator and CI/CD identity that needs admin
  access.
- Terminate TLS and validate the client certificate at the proxy.
- Reject any request that does not present a valid certificate.

This pattern works well for internal-only admin access where every caller is known and certificate
distribution is automated.

### Cloud API gateway

Use a managed API gateway (AWS API Gateway, Google Cloud API Gateway, or Azure API Management)
configured with an authorizer (IAM, OIDC, or JWT) on the admin route prefix. Run Ory Talos in a
private subnet so the gateway is the only public ingress.

- Configure the authorizer for `/v2alpha1/admin/*` to require a valid IAM principal, OIDC token, or
  signed JWT.
- Restrict the gateway-to-Ory Talos network path to a private interface (VPC link, private service
  connect, or equivalent).

### Internal-only network

When Ory Talos serves only internal traffic, network controls alone can be enough:

- Bind `talos serve admin` to a private interface (no public listener).
- Restrict the network path with security groups, firewall rules, or a service mesh policy so only
  known internal services reach the admin port.
- Pair this with an internal authenticating proxy if internal traffic itself is not implicitly
  trusted.

## Combining admin and self-service

If you also run `talos serve public` for proof-of-possession self-revocation, place that server
behind your **public** edge — it receives untrusted traffic and validates credentials inline.

Expose the two surfaces on different hostnames, ports, or ingresses so admin paths stay unreachable
from the public side even if configuration is misapplied.

## Verifying your boundary

Before sending production traffic, confirm that the admin endpoints are unreachable from outside
your trusted boundary:

```shell
# From an unauthenticated network, this must be rejected at your proxy:
curl -sS -o /dev/null -w '%{http_code}\n' \
  https://talos-admin.example.com/v2alpha1/admin/issuedApiKeys
# Expect: 401, 403, or a connection refused/network unreachable error.
```

With built-in mTLS, an unauthenticated caller fails the TLS handshake and an unlisted peer gets
`403` from Talos itself. In plaintext mode, any response that comes from Ory Talos itself — for
example `200`, `404`, or `501` — means the request reached the admin server without authentication.
Fix the boundary before going live.

## See also

- [Separate admin and public APIs](../deploy/deployment-modes.md) — admin-only, public-only, and
  all-in-one process layouts.
- [Security hardening](../security-hardening.md) — broader hardening guidance.
