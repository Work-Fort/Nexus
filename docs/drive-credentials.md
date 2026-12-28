# Drive credentials (host-local CSR enrollment)

A node can make a client credential on a drive and have its certificate signed
by Hive (`workfort.nexus.v1` `drive_credential_api.proto`). The private key is
made on the node, inside the drive, and never leaves it: it is in no API
answer, log, database row or replicated state. Only the signing request goes
to Hive, and the node holds no CA credentials.

## Configuration

```yaml
enrollment:
  hive-url: https://hive.example.test     # issuer; callers can't name another
  client-cert: /etc/nexus/enroll/node.crt # this node's own enrollment-only certificate
  client-key: /etc/nexus/enroll/node.key
  ca-cert: /etc/nexus/enroll/ca.crt       # verifies Hive (empty: system roots)
  node-id: ""                             # default: the node's cluster ID
  shared-certs: []                        # certificates shared by nodes; refused as enrollment certificates
  renew-interval: 10m
```

The enrollment certificate must name this node (subject common name, a DNS
SAN equal to the node ID or whose first label is the node ID, as in
`<node>.<domain>`, or the last path segment of a URI SAN). It must be valid
now and carry the client authentication extended key usage. It must not be a
shared certificate: `service-*`, one with a wildcard DNS SAN, or one listed in
`shared-certs`. The certificate and key are read again whenever either file
changes on disk, so rotating them needs no restart. Requests to Hive use the
proto field names (snake_case JSON).
`GET /v1/node/status` reports `csr_issuer`:

| `unavailable_reason` | Meaning |
|---|---|
| `no_issuer` | `enrollment.hive-url` is not set |
| `no_enrollment_certificate` | no usable `client-cert` / `client-key`: missing, unreadable, expired, not yet valid, or without client authentication |
| `shared_certificate` | the certificate is shared by nodes (service name, wildcard SAN, or listed) |
| `node_mismatch` | the certificate doesn't name this node, or the node ID isn't known yet |

While unavailable, enrolling answers `503 UNAVAILABLE`.

### Named issuer profiles

Besides the default (Hive) issuer, operators may configure named issuer
profiles. Callers choose one with `issuer_profile` on
`EnrollDriveCredentialRequest`; they can never supply an issuer URL.

```yaml
enrollment:
  issuer-profiles:
    app-upstream:
      type: starport                           # the only supported type
      url: https://starport.example.test       # https only
      client-cert: /etc/nexus/starport/node.crt # this node's client certificate (mTLS)
      client-key: /etc/nexus/starport/node.key
      ca-cert: /etc/nexus/starport/server-ca.crt # verifies Starport (empty: system roots)
      trust-bundle: /etc/nexus/starport/upstream-roots.pem # required: roots issued certificates must chain to
```

- `csr_issuer.issuer_profiles` lists the profiles available on this node.
  Callers check it before sending an enrollment token, so an older node never
  silently enrolls through the default issuer instead.
- `issuer_profile` is part of the request hash (another profile under the
  same key is `409 IDEMPOTENCY_CONFLICT`) and stored with the credential.
  `PENDING` recovery and renewal always go to the stored profile. An unknown
  or removed profile fails closed with `503 UNAVAILABLE` and is never
  replaced by another issuer.
- The Starport issuer accepts only a request with exactly one DNS SAN and no
  other SAN: a full lowercase RFC 1123 host name (at least two labels, no
  empty label or leading/trailing dot, no wildcard or IP literal), with
  `subject_common_name` equal to it. This is checked before the drive is
  marked or keyed and before any record exists; a bad subject is `400` with
  no side effects.
- Before installing an issued certificate the Starport issuer verifies the
  chain against `trust-bundle` (never against the answer's `ca_pem`),
  including CA name constraints; that `certificate_pem` is the leaf followed
  by CA intermediates in order, with no root and no trailing data; that the
  leaf is not a CA and has a positive serial; the leaf key against the drive
  key; exactly the enrolled DNS SAN; `serverAuth` as the only extended key
  usage; that the leaf is valid now; that `ca_pem` is clean PEM of CA
  certificates chaining to `trust-bundle`; and that `cert_serial` (compared
  as a number), `cert_sha256`, `not_before` and `not_after` are the leaf's.
  A certificate failing any check is not installed; the credential stays
  pending.
- The node's client certificate must carry the `clientAuth` extended key
  usage; otherwise the profile reports `no_client_certificate`. The profile
  `url` must be plain `https` with no user info, query or fragment.
- A renewal answered `PENDING` is retried like a lost reply: the credential
  stays `ENROLLED` and keeps its pending key.
- Only `400`, `401`, `403`, `404`, `409` and status `RETIRED` are refusals.
  `429`, `5xx`, transport errors and `UNKNOWN_OUTCOME` keep the credential
  pending, and the very same request (for renewal the same
  `current_cert_serial` and CSR) is sent again later.

## Routes

| Route | Body |
|---|---|
| `POST /v1/drives/{drive_id}/credential` | `EnrollDriveCredentialRequest` → `EnrollDriveCredentialResponse` |
| `GET /v1/drives/{drive_id}/credential?enrollment_id=` | → `GetDriveCredentialStatusResponse` |
| `POST /v1/drives/{drive_id}/credential/retire` | `RetireDriveCredentialRequest` → `RetireDriveCredentialResponse` |

Refusals are `workfort.common.v1.ProvisioningError`. A request for another
node is refused with `403 DELEGATION_DENIED` before any key is made. A drive
that lives on another node, or whose data is offloaded to a colder tier, is
refused with `409`. A fresh enrollment needs its `enrollment_token` (`400`
without, before any key or record is made); only recovering a `PENDING` one
goes without. The same `enrollment_id` under another `idempotency_key`, or
the same `idempotency_key` for another `enrollment_id`, answers
`409 IDEMPOTENCY_CONFLICT`. Reading needs `enrollment_id` and retiring needs
`idempotency_key` (`400` without).

## Lifecycle

1. The node makes a P-256 key as `client.key.pending` (mode `0600`) in the
   drive's root and a signing request with the exact subject and SANs asked.
2. It stores `enrollment_id`, the request and its fingerprint (SHA-256 of the
   DER request, lowercase hex) as `PENDING` **before** it calls
   `POST /v1/node-enrollment/sign`. The `enrollment_token` is kept in memory
   only.
3. On `ENROLLED` it writes `client.crt` and `ca.crt` and moves the key to
   `client.key`, each atomically, after checking the certificate is for the
   key and the CA is a PEM certificate. Serial, hash and validity missing from
   the answer are taken from the certificate itself.
4. A lost reply leaves `PENDING`. The renewal loop (and a replayed enroll call)
   asks again with the same enrollment, node, principal, drive and request,
   and no token, so Hive returns the certificate it already issued. No second
   key is made. When Hive answers `UNKNOWN_OUTCOME` the credential is
   `UNKNOWN_OUTCOME` and nothing more is asked for.
5. The node renews `ENROLLED` credentials after two thirds of their lifetime
   with `POST /v1/node-enrollment/renew` (`current_cert_serial` and a new
   request, stored before the call; a retry after a lost reply sends the same
   request). A refusal, or any status other than `ENROLLED`, stops renewal.
6. Retiring removes the files from the drive and stops renewal. It doesn't
   revoke the certificate. A drive with a credential that isn't retired counts
   as used for keyed conditional cleanup; one whose credentials are all
   retired does not.
