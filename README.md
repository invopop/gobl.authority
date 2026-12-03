# gobl.authority

A reference [GOBL Net](https://github.com/invopop/gobl/blob/main/net/README.md)
registration **Authority**: it decides which parties count as verified
senders on the network. A subject that an accepted attestor has
confirmed delivers its party envelope to the authority, which
countersigns it, naming the attestor, and delivers the countersignature
back. It also countersigns any other envelope a registered subject
sends, as a record of when the subject held it. Subjects that opt in
are listed for public [lookup](#listing).

> ⚠️ **EXPERIMENTAL** — GOBL Net is under active development. The
> wire protocol may change without notice.

Released under the Apache 2.0
[LICENSE](https://github.com/invopop/gobl.authority/blob/main/LICENSE),
Copyright 2026 [Invopop S.L.](https://invopop.com).

## How it works

Section numbers refer to the
[GOBL Net specification](https://github.com/invopop/gobl/blob/main/net/README.md).

1. **Attestation.** The subject has its party envelope countersigned
   by an attestor, through the attestor's own KYC/KYB process (§7.1).
   The authority takes no part in this.
2. **Request.** The subject delivers the envelope to the authority's
   `/.well-known/gobl/inbox`, signed from its address for the
   authority. The header and signatures are enough; the document is
   needed only for a [listing](#listing).
3. **Checks.** The authority verifies the delivery, which shows the
   subject controls its address, and looks for an attestation of the
   subject by an attestor on its accepted list (`ATTESTORS`), less
   than a year old: on the envelope, or kept from an earlier request.
   An attestation it has not seen before counts only while the
   attestor's key is valid. Without one it answers `403`.
4. **Countersignature.** The authority answers `202` and delivers the
   header back to the subject's inbox with two signatures: its
   countersignature (`sub` the subject, `att` the attestor, no
   audience) and the signature confirming the delivery.
5. **Publication.** The subject adds the countersignature to its
   envelope (`net.AddCountersignatures`) and publishes it at `/who`.
   Receivers trusting the authority then find it verified
   (`net.Client.VerifyEndorsement`).

A registration counts for 30 days, so subjects renew by sending the
same request again, between 20 and 25 days after the last (§7). The
authority keeps the attestor and the attestation's signing time for
each address, so a renewal succeeds while the attestation is less
than a year old and the attestor is still accepted.

The same exchange countersigns any other envelope from a registered
subject (§7.3). A holder of that document can later check, with
`net.Client.VerifyRecord`, that the subject was registered and held
it on the day of the authority's key.

A delivery that fails for a temporary reason is tried three times.
The countersignature is not made again: a subject that never receives
it sends its request again.

### Signing keys

The authority's keys follow §4.1, and the service makes them itself:

- Each key is valid for 24 hours. A successor is made an hour before
  it ends.
- Before a key's `valid_from`, the service has an RFC 3161 time-stamp
  token made for it by the provider at `TIMESTAMP_URL`, and publishes
  the public key, with the token, in CouchDB.
- The private key is held in memory only, by the process that made
  it, and is gone when that process replaces it or stops. There is no
  private key to configure or store.
- Every instance of the service signs with its own key, and all serve
  each other's public keys at `/.well-known/gobl/keys/<kid>`. Public
  keys are kept indefinitely.

A new instance makes its first key about ten seconds ahead of its
`valid_from`, and answers `503` at `/readyz`, and wherever it would
sign, until then. `serve` exits when its first key cannot be made.

### Withdrawal

`gobl.authority withdraw <address>` makes the authority answer `403`
to an address from then on. Its registration stops counting within 30
days (§7), and its public record is no longer served.
`gobl.authority restore <address>` reverses it. Removing an attestor
from `ATTESTORS` withdraws, the same way, every registration that
names it.

### Listing

A subject is listed only if it asks. It sets a key in the header
`meta` of a request that includes its party document:

```json
"meta": { "lookup-listing": "public" }
```

Its record is then served at `/parties/<address>`:

```json
{
  "address": "alice.example",
  "attestor": "attest.example",
  "attested_at": "2026-11-02T10:14:00Z",
  "name": "Alice SL",
  "tax_id": { "country": "ES", "code": "B98602642" }
}
```

`private` removes the listing. A request without the key keeps the
current choice. The authority keeps the name and tax ID of a listed
party and nothing else from its document, and the key is not returned
with the countersignature.

Records can be served from a second hostname that routes only
`/parties/` to the service, such as `lookup.gobl.org` next to
`authority.gobl.org`.

The record is a discovery aid, not a trust decision: a receiver still
checks the countersignatures on the envelope it gets from the party's
`/who` (§7.2).

## Architecture

```
internal/
  config/            runtime configuration (environment and flags)
  domain/            business logic, orchestrated by domain.Setup
    domain.go          Setup: wires the services together
    keys.go            Keys service: makes, publishes and rotates signing keys
    identity.go        Identity service: the authority's own /who
    registrations.go   Registrations service: countersign, withdraw, find
    listing.go         public records
    errors.go          typed domain errors (mapped to HTTP statuses)
    models/            data structures (Registration, Key, Identity)
    repos/             persistence (CouchDB + in-memory; identity loader)
    tsa/               RFC 3161 time-stamp client
  interfaces/
    web/             HTTP transport: thin handlers over domain.Setup
cmd/gobl.authority/     CLI
```

Handlers in `interfaces/web` parse the request, delegate to a domain
service, and translate `domain.Error` kinds into HTTP status codes.
The domain never imports the transport layer.

## Endpoints

| Method | Path                           | Auth      | Purpose                                             |
|--------|--------------------------------|-----------|-----------------------------------------------------|
| POST   | `/.well-known/gobl/inbox`      | signature | An envelope to countersign, with or without its document. |
| GET    | `/.well-known/gobl/who`        | token     | The authority's identity, signed for the requester. |
| GET    | `/.well-known/gobl/keys/<kid>` | open      | A published key, from any instance.                 |
| GET    | `/.well-known/jwks.json`       | open      | The published keys whose period has not ended.      |
| GET    | `/parties/<address>`           | open      | Public record of a listed subject ([Listing](#listing)). |
| GET    | `/healthz`                     | open      | Liveness check.                                     |
| GET    | `/readyz`                      | open      | Readiness check: `200` once a signing key is valid. |

The inbox answers as §8.3 describes: `202` when the subject is
registered, `401` when the delivery is not confirmed, `403` when the
subject has no attestation that counts or is withdrawn, `422` for an
invalid envelope or listing request, and `503` when a key could not be
fetched or no signing key is valid yet.

The who endpoint requires a bearer request token (§6); requests
without a valid one get `401`, and `503` when the issuer's key cannot
be fetched.

## Quickstart (local dev)

```bash
# 1. CouchDB
docker compose up -d couchdb

# 2. Scaffold the authority's party
go run ./cmd/gobl.authority init --config-dir ./dev/authority.local authority.local

# 3. Serve
go run ./cmd/gobl.authority serve \
    --config-dir ./dev/authority.local \
    --couchdb http://admin:pass@localhost:5984 \
    --timestamp-url https://freetsa.org/tsr \
    --attestors attest.local \
    --http-port 8081
```

GOBL Net clients always dial `https://<address>`, so to register
against a local authority you need a domain-shaped hostname (e.g.
`authority.local` via `/etc/hosts`) and a TLS-terminating proxy in
front of the HTTP port with a locally trusted certificate. End-to-end
behaviour without TLS plumbing is covered by the test suites, which
inject fetchers instead of dialing.

## CouchDB schema

One database (`gobl-authority` by default), with two kinds of
document.

A registration, for each address:

```json
{
  "_id": "registration:alice.example",
  "address": "alice.example",
  "attestor": "attest.example",
  "attested_at": "2026-11-02T10:14:00Z",
  "withdrawn_at": null,
  "listing": { "name": "Alice SL", "tax_id": { "country": "ES", "code": "B98602642" } }
}
```

A published public key, for each key any instance has made:

```json
{
  "_id": "key:0196f4c2-...",
  "key": {
    "kid": "0196f4c2-...", "kty": "EC", "crv": "P-256", "x": "...", "y": "...",
    "valid_from": "2026-12-03T12:04:31.000Z",
    "valid_until": "2026-12-04T12:04:31.000Z",
    "timestamp": "MIIS..."
  }
}
```

The `_design/keys` design document has a `by_valid_until` view, which
backs `/.well-known/jwks.json`.

## CLI

| Command                             | Purpose                                                    |
|-------------------------------------|------------------------------------------------------------|
| `gobl.authority init <domain>`      | Scaffold `party.json`.                                     |
| `gobl.authority serve`              | Run the HTTP server (HTTP only; deploy behind a TLS proxy). |
| `gobl.authority withdraw <address>` | Refuse an address from now on.                             |
| `gobl.authority restore <address>`  | Accept a withdrawn address again.                          |
| `gobl.authority version`            | Print service and core gobl versions.                      |

The top-level `--json` flag switches operator logs from text to
JSON on stderr.

## Configuration

`serve` reads its configuration from the environment; the equivalent
flags override it for local use.

| Env var             | Flag                 | Default          | Purpose                                                        |
|---------------------|----------------------|------------------|----------------------------------------------------------------|
| `CONFIG_DIR`        | `--config-dir`       | —                | Directory holding `party.json`, the authority's own party. Its `gobl:` endpoint is the authority's address. |
| `ATTESTORS`         | `--attestors`        | —                | Comma-separated addresses of the attestors accepted.           |
| `TIMESTAMP_URL`     | `--timestamp-url`    | —                | RFC 3161 time-stamping service for signing keys. Required. Credentials in the URL are sent as HTTP basic authentication. |
| `COUCHDB_URL`       | `--couchdb`          | —                | Full CouchDB URL. Overrides the split `COUCHDB_*` parts below. |
| `COUCHDB_SCHEME`    | —                    | `http`           | CouchDB scheme (used when `COUCHDB_URL` is unset).             |
| `COUCHDB_HOST`      | —                    | —                | CouchDB host.                                                  |
| `COUCHDB_PORT`      | —                    | `5984`           | CouchDB port.                                                  |
| `COUCHDB_USERNAME`  | —                    | `admin`          | CouchDB user.                                                  |
| `COUCHDB_PASSWORD`  | —                    | —                | CouchDB password (inject from a secret).                       |
| `COUCHDB_DATABASE`  | `--couchdb-database` | `gobl-authority` | Database name.                                                 |
| `HTTP_PORT`/`PORT`  | `--http-port`        | `8080`           | HTTP listen port (`HTTP_PORT` wins over `PORT`).               |
| `LOG_JSON`          | `--json`             | `false`          | Emit structured JSON logs on stderr.                           |

The only secret is the CouchDB password. `withdraw` and `restore`
read `CONFIG_DIR` and the `COUCHDB_*` values the same way.

A holder checking a countersignature long after it was made decides
which time-stamp providers it accepts (§4.1), so a live authority
should use one its receivers can be expected to recognise.

## Live and sandbox deployments

The authority runs as two independent instances of this same
service:

| Instance | Address | Party records | Purpose |
|----------|---------|---------------|---------|
| Live     | `authority.gobl.org`         | `lookup.gobl.org`         | The network's default registration authority (`net.Authorities`). |
| Sandbox  | `authority.sandbox.gobl.org` | `lookup.sandbox.gobl.org` | Registration authority for the sandbox environment (`net.SandboxAuthorities`). |

There is no sandbox mode in the code: each instance is a deployment
with its own party (`CONFIG_DIR`), its own CouchDB database
(`COUCHDB_DATABASE`), and its own accepted attestors (`ATTESTORS`),
which is where they actually differ. The sandbox accepts relaxed
attestors, such as one that only confirms control of the party's
published email address. GOBL Net clients keep the environments
apart: the live and sandbox trust lists are disjoint, and sandbox
clients opt in with `net.WithSandbox()`.

The party record hostnames route only `/parties/` to the service
([Listing](#listing)).

## Deployment

The repo ships with a `Dockerfile` producing a small, static,
non-root image suitable for running on Kubernetes:

```bash
docker build -t gobl.authority .
docker run --rm -p 8080:8080 \
    -v "$PWD/dev/authority.local:/config:ro" \
    -e CONFIG_DIR=/config \
    -e COUCHDB_HOST=couchdb -e COUCHDB_USERNAME=admin -e COUCHDB_PASSWORD=pass \
    -e ATTESTORS=attest.example \
    -e TIMESTAMP_URL=https://tsa.example/tsr \
    gobl.authority serve
```

Mount `party.json` into `CONFIG_DIR` and inject the remaining values
as environment variables. Use `/readyz` as the readiness probe, so
that an instance receives requests only once its first key is valid,
and `/healthz` as the liveness probe. Instances need outbound access
to the time-stamping service, subjects' and attestors' key endpoints,
and subjects' inboxes.

## License

See [LICENSE](LICENSE).
