# acme-middleware

An ACME cache in front of Let's Encrypt. Many hosts that share one fixed private key per domain get
their (wildcard) certificate from the middleware; the middleware asks Let's Encrypt only once per key
and renewal, and waits out the CA's rate limits (see [Rate limits](#rate-limits)).

- Towards the clients it is an **ACME server** (RFC 8555): Traefik, lego, certbot use it as a custom CA.
- Towards Let's Encrypt it is an **ACME client** with DNS-01 on Route 53 or acme-dns.
- It also has a plain **`POST /cert`** endpoint (CSR in, PEM chain out) for deploy tooling.

```mermaid
flowchart LR
    subgraph hosts["Servers of *.example.com"]
        direction TB
        subgraph s1["Server 1"]
            k1[/"private key K"/] -.- t1["Traefik"]
        end
        subgraph s2["Server 2"]
            k2[/"private key K"/] -.- t2["Traefik"]
        end
        subgraph sn["Server N"]
            kn[/"private key K"/] -.- tn["Traefik"]
        end
    end

    t1 & t2 & tn -- "ACME: CSR signed by K" --> mw["acme-middleware"]
    mw <-->|"certificate cache,<br/>orders, locks"| db[("PostgreSQL")]
    mw -- "ACME: one order<br/>per key and renewal" --> le["Let's Encrypt"]
    mw -- "DNS-01 TXT record" --> dns["DNS"]
    le -. "checks TXT" .-> dns
```

## Quick start

[`examples/quickstart`](examples/quickstart) runs everything locally, with no domain and no real CA: the
middleware, Postgres, [Pebble](https://github.com/letsencrypt/pebble) as the upstream CA and
pebble-challtestsrv as the DNS server for DNS-01. A one-shot `init` container generates the account
key and a fixed key for `*.example.com` with its CSR in `examples/quickstart/data`. Needs Docker
Compose, and `curl` and `openssl` on the host for `try.sh`.

```sh
cd examples/quickstart
docker compose up -d --wait
./try.sh                  # POST /cert with the CSR: the first call issues from Pebble, the next ones come from the cache
docker compose down -v    # rm -rf data to start over with new keys
```

The middleware listens on plain HTTP at `localhost:8080`, with the fixed demo API key from
`compose.yml`. ACME clients (Traefik, lego, certbot) need an HTTPS directory, so they need a TLS
proxy in front, as in production.

## How it works

- **Registered CSRs are the configuration.** Each CSR in `CSR_DIR` binds one public key to one name
  set (e.g. `*.example.com` + `example.com`). At most 3 keys per name set (key rotation). The CSR is
  not secret; keep it in git. The middleware never sees or stores a private key.
- **A request is a CSR signed by the fixed key**: valid signature, a registered public key and
  exactly the registered names, or it is refused. With ACME this is checked at finalize; the
  authorizations are created already `valid`, so clients skip the challenges.
- **Name sets** (`*.names` in `CSR_DIR`) register names without a fixed key, for clients that
  generate and rotate their own keys (e.g. a hosted portal). A CSR with exactly these names and any
  key is served, but only to **authenticated** clients: an ACME account created with the external
  account binding (EAB), or `POST /cert` with the API key. A registered key always wins (its CSR must
  request its own names); a name set may have the same names as registered keys. Each new key costs
  one upstream certificate, cached afterwards for that key. These are not renewed proactively: when
  the client asks with the same key past the renewal time it wants a new certificate, so it waits for
  a new one (no stale answer as for registered keys). Name sets therefore have a **weekly budget**: their keys get a certificate only
  while the certificates of the same names issued in the last 7 days (all keys) stay below
  `NAME_SET_WEEKLY_LIMIT` minus the registered keys with these names, which keeps room for their
  renewals. Over the budget: `rateLimited` (ACME), `429` (`POST /cert`). Default only with the
  `letsencrypt` preset (5); `google` and `zerossl` have no per-name-set limit, so no budget.
- **Cache**: if a certificate for the key is stored and not expired, it is returned. Without one the
  request waits for the issuance (`POST /cert` holds the request; an ACME order stays `processing`
  and the client polls). One issuance per DNS-01 record at a time, across instances (Postgres
  advisory locks on `_acme-challenge.<name>`): issuances of the same names (other keys, a name set
  next to a registered key, overlapping sets) run one after the other and never overwrite each
  other's TXT records. An issuance holds a database connection while it runs (the transaction of its
  locks), so an instance runs at most `MAX_PARALLEL_ISSUANCES` at once (default: `pool_max_conns`
  minus 2); the others wait for a slot, and the requests and the health check keep the rest.
- **Proactive renewal**: the middleware renews by itself at a point between 45 % and 55 % of the
  lifetime, chosen per certificate by its serial (90 days: day 40.5 to 49.5), so certificates issued
  together do not renew together; or earlier when the ARI window (RFC 9773) starts earlier (incidents,
  mass revocation). Clients must ask later than that: Traefik's renewal window (30 days before expiry
  with the default `certificatesDuration` of 2160h) starts at day 60 of a 90-day certificate; with
  shorter lifetimes (64 or 45 days) set `certificatesDuration` to the lifetime, or Traefik asks before
  the middleware renewed and gets the old certificate back (harmless, it retries the next day). A certificate past
  its renewal time is still served until the new one is stored. New registrations get their first
  certificate right after loading, before any client asks.
- **Failures**: an issuance error is passed to the waiting clients (the CA's problem detail). After a
  failure no new attempt is made for an exponential backoff (5 min doubling up to 6 h); requests in
  that time get the last error.
- **Restarts**: the upstream order URL is stored as soon as the order exists; a restarted instance
  resumes it instead of opening a new order. A stored order that is no longer usable (expired, invalid,
  or finalized for another key) is dropped and a new one opened: Let's Encrypt hands a pending or ready
  order to every new-order of the same account and names, whatever the key, so a key of the same names
  may finish an order another key left behind (logged as `stored upstream order not usable`).

## Rate limits

The upstream CA enforces its own rate limits; the middleware does not copy them. When the CA refuses an
order for a rate limit (problem type `rateLimited`, or HTTP `429` as Google Trust Services answers), the
issuance is **not a failure** (no backoff doubling, no `consecutive_failures`, no failure alert): the next
attempt comes after the CA's `Retry-After` (1 hour without one, between 5 minutes and 24 hours). Meanwhile the
refusal is replayed without asking the CA: `rateLimited` (ACME), `429` with `Retry-After` (`POST
/cert`). Registered keys are served their stale certificate while it is valid. A refused request costs
nothing at Let's Encrypt (refusals spend no tokens; failed validations do).

The limits of the upstream CAs (Let's Encrypt, Google Trust Services, ZeroSSL, Sectigo, SSL.com, DigiCert) are
collected in [docs/acme-ca-limits.md](docs/acme-ca-limits.md).

The middleware keeps two limits of its own, both set by the preset `RATE_LIMITS`:

| Limit | `letsencrypt` (default) | `google` | `zerossl` | Variable |
|---|---|---|---|---|
| name set budget | 5 / 7 days | – | – | `NAME_SET_WEEKLY_LIMIT` (any preset) |
| requests | – | – | 5 / second (ZeroSSL: 7) | `UPSTREAM_REQUESTS_PER_SECOND` (any preset) |

- **Name set budget**: Let's Encrypt allows 5 certificates of an identical name set a week, and cannot
  tell a registered key's renewal from a name set client's new key. Name set keys (clients with their
  own keys) get certificates only while the certificates of the names in the last 7 days stay below the
  budget minus the registered keys of these names, so name set clients cannot use up the CA's limit
  before the registered keys' renewals. Registered keys are not limited by it.
- **Requests**: the upstream HTTP requests of **one instance** are spaced evenly (no burst), so many
  issuances starting at once (a database restore, many new clusters) do not get `429`. An issuance is
  some 10-20 requests, so 5 a second adds a few seconds to it. With N instances give each its share.
- **Usage warnings** (nothing refused by them), alerted at 80 %: certificates per name set in the last
  7 days against the name set budget; new name sets per registered domain in the last 7 days against
  the CA's domain limit (`letsencrypt`: 50); the account's orders in the CA's account window against
  its account limit (`letsencrypt`: 300 / 3 hours; `google`: 100 / 1 hour per Google Cloud project,
  shared with its other accounts). The CA's limits are exported as `rate_limit{limit="domain"|"account"}`.
  Upper bounds or approximations: renewals that Let's Encrypt does not count are counted; clients and
  accounts outside the middleware are not seen.
- **Order log**: every upstream order the middleware opens (also the ones that fail later) is in
  `upstream_orders`, kept 90 days: time, order URL, key, names, registered domains, `kind` (`new`: the
  name set had no certificate; `renewal`: it had one, no `replaces`; `ari`: the CA took `replaces`,
  stored with the replaced certificate) — what was ordered, not how the CA counted it. The CA's rate
  limit refusals open no order: they are in the log (`issuance rate limited`), the metric
  `rate_limited_total{limit="upstream"}` and `issuance_state.last_error`.
- **`replaces`** (ARI, RFC 9773): a key's renewal replaces its own current certificate; a key's first
  certificate (also after a rotation) and name set keys replace nothing. Let's Encrypt exempts a
  `replaces` order inside the replaced certificate's ARI window from its limits; the regular renewal at
  45-55 % of the lifetime comes before the window, so it is counted by the CA (one per key and
  lifetime). A replaced certificate stays valid until it expires. If the CA refuses `replaces`
  (`alreadyReplaced`), the order is opened again without it.
- **What it means for the layout** (Let's Encrypt): many keys for *one* name set get at most 5 first
  certificates a week, and after a database loss N keys take N/5 weeks (the refused ones wait for the
  CA's `Retry-After`). One key and one subdomain per cluster (`*.c1.example.com`, ...) scales: 50 new
  name sets a week per registered domain (a development environment under the same registered domain
  shares them).
- Google Trust Services: 100 new orders an hour per Google Cloud project (shared by its accounts), no
  per-name-set or per-domain limit; it accepts `replaces` without echoing it. ZeroSSL (tested in
  production on 2026-12-07: directory `https://acme.zerossl.com/v2/DV90`, EAB required, wildcard and ARI
  with `replaces` echoed): no certificate count limit, 7 requests a second, no staging environment.
- **Risk**: if Let's Encrypt refuses a key (e.g. after a `keyCompromise` revocation), every host with
  that key needs a new one; automatic key rotation on the hosts is not part of the middleware.

## Endpoints

Main listener (`LISTEN_ADDR`, public):

| Path | |
|---|---|
| `GET /acme/directory` | ACME directory: the `caServer` / `--server` of the clients; `meta.externalAccountRequired` follows `API_KEY_REQUIRED` |
| `HEAD`, `GET /acme/new-nonce` | fresh `Replay-Nonce` (`200` / `204`) |
| `POST /acme/new-account` | new account, or the existing one with `onlyReturnExisting`; EAB with the API key |
| `POST /acme/account/{id}` | account object; `{"status":"deactivated"}` deactivates it |
| `POST /acme/new-order`, `/acme/order/{id}` | order, created `ready`; refused at once: `rejectedIdentifier` for names nothing registers, `unauthorized` for a name set without the API key |
| `POST /acme/authz/{order}/{idx}`, `/acme/chall/{order}/{idx}` | authorizations and challenges: always `valid`, the client proves nothing (the middleware validates at the upstream CA) |
| `POST /acme/finalize/{id}` | CSR of the order: matched against the registry, the certificate comes from the cache or a new upstream issuance |
| `POST /acme/cert/{id}` | PEM chain, POST-as-GET |
| `GET /acme/renewal-info/{certID}` | ARI (RFC 9773) for the certificates the middleware issued, see below |
| `POST /acme/revoke-cert`, `/acme/key-change` | in the directory for clients that expect them; always `unauthorized` |
| `POST /cert` | body: PEM CSR (at most 64 KiB), `Authorization: Bearer <API_KEY>`; answer: PEM chain (`200`, `application/pem-certificate-chain`), see below |

Every ACME response has `Cache-Control: no-store`, a `Link: rel="index"` and, except the directory and
renewalInfo, a fresh `Replay-Nonce`; errors are RFC 8555 problem documents.

`POST /cert` answers: `400` not a PEM CSR, `401` missing or wrong API key, `403` refused (no registered
key or name set allows it; the body says why), `429` the upstream CA's rate limit (with `Retry-After`
when known), `502` issuance failed, `500` internal error. A client that gives up does not stop the
issuance: it goes on in the background and a later request gets the certificate.

Management listener (`MANAGEMENT_ADDR`, keep internal): `GET /metrics` (Prometheus, see
[Metrics and alerts](#metrics-and-alerts)), `GET /healthz` (`200 ok`, `503` when the database does not
answer). The image has no shell: use `acme-middleware healthcheck` as container health check.

Behind a proxy: URLs are built from `PUBLIC_URL`, or from `Host` and `X-Forwarded-Proto`; logs and the
serving log record the first `X-Forwarded-For` hop as the client address.

Not supported: `revokeCert` and `keyChange` for clients (revocation is an operator command, see
below), `notBefore` / `notAfter` in orders. A client's `replaces` in newOrder is accepted and ignored
(the middleware's own renewal decides; it may serve the same certificate again).

**ARI for clients** (`renewalInfo` in the directory, unauthenticated GET, `Retry-After: 21600`): the
suggested window is the middleware's own renewal, not the upstream CA's, so it holds with any renewal
strategy (the spread renewal time, or the CA's ARI window if earlier):

- registered key: starts an hour after the middleware's renewal time, when the new certificate is already
  in the cache: a client renewing in the window gets it at once instead of the old one;
- name set key: starts at the renewal time (a request then waits for the new certificate);
- replaced (no longer the key's current certificate), revoked or expired: a window in the past, renew now;
- a certificate the middleware did not issue: `404`.

The window is 5 % of the lifetime long (90 days: 4.5 days); `explanationURL` is the CA's, when its ARI
window moved the renewal earlier. Traefik does not use ARI (time-based renewal); lego, certbot and other
ARI clients do.

## Configuration

Environment variables (`*_FILE` variants read the value from a file, for Docker secrets):

| Variable | Default | |
|---|---|---|
| `DATABASE_URL` / `_FILE` | required | Postgres DSN. Migrations run at start-up (goose, advisory-locked). `pool_max_conns` (default max(4, CPUs)) bounds the parallel issuances, see `MAX_PARALLEL_ISSUANCES`. |
| `DATABASE_PASSWORD` / `_FILE` | – | Overrides the password of `DATABASE_URL` (keeps it out of the DSN). |
| `CSR_DIR` | required | Directory of registered CSRs (`*.pem`, `*.csr`). |
| `CSR_RELOAD_INTERVAL` | `1m` | Poll interval for changes of `CSR_DIR`; `SIGHUP` reloads at once. A broken file keeps the previous set. |
| `ACME_ACCOUNT_KEY_FILE` | required | Let's Encrypt account key (PEM). Secret; back it up. |
| `ACME_DIRECTORY_URL` | Let's Encrypt production | Staging: `https://acme-staging-v02.api.letsencrypt.org/directory`. |
| `ACME_EMAIL` | – | Account contact (incident / ToS notices). Optional at Let's Encrypt, required by Google Trust Services ("Accounts must have at least one contact"). |
| `ACME_PROFILE` | – | Optional ACME profile (e.g. `tlsserver`, `shortlived`). |
| `ACME_EAB_KID`, `ACME_EAB_HMAC` / `_FILE` | – | External account binding of an upstream CA that requires one (Google Trust Services, ZeroSSL): key id and base64url HMAC key, set together. Used only to create the account: an existing account of `ACME_ACCOUNT_KEY_FILE` is looked up without it (`onlyReturnExisting`), so a single-use or expired EAB secret may stay or be removed once the account exists. See [Rate limits](#rate-limits) for the presets. Google Trust Services (staging, 2026-12-07) accepts `replaces` but does not echo it in the order, so its certificates are stored without it. |
| `ACME_CA_FILE` | – | Extra CA for the upstream HTTPS (tests with Pebble). |
| `CHALLENGE` | `dns-01` | Upstream challenge: `dns-01`, or `dns-persist-01` (no DNS writes, see [dns-persist-01](#dns-persist-01)). |
| `DNS_PERSIST_ISSUER_DOMAIN_NAME` | any offered | issuer-domain-name of the dns-persist-01 records (Google Trust Services: `pki.goog`). |
| `DNS_PROVIDER` | `route53` | `route53`, `acmedns`, or `challtestsrv` (tests only, `CHALLTESTSRV_URL`). Not used with `dns-persist-01`. |
| `AWS_*` | | Route 53, see [lego route53](https://go-acme.github.io/lego/dns/route53/): `AWS_ACCESS_KEY_ID` / `_FILE`, `AWS_SECRET_ACCESS_KEY` / `_FILE`, `AWS_REGION`, `AWS_HOSTED_ZONE_ID` (unset: found by name, needs `route53:ListHostedZonesByName`), ... Without keys: AWS SDK default chain. |
| `ACME_DNS_*` | | acme-dns, see [lego acme-dns](https://go-acme.github.io/lego/dns/acme-dns/) and [acme-dns](#acme-dns): `ACME_DNS_API_BASE`, `ACME_DNS_STORAGE_PATH` (or `ACME_DNS_STORAGE_BASE_URL`), `ACME_DNS_ALLOWLIST`. |
| `DNS_RESOLVERS` | system | Resolvers for the propagation check, `host:port,...`. |
| `DNS_SKIP_PROPAGATION_CHECK` | `false` | Tests only. |
| `PUBLIC_URL` | from request | Public base URL (`https://acme.example.com`). Without it the URLs are built from `Host` and `X-Forwarded-Proto`. |
| `API_KEY_ID`, `API_KEY` / `_FILE` | – | Optional API key: EAB for ACME accounts (`kid` = `API_KEY_ID`, `hmacEncoded` = `API_KEY`, base64url), and `Authorization: Bearer <API_KEY>` for `POST /cert`. Clients with it are authenticated (may use name sets). |
| `API_KEY_REQUIRED` | `true` | With an API key: `true` requires it for every new ACME account and every `POST /cert`; `false` makes it optional (registered keys work without it, name sets need it). A wrong key is always refused. |
| `RATE_LIMITS` | `letsencrypt` | Preset of the defaults: `letsencrypt`, `google` or `zerossl`, see [Rate limits](#rate-limits). |
| `NAME_SET_WEEKLY_LIMIT` | preset (`5` / none) | Name set budget: certificates per identical name set in 7 days, registered keys included; name set keys get certificates while below it minus the registered keys of the names. |
| `UPSTREAM_REQUESTS_PER_SECOND` | preset (`zerossl`: `5`, others: none) | Spaces the upstream HTTP requests of the instance; per instance. |
| `MAX_PARALLEL_ISSUANCES` | `pool_max_conns` − 2, at least 1 | Issuances of different names running at once in the instance (each holds a database connection for minutes). At most `pool_max_conns` − 1: the start-up fails otherwise. Lower it to spare the DNS provider's API or the CA. |
| `LISTEN_ADDR` | `:8080` | ACME + `POST /cert`. |
| `MANAGEMENT_ADDR` | `:8081` | Metrics, health. |
| `CHECK_INTERVAL` | `1m` | Proactive renewal / ARI loop. |
| `ISSUE_TIMEOUT` | `10m` | Upper bound of one issuance (DNS-01 + Route 53 `INSYNC` takes minutes). |
| `BACKOFF_BASE`, `BACKOFF_MAX` | `5m`, `6h` | Backoff after failed issuances. |
| `LOG_LEVEL` | `info` | JSON logs on stdout. |

## Registering a key

```sh
openssl req -new -newkey rsa:2048 -nodes -keyout example-com.key -out csr/example-com.pem \
    -subj "/CN=*.example.com" -addext "subjectAltName=DNS:*.example.com,DNS:example.com"
acme-middleware inspect-csr csr/example-com.pem   # key id and names, same checks as at load
```

The key goes to the hosts (ansible vault), the CSR to `CSR_DIR`. Order: register the CSR, let the
middleware issue, then deploy the hosts.

A name set is a text file with the names (white space, commas or new lines; `#` comments):

```sh
printf '# portal: own rotating keys, EAB account\n*.example.com\n' > csr/portal.names
acme-middleware inspect-csr csr/portal.names
```

Give the client the API key as EAB (`kid` = `API_KEY_ID`, `hmacEncoded` = `API_KEY`). Prefer a name
set that differs from the registered keys' names (e.g. `*.example.com` alone next to a registered
`*.example.com` + `example.com`): identical name sets share one upstream weekly limit.

An account created without EAB can be bound later by registering again with the same account key
and the EAB.

## Clients

**Traefik** (v3.6.1 verified): the fixed key cannot be configured, but Traefik renews with the key
stored in `acme.json`. Preload `acme.json` with the fixed key and the current certificate (from
`POST /cert`); from then on Traefik renews with the fixed key. `contrib/acme_json_preload.py` does
the merge: it never overwrites a newer certificate of the fixed key that Traefik renewed meanwhile.

```yaml
certificatesResolvers:
  mw:
    acme:
      caServer: https://acme.example.com/acme/directory
      email: acme@example.com   # any: without it Traefik registers a new account in every process that renews
      storage: /store/acme.json
      keyType: RSA2048
      tlsChallenge: {}          # required by Traefik, never used (authorizations are valid)
      # eab: { kid: ..., hmacEncoded: ... }   # with API_KEY
```

```json
{"mw": {"Account": null, "Certificates": [{"domain": {"main": "*.example.com", "sans": ["example.com"]},
  "certificate": "<base64 PEM chain>", "key": "<base64 PEM key>", "Store": "default"}]}}
```

```yaml
tls:
  stores:
    default:
      defaultGeneratedCert:
        resolver: mw
        domain: { main: "*.example.com", sans: ["example.com"] }
```

Keep the Traefik version pinned and run the compatibility test before upgrading: this relies on
Traefik internals (renewal reuses the stored key, `acme.json` format).

**lego**: `lego --server https://acme.example.com/acme/directory --csr site.csr --http run`
(`--http` is required by the CLI, never used). lego waits at most 30 s for a `processing` order; a
cold issuance can take longer, the next run then gets the cached certificate.

**certbot**: `certbot certonly --csr site.csr --server https://acme.example.com/acme/directory
--manual --preferred-challenges dns --manual-auth-hook /bin/false ...`. certbot never renews
`--csr` certificates; run it on a timer, or use `contrib/fetch-cert.sh`.

**Without an ACME client**: `contrib/fetch-cert.sh -u URL -c site.csr -o site.crt [-k API_KEY] [-x HOOK]`
installs the certificate when it changed and runs the hook. `contrib/acme-json-extract.sh` does the
same from a Traefik `acme.json` (e.g. for MediaMTX next to Traefik).

## Operations

- **Multiple instances** share the Postgres database; all of them run the renewal loop, the advisory
  locks of the DNS-01 records keep the issuance of the same names single.
- **Unauthenticated requests write nothing** to the database. ACME anti-replay nonces are stateless
  (HMAC under a key derived from the Let's Encrypt account key, so every instance accepts the others'
  nonces); a nonce is recorded as used, until it expires (1 h), only after the request signature
  checked out. `POST /cert` without the right API key is counted and logged, not written to `serve_log`.
  Changing the account key invalidates the outstanding nonces: clients retry on `badNonce`.
- **Key rotation** (yearly, or when a key leaked): register the new CSR next to the old one (max 3
  per name set; its first certificate is a new certificate of the names at the CA, see
  [Rate limits](#rate-limits)), deploy the hosts, remove the old CSR, then revoke its certificates
  (replacing the CSR in one step works too, but the hosts with the old key keep only the old
  certificate until they get the new key):
  `acme-middleware revoke -key <key id> [-reason 1]` (or `-serial <hex>`), with the same environment
  as the service (it uses the Let's Encrypt account key).
- **Data loss** is not critical: certificates are re-issued from the registered CSRs (one order per
  key), but each costs one of Let's Encrypt's "5 / week / identical name set" (without the database
  nothing is known to replace), and the name set budget's history is lost with it.
- **Own TLS**: do not serve the middleware with a certificate it issues itself (circular
  dependency); use a separate resolver with HTTP-01 straight to Let's Encrypt.

### dns-persist-01

With `CHALLENGE=dns-persist-01` the middleware writes no DNS: the domain owner publishes one TXT record
per domain once, binding it to the middleware's upstream account
([draft-ietf-acme-dns-persist-01](https://www.ietf.org/archive/id/draft-ietf-acme-dns-persist-01.html)):

```
_validation-persist.example.com. TXT "pki.goog; accounturi=https://dv.acme-v02.api.pki.goog/account/123; policy=wildcard"
```

- The value is logged at start-up (`dns-persist-01: every name needs this TXT record ...`), with the
  account URL of `ACME_ACCOUNT_KEY_FILE`. A new account key means new records.
- `policy=wildcard` covers `example.com`, `*.example.com` and the subdomains. A record at an ancestor
  is accepted for subdomains only if the CA looks there (draft 01 leaves it to the CA): Google Trust
  Services staging does (measured 2026-12-09, not documented, production not tried), Pebble does not.
- Before answering a challenge the middleware checks that a matching record exists; without one the
  issuance fails (no failed validation at the CA) and the error names the record to publish.
- Only draft revision 01 (raw account URL) is implemented, the one Google Trust Services supports
  (production since 2026-09). Later revisions use a key-bound `accountdigest` instead: the records and
  this code have to change when the CA moves to them. Let's Encrypt and ZeroSSL do not offer it in
  production.
- The issuances of the same names are still serialized by the DNS-01 advisory locks.

### acme-dns

With `DNS_PROVIDER=acmedns` the TXT records are written to an [acme-dns](https://github.com/acme-dns/acme-dns)
server; every domain delegates its `_acme-challenge` name to it with a CNAME, so the middleware needs
no access to the domains' DNS.

- Serve only the DNS port (53/udp+tcp) publicly; keep the acme-dns HTTP API on the internal network
  of the middleware, and set `disable_registration = true` once the domains are registered.
- Register each domain once (`POST /register` on the API, with `{"allowfrom": ["<middleware network CIDR>"]}`),
  create `_acme-challenge.<domain> CNAME <fulldomain>` at the domain's DNS, and put the accounts in
  the lego storage file (`ACME_DNS_STORAGE_PATH`, JSON keyed by domain, wildcards without `*.`):

  ```json
  {"example.com": {"fulldomain": "d420c923-….acme.example.org", "subdomain": "d420c923-…",
                   "username": "…", "password": "…", "server_url": "http://acme-dns"}}
  ```

  For a domain missing from the storage lego registers an account itself and the issuance fails with
  the CNAME to create (or with the refused registration, when it is disabled).
- acme-dns keeps the two most recent TXT values per account, enough for `*.example.com` + `example.com` in
  one order; the per-record issuance locks keep other orders of the same names from overwriting them.

### Metrics and alerts

`acme_middleware_certificate_remaining_days{key,names}`, `acme_middleware_certificate_not_after_timestamp_seconds`,
`acme_middleware_issuance_last_success_timestamp_seconds`, `acme_middleware_issuance_last_failure_timestamp_seconds`,
`acme_middleware_issuance_consecutive_failures`, `acme_middleware_issuances_total{result}` (`success`, `failure`, `rate_limited`),
`acme_middleware_requests_total{entrypoint,result}` (`served`, `refused`, `unauthorized`, `bad_request`,
`issuance_failed`, `rate_limited`, `client_gone`, `error`), `acme_middleware_issuances_in_flight`,
`acme_middleware_registered_keys`, `acme_middleware_registry_reload_failures_total`,
`acme_middleware_acme_problems_total{endpoint,type}` (ACME error responses: `unauthorized`,
`externalAccountRequired`, `accountDoesNotExist`, `badNonce`, `malformed`, `serverInternal`, ...),
`acme_middleware_accounts_created_total{eab}`, `acme_middleware_accounts_bound_total`,
`acme_middleware_rate_limited_total{limit}` (`names`: the name set budget, `upstream`: the CA's rate limits),
`acme_middleware_rate_limit{limit,window,preset}` (`names` / `7d`, `requests` / `1s`, and `domain` / `7d`, `account` /
`3h` or `1h`: the CA's limits, not enforced, for the warnings; one not in force has no series),
`acme_middleware_name_set_certificates{names}` (certificates of the name set in the last 7 days, all keys: an upper
bound, ARI renewals inside the window do not count at Let's Encrypt),
`acme_middleware_registered_domain_new_name_sets{domain}` (name sets whose first stored certificate is from the last
7 days; approximate: a name set whose certificates were all deleted counts as new again),
`acme_middleware_account_orders` (orders of the account in the window of `rate_limit{limit="account"}`, all kinds).

A Grafana dashboard built on these metrics (`contrib/grafana-dashboard.json`; pick the Prometheus data source in its
`Data source` selector):

![Grafana dashboard: certificates, rate limit usage, requests, failures, memory and CPU](docs/grafana_dashboard.png)

```yaml
groups:
  - name: acme-middleware
    rules:
      - alert: AcmeMiddlewareCertificateExpiring
        expr: max by (key, names) (acme_middleware_certificate_remaining_days) < 20
        for: 1h
      - alert: AcmeMiddlewareIssuanceFailing
        expr: max by (key, names) (acme_middleware_issuance_consecutive_failures) >= 2
      - alert: AcmeMiddlewareReloadFailed
        expr: increase(acme_middleware_registry_reload_failures_total[1h]) > 0
      - alert: AcmeMiddlewareRefusedRequests # probing / flood / wrong API key
        expr: |
          (sum(increase(acme_middleware_requests_total{result="unauthorized"}[10m])) or vector(0))
          + (sum(increase(acme_middleware_acme_problems_total{type!="serverInternal"}[10m])) or vector(0)) > 100
      - alert: AcmeMiddlewareInternalErrors
        expr: |
          (sum(increase(acme_middleware_acme_problems_total{type="serverInternal"}[15m])) or vector(0))
          + (sum(increase(acme_middleware_requests_total{result="error"}[15m])) or vector(0)) > 0
      - alert: AcmeMiddlewareRateLimited
        expr: sum by (limit) (increase(acme_middleware_rate_limited_total[1h])) > 0
      - alert: AcmeMiddlewareNameSetLimitNear # 80 %, a warning only
        expr: |
          max by (names) (acme_middleware_name_set_certificates)
          >= 0.8 * scalar(max(acme_middleware_rate_limit{limit="names"}))
      - alert: AcmeMiddlewareDomainLimitNear # 80 % of the CA's limit, a warning only
        expr: |
          max by (domain) (acme_middleware_registered_domain_new_name_sets)
          >= 0.8 * scalar(max(acme_middleware_rate_limit{limit="domain"}))
      - alert: AcmeMiddlewareAccountLimitNear # 80 % of the CA's limit, a warning only; labels window, preset
        expr: |
          max by (window, preset) (acme_middleware_account_orders
            + on (job, instance) group_left (window, preset) (0 * acme_middleware_rate_limit{limit="account"}))
          >= 0.8 * max by (window, preset) (acme_middleware_rate_limit{limit="account"})
```

The database also has a serving log (`serve_log`: entry point, result, key, remote address; kept 90 days)
of the requests that passed the API key check.

## Development

```sh
make test               # unit tests
make integration-test   # Docker: Postgres, Pebble, challtestsrv; lego CLI, certbot, Traefik containers
make generate           # sqlc (Docker), after changing db/queries.sql or db/migrations
make image              # progfarkas/acme-middleware:<commit>
```

Layout: `cmd/acme-middleware` (serve, revoke, inspect-csr, healthcheck, version), `internal/app` (wiring),
`internal/config` (environment), `internal/acmeserver` (ACME server), `internal/certapi` (`POST /cert`),
`internal/issuer` (cache, DNS-01 record locks, backoff, rate limits, renewal loop), `internal/upstream`
(upstream ACME client on lego v5), `internal/registry` (CSRs, name sets), `internal/metrics`, `db/` (goose
migrations, sqlc queries), `internal/dbq` (generated), `integration/` (testcontainers tests).

The integration tests cover: `POST /cert` (cold, cached, refusals), ACME with the lego library
(cold order waiting in `processing`, cache hit, unregistered names, unknown key), the API key (EAB,
bearer, nothing logged to the database without it), nonces (no database write without a valid
signature, replay refused, accepted across instances), name sets (optional API key, waiting on a held DNS-01 lock, weekly budget), two
instances with concurrent requests (one upstream order), backoff, proactive issuance,
renewal at the spread renewal time (and the migration's formula) and ARI, ARI for clients (lego's
`GetRenewalInfo`: registered and name set key windows, replaced, revoked, unknown certificate), resuming a stored order (also one finalized for another key), with an in-memory CA:
the CA's rate limit refusal (`rateLimited` with `Retry-After`, HTTP `429` without it: waited out, not a
failure, replayed without a request), the name set budget (window edge, registered keys not limited, the
last slot with two instances), `replaces` only for the key's own certificate, refused `replaces`, the
parallel issuance bound, the usage metrics (certificates per name set, new name sets per registered domain, account orders) and the order log kinds; an upstream CA requiring an external
account binding (Pebble with EAB: refused without it, account created with it, existing account looked up
without sending it again, issuance through it), the
`zerossl` preset against Pebble with EAB (issuance, only the request rate exported), the request spacing
(unit test), `dns-persist-01` against Pebble (issuance with the published record, failure naming the
missing one), `contrib/fetch-cert.sh` (installs on change, runs the hook), the lego CLI, certbot `--csr` and Traefik
v3.6.1 with a preloaded `acme.json`; for name sets the standard setups: Traefik with EAB and its own
key (first issuance, renewal reusing the key) and certbot `certonly` + `renew` (new key on renewal). Not covered: a lego client giving up after 30 s on a slow
issuance (Pebble is faster), a real CA's rate limit answer (Pebble has none, staging's are far higher;
the in-memory CA answers as Let's Encrypt and Google document), and Let's Encrypt staging (the last check
before production; run by hand on 2026-12-07: new, cross-key and own ARI replacement, `alreadyReplaced`).
