# Limits of ACME CAs

Source: the CAs' official documentation and, where marked, own production / staging tests.

## Comparison

| | Let's Encrypt | Google Trust Services (GTS) | ZeroSSL | Sectigo (CaaS, paid) | SSL.com | DigiCert (CertCentral, paid) |
|---|---|---|---|---|---|---|
| Price | free | free (even without billing, verified) | free over ACME (fair use) | subscription per domain or in a bundle, certificates are not charged separately | free 90-day (1 name + `www`); if the account has funds, issues a paid 1-year certificate and charges it | paid, by the product and contract bound to the credential |
| EAB | not needed | required | required | required, reusable | required per the docs (the directory says `externalAccountRequired: false`) | required; per credential set (URL + KID + HMAC, shown only once) |
| Account contact (e-mail) | optional | **required** ("Accounts must have at least one contact") | – | – | required in practice (finalize fails with `badCSR` on an empty contact; per third party) | not needed (the docs' example uses `--register-unsafely-without-email`) |
| Staging | yes | yes (untrusted test root) | **none** | not documented | not documented | not documented |
| Registered domain limit | 50 new orders / 7 days | none | none | none; certificates only for the subscribed domains | not documented | not documented; only validated organization / domain |
| Identical name set limit | 5 certificates / 7 days | none | none | not documented | not documented | not documented |
| Account / project order limit | 300 new orders / 3 hours / account | 100 newOrder / hour / **GCP project** | none | not documented ("unlimited number of certificates") | none ("no issuance rate limits on ACME") | not documented |
| Request rate | (per endpoint, not tight) | see below, per endpoint | 7 requests / s | exists, the number is not documented | not documented | not documented for ACME (the CertCentral REST API: 1000 / 3 minutes and 100 / 5 s) |
| Wildcard | yes | yes | yes (over ACME; the web UI limit of 3 certificates without wildcard does not apply to ACME) | yes (wildcard domain slot) | paid only (Wildcard SSL), with DNS-01 | depends on the product, not documented |
| Certificate lifetime | 90 days (will shorten) | 90 days, profile `standard` | 90 days | maximum and default 90 days | contradictory: free 90 days, paid 1 year (old guide), a third party also mentions 180 days | chosen in the credential (docs: 1 year / at most 397 days; SXG at most 90 days) |
| ARI | yes | yes | yes (`https://ari.trust-provider.com/renewalInfo`) | yes per the directory (`https://ari.sectigo.com/renewalInfo`) | yes per the directory (`https://acme.ssl.com/ejbca/acme/<dir>/renewalInfo`) | yes per the directory (`.../acme/v2/renewal-info`) |
| ARI window (90-day certificate) | about 65.7-67.7 % (day 59-61) | about 2/3 of the lifetime | about day 75-77 | unknown | unknown | unknown |
| `replaces` | accepted and echoed; exempt from limits inside the window | accepted, **not** echoed in the order | accepted and echoed | unknown | unknown | unknown |
| Signalling an exceeded limit | `rateLimited` problem + `Retry-After` | HTTP 429 + `Retry-After` | HTTP 429 | HTTP 429, `urn:sectigo:params:acme:error:rateLimited` (`Retry-After` not documented) | not documented | not documented for ACME |

## Let's Encrypt

Source: <https://letsencrypt.org/docs/rate-limits> (version of 2026-08-05) and the Boulder source, own staging test
2026-12-07.

The limits may change over time!

### Issuance limits

| Limit | Value | Applies to | Consumed by | Refill |
|---|---|---|---|---|
| **A**: registered domain | 50 / 7 days | registered domain (Public Suffix List: `c1.example.com`, `dev.example.com` → `example.com`), all accounts together | new order | 1 slot / 202 minutes |
| **B**: identical name set | 5 / 7 days | exactly the same name set, all accounts together | issued certificate | 1 slot / 34 hours |
| **C**: account | 300 / 3 hours | one LE account | new order | 1 slot / 36 s |

- All three are token buckets (gradual refill, not a fixed window).
- Revocation does not give tokens back.
- A refused request consumes no token; a failed validation does (see below).

Other limits:

- failed authorizations: 5 / name / account / hour; failing continuously may block for days,
- account creation: 10 / IP / 3 hours.

### Which order counts against which limit

LE classifies every order; **the key does not matter**, only the name set and the `replaces` field.

| Order | Recognized by | A | B | C |
|---|---|---|---|---|
| new | no certificate was issued for this name set yet | counts | counts | counts |
| renewal | a certificate was already issued for this name set (without `replaces`, or with a `replaces` outside the ARI window) | exempt | counts | exempt |
| ari | `replaces` names an earlier certificate (sharing at least one name) that was not replaced via ARI yet, **and we are inside its ARI window now** | exempt | exempt | exempt |

- The exemption holds only inside the ARI window (Boulder `validateReplacementOrder`: `SuggestedWindow.IsWithin(now)`).
  An order with `replaces` before the window is a renewal and consumes B.
- A certificate can be replaced via ARI only once (`alreadyReplaced` error for the second).
- `replaces` does not revoke the old certificate: it stays valid until it expires.
- The observed ARI window of `*.example.com`: 65.7-67.7 % of the lifetime (day 59-61); no per-certificate
  randomness was seen.
- Order reuse: for the same account + name set LE returns the order that is still open (pending/ready), ignoring the
  key and `replaces`. So a stored order could be finalized with another key too (the middleware handles this).

### Verified by staging test (2026-12-07)

- first certificate of the first key: new,
- second key with `replaces` naming the first key's certificate: accepted, echoed (ari),
- renewal of the first key after it was replaced: renewal, without `replaces`,
- ARI renewal of an own certificate inside the window: ari,
- `replaces` naming an already replaced certificate: lego drops it after `alreadyReplaced`, becomes renewal.

### Unknown

- How far back renewal recognition looks (whether a name set without certificates for a long time can be new again).
- Whether failed orders consume C (they do consume A).
- Whether a key revoked for `keyCompromise` is blocked (not verified).

### Practical consequences

- One shared key on many nodes: one issuance per key, the number of nodes does not matter.
- Identical name set with different keys: the first certificate of every further key is a renewal → **at most 5 new
  keys / week / name set**. Does not scale.
- Own key + subdomain per cluster (`*.c1.example.com`): **at most 50 new clusters / week / domain**, no overall
  ceiling. This is the recommended layout.
- `*.dev.example.com` consumes the same 50; only a separate registered domain gives a separate quota (e.g.
  `sample.com`).
- Clients outside the middleware (e.g. a direct HTTP-01 resolver) consume the limits too.

## Google Trust Services (Google Public CA)

Source: <https://docs.cloud.google.com/certificate-manager/docs/quotas>,
<https://docs.cloud.google.com/certificate-manager/docs/public-ca-tutorial>,
<https://developers.google.com/public-key-infrastructure/faq/acme-divergences> (2026-12-07), staging test 2026-12-07.

- Directory: production `https://dv.acme-v02.api.pki.goog/directory`, staging
  `https://dv.acme-v02.test-api.pki.goog/directory`.
- EAB required: key from a Google Cloud project (`roles/publicca.externalAccountKeyCreator`). The EAB secret must be
  used within 7 days, one secret = one account, the account does not expire.
- Staging EAB: `CLOUDSDK_API_ENDPOINT_OVERRIDES_PUBLICCA=https://preprod-publicca.googleapis.com/` +
  `gcloud publicca external-account-keys create --project=<project>` (prints the secret to stderr too).
- The Public CA API can be enabled without a billing account → actually free (verified).

### Quotas

Per Google Cloud **project**, shared by all accounts of the project.

| Operation | Limit |
|---|---|
| newOrder | 100 / hour |
| newAccount | 25 / minute and 100 / hour |
| newAuthz | 300 / hour |
| authz poll | 600 / minute |
| challenge | 100 / minute |
| certificate poll | 50 / minute |
| revokeCert | 25 / 30 s |

- Staging: the same values, with separate counters.
- **No** documented per-domain / registered domain / identical name set limit.
- Every order counts (new, renewal and ARI alike).
- Exceeded: HTTP 429 + `Retry-After`. No rate limit `Link` header.

### Differences from RFC 8555 / LE

- Challenge retry is not supported; the account object has no `orders` field.
- CAA must allow `pki.goog` (RFC 8657 `accounturi` / `validationmethods` supported).
- Accepts `replaces` (a single 201 new-order, without error), but does **not echo** it in the order object, and it
  also accepted `replaces` naming an already replaced certificate → the renewal / ari classification cannot be
  observed at GTS. Harmless at GTS (no per-name limit).
- Certificate: 90 days, profile `standard`, ARI supported, window about 2/3 of the lifetime.

### dns-persist-01 (staging measurement, 2026-12-09)

Source: <https://developers.google.com/public-key-infrastructure/updates/september2026-dns-persist-01>
(2026-09, production), measured with the middleware's `CHALLENGE=dns-persist-01` mode on the staging directory.

- Draft **01** format: `_validation-persist.<domain>. TXT "pki.goog; accounturi=<raw account URL>; policy=wildcard"`.
  Draft 02+ (key-bound `accounturi`, later `accountdigest`) is not compatible with it; GTS switches only with the
  final RFC.
- Staging offers it too (issuer-domain-name `pki.goog`).
- A validation is reusable for 8 days (the TTL does not limit it), `persistUntil` is checked at validation time.
- **Accepts a parent record**: only `_validation-persist.acme-staging-test.example.com` (`policy=wildcard`) existed,
  and the `*.anc.acme-staging-test.example.com` + `anc.acme-staging-test.example.com` certificate was issued. The GTS
  docs do not describe this; not measured in production.
- With a missing record the middleware fails within 2 s (no failed validation at the CA), the error names the record.

Timings (name set, a new key for every request, identical names):

| | dns-persist-01 | dns-01 (Route 53) |
|---|---|---|
| first certificate for the names (challenge) | 13 s | 145 s |
| further certificates one after another (authz reuse) | 3.7–5.5 s | 4–6 s |
| 5 keys in parallel, total | 28 s | 30 s |

- GTS reuses the valid authz with dns-01 too: after the first certificate the challenge is skipped, so the two modes
  differ only in the first issuance.
- Parallel requests run one after another because of the middleware's DNS-01 advisory lock (~5.5 s / certificate).
  100 machine keys for the same name set take about 9 minutes. With dns-persist-01 the lock protects nothing (no TXT
  write) and could be dropped.

## ZeroSSL

Source: summaries found online (unofficial, not verified) + production test 2026-12-07.

- Directory: `https://acme.zerossl.com/v2/DV90`, `externalAccountRequired`; the EAB is reusable.
- Free over ACME: unlimited certificates (fair use), wildcard and SAN OK; at most 6 label levels.
- The only known limit: **7 requests / second** (the middleware spaces them to 5/s per instance).
- **No staging**: every test is in production.
- The web UI limit (3 certificates, no wildcard) does not apply to ACME.

Verified by production test:

- wildcard (`*.acme-staging-test.example.com`) issued; issuer `ZeroSSL ECC DV SSL CA 2` → `Sectigo Root E46`,
- about 3 minutes / issuance (renewals too), no authz reuse seen,
- ARI: `https://ari.trust-provider.com/renewalInfo`, window about day 75-77 (90-day certificate),
- echoes `replaces` in the order (the ari classification is visible).

Consequence: a key per node would work only with ZeroSSL + name set, but the DNS-01 lock serializes the issuances of
identical names (~3 minutes each) → 100 nodes take about 5 hours.

## Sectigo (Certificate-as-a-Service, CaaS)

Source: Sectigo's official documentation and the directory JSON (2026-12-09), not tested:
<https://docs.sectigo.com/sps/caas/introduction-to-caas>,
<https://docs.sectigo.com/sps/caas/subscription-overview.html>,
<https://docs.sectigo.com/sps/caas/getting-started-dv.html>,
<https://docs.sectigo.com/sps/caas/unsuccessful-responses.html>,
<https://docs.sectigo.com/sps/caas/list-acme-servers.html>,
<https://docs.sectigo.com/caas/caas-api-guide/create-acme-accounts>, <https://acme.sectigo.com/v2/DV>.

Paid, subscription-based ACME. ZeroSSL is owned by Sectigo too (same root, ARI host `trust-provider.com`), but CaaS is
a separate product with its own directory and business model.

### Directory

- `https://acme.sectigo.com/v2/DV`, `.../v2/OV`, `.../v2/EV` (all reachable); which one belongs to an account is
  given by the `LISTSERVERS` admin call. Products: DV, OV, EV, eIDAS QWAC-Legal; OV / QWAC only with a valid
  organization pre-validation.
- `meta.externalAccountRequired: true`.
- `renewalInfo`: `https://ari.sectigo.com/renewalInfo` (shared by all products).
- No `newAuthz`, no `profiles`.
- `meta.caaIdentities`: `sectigo.com`, `trust-provider.com`, `usertrust.com`, `comodoca.com`, `comodo.com`,
  `entrust.net`, `affirmtrust.com`.

### Limits

- **No count limit is documented.** "you or your customer can use an ACME client to obtain an unlimited number of
  certificates for those domains at no additional cost during the subscription period."
- The real limit is the **subscription**: certificates only for domains added to the subscription beforehand ("All
  required domain names must be added to the subscription before enrollment"). Adding a new domain costs money
  (standalone model), or takes a slot of a bundle bought in advance.
- **There is a request rate limit, but the number is not public.** The only such item of the error list: HTTP 429,
  `urn:sectigo:params:acme:error:rateLimited`, "Rate limit exceeded!", "You have exceeded the allowed number of
  requests within a certain timeframe." Window, value and `Retry-After` are not given.
- Unofficial (a reseller on the MikroTik forum, 2026-03): "There is no actual limits, of course if you will do 100s
  of them per day, Sectigo may ask the actual reason. 10-20 per day for sure will be not an issue."
- Marketing text of Sectigo Certificate Manager (SCM, enterprise): "no certificate volume cap or rate limits". No
  technical documentation on this (the SCM ACME doc pages were not reachable).

### Subscription and EAB

- Term 1, 2 or 3 years (at most 3). The certificate lifetime is not tied to the subscription's expiry, but
  certificates can be issued only during the subscription.
- One active subscription per EAB at a time; the domains of an EAB expire together.
- The EAB is **reusable**: several ACME accounts can register with it (each gets its own `acmeAccountID`).
- Bundles: FQDN 1 / 3 / 5 / 10 domains, wildcard 1 / 3 / 5 domains. Adding a domain inside a bundle costs nothing.
- If the wildcard (`*.example.com`) is included, the base FQDN (`example.com`) can be added for free, not the other
  way round.
- Domains can be removed only in a ±30-day window around the expiry.
- Prices: the docs give only example prices; the real price depends on the contract / reseller.

### Other

- DCV: `DNS-01` or `HTTP-01`.
- Wildcard, single- and multi-domain certificates.
- Certificate lifetime: "The maximum (and default) duration of a certificate issued through CaaS is 90 days."
- Not documented: staging, `replaces` behaviour, ARI window, order / authz reuse.

### Consequences for the middleware

- From the middleware's point of view it is like ZeroSSL: EAB, no count limit, unknown request rate limit. A preset
  like `zerossl` (conservative `UPSTREAM_REQUESTS_PER_SECOND`) would do.
- The limit is commercial: every registered domain / wildcard has to be added to the subscription beforehand. A
  subdomain per cluster (`*.c1.example.com`) is one wildcard slot per cluster; one shared wildcard (`*.example.com`)
  is one slot.

## SSL.com

Source (2026-12-09, not tested):

- official: <https://www.ssl.com/products/website-security/acme/>,
  <https://www.ssl.com/guide/ssl-tls-certificate-issuance-and-revocation-with-acme/> (2020, updated 2024-02-28),
  directory JSON (`https://acme.ssl.com/sslcom-dv-rsa`, `https://acme.ssl.com/sslcom-dv-ecc`, fetched directly);
- third party: <https://poshac.me/docs/v4/Guides/ACME-CA-Comparison/>, <https://acmeclients.com/certificate-authorities/>.

The sources contradict each other in several points (lifetime, EAB, free / paid), see below.

### Directory

- `https://acme.ssl.com/sslcom-dv-ecc` (for ECC keys) and `https://acme.ssl.com/sslcom-dv-rsa` (for RSA keys): two
  separate CAs, each issues only its own key type. The directory is the given URL itself, not `/directory`
  (`.../directory` answers `{"message":"Missing Authentication Token"}`).
- `https://acme.ssl.com/sslcom-dv/directory` and `https://acme.ssl.com/sslcom-dv`, shown on the product page, are not
  directories (same error message).
- The endpoints are under `https://acme.ssl.com/ejbca/acme/<dir>/...`: the backend is EJBCA.
- `renewalInfo` exists: `https://acme.ssl.com/ejbca/acme/<dir>/renewalInfo`.
- `meta.caaIdentities`: `["ssl.com"]`.
- `meta.externalAccountRequired`: **false**, although the guide and third parties say an EAB is needed (the
  "Account/ACME Key" + "HMAC Key" values of the account dashboard). Probably needed for payment / binding to the
  account, not enforced by the server; not verified.
- OV / EV over ACME: "coming soon".

### Limits

- Official: "SSL.com imposes no issuance rate limits on ACME". No number given.
- Third party: "Rate limits are unknown" (acmeclients.com), "?" in the Posh-ACME table.
- 429 / `rateLimited` / `Retry-After` behaviour is not documented.
- The practical limit is **billing**: the requested name set decides the certificate type and price (guide):
  - Basic SSL: one domain, or domain + `www`,
  - Wildcard SSL: one wildcard, or wildcard + base domain,
  - Premium SSL: base domain + 1-3 non-wildcard subdomains,
  - Multi-Domain UCC/SAN: every other combination.
- Free tier (third party): 90-day certificate, 1 name + its `www` variant, no wildcard.
- **Trap** (Posh-ACME): "If your SSL.com account has funds available, you will be charged for a paid 1-year
  certificate instead of a free 90-day certificate. There is no known way to request only a free certificate."
- Registration is free, "no payment required until certificate issuance".

### Other

- Lifetime is contradictory: per the 2020 guide "All SSL/TLS certificates issued via ACME by SSL.com are one-year
  certificates"; per third parties the free one is 90 days (acmeclients.com also mentions 180 days). The product
  page: from 2026-03-11 TLS certificates are at most 200 days (industry rule).
- Account contact: required per third parties, but not checked on creation; with an empty contact finalize fails
  with `badCSR`.
- DCV: `HTTP-01` and `DNS-01`; only `DNS-01` for wildcards.
- Not supported per Posh-ACME: profiles, variable lifetime, account `orders`, pre-authorization, account key
  rollover, IP identifiers; the client has to request challenge retries. Some account endpoints answer "Missing
  Authentication Token".
- Staging: not documented (`acme.sandbox.ssl.com` does not exist).
- Unknown: ARI window, `replaces` behaviour, order / authz reuse.

### Consequences for the middleware

- The free tier has no wildcard, 1 name + `www`: not usable for wildcard certificates such as `*.example.com`.
- As a paid CA it charges per wildcard certificate (or per year), and with funds on the account a free one cannot be
  requested. A subscription model (like Sectigo CaaS) is not documented.
- A separate directory per key type: the middleware works with one upstream directory, so only one key type (ECC or
  RSA) could be used.

## DigiCert (CertCentral ACME)

Source (2026-12-09, not tested), all official:

- <https://docs.digicert.com/en/certcentral/certificate-tools/certificate-lifecycle-automation-guides/third-party-acme-integration.html>,
- <https://docs.digicert.com/en/certcentral/automate-certificate-lifecycle/set-up-managed-automation/set-up-acme-in-certcentral/create-and-manage-acme-credentials.html>
  (last modified 2026-06-09),
- <https://docs.digicert.com/en/certcentral/automate-certificate-lifecycle/third-party-acme-client-integration/certbot--issue-and-install-a-certificate-for-apache-with-prevalidated-domains.html>,
- <https://dev.digicert.com/en/certcentral-apis/services-api/rate-limits.html>,
- directory JSON: <https://one.digicert.com/mpki/api/v1/acme/v2/directory> (fetched directly).

No third-party data (Posh-ACME, acmeclients.com): DigiCert is not in their lists.

Paid, account-bound ACME: ACME is only a channel to the CertCentral account; product, lifetime and billing are
decided by the account's credential.

### Directory

- `https://one.digicert.com/mpki/api/v1/acme/v2/directory`; regional: EU `https://one.nl.digicert.com` or
  `https://one.ch.digicert.com`, Japan `https://one.digicert.co.jp`, USA `https://one.us.digicert.com`. A CertCentral
  account must use the one of its region.
- `meta.externalAccountRequired`: `true`; `meta.issuerDomainNames`: `["digicert.com"]`;
  `meta.accountHashPrefix`: `https://www.digicert.com/acme/account-hash/`.
- `renewalInfo`: `https://one.digicert.com/mpki/api/v1/acme/v2/renewal-info` (ARI exists). No `newAuthz`,
  `profiles`, `caaIdentities`.
- The ACME URL given to clients is generated **per credential set**, and also carries the product / settings. A
  query parameter (`?action=enroll` etc.) sets the order behaviour too (new order, reissue, duplicate).

### Credential (EAB)

- "ACME credentials include an ACME directory URL, a key identifier (KID), and an HMAC key."
- "The ACME URL and EAB credentials are displayed only once." When lost or compromised: revoke and create a new one.
- "Set up ACME credentials for each certificate type you want to request and deploy": a separate credential per
  product type.
- Chosen in the credential (Enterprise / Partner): product, lifetime ("For a custom validity length, enter the number
  of days"), multi-year coverage. For a subscription account: "1 year, a custom validity length up to 397 days, or a
  custom expiration date". Note: 397 days cannot be issued since March 2026 because of the industry (CA/B) rule, the
  docs look outdated here.
- A subscription account can request over ACME only "unused domains or previously validated domain names".
- No account contact needed (the official certbot example uses `--register-unsafely-without-email`).

### Limits

- **No ACME-specific limit is documented**: no count, no request rate, no 429 / `Retry-After`.
- Limit of the CertCentral REST API (not ACME!): "DigiCert APIs enforce a rate limit of 1000 requests per 3 minutes,
  along with a short-term rate limit of 100 requests per 5 seconds"; when exceeded every request gets HTTP 429
  (`request_limit_exceeded`). "Rate limits use a rolling time window", and "DigiCert may dynamically apply lower
  rate limits to some or all API traffic based on current system load." Whether it applies to the ACME endpoints
  too is unknown.
- The practical limits are the contract / billing and validation: "ACME requests fail until organization
  validation completes."

### Validation, other

- OV / EV with pre-validated domains: "CertCentral performs out-of-band domain control validation outside the ACME
  protocol" → the order passes without a challenge.
- DV or domains not pre-validated: `HTTP-01` or `DNS-01` inside ACME.
- Order handling: if the requested certificate matches an existing order, the credential's default automation
  action runs (e.g. reissue); if none matches, or with `?action=enroll`, a new order (enroll).
- SXG (`CanSignHttpExchanges`) certificate: at most 90 days, CAA needs `cansignhttpexchanges=yes`.
- Not documented: wildcard / SAN limits, staging, ARI window, `replaces` behaviour.

### Consequences for the middleware

- Works technically: EAB, `DNS-01`, ARI. No data on count limits, the request rate is unknown too: a conservative
  `UPSTREAM_REQUESTS_PER_SECOND` would be needed.
- With a pre-validated (OV) domain the DNS-01 step would be skipped, issuance could be faster.
- Billing and product are decided in the credential, not in the middleware; the exact cost (per certificate or
  subscription) depends on the contract.

## How the middleware handles them

- It does not emulate the CA's limits: `rateLimited` / 429 is not an error, the next attempt comes after the CA's
  `Retry-After` (without one 1 hour, clamped between 5 minutes and 24 hours).
- Its own limits follow the `RATE_LIMITS` preset: name set budget (`letsencrypt`: 5 / 7 days), request spacing
  (`zerossl`: 5 / s).
- Warning only (80 % alert): certificates per name set, new name sets per registered domain (LE 50), account orders
  (LE 300 / 3 hours, GTS 100 / hour).
