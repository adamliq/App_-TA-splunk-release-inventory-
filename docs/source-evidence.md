# Source evidence

> **Scope of this evidence.** Everything below was retrieved from a **cloud build container**, **not** from the designated HF or through the enterprise proxy. It shows that the parsers fit the live vendor formats on the date shown. It does **not** replace build stage 1, which must be repeated from the HF with `tools/source_discovery.py` (see the runbook) before any input is declared operational. No vendor page content is committed: test fixtures are synthetic, modelled on the structures recorded here.

## Discovery run — 2026-12-05 (UTC)

Path: the TA's own `HttpClient` (production TLS, redirect and size rules) through an HTTP CONNECT proxy that performs TLS inspection, with that proxy's root added via `ca_bundle`. This is structurally the Zscaler scenario.

| Source | Retrieved (UTC) | Status | Content-Type | Bytes | Final URL | SHA-256 (prefix) |
|---|---|---|---|---:|---|---|
| current | 2026-12-05T06:24:50Z | 200 | text/html;charset=utf-8 | 361,674 | …/download/universal-forwarder.html | 67e34f9f132c7c8a |
| previous | 2026-12-05T06:24:51Z | 200 | text/html;charset=utf-8 | 14,133,222 | …/download/previous-releases-universal-forwarder.html | 35c5c0838f02510b |
| lifecycle | 2026-12-05T06:24:53Z | 200 | text/html;charset=utf-8 | 228,160 | …/legal/splunk-software-support-policy.html | ff7d7506fdae75ea |
| feed | 2026-12-05T06:24:54Z | 200 | application/xml | 17,666 | https://advisory.splunk.com/feed.xml | d5d44582c80a2c6f |
| archive | 2026-12-05T06:24:54Z | 200 | text/html; charset=utf-8 | 1,582,376 | https://advisory.splunk.com/advisories | 58d6f808fbdd6122 |

No redirects were observed: each final URL equals the request URL. Earlier on the same day, a plain `curl` request to the two download pages over a different egress path received **HTTP 403 "Access Denied" from the CDN (Akamai)**. Access to these pages therefore depends on the egress path and client, so the HF must confirm it.

### Package pages

| | Current | Previous |
|---|---:|---:|
| Candidate download URLs | 84 | 6,364 |
| Packages accepted | 21 | 1,591 |
| Quarantined | 0 | 0 |
| Ignored (signature/checksum companions) | 63 (3 × 21) | 4,773 (3 × 1,591) |
| Distinct versions | 1 (branch 10.6) | 67 (branches 9.3–10.6) |
| OS families | aix, freebsd, linux, macos, solaris, windows | same |

Filename shapes observed (V = version, B = build), all handled:
`-windows-x64.msi`, `-windows-x86.msi`, `-linux-amd64.tgz|.deb`, `.x86_64.rpm`, `-linux-arm64.tgz|.deb`, `.aarch64.rpm`, `-linux-ppc64le.tgz`, `.ppc64le.rpm`, `-linux-s390x.tgz`, `.s390x.rpm`, `-darwin-arm64.tgz|.dmg` (plus historical `universal2` and `intel`), `-freebsd13|14-amd64.tgz|.txz`, `-solaris-amd64|sparc.p5p|.tar.Z`, `-aix-powerpc.tgz`.

Findings applied to the code:
- The previous page is about 14 MB, so the default `max_response_bytes` for `splunk_previous_releases` is now 32 MiB.
- FreeBSD 13 and 14 packages share one version and build. `os_variant` is now captured, and such ties are no longer flagged as ambiguous; all identities are retained.
- The 4-part version scheme is live (`10.6.x.y`).
- No historical version exceeded the advertised version, and no ambiguous groups remain.

### Lifecycle

23 UF branches (6.0–10.6) were extracted from two tables headed "Splunk Universal Forwarder". The columns were `Version | Release Date | End of Support Date | End of P3 Support Date`; newer tables also have `End of Full Support Criteria` and `End of P3 Support Criteria*`, which are correctly not treated as dates. Footnoted versions (`7.2*`, `8.1***`, …) are captured as exceptions. The Enterprise tables on the same page were ignored.

### Advisories

- The feed returned 30 newest items, RSS 2.0, with no DTD.
- The archive is a single page listing 340 bulletins (SVD-2022-0301 … SVD-2026-1201), with no pagination. Pagination support is retained.
- **Full sweep** (340 bulletins, fetched sequentially at about 0.3 s spacing, then re-parsed offline with the final parser): 0 fetch errors and 0 bulletins missing a publication date.

| Outcome | Bulletins |
|---|---:|
| UF rules emitted | 20 (60 rules; platforms: any, windows, solaris) |
| Needs review | 4 (10 review records) |
| Explicitly unaffected (vendor "Unaffected Products" / Status) | 6 |
| Informational (advance notices) | 3 |
| Not UF-applicable | 316 |

The remaining review records are each justified:
- `container_image` ×8 (SVD-2025-0402, SVD-2025-0608): `splunk/universalforwarder` Docker image tags cannot be mapped to host installs.
- `platform_ambiguous` ×1 (SVD-2026-0506): the prose says the issue affects Linux only, while the table row has no platform.
- `uf_mentioned_without_affected_table` ×1 (SVD-2022-0804): the bulletin has a package table only and no version ranges.

Parser corrections made from this evidence, each now covered by a synthetic fixture and test:
- inline `<b>` markup no longer splits `Published:` fields;
- `Splunk/UniversalForwarder for Windows` is recognised (SVD-2025-0602 and SVD-2025-1206 would otherwise have been **missed**);
- `Versions before 9.0` is parsed;
- Product/Status tables and "Unaffected Products" sections are honoured;
- "Splunk Stream Forwarder" and app-only products are not treated as ambiguous;
- advance notices are classed as informational;
- third-party package tables no longer raise a review when an affected-products table exists.

### CDN refusals observed

On 2026-12-05 the CDN in front of `www.splunk.com` intermittently answered **HTTP 403** to the collector from this sandbox: first for the support-policy page only, and after repeated test runs for the download page as well. Retries minutes later succeeded. `advisory.splunk.com` was never refused. The collector records `access_denied`, publishes nothing and keeps the last good data. The request was not altered to get around the refusal.

### Still to confirm from the HF

- [ ] HTTP status, content type and redirects of all five sources through the enterprise proxy, with the enterprise root.
- [ ] Download pages reachable (not served the CDN's "Access Denied") from the HF's egress.
- [ ] Feed historical coverage and revision behaviour over time. Do bulletins change `Last Update`? Does the feed re-list revised items?
- [ ] Platform coverage matches the organisation's supported list (`required_os_families`).
