# DMARC parser and mailbox scanner for F#

Replay a local archive of DMARC aggregate reports. The scanner shows who
reported seeing mail from a domain, which sources they saw, and how many
messages passed each check. It reads files locally and makes no changes to
the mailbox. Offline replay treats reporter identities as **unverified**.
An unattended scan can use delivery evidence supplied by your mail system.

## Run

Use a flat directory containing one complete MIME message per file. For a
Maildir, pass a folder such as `cur`. Subdirectories and symlinks are rejected.
The arguments are the directory, the policy domain and the report address.

```sh
nix run . -- ./reports example.org reports@example.org
```

The installed executable is `result/bin/dmarc` after `nix build`.
The three-argument command inspects all periods. To replay the seven days ending at a fixed UTC
instant, or choose a different number of days, use the following form.

```sh
nix run . -- ./reports example.org reports@example.org \
  --as-of 2024-05-27T00:00:00Z --days 7
```

* `--as-of` takes UTC to the second. The default window is seven days.
  Include whole reports whose period ends **after** the lower bound and **at or
  before** the cutoff. A late delivery can therefore change an earlier replay.
* Add `--received-from-mtime` only if file modification times record actual
  arrival. It excludes files received after the cutoff and flags reports whose
  periods end after receipt. Copying a folder can change these timestamps.
* The address filter uses `To` or `X-Original-To`. The scanner handles plain XML,
  gzip and single-file ZIP payloads, including mislabelled attachments. Limits
  are 8 MiB per message, 8 MiB per expanded attachment, 32 MIME body parts and
  32 levels of XML. Keep output private. It includes filenames, IP addresses,
  domains, selectors, report IDs and any policy error text from reporters.

## Identify expected sending routes

Copy the [synthetic configuration](Dmarc.Test/routes.example.json) to a private
location outside the checkout and mailbox. Edit it to describe your senders,
then pass the file at runtime. You can combine `--config` with the replay options.

```sh
nix run . -- ./reports example.com reports@example.com \
  --config "$HOME/.config/dmarc/routes.json"
```

The JSON file has three required fields.

* `policyDomain` must match the command-line domain. Use ASCII domain names.
* Each entry in `routes` names a `direct` sender, `forwarder` or `mailing-list`.
  Its `from` is the exact visible From domain, compared without regard to case.
  List the sender's IPv4 or IPv6 networks in `sources`. Use network base
  addresses in CIDR notation, with `/32` or `/128` for a single address.
* Each entry in `reporters` names a receiver, its expected report email
  From domain and whether it sends reports regularly. Use `[]` if unknown.
  These expectations are listed separately. Offline replay cannot verify
  the sender of a report.

For each route, `required` lists the alignment checks you expect to pass
(`dkim`, `spf` or both). Only forwarders and lists may use `[]`. Optional
`signers` describe expected signing domains and selectors. Omit a selector
to allow any key for that domain, or list both keys during rotation.

The inventory identifies a route by From domain and source IP alone. If DKIM
disappears, you can still see which route sent the mail and which checks you
expected. Within one route the inventory shows the most specific matching
range. If several routes match, it shows every candidate as `ambiguous`.
An unknown sender is `unmatched`. Neither case changes the counts or exit
status. Keep the output private as it includes your configured expectations.

## Review findings locally

Add `--findings` to a configured replay to see what would merit attention.
This is a dry run over unverified reports. It sends no notifications and
leaves the scan exit status unchanged.

```sh
nix run . -- ./reports example.com reports@example.com \
  --config "$HOME/.config/dmarc/routes.json" --findings \
  --as-of 2024-05-27T00:00:00Z --days 7
```

* **ALERT** marks a rejected or quarantined direct sender or a failed required
  alignment check on a direct route. SPF can still carry a message through
  DMARC when DKIM breaks. A receiver override never changes the DMARC count.
* **WARNING** marks a failed check explained entirely by temporary errors.
  Missing results do not qualify. DKIM uses configured signers, falling back
  to the From domain if none are configured. SPF excludes HELO results and
  checks the envelope domain when present. A repeat in a later non-overlapping
  period from the same reporter escalates to an alert.
* **REVIEW** marks an aligned pass from an unknown or ambiguous source, a
  DKIM pass without a confirmed configured signer, or a missed requirement on
  a forwarder or list. A rejected unknown source that failed both checks
  contributes to the totals only.
* **UNKNOWN** means the window has no evidence for a configured route.

Current findings group affected messages by route and fault. Each reporter
has its own timeline for each check. Any affected row counts, even alongside
clean rows in the same period. Only a later clean period for that reporter
and route can clear a fault. Overlapping reports and reports with errors
cannot confirm recovery. History retains the earlier counts, UTC intervals,
report IDs and local file references. One message may have multiple faults,
so avoid summing counts across findings.

To compare the reported domain policy with your intended value, optionally
set `"expectedPolicy": "reject"` at the top level of the JSON file. The
other values are `none` and `quarantine`. Without this field, the scanner
shows disagreements between observed `p` values. The policy review also
includes reporter errors. It does not query or change DNS.

## Scan with trusted delivery evidence

Use this mode only with a collector you trust. The collector must obtain the
**outer** message's aligned DMARC result and authenticated From domain from
the receiving mail system. Keep its manifest in a protected location outside
the mailbox, checkout and Nix store. Anyone who can write the manifest can
attest to a message. The digest binds an attestation to the exact bytes read
by the scanner. It cannot authenticate the collector.

```sh
nix run . -- ./reports example.com dmarc@example.com \
  --config "$HOME/.config/dmarc/routes.json" \
  --unattended "$HOME/.local/state/dmarc/deliveries.json"
```

The collector supplies a complete UTF-8 JSON file like this one. The example
digest is a placeholder.

```json
{
  "lastAttempt": "success",
  "lastSuccess": "2024-05-27T01:00:00Z",
  "deliveries": [
    {
      "file": "0.eml",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "received": "2024-05-27T00:02:00Z",
      "recipient": "dmarc@example.com",
      "dmarcPassFrom": "reports.example.net"
    }
  ]
}
```

* Record a successful collection even when the folder is empty. On failure
  set `lastAttempt` to `failed` and retain the previous `lastSuccess`, or use
  `null` if no collection has succeeded. Publish the manifest atomically
  after writing complete messages. Use a regular file, with one entry per
  filename and a hex SHA-256 of each original file.
* Supply the actual envelope recipient and UTC receipt time. Set
  `dmarcPassFrom` to `null` unless the receiver attested to an aligned pass.
  The scanner ignores `From`, `To`, `X-Original-To` and `Authentication-Results`
  headers for trust. It requires an exact recipient match, a configured
  reporter From domain and the requested XML policy domain **before**
  grouping copies by configured reporter, policy domain and report ID.
* The default window is seven days ending now. Use `--days N` to change its
  length. For a reproducible replay, pass `--as-of YYYY-MM-DDTHH:MM:SSZ`
  and a manifest with collection status as of that time. A later collection
  success is invalid. Later deliveries are excluded. Periods ending after
  receipt are rejected. Both `--received-from-mtime` and `--findings` are
  offline options.

The unattended summary shows three independent clocks.

| Clock | Timestamp | Stale after |
| --- | --- | --- |
| Collection | Last successful scan or sync by the collector | 36 hours |
| Analysis | Last completed analysis, including a partial scan | 36 hours |
| Reporter | Latest accepted period end across the archive, even outside the window | 72 hours for regular reporters only |

A missing timestamp is shown as `never`. Occasional reporters have no
deadline. A late delivery of an old report leaves coverage old. A completed
scan prints its own completion time (`--as-of` for a replay). If the next job
fails or never runs, age the last completion time independently. Each run
recomputes the result from the archive. Empty windows mean mail health is unknown.

Unattended scans show current findings for named routes and counts for
unresolved sources, unknown routes and policy reviews. Gaps such as missing
files, failed attestations, digest mismatches and malformed attachments are
counted by reason on stderr. Input warnings cover the retained archive so
that a newly arrived conflict stays visible even for an old period. Use
offline replay privately for details.

## Publish a Prometheus snapshot

Add `--metrics FILE.prom` to an unattended scan. Use one file per policy
domain in a dedicated directory for [node exporter's textfile collector](https://github.com/prometheus/node_exporter#textfile-collector).
Create the directory first and give the exporter read access to the metrics.
Keep the archive, configuration and manifest private.

```sh
nix run . -- ./reports example.com dmarc@example.com \
  --config "$HOME/.config/dmarc/routes.json" \
  --unattended "$HOME/.local/state/dmarc/deliveries.json" \
  --metrics /var/lib/dmarc-metrics/example.com.prom
promtool check metrics < /var/lib/dmarc-metrics/example.com.prom
```

The scanner writes a temporary file beside the destination, closes it, then
renames it over the previous snapshot. A completed partial scan publishes
its observations and gaps together. A fatal scan or publication failure
leaves the last snapshot to age. To reproduce the summary, use the same
archive, manifest and configuration with the recorded cutoff and window
length. Omit `--metrics` during replay to leave the live snapshot alone.

All metrics are gauges with the prefix `dmarc_` and a `domain` label. Flags
use 1 for true and 0 for false. Timestamps are Unix seconds. A missing
collection or reporter timestamp has value 0 and a separate presence flag.

| Metric after `dmarc_` | Meaning |
| --- | --- |
| `collection_last_attempt_success`, `collection_has_success` | Did the latest attempt succeed? Has any collection succeeded? |
| `collection_last_success_timestamp_seconds` | Last successful collection, even if empty |
| `analysis_timestamp_seconds`, `analysis_complete` | Scan completion time and whether there were no input warnings |
| `input_issues{reason}` | Count by diagnostic reason across the retained archive |
| `reporter_regular{reporter}`, `reporter_observed{reporter}` | Expected cadence and presence of any accepted period in the archive |
| `reporter_period_end_timestamp_seconds{reporter}` | Latest accepted period end for each configured reporter |
| `window_end_timestamp_seconds`, `window_seconds` | Inclusive cutoff and duration |
| `window_observed`, `route_observed{route}` | Any trusted observations in the window, overall and for each configured route |
| `reports`, `rows` | Distinct accepted reports and their rows in the window |
| `messages{outcome}` | Observed messages by DMARC outcome, `pass` or `fail` |
| `disposition_messages{disposition}` | Observed messages by action, `none`, `quarantine` or `reject` |
| `alignment_failures{mechanism}` | Messages failing aligned `dkim` or `spf`, counted independently |
| `route_finding_messages{route,fault,level}` | Affected messages in each current group at its highest severity |
| `unresolved_sources`, `policy_reviews` | Unresolved sources needing review and reports with policy issues |

The route faults are `dkim`, `spf`, `quarantine`, `reject` and
`unconfirmed_signer`. Levels are `alert`, `warning` and `review`.
Configured series include explicit zeros. Check coverage before interpreting
a zero. Evidence can age out of the window without confirming a repair.
To detect a stopped scan, check for a missing series with
`absent(dmarc_analysis_timestamp_seconds{domain="example.com"})` and compare
`time() - dmarc_analysis_timestamp_seconds{domain="example.com"}` with the
36-hour threshold in seconds.

## Interpret the result

The summary weights rows by message count. Either aligned DKIM or aligned SPF
suffices for a DMARC pass. A direct sender that loses DKIM can still pass via
SPF. Receiver actions are counted separately. Each sender's breakdown shows
the alignment checks, action, overrides and underlying authentication results.

Offline replay groups copies by reporting organisation (falling back to the
contact address), policy domain and report ID. Equal parsed reports count once.
Conflicting versions are excluded together. Overlapping periods with different
IDs are flagged and counted in full, so totals can include repeated observations.

| Exit | Meaning |
| --- | --- |
| 0 | Scan completed without input warnings. Zero observations means mail health is unknown. |
| 1 | Fatal failure such as invalid arguments, unreadable mailbox, invalid configuration or manifest, or a failed metrics write. The previous snapshot is preserved. |
| 2 | The scan completed with input warnings or the collector reported a failed attempt. Stdout includes usable observations and stderr counts or explains input warnings. |

Authentication failures in the reported traffic and clock ages do not
change the exit status.

## Parser and tests

`Feedback.ofXml` accepts the feedback element from [legacy reports](https://www.rfc-editor.org/rfc/rfc7489.html#appendix-C)
and the [current DMARC namespace](https://www.rfc-editor.org/rfc/rfc9990.html#section-3.1).
The legacy parser accommodates differences in reports from Google and other providers.

For callers upgrading from the original F# model, `AuthResult.Spf` is a list
that can be empty. It replaces `SpfHead` and `SpfTail`. Published policies use
`DomainPolicy`, while the applied `Disposition` also supports `Pass`.
`Percentage` is optional and `ExtraContactInfo` is optional text. Record
constructors also need the new fields for generator, policy discovery, testing,
nonexistent subdomains and SPF human results. See [the fixture expectations](Dmarc.Test/TestParse.fs).

```sh
nix develop --command dotnet test
nix build
```
