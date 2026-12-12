# DMARC parser and mailbox scanner for F#

Replay a local archive of DMARC aggregate reports. The scanner shows who
reported seeing mail from a domain, which sources they saw, and how many
messages passed each check. It reads files locally and makes no changes to
the mailbox. Reporter identities are **unverified**.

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

The JSON file has three fields.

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

## Interpret the result

The summary weights rows by message count. Either aligned DKIM or aligned SPF
suffices for a DMARC pass. A direct sender that loses DKIM can still pass via
SPF. Receiver actions are counted separately. Each sender's breakdown shows
the alignment checks, action, overrides and underlying authentication results.

The scanner groups copies by reporting organisation (falling back to the
contact address), policy domain and report ID. Equal parsed reports count once.
Conflicting versions are excluded together. Overlapping periods with different
IDs are flagged and counted in full, so totals can include repeated observations.

| Exit | Meaning |
| --- | --- |
| 0 | Scan completed without input warnings. Zero observations means mail health is unknown. |
| 1 | Invalid arguments, unreadable mailbox, or unreadable or invalid configuration. |
| 2 | Review stderr for rejected inputs, conflicts, overlaps or reporter warnings. Stdout contains the usable observations. |

Authentication failures are observations. They do not change the exit status.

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
