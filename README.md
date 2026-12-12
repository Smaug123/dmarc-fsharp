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
| 1 | Invalid arguments or unreadable mailbox. |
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
