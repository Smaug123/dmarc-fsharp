namespace Dmarc.App

open System
open System.Globalization

module internal Metrics =
    let private label (key, (value : string)) =
        let escaped =
            value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace ("\n", "\\n")

        $"%s{key}=\"%s{escaped}\""

    let private gauge domain name help (samples : ((string * string) list * int64) list) =
        seq {
            if not samples.IsEmpty then
                yield $"# HELP dmarc_%s{name} %s{help}"
                yield $"# TYPE dmarc_%s{name} gauge"

                for labels, value in samples do
                    let dimensions = ("domain", domain) :: labels |> List.map label |> String.concat ","
                    let number = value.ToString CultureInfo.InvariantCulture
                    yield $"dmarc_%s{name}{{%s{dimensions}}} %s{number}"
        }

    let private bit flag = if flag then 1L else 0L

    let private timestamp =
        function
        | None -> 0L
        | Some (t : DateTimeOffset) -> t.ToUnixTimeSeconds ()

    // Include the zero series too, so a fixed configuration has a fixed set of labels.
    let private reasons =
        [
            for error in
                [
                    MissingDelivery
                    MissingMessage
                    NoDmarcPass
                    UnknownReporter
                    WrongRecipient
                    DigestMismatch
                    MessageTooLarge
                    InvalidMessage
                    NoAttachment
                    TooManyParts
                    InvalidArchive
                    ExpandedTooLarge
                    XmlTooDeep
                    InvalidXml
                    InvalidReport
                ] do
                yield error.ToString ()
            yield "OtherDomain"
            yield "InvalidPeriod"
            yield "Conflict"
            yield "ReporterError"
            yield "Overlap"
        ]

    let private routeFindings (snapshot : Coverage.Snapshot) =
        let levels = [ Assessment.Alert ; Assessment.Warning ; Assessment.Review ]

        let faults =
            [
                Assessment.LostAlignment Routes.Dkim, "dkim", levels
                Assessment.LostAlignment Routes.Spf, "spf", levels
                Assessment.Quarantined, "quarantine", [ Assessment.Alert ]
                Assessment.Rejected, "reject", [ Assessment.Alert ]
                Assessment.UnconfirmedSigner, "unconfirmed_signer", [ Assessment.Review ]
            ]

        // Assessment groups all reporters for a route and fault at its highest current level.
        let active =
            snapshot.Findings
            |> List.map (fun g -> (g.Subject, g.Fault, g.Level), g.Messages)
            |> Map.ofList

        [
            for route, _ in snapshot.Routes do
                for fault, name, possible in faults do
                    for level in possible do
                        let labels =
                            [
                                "route", route
                                "fault", name
                                "level", level.ToString().ToLowerInvariant ()
                            ]

                        let count =
                            active.TryFind (Assessment.Named route, fault, level) |> Option.defaultValue 0L

                        yield labels, count
        ]

    let render (completed : DateTimeOffset) (snapshot : Coverage.Snapshot) =
        let family = gauge snapshot.Domain
        let single name help value = family name help [ [], value ]

        let perReporter project =
            snapshot.Reporters
            |> List.map (fun (r, last) -> [ "reporter", r.Name ], project r last)

        let collection = snapshot.Collection

        let success =
            match collection with
            | Manifest.Success _ -> true
            | Manifest.Failed _ -> false

        let totals = snapshot.Totals
        let counts = totals.Counts

        seq {
            yield!
                single "collection_last_attempt_success" "Whether the last collection attempt succeeded." (bit success)

            yield!
                single
                    "collection_has_success"
                    "Whether a successful collection is known."
                    (bit collection.LastSuccess.IsSome)

            yield!
                single
                    "collection_last_success_timestamp_seconds"
                    "Last successful collection in Unix seconds, or zero if unknown."
                    (timestamp collection.LastSuccess)

            yield!
                single
                    "analysis_timestamp_seconds"
                    "Completion of this scan in Unix seconds, including partial scans."
                    (completed.ToUnixTimeSeconds ())

            yield!
                single
                    "analysis_complete"
                    "Whether analysis finished without input issues."
                    (bit snapshot.Issues.IsEmpty)

            yield!
                family
                    "input_issues"
                    "Input issues in the retained archive by reason."
                    [
                        for reason in reasons do
                            yield [ "reason", reason ], snapshot.Issues.TryFind reason |> Option.defaultValue 0 |> int64
                    ]

            yield!
                family
                    "reporter_regular"
                    "Whether this reporter is expected to send regularly."
                    (perReporter (fun r _ -> bit r.Regular))

            yield!
                family
                    "reporter_observed"
                    "Whether this reporter has any accepted period in the archive."
                    (perReporter (fun _ last -> bit last.IsSome))

            yield!
                family
                    "reporter_period_end_timestamp_seconds"
                    "Latest accepted period end in Unix seconds, or zero if unknown."
                    (perReporter (fun _ last -> timestamp last))

            yield!
                single
                    "window_end_timestamp_seconds"
                    "Inclusive window end in Unix seconds."
                    (snapshot.Cutoff.ToUnixTimeSeconds ())

            yield!
                single
                    "window_seconds"
                    "Duration of the reporting window in seconds."
                    (int64 snapshot.Window.TotalSeconds)

            yield! single "window_observed" "Whether the window contains trusted observations." (bit (totals.Rows > 0))
            yield! single "reports" "Distinct accepted reports in the window." (int64 totals.Reports)
            yield! single "rows" "Report rows in the window." (int64 totals.Rows)

            yield!
                family
                    "messages"
                    "Observed messages by DMARC outcome in the window."
                    [
                        [ "outcome", "pass" ], counts.Passed
                        [ "outcome", "fail" ], counts.DmarcFailures
                    ]

            yield!
                family
                    "disposition_messages"
                    "Observed messages by receiver action in the window."
                    [
                        [ "disposition", "none" ], counts.NoAction
                        [ "disposition", "quarantine" ], counts.Quarantined
                        [ "disposition", "reject" ], counts.Rejected
                    ]

            yield!
                family
                    "alignment_failures"
                    "Observed messages failing each alignment check in the window."
                    [
                        [ "mechanism", "dkim" ], counts.DkimFailures
                        [ "mechanism", "spf" ], counts.SpfFailures
                    ]

            yield!
                family
                    "route_observed"
                    "Whether the window contains observations for this route."
                    [
                        for route, seen in snapshot.Routes do
                            yield [ "route", route ], bit seen
                    ]

            yield!
                family
                    "route_finding_messages"
                    "Messages affected by current findings at each group's highest severity."
                    (routeFindings snapshot)

            yield!
                single
                    "unresolved_sources"
                    "Unresolved sources currently needing review."
                    (int64 snapshot.UnresolvedSources)

            yield! single "policy_reviews" "Reports needing policy review in the window." (int64 snapshot.PolicyReviews)
        }
