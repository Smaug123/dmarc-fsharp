namespace Dmarc.App

open System
open System.Globalization
open System.IO
open System.Text.Json
open Dmarc

module Program =
    let private parseCutoff (value : string) =
        match
            DateTimeOffset.TryParseExact (
                value,
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal
            )
        with
        | true, time -> Some time
        | false, _ -> None

    let private options args =
        let rec loop cutoff days fromMtime config findings remaining =
            match remaining with
            | "--config" :: path :: rest when Option.isNone config && not (String.IsNullOrWhiteSpace path) ->
                loop cutoff days fromMtime (Some path) findings rest
            | "--findings" :: rest when not findings -> loop cutoff days fromMtime config true rest
            | "--as-of" :: timestamp :: rest when Option.isNone cutoff ->
                parseCutoff timestamp
                |> Option.bind (fun t -> loop (Some t) days fromMtime config findings rest)
            | "--days" :: value :: rest when Option.isNone days ->
                match Int32.TryParse (value, NumberStyles.None, CultureInfo.InvariantCulture) with
                | true, n when n > 0 -> loop cutoff (Some n) fromMtime config findings rest
                | _ -> None
            | "--received-from-mtime" :: rest when not fromMtime -> loop cutoff days true config findings rest
            | [] when not findings || Option.isSome config ->
                let config = config |> Option.map (fun path -> path, findings)

                match cutoff, days, fromMtime with
                | None, None, false -> Some (config, Window.All, None)
                | Some t, _, _ ->
                    let length = defaultArg days 7

                    if int64 length > t.Ticks / TimeSpan.TicksPerDay then
                        None
                    else
                        let window = Window.Ending (t.AddDays (-float length), t)
                        Some (config, window, if fromMtime then Some t else None)
                | _ -> None
            | _ -> None

        loop None None false None false args

    let private readConfig domain path =
        match path with
        | None -> Ok None
        | Some (file, findings) ->
            try
                File.ReadAllText (file, Text.UTF8Encoding (false, true))
                |> Routes.parse domain
                |> Result.map (fun settings -> Some (settings, findings))
                |> Result.mapError (fun reason -> $"Invalid configuration. %s{reason}")
            with
            | :? Text.DecoderFallbackException -> Error "Invalid configuration. Expected UTF-8 text."
            | :? IOException
            | :? UnauthorizedAccessException -> Error "Cannot read configuration."

    // Untrusted values must stay on a single line, even when printed to a terminal.
    let private quote (s : string) = JsonSerializer.Serialize s

    let private describe (key : ReportKey) =
        $"reporter=%s{quote key.Reporter} id=%s{quote key.Id}"

    let private diagnostic =
        function
        | RejectedInput (source, reason) -> $"%O{source}: %O{reason}"
        | OtherDomain (source, domain) -> $"%O{source}: excluded policy domain %s{quote domain}"
        | InvalidPeriod source -> $"%O{source}: Invalid period"
        | Conflict (key, sources) ->
            let names = sources |> List.map (fun s -> s.ToString ()) |> String.concat ", "
            $"Conflict for %s{describe key} in %s{names}. All versions excluded."
        | ReporterError (key, source, message) -> $"%O{source}: %s{describe key} reported %s{quote message}"
        | Overlap (left, a, right, b) ->
            $"Overlap for %s{describe left} (%O{a}) and %s{quote right.Id} (%O{b}). Counts may include repeated observations."

    let private timestamp (t : DateTimeOffset) =
        t.UtcDateTime.ToString ("u", CultureInfo.InvariantCulture)

    let private evidence (record : Record) =
        let policy = record.Row.Policy

        let dkim =
            record.AuthResults.Dkim
            |> List.map (fun d ->
                let selector = d.Selector |> Option.map quote |> Option.defaultValue "-"
                $"%s{quote d.Domain}/%s{selector}=%O{d.Result}"
            )

        let spf =
            record.AuthResults.Spf |> List.map (fun s -> $"%s{quote s.Domain}=%O{s.Result}")

        let reasons = policy.Reason |> List.map (fun reason -> reason.Type.ToString ())
        let show values = String.concat ", " values
        $"aligned DKIM=%O{policy.Dkim} SPF=%O{policy.Spf} disposition=%O{policy.Disposition} overrides=[%s{show reasons}] DKIM=[%s{show dkim}] SPF=[%s{show spf}]"

    let private describeRoute (found : Routes.Evidence) =
        let route = found.Route

        let kind =
            match route.Kind with
            | Routes.Direct -> "direct"
            | Routes.Forwarder -> "forwarder"
            | Routes.MailingList -> "mailing-list"

        let required =
            route.Required
            |> Seq.map (
                function
                | Routes.Dkim -> "DKIM"
                | Routes.Spf -> "SPF"
            )
            |> String.concat ", "

        let signers =
            route.Signers
            |> Seq.map (fun signer ->
                let selector = signer.Selector |> Option.map quote |> Option.defaultValue "*"
                $"%s{quote signer.Domain}/%s{selector}"
            )
            |> String.concat ", "

        $"%s{quote route.Name} (%s{kind}) via From=%s{quote route.FromDomain} source=%O{found.Network} required=[%s{required}] signers=[%s{signers}]"

    let private showRoute settings domain ip =
        match Routes.identify settings domain ip with
        | Routes.Unmatched -> printfn "    route=unmatched (no matching From and source range)"
        | Routes.Matched found -> printfn "    route=%s" (describeRoute found)
        | Routes.Ambiguous candidates ->
            printfn "    route=ambiguous"

            for candidate in candidates do
                printfn "      candidate=%s" (describeRoute candidate)

    let private inventory config (reports : Observation list) =
        for reporter in config |> Option.map Routes.reporters |> Option.defaultValue [] do
            let cadence = if reporter.Regular then "regular" else "occasional"
            printfn "  Expected reporter=%s From=%s (%s)" (quote reporter.Name) (quote reporter.FromDomain) cadence

        for item in reports do
            let policy = item.Report.PolicyPublished

            printfn
                "  %s  %s to %s  policy=%s/%O"
                (describe item.Key)
                (timestamp item.Period.Begin)
                (timestamp item.Period.End)
                (quote policy.Domain)
                policy.Policy

        let senders =
            reports
            |> List.collect (fun item ->
                item.Report.Records
                |> List.map (fun record ->
                    let sender = item.Key.Reporter, record.Identifiers.HeaderFrom, record.Row.SourceIp

                    sender, record
                )
            )
            |> List.groupBy fst
            |> List.sortBy (fun ((reporter, domain, ip), _) -> reporter, domain, ip.ToString ())

        for (reporter, domain, ip), observations in senders do
            let records = List.map snd observations
            let summary = Summary.ofRecords records

            printfn
                "  reporter=%s From=%s source=%O messages=%i DMARC failed=%i"
                (quote reporter)
                (quote domain)
                ip
                summary.Messages
                summary.DmarcFailures

            config |> Option.iter (fun settings -> showRoute settings domain ip)

            for description, group in records |> List.groupBy evidence |> List.sortBy fst do
                printfn "    %i  %s" (Summary.ofRecords group).Messages description

    let private explain =
        function
        | Assessment.LostAlignment Routes.Dkim -> "DKIM alignment", "Check the signing key, selector and DNS."
        | Assessment.LostAlignment Routes.Spf ->
            "SPF alignment", "Check the envelope sender, outbound IPs and SPF record."
        | Assessment.Quarantined -> "quarantined", "Check receiver policy, overrides and authentication."
        | Assessment.Rejected -> "rejected", "Check receiver policy, overrides and authentication."
        | Assessment.UnexplainedPass ->
            "unexplained aligned pass", "Check for forwarding, a new service or overlapping routes."
        | Assessment.UnconfirmedSigner ->
            "expected signer unconfirmed", "Compare passing signatures with the configured domains and rotating keys."

    let private groupSummary (group : Assessment.Group) =
        let subject =
            match group.Subject with
            | Assessment.Named name -> $"route=%s{quote name}"
            | Assessment.Unresolved (domain, ip) -> $"unresolved From=%s{quote domain} source=%s{ip}"

        let reporters =
            group.Evidence |> List.distinctBy (fun item -> item.Key.Reporter) |> List.length

        let fault, _ = explain group.Fault
        $"%s{subject} fault=%s{fault} messages=%i{group.Messages} DMARC passed=%i{group.Passed} reporters=%i{reporters}"

    let private reference key (period : DateRange) (source : Source) =
        $"%s{describe key} %s{timestamp period.Begin} to %s{timestamp period.End} (%O{source})"

    let private showFindings (result : Assessment.Result) =
        printfn "Current findings (dry run, unverified reports)"

        if result.Current.IsEmpty then
            printfn "  No current route findings in the selected reports."

        for group in result.Current do
            let _, suggestion = explain group.Fault
            printfn "  %s %s" (group.Level.ToString().ToUpperInvariant ()) (groupSummary group)
            printfn "    %s" suggestion

        for route in result.UnknownRoutes do
            printfn "  UNKNOWN route=%s (no observations in this window)" (quote route)

        if not result.History.IsEmpty then
            printfn "Finding history (including current)"

            let active =
                [
                    for group in result.Current do
                        for item in group.Evidence do
                            yield group.Subject, group.Fault, item.Key
                ]
                |> Set.ofList

            for group in result.History do
                printfn "  %s" (groupSummary group)

                for item in group.Evidence do
                    let state =
                        if active.Contains (group.Subject, group.Fault, item.Key) then
                            "current"
                        else
                            "earlier"

                    let reason =
                        if item.Recurring then
                            "recurring failure, temporary errors now"
                        elif item.Level = Assessment.Warning then
                            "temporary errors"
                        else
                            item.Level.ToString ()

                    printfn
                        "    %s %s messages=%i DMARC passed=%i (%s)"
                        state
                        (reference item.Key item.Period item.Source)
                        item.Counts.Messages
                        item.Counts.Passed
                        reason

        if not result.PolicyReviews.IsEmpty then
            printfn "Policy review (selected periods)"

            for report, issues in result.PolicyReviews do
                let policy = report.Report.PolicyPublished.Policy.ToString().ToLowerInvariant ()
                printfn "  %s p=%s" (reference report.Key report.Period report.Source) policy

                for issue in issues do
                    match issue with
                    | Assessment.Expected expected ->
                        printfn "    expected p=%s" (expected.ToString().ToLowerInvariant ())
                    | Assessment.DifferentPolicies -> printfn "    Different policies observed in this window."
                    | Assessment.ReportedError message -> printfn "    Reporter error %s" (quote message)

            printfn "  Check published DNS and allow for propagation before investigating persistent differences."

    let private scan directory domain email config window receivedBy =
        let review = Input.read email receivedBy directory |> Replay.analyse domain window

        for finding in review.Findings do
            eprintfn "%s" (diagnostic finding)

        let records = review.Reports |> List.collect (fun item -> item.Report.Records)
        let counts = Summary.ofRecords records
        printfn "Offline observations (unverified reporters)"
        printfn "Reports: %i, rows: %i, messages: %i" review.Reports.Length records.Length counts.Messages

        if records.IsEmpty then
            printfn "No observations. Mail health unknown."
        else
            printfn "DMARC pass: %i, fail: %i" counts.Passed counts.DmarcFailures
            printfn "Alignment failures: DKIM %i, SPF %i" counts.DkimFailures counts.SpfFailures

            printfn
                "Disposition: no action %i, quarantine %i, reject %i"
                counts.NoAction
                counts.Quarantined
                counts.Rejected

        inventory (Option.map fst config) review.Reports

        match config with
        | Some (settings, true) -> Assessment.analyse settings review |> showFindings
        | _ -> ()

        if review.Findings.IsEmpty then 0 else 2

    let private usage () =
        eprintfn
            "Usage: dmarc MAILBOX DOMAIN REPORT-ADDRESS [--config FILE [--findings]] [--as-of YYYY-MM-DDTHH:MM:SSZ [--days N] [--received-from-mtime]]"

        1

    [<EntryPoint>]
    let main argv =
        match Array.toList argv with
        | folder :: domain :: email :: rest when not (String.IsNullOrWhiteSpace folder) ->
            match options rest with
            | None -> usage ()
            | Some (path, window, receivedBy) ->
                match readConfig domain path with
                | Error message ->
                    eprintfn "%s" message
                    1
                | Ok config ->
                    try
                        scan (DirectoryInfo folder) domain email config window receivedBy
                    with
                    | :? IOException
                    | :? UnauthorizedAccessException ->
                        eprintfn "Cannot read mailbox. Expected a flat directory of message files."
                        1
        | _ -> usage ()
