namespace Dmarc.App

open System
open System.Globalization
open System.IO
open System.Text.Json
open Dmarc

module Program =
    type private Command =
        | Offline of config : (string * bool) option * window : Window * receivedBy : DateTimeOffset option
        | Unattended of
            config : string *
            manifest : string *
            after : DateTimeOffset *
            cutoff : DateTimeOffset *
            replay : bool

    let private options now args =
        let rec loop cutoff days fromMtime config findings manifest remaining =
            match remaining with
            | "--config" :: path :: rest when Option.isNone config && not (String.IsNullOrWhiteSpace path) ->
                loop cutoff days fromMtime (Some path) findings manifest rest
            | "--unattended" :: path :: rest when Option.isNone manifest && not (String.IsNullOrWhiteSpace path) ->
                loop cutoff days fromMtime config findings (Some path) rest
            | "--findings" :: rest when not findings -> loop cutoff days fromMtime config true manifest rest
            | "--as-of" :: timestamp :: rest when Option.isNone cutoff ->
                ConfigJson.tryUtc timestamp
                |> Option.bind (fun t -> loop (Some t) days fromMtime config findings manifest rest)
            | "--days" :: value :: rest when Option.isNone days ->
                match Int32.TryParse (value, NumberStyles.None, CultureInfo.InvariantCulture) with
                | true, n when n > 0 -> loop cutoff (Some n) fromMtime config findings manifest rest
                | _ -> None
            | "--received-from-mtime" :: rest when not fromMtime -> loop cutoff days true config findings manifest rest
            | [] ->
                let through : DateTimeOffset = defaultArg cutoff now
                let length = defaultArg days 7
                let configured = config |> Option.map (fun path -> path, findings)

                match manifest, config, cutoff with
                | None, None, _ when findings -> None
                | None, _, None when days.IsNone && not fromMtime -> Some (Offline (configured, Window.All, None))
                | _ when int64 length > through.Ticks / TimeSpan.TicksPerDay -> None
                | None, _, Some t ->
                    let window = Window.Ending (t.AddDays (-float length), t)
                    Some (Offline (configured, window, if fromMtime then Some t else None))
                | Some path, Some settings, _ when not (findings || fromMtime) ->
                    Some (Unattended (settings, path, through.AddDays (-float length), through, cutoff.IsSome))
                | _ -> None
            | _ -> None

        loop None None false None false None args

    let private readJson name parse file =
        try
            File.ReadAllText (file, Text.UTF8Encoding (false, true))
            |> parse
            |> Result.mapError (fun reason -> $"Invalid %s{name}. %s{reason}")
        with
        | :? Text.DecoderFallbackException -> Error $"Invalid %s{name}. Expected UTF-8 text."
        | :? IOException
        | :? UnauthorizedAccessException -> Error $"Cannot read %s{name}."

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

    let private totals heading (review : Review) =
        let records = review.Reports |> List.collect (fun item -> item.Report.Records)
        let counts = Summary.ofRecords records
        printfn "%s" heading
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

    let private scan directory domain email config window receivedBy =
        let review = Input.read email receivedBy directory |> Replay.analyse domain window

        for finding in review.Findings do
            eprintfn "%s" (diagnostic finding)

        totals "Offline observations (unverified reporters)" review
        inventory (Option.map fst config) review.Reports

        match config with
        | Some (settings, true) -> Assessment.analyse settings review |> showFindings
        | _ -> ()

        if review.Findings.IsEmpty then 0 else 2

    let private reason =
        function
        | RejectedInput (_, error) -> error.ToString ()
        | OtherDomain _ -> "OtherDomain"
        | InvalidPeriod _ -> "InvalidPeriod"
        | Conflict _ -> "Conflict"
        | ReporterError _ -> "ReporterError"
        | Overlap _ -> "Overlap"

    let private unattended completed (snapshot : Coverage.Snapshot) =
        let utc (t : DateTimeOffset) =
            t.UtcDateTime.ToString ("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)

        let showTime = Option.map utc >> Option.defaultValue "never"

        let freshness clock last =
            (Coverage.freshness completed clock last).ToString().ToLowerInvariant ()

        let collected = snapshot.Collection.LastSuccess

        let status =
            match snapshot.Collection with
            | Manifest.Success _ -> "success"
            | Manifest.Failed _ -> "failed"

        let complete = snapshot.Review.Findings.IsEmpty

        printfn
            "collection=%s freshness=%s last-success=%s"
            status
            (freshness Coverage.Collection collected)
            (showTime collected)

        printfn
            "analysis=%s freshness=%s completed=%s"
            (if complete then "complete" else "partial")
            (freshness Coverage.Analysis (Some completed))
            (utc completed)

        for reporter, last in snapshot.Reporters do
            let clock =
                if reporter.Regular then
                    Coverage.Regular
                else
                    Coverage.Occasional

            printfn
                "reporter=%s freshness=%s period-end=%s"
                (quote reporter.Name)
                (freshness clock last)
                (showTime last)

        totals "Trusted observations" snapshot.Review

        // Keep filenames, XML values and unknown senders out of the service log.
        for issue, count in snapshot.Review.Findings |> List.countBy reason |> List.sort do
            eprintfn "input=%s count=%i" issue count

        let named, unresolved =
            snapshot.Assessment.Current
            |> List.partition (fun group ->
                match group.Subject with
                | Assessment.Named _ -> true
                | Assessment.Unresolved _ -> false
            )

        for group in named do
            printfn "%s %s" (group.Level.ToString().ToUpperInvariant ()) (groupSummary group)

        printfn
            "Unresolved sources: %i, unknown routes: %i, policy reviews: %i"
            unresolved.Length
            snapshot.Assessment.UnknownRoutes.Length
            snapshot.Assessment.PolicyReviews.Length

        match snapshot.Collection with
        | Manifest.Success _ when complete -> 0
        | _ -> 2

    let private execute (directory : DirectoryInfo) domain email command =
        let config = readJson "configuration" (Routes.parse domain)

        match command with
        | Offline (path, window, receivedBy) ->
            let settings =
                match path with
                | None -> Ok None
                | Some (file, findings) -> config file |> Result.map (fun value -> Some (value, findings))

            settings
            |> Result.map (fun value -> scan directory domain email value window receivedBy)
        | Unattended (path, metadata, after, cutoff, replay) ->
            let file = FileInfo metadata

            let readManifest () =
                if
                    file.DirectoryName = Path.TrimEndingDirectorySeparator directory.FullName
                    || not (isNull file.LinkTarget)
                then
                    Error "Expected a separate manifest file outside the mailbox."
                else
                    readJson "manifest" (Manifest.parse cutoff) metadata

            config path
            |> Result.bind (fun settings ->
                readManifest ()
                |> Result.map (fun manifest ->
                    let snapshot =
                        Manifest.read settings email cutoff manifest directory
                        |> Coverage.analyse settings domain (Window.Ending (after, cutoff))

                    unattended (if replay then cutoff else DateTimeOffset.UtcNow) snapshot
                )
            )

    let private usage () =
        eprintfn
            "Usage: dmarc MAILBOX DOMAIN REPORT-ADDRESS [--config FILE [--findings]] [--as-of YYYY-MM-DDTHH:MM:SSZ [--days N] [--received-from-mtime]]"

        eprintfn
            "       dmarc MAILBOX DOMAIN REPORT-ADDRESS --config FILE --unattended MANIFEST [--as-of YYYY-MM-DDTHH:MM:SSZ] [--days N]"

        1

    [<EntryPoint>]
    let main argv =
        match Array.toList argv with
        | folder :: domain :: email :: rest when not (String.IsNullOrWhiteSpace folder) ->
            match options DateTimeOffset.UtcNow rest with
            | None -> usage ()
            | Some command ->
                try
                    match execute (DirectoryInfo folder) domain email command with
                    | Ok result -> result
                    | Error message ->
                        eprintfn "%s" message
                        1
                with
                | :? IOException
                | :? UnauthorizedAccessException ->
                    eprintfn "Cannot read mailbox. Expected a flat directory of message files."
                    1
        | _ -> usage ()
