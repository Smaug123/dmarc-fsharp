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
            replay : bool *
            metrics : string option

    type private Flags =
        {
            Cutoff : DateTimeOffset option
            Days : int option
            FromMtime : bool
            Config : string option
            Findings : bool
            Manifest : string option
            Metrics : string option
        }

    let private options now args =
        let finish flags =
            let through = defaultArg flags.Cutoff now
            let length = defaultArg flags.Days 7
            let configured = flags.Config |> Option.map (fun path -> path, flags.Findings)

            match flags.Manifest, flags.Config, flags.Cutoff with
            | None, _, _ when flags.Metrics.IsSome -> None
            | None, None, _ when flags.Findings -> None
            | None, _, None when flags.Days.IsNone && not flags.FromMtime ->
                Some (Offline (configured, Window.All, None))
            | _ when int64 length > through.Ticks / TimeSpan.TicksPerDay -> None
            | None, _, Some t ->
                let window = Window.Ending (t.AddDays (-float length), t)
                Some (Offline (configured, window, if flags.FromMtime then Some t else None))
            | Some path, Some settings, _ when not (flags.Findings || flags.FromMtime) ->
                let after = through.AddDays (-float length)
                Some (Unattended (settings, path, after, through, flags.Cutoff.IsSome, flags.Metrics))
            | _ -> None

        let rec loop flags remaining =
            match remaining with
            | "--config" :: path :: rest when flags.Config.IsNone && not (String.IsNullOrWhiteSpace path) ->
                loop
                    { flags with
                        Config = Some path
                    }
                    rest
            | "--unattended" :: path :: rest when flags.Manifest.IsNone && not (String.IsNullOrWhiteSpace path) ->
                loop
                    { flags with
                        Manifest = Some path
                    }
                    rest
            | "--metrics" :: path :: rest when flags.Metrics.IsNone && Path.GetExtension path = ".prom" ->
                loop
                    { flags with
                        Metrics = Some path
                    }
                    rest
            | "--findings" :: rest when not flags.Findings ->
                loop
                    { flags with
                        Findings = true
                    }
                    rest
            | "--as-of" :: timestamp :: rest when flags.Cutoff.IsNone ->
                ConfigJson.tryUtc timestamp
                |> Option.bind (fun t ->
                    loop
                        { flags with
                            Cutoff = Some t
                        }
                        rest
                )
            | "--days" :: value :: rest when flags.Days.IsNone ->
                match Int32.TryParse (value, NumberStyles.None, CultureInfo.InvariantCulture) with
                | true, n when n > 0 ->
                    loop
                        { flags with
                            Days = Some n
                        }
                        rest
                | _ -> None
            | "--received-from-mtime" :: rest when not flags.FromMtime ->
                loop
                    { flags with
                        FromMtime = true
                    }
                    rest
            | [] -> finish flags
            | _ -> None

        loop
            {
                Cutoff = None
                Days = None
                FromMtime = false
                Config = None
                Findings = false
                Manifest = None
                Metrics = None
            }
            args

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

    let private totals heading (values : Coverage.Totals) =
        let counts = values.Counts
        printfn "%s" heading
        printfn "Reports: %i, rows: %i, messages: %i" values.Reports values.Rows counts.Messages

        if values.Rows = 0 then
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

        totals "Offline observations (unverified reporters)" (Coverage.totals review)
        inventory (Option.map fst config) review.Reports

        match config with
        | Some (settings, true) -> Assessment.analyse settings review |> showFindings
        | _ -> ()

        if review.Findings.IsEmpty then 0 else 2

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

        let complete = snapshot.Issues.IsEmpty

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

        totals "Trusted observations" snapshot.Totals

        // Keep filenames, XML values and unknown senders out of the service log.
        for KeyValue (issue, count) in snapshot.Issues do
            eprintfn "input=%s count=%i" issue count

        for group in snapshot.Findings do
            printfn "%s %s" (group.Level.ToString().ToUpperInvariant ()) (groupSummary group)

        printfn
            "Unresolved sources: %i, unknown routes: %i, policy reviews: %i"
            snapshot.UnresolvedSources
            (snapshot.Routes |> List.filter (snd >> not) |> List.length)
            snapshot.PolicyReviews

        match snapshot.Collection with
        | Manifest.Success _ when complete -> 0
        | _ -> 2

    let private publish (directory : DirectoryInfo) config manifest metrics completed snapshot =
        match metrics with
        | None -> Ok ()
        | Some path ->
            try
                let file = FileInfo path

                if not (Textfile.separateFrom directory [ config ; manifest ] file) then
                    Error "Expected a separate metrics file outside the mailbox."
                else
                    Metrics.render completed snapshot |> Textfile.publish file.FullName
                    Ok ()
            with
            | :? IOException
            | :? UnauthorizedAccessException ->
                Error "Cannot publish metrics. Check the destination directory and permissions."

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
        | Unattended (path, metadata, after, cutoff, replay, metrics) ->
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
                |> Result.bind (fun manifest ->
                    let snapshot =
                        Manifest.read settings email cutoff manifest directory
                        |> Coverage.analyse settings domain after cutoff

                    let completed = if replay then cutoff else DateTimeOffset.UtcNow

                    publish directory path metadata metrics completed snapshot
                    |> Result.map (fun () -> unattended completed snapshot)
                )
            )

    let private usage () =
        eprintfn
            "Usage: dmarc MAILBOX DOMAIN REPORT-ADDRESS [--config FILE [--findings]] [--as-of YYYY-MM-DDTHH:MM:SSZ [--days N] [--received-from-mtime]]"

        eprintfn
            "       dmarc MAILBOX DOMAIN REPORT-ADDRESS --config FILE --unattended MANIFEST [--metrics FILE.prom] [--as-of YYYY-MM-DDTHH:MM:SSZ] [--days N]"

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
