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
        let rec loop cutoff days fromMtime remaining =
            match remaining with
            | "--as-of" :: timestamp :: rest when Option.isNone cutoff ->
                parseCutoff timestamp
                |> Option.bind (fun t -> loop (Some t) days fromMtime rest)
            | "--days" :: value :: rest when Option.isNone days ->
                match Int32.TryParse (value, NumberStyles.None, CultureInfo.InvariantCulture) with
                | true, n when n > 0 -> loop cutoff (Some n) fromMtime rest
                | _ -> None
            | "--received-from-mtime" :: rest when not fromMtime -> loop cutoff days true rest
            | [] ->
                match cutoff, days, fromMtime with
                | None, None, false -> Some (Window.All, None)
                | Some t, _, _ ->
                    let length = defaultArg days 7

                    if int64 length > t.Ticks / TimeSpan.TicksPerDay then
                        None
                    else
                        let window = Window.Ending (t.AddDays (-float length), t)
                        Some (window, if fromMtime then Some t else None)
                | _ -> None
            | _ -> None

        loop None None false args

    // Untrusted values must stay on a single line, even when printed to a terminal.
    let private quote (s : string) = JsonSerializer.Serialize s

    let private describe (key : ReportKey) =
        $"reporter={quote key.Reporter} id={quote key.Id}"

    let private diagnostic =
        function
        | RejectedInput (source, reason) -> $"{source}: {reason}"
        | OtherDomain (source, domain) -> $"{source}: excluded policy domain {quote domain}"
        | InvalidPeriod source -> $"{source}: Invalid period"
        | Conflict (key, sources) ->
            let names = sources |> List.map string |> String.concat ", "
            $"Conflict for {describe key} in {names}. All versions excluded."
        | ReporterError (key, source, message) -> $"{source}: {describe key} reported {quote message}"
        | Overlap (left, a, right, b) ->
            $"Overlap for {describe left} ({a}) and {quote right.Id} ({b}). Counts may include repeated observations."

    let private timestamp (t : DateTimeOffset) =
        t.UtcDateTime.ToString ("u", CultureInfo.InvariantCulture)

    let private evidence (record : Record) =
        let policy = record.Row.Policy

        let dkim =
            record.AuthResults.Dkim
            |> List.map (fun d ->
                let selector = d.Selector |> Option.map quote |> Option.defaultValue "-"
                $"{quote d.Domain}/{selector}={d.Result}"
            )

        let spf =
            record.AuthResults.Spf |> List.map (fun s -> $"{quote s.Domain}={s.Result}")

        let reasons = policy.Reason |> List.map (fun reason -> string reason.Type)
        let show values = String.concat ", " values
        $"aligned DKIM={policy.Dkim} SPF={policy.Spf} disposition={policy.Disposition} overrides=[{show reasons}] DKIM=[{show dkim}] SPF=[{show spf}]"

    let private inventory (reports : Observation list) =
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
                    let sender =
                        item.Key.Reporter, record.Identifiers.HeaderFrom, record.Row.SourceIp.ToString ()

                    sender, record
                )
            )
            |> List.groupBy fst
            |> List.sortBy fst

        for (reporter, domain, ip), observations in senders do
            let records = List.map snd observations
            let summary = Summary.ofRecords records

            printfn
                "  reporter=%s From=%s source=%s messages=%i DMARC failed=%i"
                (quote reporter)
                (quote domain)
                ip
                summary.Messages
                summary.DmarcFailures

            for description, group in records |> List.groupBy evidence |> List.sortBy fst do
                printfn "    %i  %s" (Summary.ofRecords group).Messages description

    let private scan directory domain email (window, receivedBy) =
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

            inventory review.Reports

        if review.Findings.IsEmpty then 0 else 2

    let private usage () =
        eprintfn
            "Usage: dmarc MAILBOX DOMAIN REPORT-ADDRESS [--as-of YYYY-MM-DDTHH:MM:SSZ [--days N] [--received-from-mtime]]"

        1

    [<EntryPoint>]
    let main argv =
        match Array.toList argv with
        | folder :: domain :: email :: rest when not (String.IsNullOrWhiteSpace folder) ->
            match options rest with
            | None -> usage ()
            | Some settings ->
                try
                    scan (DirectoryInfo folder) domain email settings
                with
                | :? IOException
                | :? UnauthorizedAccessException ->
                    eprintfn "Cannot read mailbox. Expected a flat directory of message files."
                    1
        | _ -> usage ()
