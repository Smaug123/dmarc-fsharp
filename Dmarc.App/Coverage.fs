namespace Dmarc.App

open System

module Coverage =
    type Clock =
        | Collection
        | Analysis
        | Regular
        | Occasional

    type Freshness =
        | Missing
        | Fresh
        | Stale
        | Optional

    let freshness (now : DateTimeOffset) clock (last : DateTimeOffset option) =
        match clock, last with
        | Occasional, _ -> Optional
        | _, None -> Missing
        | _, Some time ->
            let hours = if clock = Regular then 72.0 else 36.0

            if now - time > TimeSpan.FromHours hours then
                Stale
            else
                Fresh

    type internal Totals =
        {
            Reports : int
            Rows : int
            Counts : Summary
        }

    let internal totals (review : Review) =
        let records = review.Reports |> List.collect (fun item -> item.Report.Records)

        {
            Reports = review.Reports.Length
            Rows = records.Length
            Counts = Summary.ofRecords records
        }

    let private reason =
        function
        | RejectedInput (_, error) -> error.ToString ()
        | OtherDomain _ -> "OtherDomain"
        | InvalidPeriod _ -> "InvalidPeriod"
        | Conflict _ -> "Conflict"
        | ReporterError _ -> "ReporterError"
        | Overlap _ -> "Overlap"

    // Both unattended outputs use this projection. Leave unresolved subjects and
    // detailed input diagnostics in the private replay.
    type internal Snapshot =
        {
            Domain : string
            Cutoff : DateTimeOffset
            Window : TimeSpan
            Collection : Manifest.Collection
            Reporters : (Routes.Reporter * DateTimeOffset option) list
            Totals : Totals
            Issues : Map<string, int>
            Routes : (string * bool) list
            Findings : Assessment.Group list
            UnresolvedSources : int
            PolicyReviews : int
        }

    let internal analyse config domain after cutoff (collection, inputs) =
        // A late conflict or a damaged attachment is an input gap even if the
        // affected period has aged out of the message totals.
        let archive = Replay.reconcile domain Window.All inputs
        let window = Window.Ending (after, cutoff)

        let review =
            { archive with
                Reports = archive.Reports |> List.filter (fun r -> window.Contains r.Period)
            }

        let latest =
            archive.Reports
            |> List.groupBy (fun r -> r.Key.Reporter)
            |> List.map (fun (name, reports) -> name, reports |> List.map (fun r -> r.Period.End) |> List.max)
            |> Map.ofList

        let assessment = Assessment.analyse config review
        let unknown = Set.ofList assessment.UnknownRoutes

        let named, unresolved =
            assessment.Current
            |> List.partition (fun group ->
                match group.Subject with
                | Assessment.Named _ -> true
                | Assessment.Unresolved _ -> false
            )

        {
            Domain = domain.ToLowerInvariant ()
            Cutoff = cutoff
            Window = cutoff - after
            Collection = collection
            Reporters = Routes.reporters config |> List.map (fun r -> r, latest.TryFind r.Name)
            Totals = totals review
            Issues = review.Findings |> List.countBy reason |> Map.ofList
            Routes =
                Routes.routeNames config
                |> List.map (fun name -> name, not (unknown.Contains name))
            Findings = named
            UnresolvedSources = unresolved.Length
            PolicyReviews = assessment.PolicyReviews.Length
        }
