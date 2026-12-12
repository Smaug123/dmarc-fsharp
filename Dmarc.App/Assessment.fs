namespace Dmarc.App

open System
open Dmarc

module Assessment =
    type Subject =
        | Named of string
        | Unresolved of headerFrom : string * source : string

    type Fault =
        | LostAlignment of Routes.Check
        | Quarantined
        | Rejected
        | UnexplainedPass
        | UnconfirmedSigner

    // The most serious contributing observation sets the level of a group.
    type Level =
        | Review
        | Warning
        | Alert

    type Evidence =
        {
            Key : ReportKey
            Source : Source
            Period : DateRange
            Counts : Summary
            Level : Level
            Recurring : bool
        }

    type Group =
        {
            Subject : Subject
            Fault : Fault
            Evidence : Evidence list
        }

        member this.Level = this.Evidence |> List.map (fun e -> e.Level) |> List.max
        member this.Messages = this.Evidence |> List.sumBy (fun e -> e.Counts.Messages)
        member this.Passed = this.Evidence |> List.sumBy (fun e -> e.Counts.Passed)

    type PolicyIssue =
        | Expected of DomainPolicy
        | DifferentPolicies
        | ReportedError of string

    type Result =
        {
            Current : Group list
            History : Group list
            UnknownRoutes : string list
            PolicyReviews : (Observation * PolicyIssue list) list
        }

    let private sameDomain a b =
        String.Equals (a, b, StringComparison.OrdinalIgnoreCase)

    let private expectedSignature (route : Routes.Route) (result : DkimAuthResult) =
        route.Signers
        |> Set.exists (fun signer ->
            sameDomain signer.Domain result.Domain
            && (signer.Selector
                |> Option.forall (fun s -> result.Selector |> Option.exists (sameDomain s)))
        )

    let private temporaryOnly (route : Routes.Route) (record : Record) check =
        match check with
        | Routes.Dkim ->
            let relevant =
                record.AuthResults.Dkim
                |> List.filter (fun d ->
                    if route.Signers.IsEmpty then
                        sameDomain route.FromDomain d.Domain
                    else
                        expectedSignature route d
                )

            not relevant.IsEmpty
            && (relevant |> List.forall (fun d -> d.Result = DkimResult.TempError))
        | Routes.Spf ->
            let relevant =
                record.AuthResults.Spf
                |> List.filter (fun s ->
                    s.Scope <> Some SpfDomainScope.Helo
                    && (record.Identifiers.EnvelopeFrom |> Option.forall (sameDomain s.Domain))
                )

            not relevant.IsEmpty
            && (relevant |> List.forall (fun s -> s.Result = SpfResult.TempError))

    let private routeFaults (route : Routes.Route) (record : Record) =
        let policy = record.Row.Policy

        [
            if route.Kind = Routes.Direct then
                match policy.Disposition with
                | Disposition.Quarantine -> yield Quarantined, Alert
                | Disposition.Reject -> yield Rejected, Alert
                | Disposition.Pass
                | Disposition.None -> ()

            for check, alignment in [ Routes.Dkim, policy.Dkim ; Routes.Spf, policy.Spf ] do
                if alignment = DmarcResult.Fail && route.Required.Contains check then
                    let level =
                        if route.Kind <> Routes.Direct then Review
                        elif temporaryOnly route record check then Warning
                        else Alert

                    yield LostAlignment check, level

            if policy.Dkim = DmarcResult.Pass && not route.Signers.IsEmpty then
                let confirmed =
                    record.AuthResults.Dkim
                    |> List.exists (fun d -> d.Result = DkimResult.Pass && expectedSignature route d)

                if not confirmed then
                    yield UnconfirmedSigner, Review
        ]

    let classify config (record : Record) =
        let domain = record.Identifiers.HeaderFrom
        let ip = record.Row.SourceIp

        match Routes.identify config domain ip with
        | Routes.Matched found -> Named found.Route.Name, routeFaults found.Route record
        | Routes.Ambiguous _
        | Routes.Unmatched ->
            let policy = record.Row.Policy
            let passed = policy.Dkim = DmarcResult.Pass || policy.Spf = DmarcResult.Pass

            Unresolved (domain, ip.ToString ()),
            [
                if passed then
                    UnexplainedPass, Review
            ]

    type private Row =
        {
            Report : Observation
            Record : Record
            Faults : (Fault * Level) list
        }

    // A report contributes each affected row exactly once per fault, regardless of signature count.
    let private evidence fault rows =
        rows
        |> List.groupBy (fun row -> row.Report.Key)
        |> List.choose (fun (_, group) ->
            let affected =
                group
                |> List.choose (fun row ->
                    List.tryFind (fun (f, _) -> f = fault) row.Faults
                    |> Option.map (fun (_, level) -> level, row.Record)
                )

            match affected with
            | [] -> None
            | _ ->
                let report = group.Head.Report

                Some
                    {
                        Key = report.Key
                        Period = report.Period
                        Source = report.Source
                        Counts = affected |> List.map snd |> Summary.ofRecords
                        Level = affected |> List.map fst |> List.max
                        Recurring = false
                    }
        )

    // Fold separately per reporter, subject and fault. All rows with the same
    // period end vote together, so neither file order nor report IDs break ties.
    let private timeline incomplete fault periods =
        let step (current : Evidence list, history) (_, rows) =
            let subsequent =
                match current with
                | [] -> false
                | latest :: _ -> rows |> List.forall (fun row -> row.Report.Period.Begin >= latest.Period.End)

            match evidence fault rows with
            | [] ->
                let complete =
                    rows
                    |> List.forall (fun row ->
                        not (Set.contains row.Report.Key incomplete)
                        && (fault <> UnconfirmedSigner || row.Record.Row.Policy.Dkim = DmarcResult.Pass)
                    )

                if subsequent && complete then
                    [], history
                else
                    current, history
            | affected ->
                let next =
                    affected
                    |> List.map (fun item ->
                        if item.Level = Warning && subsequent then
                            { item with
                                Level = Alert
                                Recurring = true
                            }
                        else
                            item
                    )

                next, next @ history

        List.fold step ([], []) periods

    let private policyReviews config (reports : Observation list) =
        let distinct =
            reports |> List.map (fun r -> r.Report.PolicyPublished.Policy) |> Set.ofList

        reports
        |> List.choose (fun observation ->
            let report = observation.Report

            let issues =
                [
                    match Routes.expectedPolicy config with
                    | Some expected when expected <> report.PolicyPublished.Policy -> yield Expected expected
                    | None when distinct.Count > 1 -> yield DifferentPolicies
                    | _ -> ()

                    yield! report.ReportMetadata.Error |> List.map ReportedError
                ]

            if issues.IsEmpty then None else Some (observation, issues)
        )

    let analyse config (review : Dmarc.App.Review) =
        let incomplete =
            review.Findings
            |> List.collect (
                function
                | ReporterError (key, _, _) -> [ key ]
                | Overlap (a, _, b, _) -> [ a ; b ]
                | _ -> []
            )
            |> Set.ofList

        let rows =
            [
                for report in review.Reports do
                    for record in report.Report.Records do
                        let subject, faults = classify config record

                        yield
                            subject,
                            {
                                Report = report
                                Record = record
                                Faults = faults
                            }
            ]

        let seen = rows |> List.map fst |> Set.ofList

        let tracks =
            rows
            |> List.groupBy (fun (subject, row) -> subject, row.Report.Key.Reporter)
            |> List.collect (fun ((subject, _), track) ->
                let samples = List.map snd track

                let periods =
                    samples |> List.groupBy (fun row -> row.Report.Period.End) |> List.sortBy fst

                let faults =
                    samples |> List.collect (fun row -> List.map fst row.Faults) |> List.distinct

                faults
                |> List.map (fun fault -> (subject, fault), timeline incomplete fault periods)
            )

        let groups select =
            tracks
            |> List.groupBy fst
            |> List.choose (fun ((subject, fault), entries) ->
                let items =
                    entries
                    |> List.collect (snd >> select)
                    |> List.sortBy (fun e -> e.Period.End, e.Key)

                if items.IsEmpty then
                    None
                else
                    Some
                        {
                            Subject = subject
                            Fault = fault
                            Evidence = items
                        }
            )
            |> List.sortBy (fun g -> g.Subject, g.Fault)

        {
            Current = groups fst
            History = groups snd
            UnknownRoutes =
                Routes.routeNames config
                |> List.filter (fun name -> not (seen.Contains (Named name)))
            PolicyReviews = policyReviews config review.Reports
        }
