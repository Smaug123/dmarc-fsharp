namespace Dmarc.App

open System
open Dmarc

[<RequireQualifiedAccess>]
type Window =
    | All
    | Ending of after : DateTimeOffset * through : DateTimeOffset

    member this.Contains (period : DateRange) =
        match this with
        | All -> true
        | Ending (after, through) -> after < period.End && period.End <= through

type ReportKey =
    {
        Reporter : string
        Domain : string
        Id : string
    }

type Observation =
    {
        Key : ReportKey
        Report : Feedback
        Source : Source
    }

    member this.Period = this.Report.ReportMetadata.DateRange

type Finding =
    | RejectedInput of Source * InputError
    | OtherDomain of Source * string
    | InvalidPeriod of Source
    | Conflict of ReportKey * Source list
    | ReporterError of ReportKey * Source * string
    | Overlap of ReportKey * Source * ReportKey * Source

type Review =
    {
        Reports : Observation list
        Findings : Finding list
    }

[<RequireQualifiedAccess>]
module Replay =
    let private key reporter (report : Feedback) =
        {
            Reporter = reporter
            Domain = report.PolicyPublished.Domain.ToLowerInvariant ()
            Id = report.ReportMetadata.ReportId
        }

    // Ordering in a report is immaterial. Keep repeated records and signatures.
    let private canonical (report : Feedback) =
        let records =
            report.Records
            |> List.map (fun record ->
                let auth = record.AuthResults
                let policy = record.Row.Policy

                { record with
                    Row =
                        { record.Row with
                            Policy =
                                { policy with
                                    Reason = List.sort policy.Reason
                                }
                        }
                    AuthResults =
                        {
                            Dkim = List.sort auth.Dkim
                            Spf = List.sort auth.Spf
                        }
                }
            )
            |> List.sortBy (fun r ->
                r.Row.SourceIp.ToString (), r.Row.Count, r.Row.Policy, r.Identifiers, r.AuthResults
            )

        { report with
            Records = records
            ReportMetadata =
                { report.ReportMetadata with
                    Error = List.sort report.ReportMetadata.Error
                }
        }

    // One witness per overlapping report suffices, even when all periods coincide.
    let private overlaps (reports : Observation list) =
        let ordered = reports |> List.sortBy (fun r -> r.Period.Begin, r.Key.Id)
        let mutable longest = None

        [
            for report in ordered do
                match longest with
                | Some (previous : Observation) ->
                    if report.Period.Begin < previous.Period.End then
                        yield Overlap (previous.Key, previous.Source, report.Key, report.Source)

                    if report.Period.End > previous.Period.End then
                        longest <- Some report
                | None -> longest <- Some report
        ]

    let internal reconcile
        (domain : string)
        (window : Window)
        (inputs : (Source * Result<string * Feedback, InputError>) list)
        =
        let findings = ResizeArray ()

        let eligible =
            inputs
            |> List.choose (
                function
                | source, Error reason ->
                    findings.Add (RejectedInput (source, reason))
                    None
                | source, Ok (reporter, report) ->
                    let period = report.ReportMetadata.DateRange

                    if
                        not (String.Equals (domain, report.PolicyPublished.Domain, StringComparison.OrdinalIgnoreCase))
                    then
                        findings.Add (OtherDomain (source, report.PolicyPublished.Domain))
                        None
                    elif
                        period.Begin > period.End
                        || source.Received |> Option.exists (fun receipt -> receipt < period.End)
                    then
                        findings.Add (InvalidPeriod source)
                        None
                    else
                        Some
                            {
                                Key = key reporter report
                                Source = source
                                Report = canonical report
                            }
            )

        let reports =
            eligible
            |> List.groupBy (fun observation -> observation.Key)
            |> List.choose (fun (key, copies) ->
                if not (copies |> List.exists (fun r -> window.Contains r.Period)) then
                    None
                else
                    let first = copies |> List.minBy (fun r -> r.Source)

                    if copies |> List.exists (fun r -> r.Report <> first.Report) then
                        let sources = copies |> List.map (fun r -> r.Source) |> List.distinct |> List.sort
                        findings.Add (Conflict (key, sources))
                        None
                    else
                        for message in first.Report.ReportMetadata.Error do
                            findings.Add (ReporterError (key, first.Source, message))

                        Some first
            )
            |> List.sortBy (fun r -> r.Key.Reporter, r.Period.Begin, r.Key.Id)

        reports
        |> List.groupBy (fun report -> report.Key.Reporter)
        |> List.iter (fun (_, group) -> findings.AddRange (overlaps group))

        {
            Reports = reports
            Findings = findings |> Seq.sort |> Seq.toList
        }

    let analyse domain window (inputs : (Source * Result<Feedback, InputError>) list) =
        let unverified (report : Feedback) =
            let metadata = report.ReportMetadata
            let reporter = defaultArg metadata.OrgName metadata.Email
            reporter.Trim().ToLowerInvariant (), report

        inputs
        |> List.map (fun (source, result) -> source, Result.map unverified result)
        |> reconcile domain window
