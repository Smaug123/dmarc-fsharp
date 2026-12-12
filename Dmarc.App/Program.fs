namespace Dmarc.App

open System
open System.IO
open Dmarc

module Program =
    let private scan directory domain email =
        let inputs = Input.read email directory

        let success =
            inputs
            |> List.choose (
                function
                | _, Ok report -> Some report
                | source, Error problem ->
                    eprintfn "%O: %A" source problem
                    None
            )

        for report in success do
            if not report.ReportMetadata.Error.IsEmpty then
                eprintfn "Reporter flagged a policy error"

        let relevant =
            success
            |> List.filter (fun report ->
                String.Equals (report.PolicyPublished.Domain, domain, StringComparison.OrdinalIgnoreCase)
            )

        if relevant.Length <> success.Length then
            eprintfn "Ignored reports for another domain"

        let records = relevant |> List.collect (fun report -> report.Records)
        let counts = Summary.ofRecords records
        printfn "Reports: %i, rows: %i, messages: %i" relevant.Length records.Length counts.Messages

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

        if success.Length = inputs.Length then 0 else 2

    [<EntryPoint>]
    let main argv =
        match argv with
        | [| folder ; domain ; email |] ->
            try
                scan (DirectoryInfo folder) domain email
            with
            | :? IOException
            | :? UnauthorizedAccessException ->
                eprintfn "Cannot read mailbox. Expected a flat directory of message files."
                1
        | _ ->
            eprintfn "Usage: Dmarc.App MAILBOX DOMAIN REPORT-ADDRESS"
            1
