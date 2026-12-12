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

    type internal Snapshot =
        {
            Collection : Manifest.Collection
            Reporters : (Routes.Reporter * DateTimeOffset option) list
            Review : Review
            Assessment : Assessment.Result
        }

    let internal analyse config domain (window : Window) (collection, inputs) =
        // A late conflict or a damaged attachment is an input gap even if the
        // affected period has aged out of the message totals.
        let archive = Replay.reconcile domain Window.All inputs

        let review =
            { archive with
                Reports = archive.Reports |> List.filter (fun r -> window.Contains r.Period)
            }

        let latest =
            archive.Reports
            |> List.groupBy (fun r -> r.Key.Reporter)
            |> List.map (fun (name, reports) -> name, reports |> List.map (fun r -> r.Period.End) |> List.max)
            |> Map.ofList

        {
            Collection = collection
            Reporters = Routes.reporters config |> List.map (fun r -> r, latest.TryFind r.Name)
            Review = review
            Assessment = Assessment.analyse config review
        }
