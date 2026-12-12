namespace Dmarc.App

open System
open System.Text.Json

// The collector supplies this separately from the messages. No MIME header is an attestation.
module internal Manifest =
    open ConfigJson

    type Collection =
        | Success of DateTimeOffset
        | Failed of lastSuccess : DateTimeOffset option

        member this.LastSuccess =
            match this with
            | Success t -> Some t
            | Failed t -> t

    type private Delivery =
        {
            File : string
            Digest : string
            Received : DateTimeOffset
            Recipient : string
            DmarcPassFrom : string option
        }

    type Manifest =
        private
            {
                Collection : Collection
                Deliveries : Map<string, Delivery>
            }

    let private timestamp path item =
        match tryUtc (text path item) with
        | Some t -> t
        | None -> invalid path "expected UTC to the second"

    let private delivery path item =
        let obj =
            fields path [ "file" ; "sha256" ; "received" ; "recipient" ; "dmarcPassFrom" ] [] item

        let file = text $"%s{path}.file" obj.["file"]

        if file = "." || file = ".." || file.Contains '/' || file.Contains '\\' then
            invalid $"%s{path}.file" "expected a filename"

        let digest = text $"%s{path}.sha256" obj.["sha256"]

        if digest.Length <> 64 || not (String.forall Char.IsAsciiHexDigit digest) then
            invalid $"%s{path}.sha256" "expected 64 hexadecimal digits"

        {
            File = file
            Digest = digest.ToUpperInvariant ()
            Received = timestamp $"%s{path}.received" obj.["received"]
            Recipient = text $"%s{path}.recipient" obj.["recipient"]
            DmarcPassFrom =
                let value = obj.["dmarcPassFrom"]

                if value.ValueKind = JsonValueKind.Null then
                    None
                else
                    Some (domain $"%s{path}.dmarcPassFrom" value)
        }

    let parse cutoff json =
        ConfigJson.parse
            json
            (fun root ->
                let obj = fields "manifest" [ "lastAttempt" ; "lastSuccess" ; "deliveries" ] [] root

                let last =
                    if obj.["lastSuccess"].ValueKind = JsonValueKind.Null then
                        None
                    else
                        Some (timestamp "lastSuccess" obj.["lastSuccess"])

                if last |> Option.exists (fun t -> t > cutoff) then
                    invalid "lastSuccess" "later than the cutoff"

                let status =
                    match text "lastAttempt" obj.["lastAttempt"], last with
                    | "success", Some t -> Success t
                    | "success", None -> invalid "lastSuccess" "required for a successful collection"
                    | "failed", t -> Failed t
                    | _ -> invalid "lastAttempt" "expected success or failed"

                {
                    Collection = status
                    Deliveries =
                        items "deliveries" delivery obj.["deliveries"]
                        |> uniqueBy "deliveries" (fun d -> d.File)
                        |> List.map (fun d -> d.File, d)
                        |> Map.ofList
                }
            )

    let read config address cutoff manifest directory =
        let reporters =
            Routes.reporters config
            |> List.map (fun r -> r.FromDomain, r.Name)
            |> Map.ofList

        let files = Input.files directory |> List.map (fun f -> f.Name, f) |> Map.ofList

        let inputs =
            [
                for KeyValue (name, _) in files do
                    if not (manifest.Deliveries.ContainsKey name) then
                        yield
                            {
                                File = name
                                Part = None
                                Received = None
                            },
                            Error MissingDelivery

                for KeyValue (name, d) in manifest.Deliveries do
                    if d.Received <= cutoff then
                        let source =
                            {
                                File = name
                                Part = None
                                Received = Some d.Received
                            }

                        match files.TryFind name, d.DmarcPassFrom with
                        | None, _ -> yield source, Error MissingMessage
                        | _, _ when d.Recipient <> address -> yield source, Error WrongRecipient
                        | _, None -> yield source, Error NoDmarcPass
                        | Some file, Some from ->
                            match reporters.TryFind from with
                            | None -> yield source, Error UnknownReporter
                            | Some reporter ->
                                for part, result in Input.readDelivered file source d.Digest do
                                    yield part, Result.map (fun report -> reporter, report) result
            ]

        manifest.Collection, inputs
