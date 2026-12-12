namespace Dmarc.App

open System
open System.Net
open System.Net.Sockets
open System.Text.Json
open Dmarc

[<RequireQualifiedAccess>]
module Routes =
    type Kind =
        | Direct
        | Forwarder
        | MailingList

    type Check =
        | Dkim
        | Spf

    type Signer =
        {
            Domain : string
            Selector : string option
        }

    type Route =
        {
            Name : string
            Kind : Kind
            FromDomain : string
            Sources : IPNetwork list
            Required : Set<Check>
            Signers : Set<Signer>
        }

    type Reporter =
        {
            Name : string
            FromDomain : string
            Regular : bool
        }

    type Config =
        private
            {
                Routes : Route list
                Reporters : Reporter list
                ExpectedPolicy : DomainPolicy option
            }

    type Evidence =
        {
            Route : Route
            Network : IPNetwork
        }

    type Identification =
        | Unmatched
        | Matched of Evidence
        | Ambiguous of Evidence list

    let reporters config = config.Reporters

    let routeNames config =
        config.Routes |> List.map (fun r -> r.Name)

    let expectedPolicy config = config.ExpectedPolicy

    // A missing signature or failed check must never change a sender's identity.
    let identify config headerFrom (source : IPAddress) =
        let matchRoute (route : Route) =
            if String.Equals (headerFrom, route.FromDomain, StringComparison.OrdinalIgnoreCase) then
                // Sources are most specific first within a route. Never break a tie between routes.
                route.Sources
                |> List.tryFind (fun n -> n.BaseAddress.AddressFamily = source.AddressFamily && n.Contains source)
                |> Option.map (fun n ->
                    {
                        Route = route
                        Network = n
                    }
                )
            else
                None

        match config.Routes |> List.choose matchRoute with
        | [] -> Unmatched
        | [ matched ] -> Matched matched
        | candidates -> Ambiguous candidates

    open ConfigJson

    let private network path item =
        let value = text path item

        // IPNetwork.TryParse masks nonzero host bits and accepts abbreviated IPv4 addresses.
        match value.Split '/' with
        | [| address ; _ |] when not (address.Contains '%' || address.Contains '[') ->
            match IPNetwork.TryParse value, IPAddress.TryParse address with
            | (true, n), (true, ip) when
                n.BaseAddress.Equals ip
                && (ip.AddressFamily <> AddressFamily.InterNetwork || address = ip.ToString ())
                ->
                n
            | _ -> invalid path "expected a CIDR with the network base address"
        | _ -> invalid path "expected an IPv4 or IPv6 CIDR"

    let private signer path item =
        let obj = fields path [ "domain" ] [ "selector" ] item

        {
            Domain = domain $"%s{path}.domain" obj.["domain"]
            Selector = Map.tryFind "selector" obj |> Option.map (text $"%s{path}.selector")
        }

    let private check path item =
        match text path item with
        | "dkim" -> Dkim
        | "spf" -> Spf
        | _ -> invalid path "expected dkim or spf"

    let private route path item =
        let obj =
            fields path [ "name" ; "kind" ; "from" ; "sources" ; "required" ] [ "signers" ] item

        let kind =
            match text $"%s{path}.kind" obj.["kind"] with
            | "direct" -> Direct
            | "forwarder" -> Forwarder
            | "mailing-list" -> MailingList
            | _ -> invalid $"%s{path}.kind" "expected direct, forwarder or mailing-list"

        let sources =
            items $"%s{path}.sources" network obj.["sources"]
            |> uniqueBy $"%s{path}.sources" id

        let required =
            items $"%s{path}.required" check obj.["required"]
            |> uniqueBy $"%s{path}.required" id

        if sources.IsEmpty then
            invalid $"%s{path}.sources" "expected at least one CIDR"

        if kind = Direct && required.IsEmpty then
            invalid $"%s{path}.required" "expected at least one alignment check for a direct route"

        {
            Name = text $"%s{path}.name" obj.["name"]
            Kind = kind
            FromDomain = domain $"%s{path}.from" obj.["from"]
            Sources = sources |> List.sortByDescending (fun n -> n.PrefixLength)
            Required = Set.ofList required
            Signers =
                Map.tryFind "signers" obj
                |> Option.map (
                    items $"%s{path}.signers" signer
                    >> uniqueBy $"%s{path}.signers" id
                    >> Set.ofList
                )
                |> Option.defaultValue Set.empty
        }

    let private reporter path item =
        let obj = fields path [ "name" ; "from" ; "regular" ] [] item

        {
            Name = text $"%s{path}.name" obj.["name"]
            FromDomain = domain $"%s{path}.from" obj.["from"]
            Regular =
                match obj.["regular"].ValueKind with
                | JsonValueKind.True -> true
                | JsonValueKind.False -> false
                | _ -> invalid $"%s{path}.regular" "expected true or false"
        }

    let parse policyDomain json =
        ConfigJson.parse
            json
            (fun root ->
                let obj =
                    fields "configuration" [ "policyDomain" ; "routes" ; "reporters" ] [ "expectedPolicy" ] root

                let policy = domain "policyDomain" obj.["policyDomain"]

                if not (String.Equals (policyDomain, policy, StringComparison.OrdinalIgnoreCase)) then
                    invalid "policyDomain" "does not match the requested domain"

                {
                    ExpectedPolicy =
                        Map.tryFind "expectedPolicy" obj
                        |> Option.map (fun item ->
                            match text "expectedPolicy" item with
                            | "none" -> DomainPolicy.None
                            | "quarantine" -> DomainPolicy.Quarantine
                            | "reject" -> DomainPolicy.Reject
                            | _ -> invalid "expectedPolicy" "expected none, quarantine or reject"
                        )
                    Routes =
                        items "routes" route obj.["routes"]
                        |> uniqueBy "routes" (fun r -> r.Name.ToLowerInvariant ())
                        |> List.sortBy (fun r -> r.Name)
                    Reporters =
                        items "reporters" reporter obj.["reporters"]
                        |> uniqueBy "reporters" (fun r -> r.Name.ToLowerInvariant ())
                        |> uniqueBy "reporters" (fun r -> r.FromDomain)
                        |> List.sortBy (fun r -> r.Name)
                }
            )
