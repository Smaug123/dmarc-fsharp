namespace Dmarc.App

open System
open System.Globalization
open System.Text.Json

module internal ConfigJson =
    // Only include schema paths in diagnostics. Configuration values stay private.
    exception private InvalidConfig of string

    let invalid path reason =
        raise (InvalidConfig $"%s{path}: %s{reason}")

    let fields path required optional (item : JsonElement) =
        if item.ValueKind <> JsonValueKind.Object then
            invalid path "expected an object"

        let values =
            item.EnumerateObject ()
            |> Seq.map (fun prop -> prop.Name, prop.Value)
            |> Map.ofSeq

        for name in required do
            if not (values.ContainsKey name) then
                invalid path $"missing field %s{name}"

        if
            values
            |> Map.exists (fun name _ -> not (List.contains name required || List.contains name optional))
        then
            invalid path "unexpected field"

        values

    let items path read (item : JsonElement) =
        if item.ValueKind <> JsonValueKind.Array then
            invalid path "expected an array"

        item.EnumerateArray ()
        |> Seq.mapi (fun i -> read $"%s{path}[%i{i}]")
        |> Seq.toList

    let uniqueBy path key values =
        if (List.distinctBy key values).Length <> values.Length then
            invalid path "duplicate entry"

        values

    let text path (item : JsonElement) =
        if item.ValueKind <> JsonValueKind.String then
            invalid path "expected a string"

        let s = item.GetString ()

        if s = "" || s <> s.Trim () || String.exists Char.IsControl s then
            invalid path "expected nonempty text without padding or control characters"

        s

    let domain path item =
        let name = text path item

        let validLabel (label : string) =
            label.Length > 0
            && label.Length <= 63
            && not (label.StartsWith '-' || label.EndsWith '-')
            && String.forall (fun c -> Char.IsAsciiLetterOrDigit c || c = '-') label

        if name.Length > 253 || not (Array.forall validLabel (name.Split '.')) then
            invalid path "expected an ASCII domain name"

        name.ToLowerInvariant ()

    let tryUtc (value : string) =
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

    let parse (json : string) read =
        try
            use document =
                JsonDocument.Parse (json, JsonDocumentOptions (AllowDuplicateProperties = false))

            Ok (read document.RootElement)
        with
        | InvalidConfig message -> Error message
        | :? JsonException -> Error "invalid JSON or duplicate property"
        // JsonDocument can defer decoding malformed escapes until a property name or value is read.
        | :? InvalidOperationException -> Error "invalid JSON string"
