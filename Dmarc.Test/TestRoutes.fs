namespace Dmarc.Test

open System
open System.IO
open System.Net
open System.Numerics
open System.Text
open System.Xml.Linq
open Dmarc.App
open FsUnitTyped
open NUnit.Framework

[<TestFixture>]
module TestRoutes =
    open Mailbox
    open TestInput

    let private example =
        use reader = new StreamReader (EmbeddedResource.read "routes.example.json")
        reader.ReadToEnd ()

    let private configuredBytes (bytes : byte array) options messages =
        let folder = Directory.CreateTempSubdirectory ()

        try
            let path = Path.Combine (folder.FullName, "private routes.json")
            File.WriteAllBytes (path, bytes)
            run ("--config" :: path :: options) messages
        finally
            folder.Delete true

    let private configured (config : string) =
        configuredBytes (Encoding.UTF8.GetBytes config)

    let private sender ip = report.Replace ("192.168.0.1", ip)

    let private route name network =
        $$"""{"name":"{{name}}","kind":"direct","from":"example.com","sources":["{{network}}"],"required":["dkim"]}"""

    let private config routes =
        let items = String.concat "," routes
        $$"""{"policyDomain":"example.com","reporters":[],"routes":[{{items}}]}"""

    [<Test>]
    let ``Disabling DKIM keeps the same direct route even with no signature left`` () =
        let original = sender "192.0.2.7"
        let doc = XElement.Parse original
        let record = doc.Element (XName.Get "record")
        record.Element(XName.Get "auth_results").Element(XName.Get "dkim").Remove ()

        record.Descendants (XName.Get "dkim")
        |> Seq.exactlyOne
        |> fun d -> d.Value <- "fail"

        let scan xml =
            configured example [ "--as-of" ; "2024-05-27T00:00:00Z" ] [ mail [ plain xml ] ]

        let before = scan original
        let after = scan (doc.ToString ())
        after.ExitCode |> shouldEqual 0
        after.Errors |> shouldEqual ""
        Assert.That (after.Output, Does.Contain "Alignment failures: DKIM 1, SPF 0")
        Assert.That (after.Output, Does.Contain "DKIM=[]")
        Assert.That (after.Output, Does.Contain "unverified reporters")
        Assert.That (after.Output, Does.Contain "Expected reporter=\"primary\" From=\"reports.example.net\" (regular)")

        Assert.That (
            after.Output,
            Does.Contain "Expected reporter=\"occasional\" From=\"reports.example.org\" (occasional)"
        )

        let identity (result : Run) =
            result.Output.Split '\n' |> Array.find (fun line -> line.Contains "route=")

        identity before |> shouldEqual (identity after)

        Assert.That (
            identity after,
            Does.Contain "route=\"personal\" (direct) via From=\"example.com\" source=192.0.2.0/24"
        )

        Assert.That (identity after, Does.Contain "required=[DKIM, SPF]")
        Assert.That (identity after, Does.Contain "\"example.com\"/\"old\"")
        Assert.That (identity after, Does.Contain "\"example.com\"/\"new\"")

    [<Test>]
    let ``Overlapping names remain ambiguous in either order and never multiply counts`` () =
        let wide = route "wide" "192.0.2.0/24"
        let narrow = route "narrow" "192.0.2.7/32"
        let messages = [ mail [ plain (sender "192.0.2.7") ] ]
        let scan routes = configured (config routes) [] messages
        let result = scan [ wide ; narrow ]
        result.ExitCode |> shouldEqual 0
        result |> shouldEqual (scan [ narrow ; wide ])
        Assert.That (result.Output, Does.Contain "route=ambiguous")
        Assert.That (result.Output, Does.Contain "candidate=\"narrow\"")
        Assert.That (result.Output, Does.Contain "candidate=\"wide\"")
        Assert.That (result.Output, Does.Contain "Reports: 1, rows: 1, messages: 1")
        Assert.That ((run [] messages).Output, Does.Not.Contain "route=")

    [<Test>]
    let ``Forwarders and lists stay distinct and an unknown source stays visible`` () =
        let doc = XElement.Parse (sender "198.51.100.7")

        for ip in [ "2001:db8:2::1" ; "203.0.113.9" ] do
            doc.Add ((XElement.Parse (sender ip)).Element (XName.Get "record"))

        let result = configured example [] [ mail [ plain (doc.ToString ()) ] ]
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "route=\"forwarding\" (forwarder)")
        Assert.That (result.Output, Does.Contain "route=\"discussion\" (mailing-list)")
        Assert.That (result.Output, Does.Contain "route=unmatched")
        Assert.That (result.Output, Does.Contain "Reports: 1, rows: 3, messages: 3")

    [<Test>]
    let ``Invalid or unreadable configuration fails before scanning and stays private`` () =
        let messages = [ mail [ plain report ] ]
        let invalid = example.Replace ("192.0.2.0/24", "PRIVATE-CIDR")
        let result = configured invalid [] messages
        result.ExitCode |> shouldEqual 1
        result.Output |> shouldEqual ""
        Assert.That (result.Errors, Does.Contain "routes[0].sources[0]")
        Assert.That (result.Errors, Does.Not.Contain "PRIVATE-CIDR")
        let missing = run [ "--config" ; Path.GetRandomFileName () ] messages
        missing.ExitCode |> shouldEqual 1
        missing.Output |> shouldEqual ""
        Assert.That (missing.Errors, Does.Contain "Cannot read configuration")

    [<Test>]
    let ``Invalid UTF-8 cannot silently change a route name`` () =
        let bytes = Encoding.UTF8.GetBytes example
        bytes.[example.IndexOf ("personal", StringComparison.Ordinal)] <- 0xFFuy
        let result = configuredBytes bytes [] []
        result.ExitCode |> shouldEqual 1
        result.Output |> shouldEqual ""
        Assert.That (result.Errors, Does.Contain "Invalid configuration")

    [<Test>]
    let ``Configuration does not alter deduplication, policy filtering or scan status`` () =
        let original = sender "2001:db8:1::9"
        let other = original.Replace ("example.com", "elsewhere.test")

        let messages =
            [ mail [ plain original ; "application/gzip", gzip original ; plain other ] ]

        let args = [ "--as-of" ; "2024-05-27T00:00:00Z" ; "--days" ; "1" ]
        let baseline = run args messages
        let annotated = configured example args messages
        annotated.ExitCode |> shouldEqual 2
        annotated.Errors |> shouldEqual baseline.Errors
        Assert.That (annotated.Output, Does.Contain "source=2001:db8:1::/48")

        annotated.Output.Split '\n'
        |> Array.filter (fun line -> not (line.Contains "Expected reporter=" || line.Contains "route="))
        |> String.concat "\n"
        |> shouldEqual baseline.Output

    let private parse text =
        match Routes.parse "EXAMPLE.COM" text with
        | Ok parsed -> parsed
        | Error reason -> failwith reason

    [<Test>]
    let ``Configuration is strict about fields, domains, duplicates and network notation`` () =
        let valid = route "personal" "192.0.2.0/24"

        for invalid in
            [
                "{"
                "null"
                "{}"
                config [ valid ; valid ]
                config [ valid.Replace ("personal", " ") ]
                config [ valid.Replace ("personal", @"\uD800") ]
                config [ valid.Replace ("name", @"\uD800") ]
                config [ valid.Replace ("direct", "unknown") ]
                config [ valid.Replace ("example.com", "bad..domain") ]
                config [ valid.Replace ("required", "requried") ]
                config [ valid.Replace ("dkim", "dmarc") ]
                config [ valid.Replace ("\"dkim\"", "\"spf\",\"spf\"") ]
                config [ valid.Replace ("\"dkim\"", "") ]
                config [ valid.Replace ("\"192.0.2.0/24\"", "") ]
                config [ valid.Replace ("\"name\":", "\"name\":\"other\",\"name\":") ]
                example.Replace ("example.com", "wrong.net")
                example.Replace ("reports.example.net", "REPORTS.EXAMPLE.ORG")
                example.Replace ("primary", "occasional")
                example.Replace ("true", "null")
                example.Replace ("\"old\"", "\"new\"")
                example.Replace ("\"old\"", "\"\"")
                for bad in
                    [
                        "192.0.2.1/24"
                        "192.0.2.0/33"
                        "192.0.2.0"
                        "127.1/32"
                        "192.0.2.01/32"
                        "2001:db8::1/64"
                        "2001:db8::/129"
                        "fe80::%3/64"
                    ] do
                    config [ route "personal" bad ]
            ] do
            Assert.That (Routes.parse "example.com" invalid |> Result.isError, Is.True, invalid)

    [<Test>]
    let ``From is exact ignoring case and multiple ranges on one route make only one match`` () =
        let network = "192.0.2.0/24"
        let one = route "personal" network

        let settings =
            config [ one.Replace (network, "192.0.2.0/24\",\"192.0.2.7/32") ] |> parse

        let identify domain (address : string) =
            Routes.identify settings domain (IPAddress.Parse address)

        match identify "EXAMPLE.com" "192.0.2.7" with
        | Routes.Matched evidence ->
            evidence.Route.Name |> shouldEqual "personal"
            evidence.Network.ToString () |> shouldEqual "192.0.2.7/32"
        | other -> failwithf "Expected one route, got %A" other

        identify "sub.example.com" "192.0.2.7" |> shouldEqual Routes.Unmatched
        identify "example.com" "::ffff:192.0.2.7" |> shouldEqual Routes.Unmatched

    [<TestCase(4)>]
    [<TestCase(16)>]
    let ``Every prefix includes both endpoints and excludes their neighbours`` (width : int) =
        let random = Random 81653
        let bits = width * 8
        let limit = 1I <<< bits

        let address (number : bigint) =
            let bytes = number.ToByteArray (isUnsigned = true, isBigEndian = true)
            IPAddress (Array.append (Array.zeroCreate (width - bytes.Length)) bytes)

        let mutable inside = 0
        let mutable outside = 0

        for prefix in 0..bits do
            let bytes = Array.zeroCreate width
            random.NextBytes bytes
            let sample = BigInteger (ReadOnlySpan<byte> bytes, isUnsigned = true)
            let size = 1I <<< (bits - prefix)
            let first = sample / size * size
            let last = first + size - 1I
            let network = $"{address first}/{prefix}"
            let settings = config [ route "personal" network ] |> parse

            for n in [ first ; last ; sample ; first - 1I ; last + 1I ] do
                if n >= 0I && n < limit then
                    let ip = address n
                    let expected = first <= n && n <= last

                    if expected then
                        inside <- inside + 1
                    else
                        outside <- outside + 1

                    let actual =
                        match Routes.identify settings "example.com" ip with
                        | Routes.Matched _ -> true
                        | Routes.Unmatched -> false
                        | Routes.Ambiguous _ -> failwith "Only one route was configured"

                    Assert.That (actual, Is.EqualTo expected, $"{ip} in {network}")

        inside |> shouldEqual (3 * (bits + 1))
        Assert.That (outside, Is.GreaterThanOrEqualTo bits)
