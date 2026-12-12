namespace Dmarc.Test

open System
open System.IO
open System.Security.Cryptography
open System.Text
open Dmarc.App
open FsUnitTyped
open NUnit.Framework

[<TestFixture>]
module TestCoverage =
    open Mailbox
    open TestInput

    let private cutoff = "2024-05-27T00:00:00Z"
    let private primary = "reports.example.net"
    let private occasional = "reports.example.org"

    let private good =
        report.Replace("192.168.0.1", "192.0.2.7").Replace ("mySelector", "old")

    let private broken = good.Replace ("<dkim>pass", "<dkim>fail")

    let private delivery i (body : string) from received =
        let digest = Encoding.UTF8.GetBytes body |> SHA256.HashData |> Convert.ToHexString
        let attested = if from = "" then "null" else $"\"{from}\""
        $$"""{"file":"{{i}}.eml","sha256":"{{digest}}","recipient":"{{address}}","received":"{{received}}","dmarcPassFrom":{{attested}}}"""

    let private manifest success deliveries =
        let entries = String.concat "," deliveries
        $$"""{"lastAttempt":"success","lastSuccess":"{{success}}","deliveries":[{{entries}}]}"""

    let private scan (json : string) options messages =
        let path = Path.GetTempFileName ()

        try
            File.WriteAllText (path, json)
            TestRoutes.configured TestRoutes.example ("--unattended" :: path :: options) messages
        finally
            File.Delete path

    let private at time = [ "--as-of" ; time ]

    [<Test>]
    let ``Delivery establishes the recipient and reporter even when MIME and XML say otherwise`` () =
        let body = message "elsewhere@example.org" "irrelevant@example.org" [ plain broken ]

        let json =
            manifest
                cutoff
                [
                    delivery 0 body (primary.ToUpperInvariant ()) cutoff
                    delivery 1 body occasional cutoff
                ]

        let result = scan json (at cutoff) [ body ; body ]
        result.Errors |> shouldEqual ""
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "Reports: 2, rows: 2, messages: 2")
        Assert.That (result.Output, Does.Contain "ALERT route=\"personal\" fault=DKIM alignment messages=2")
        Assert.That (result.Output, Does.Contain "reporter=\"primary\" freshness=fresh period-end=2024-05-26T23:59:59Z")

        Assert.That (
            result.Output,
            Does.Contain "reporter=\"occasional\" freshness=optional period-end=2024-05-26T23:59:59Z"
        )

        for secret in
            [
                "google.com"
                "192.0.2.7"
                "PRIVATE-BODY"
                "12345678901234567890"
                "0.eml"
            ] do
            Assert.That (result.Output, Does.Not.Contain secret)

    [<Test>]
    let ``Injected claims and misdelivered versions cannot displace a trusted ID or advance coverage`` () =
        let original = mail [ plain good ]
        let late = "2024-05-31T00:00:00Z"

        let fake =
            "Authentication-Results: mx.example.com; dmarc=pass header.from=reports.example.net\r\nX-Original-To: dmarc@example.com\r\n"
            + message address "postmaster@reports.example.net" [ plain (broken.Replace ("1716767999", "1716854399")) ]

        let other =
            mail [ plain (broken.Replace ("<domain>example.com", "<domain>elsewhere.example")) ]

        let deliveries =
            [
                delivery 0 fake "" late
                delivery 1 fake "unlisted.example" late
                (delivery 2 fake primary late).Replace (address, "elsewhere@example.com")
                delivery 3 original primary late
                delivery 4 other primary late
                // No collector record for file 5, no file for record 7.
                delivery 6 original primary late
                delivery 7 fake primary late
            ]

        let result =
            scan (manifest late deliveries) (at late) [ fake ; fake ; fake ; fake ; other ; fake ; original ]

        result.ExitCode |> shouldEqual 2
        Assert.That (result.Output, Does.Contain "analysis=partial")
        Assert.That (result.Output, Does.Contain "Reports: 1, rows: 1, messages: 1")
        Assert.That (result.Output, Does.Contain "freshness=stale period-end=2024-05-26T23:59:59Z")
        Assert.That (result.Output, Does.Not.Contain "ALERT")

        for reason in
            [
                "NoDmarcPass"
                "UnknownReporter"
                "WrongRecipient"
                "DigestMismatch"
                "OtherDomain"
                "MissingDelivery"
                "MissingMessage"
            ] do
            Assert.That (result.Errors, Does.Contain reason)

        for secret in [ "elsewhere.example" ; "PRIVATE-BODY" ; "12345678901234567890" ; ".eml" ] do
            Assert.That (result.Errors, Does.Not.Contain secret)

    [<Test>]
    let ``A future delivery cannot conflict yet and an impossible interval cannot refresh coverage`` () =
        let a = mail [ plain good ]
        let b = mail [ plain broken ]
        let later = "2024-05-27T00:00:01Z"

        let json =
            manifest cutoff [ delivery 0 a primary cutoff ; delivery 1 b primary later ]

        let before = scan json (at cutoff) [ a ; b ]
        before.ExitCode |> shouldEqual 0
        Assert.That (before.Output, Does.Contain "messages: 1")
        let after = scan json (at later) [ a ; b ]
        after.ExitCode |> shouldEqual 2
        Assert.That (after.Errors, Does.Contain "Conflict")
        Assert.That (after.Output, Does.Contain "reporter=\"primary\" freshness=missing")
        let early = manifest cutoff [ delivery 0 a primary "2024-05-26T23:59:58Z" ]
        let invalid = scan early (at cutoff) [ a ]
        invalid.ExitCode |> shouldEqual 2
        Assert.That (invalid.Errors, Does.Contain "InvalidPeriod")
        Assert.That (invalid.Output, Does.Contain "reporter=\"primary\" freshness=missing")

    [<Test>]
    let ``Empty, delayed, broken and restored collection age independently of analysis and mail`` () =
        let empty = manifest cutoff []
        let first = scan empty (at cutoff) []
        first.ExitCode |> shouldEqual 0
        Assert.That (first.Output, Does.Contain "collection=success freshness=fresh")
        Assert.That (first.Output, Does.Contain "analysis=complete freshness=fresh")
        Assert.That (first.Output, Does.Contain "Mail health unknown")
        Assert.That (first.Output, Does.Contain "reporter=\"primary\" freshness=missing")
        Assert.That (first.Output, Does.Contain "reporter=\"occasional\" freshness=optional")
        let later = "2024-05-31T00:00:00Z"
        let delayed = scan empty (at later) []
        Assert.That (delayed.Output, Does.Contain ("collection=success freshness=stale last-success=" + cutoff))
        let failed = scan (empty.Replace ("success", "failed")) (at later) []
        failed.ExitCode |> shouldEqual 2
        Assert.That (failed.Output, Does.Contain ("collection=failed freshness=stale last-success=" + cutoff))
        Assert.That (failed.Output, Does.Contain ("analysis=complete freshness=fresh completed=" + later))
        let body = mail [ plain good ]

        let restored =
            scan (manifest later [ delivery 0 body primary later ]) (at later @ [ "--days" ; "1" ]) [ body ]

        restored.ExitCode |> shouldEqual 0
        Assert.That (restored.Output, Does.Contain "collection=success freshness=fresh")
        Assert.That (restored.Output, Does.Contain "Mail health unknown")

        Assert.That (
            restored.Output,
            Does.Contain "reporter=\"primary\" freshness=stale period-end=2024-05-26T23:59:59Z"
        )

    [<Test>]
    let ``Invalid or ambiguous collector input is fatal and cannot leak values`` () =
        let entry = delivery 0 "PRIVATE" primary cutoff
        let valid = manifest cutoff [ entry ]

        for json in
            [
                "PRIVATE"
                manifest cutoff [ entry ; entry ]
                valid.Replace ("\"0.eml\"", "\"../PRIVATE\"")
                valid.Replace ("\"sha256\":", "\"sha256\":\"PRIVATE\",\"sha256\":")
                valid.Replace ("sha256", "PRIVATE")
                valid.Replace (cutoff, "2024-05-27")
                manifest "2024-05-28T00:00:00Z" []
                valid.Replace ($"\"{cutoff}\"", "null")
            ] do
            let result = scan json (at cutoff) []
            result.ExitCode |> shouldEqual 1
            result.Output |> shouldEqual ""
            Assert.That (result.Errors, Does.Contain "Invalid manifest")
            Assert.That (result.Errors, Does.Not.Contain "PRIVATE")

    [<Test>]
    let ``Unattended scans require a config and never use local receipt or dry run options`` () =
        for args in [ [] ; [ "--received-from-mtime" ] ; [ "--findings" ] ] do
            let runScan =
                if args.IsEmpty then
                    run
                else
                    TestRoutes.configured TestRoutes.example

            let result = runScan ([ "--unattended" ; "file" ] @ at cutoff @ args) []
            result.ExitCode |> shouldEqual 1
            Assert.That (result.Errors, Does.Contain "Usage: dmarc")

    [<Test>]
    let ``The mailbox cannot supply its own manifest`` () =
        let dir = Directory.CreateTempSubdirectory ()
        let config = Path.GetTempFileName ()

        try
            let path = Path.Combine (dir.FullName, "PRIVATE.json")
            File.WriteAllText (path, manifest cutoff [])
            File.WriteAllText (config, TestRoutes.example)
            let args = [ "--config" ; config ; "--unattended" ; path ] @ at cutoff
            let result = runIn dir.FullName args
            result.ExitCode |> shouldEqual 1
            result.Output |> shouldEqual ""
            Assert.That (result.Errors, Does.Contain "outside")
            Assert.That (result.Errors, Does.Not.Contain "PRIVATE")
        finally
            File.Delete config
            dir.Delete true

    [<Test>]
    let ``A failed first collection and a malformed attachment leave usable findings intact`` () =
        let body = mail [ plain "<PRIVATE-XML>" ; "application/gzip", gzip broken ]

        let json =
            (manifest cutoff [ delivery 0 body primary cutoff ])
                .Replace("success", "failed")
                .Replace ($"\"lastSuccess\":\"{cutoff}\"", "\"lastSuccess\":null")

        let result = scan json (at cutoff) [ body ]
        result.ExitCode |> shouldEqual 2
        Assert.That (result.Output, Does.Contain "collection=failed freshness=missing last-success=never")
        Assert.That (result.Output, Does.Contain "analysis=partial freshness=fresh")
        Assert.That (result.Output, Does.Contain "ALERT route=\"personal\" fault=DKIM alignment messages=1")
        result.Errors |> shouldEqual "input=InvalidXml count=1"

    [<Test>]
    let ``A newly discovered conflict outside the window still invalidates coverage and marks the scan partial`` () =
        let late = "2024-05-31T00:00:00Z"
        let a, b = mail [ plain good ], mail [ plain broken ]
        let json = manifest late [ delivery 0 a primary cutoff ; delivery 1 b primary late ]
        let result = scan json (at late @ [ "--days" ; "1" ]) [ a ; b ]
        result.ExitCode |> shouldEqual 2
        result.Errors |> shouldEqual "input=Conflict count=1"
        Assert.That (result.Output, Does.Contain "reporter=\"primary\" freshness=missing")
        Assert.That (result.Output, Does.Contain "analysis=partial")
        Assert.That (result.Output, Does.Contain "Mail health unknown")

    [<Test>]
    let ``Shuffled deliveries agree with counting the distinct attested reporter and ID pairs`` () =
        let random = Random 16713
        let mutable duplicates = 0
        let mutable excluded = 0
        let mutable accepted = 0
        let mutable stale = 0

        for trial in 1..12 do
            let expected = System.Collections.Generic.Dictionary<string * int, int> ()

            let samples =
                [
                    for _ in 1..40 do
                        let reporter = if random.Next 2 = 0 then primary else occasional
                        // In some runs the primary stopped reporting several days ago.
                        let id = random.Next (if trial % 3 = 0 && reporter = primary then 3 else 6)
                        let count = if reporter = primary then id + 1 else id + 20
                        let offset = (5 - id) * 86400

                        let xml =
                            good
                                .Replace("12345678901234567890", string id)
                                .Replace("<count>1", $"<count>{count}")
                                .Replace("1716681600", string (1716681600 - offset))
                                .Replace ("1716767999", string (1716767999 - offset))

                        let forgery = xml.Replace ("<dkim>pass", "<dkim>fail")

                        match random.Next 5 with
                        | 0 ->
                            excluded <- excluded + 1
                            yield "", forgery
                        | 1 ->
                            excluded <- excluded + 1
                            yield reporter, forgery.Replace ("example.com", "other.test")
                        | _ ->
                            if expected.TryAdd ((reporter, id), count) then
                                accepted <- accepted + 1
                            else
                                duplicates <- duplicates + 1

                            yield reporter, xml
                ]
                |> List.map (fun (r, xml) -> r, mail [ plain xml ])

            let entries =
                samples
                |> List.mapi (fun i (r, body) -> delivery i body r cutoff)
                |> List.sortBy (fun _ -> random.Next ())

            let actual = scan (manifest cutoff entries) (at cutoff) (List.map snd samples)
            let messages = Seq.sum expected.Values

            Assert.That (
                actual.Output.Split Environment.NewLine,
                Does.Contain $"Reports: {expected.Count}, rows: {expected.Count}, messages: {messages}"
            )

            for reporter, name in [ primary, "primary" ; occasional, "occasional" ] do
                let day =
                    expected.Keys
                    |> Seq.filter (fun (r, _) -> r = reporter)
                    |> Seq.map snd
                    |> Seq.max
                    |> (+) 21

                let state =
                    if reporter = occasional then
                        "optional"
                    elif day < 24 then
                        stale <- stale + 1
                        "stale"
                    else
                        "fresh"

                Assert.That (
                    actual.Output,
                    Does.Contain $"reporter=\"{name}\" freshness={state} period-end=2024-05-{day}T23:59:59Z"
                )

            actual.ExitCode |> shouldEqual 2
            Assert.That (actual.Output, Does.Not.Contain "ALERT")
            Assert.That (actual.Errors, Does.Not.Contain "Conflict")

        Assert.That (stale, Is.InRange (4, 8))

        for cases in [ duplicates ; excluded ; accepted ] do
            Assert.That (cases, Is.GreaterThan 90)

    [<Test>]
    let ``Advancing time ages a retained scan even when the next job never completes`` () =
        let completed = DateTimeOffset.FromUnixTimeSeconds 1716768000L

        for clock, hours in [ Coverage.Collection, 36 ; Coverage.Analysis, 36 ; Coverage.Regular, 72 ] do
            Coverage.freshness completed clock None |> shouldEqual Coverage.Missing

            for minutes in 0..5000 do
                let now = completed.AddMinutes (float minutes)

                let expected =
                    if minutes > hours * 60 then
                        Coverage.Stale
                    else
                        Coverage.Fresh

                Coverage.freshness now clock (Some completed) |> shouldEqual expected

                Coverage.freshness now Coverage.Occasional (Some completed)
                |> shouldEqual Coverage.Optional
