namespace Dmarc.Test

open System
open System.Globalization
open System.IO
open System.Text.Json
open FsUnitTyped
open NUnit.Framework

[<TestFixture>]
module TestMetrics =
    open Mailbox
    open TestCoverage
    open TestInput

    let private inDirectory test =
        let dir = Directory.CreateTempSubdirectory ()

        try
            test dir (Path.Combine (dir.FullName, "dmarc.prom"))
        finally
            dir.Delete true

    let private output path = [ "--metrics" ; path ]

    // Compare whole series, including label names and values. Do not silently collapse duplicates.
    let private read path =
        let text = File.ReadAllText path
        Assert.That (text, Does.EndWith "\n")
        Assert.That (text, Does.Not.Contain "\r")

        let pairs =
            [
                for line in text.Split '\n' do
                    if line <> "" && not (line.StartsWith '#') then
                        let space = line.LastIndexOf ' '
                        let key = line.Substring (0, space)
                        let metric = key.Substring (0, key.IndexOf '{')
                        Assert.That (text, Does.Contain $"# TYPE {metric} gauge\n")
                        Assert.That (key, Does.StartWith (metric + "{domain=\"example.com\""))
                        yield key, Int64.Parse (line.Substring (space + 1), CultureInfo.InvariantCulture)
            ]

        let series = Map.ofList pairs
        series.Count |> shouldEqual pairs.Length
        series

    let private value metric labels (series : Map<string, int64>) =
        series.["dmarc_" + metric + "{domain=\"example.com\"" + labels + "}"]

    [<Test>]
    let ``Partial scans publish the same current findings and counts as the local explanation`` () =
        inDirectory (fun dir path ->
            let xml =
                report
                    .Replace("192.168.0.1", "192.0.2.7")
                    .Replace("<dkim>pass", "<dkim>fail")
                    .Replace ("<count>1", "<count>17")

            let body = mail [ plain xml ]
            let fake = mail [ plain report ]
            let messages = [ body ; fake ; body ]

            let json =
                manifest
                    cutoff
                    [
                        delivery 0 body primary cutoff
                        delivery 1 fake "" cutoff
                        delivery 2 body primary cutoff
                    ]

            let local = scan json (at cutoff) messages
            File.WriteAllText (path, "previous")
            let run = scan json (at cutoff @ output path) messages
            run |> shouldEqual local
            run.ExitCode |> shouldEqual 2
            Assert.That (run.Output, Does.Contain "ALERT route=\"personal\" fault=DKIM alignment messages=17")
            let series = read path
            let get metric labels = value metric labels series
            get "analysis_timestamp_seconds" "" |> shouldEqual 1716768000L
            get "analysis_complete" "" |> shouldEqual 0L
            get "collection_last_success_timestamp_seconds" "" |> shouldEqual 1716768000L
            get "collection_last_attempt_success" "" |> shouldEqual 1L
            get "input_issues" ",reason=\"NoDmarcPass\"" |> shouldEqual 1L
            get "input_issues" ",reason=\"Conflict\"" |> shouldEqual 0L
            get "window_seconds" "" |> shouldEqual 604800L
            get "window_end_timestamp_seconds" "" |> shouldEqual 1716768000L
            get "window_observed" "" |> shouldEqual 1L
            get "reports" "" |> shouldEqual 1L
            get "rows" "" |> shouldEqual 1L
            get "messages" ",outcome=\"pass\"" |> shouldEqual 17L
            get "messages" ",outcome=\"fail\"" |> shouldEqual 0L
            get "alignment_failures" ",mechanism=\"dkim\"" |> shouldEqual 17L
            get "disposition_messages" ",disposition=\"none\"" |> shouldEqual 17L

            get "reporter_period_end_timestamp_seconds" ",reporter=\"primary\""
            |> shouldEqual 1716767999L

            get "reporter_regular" ",reporter=\"occasional\"" |> shouldEqual 0L
            get "reporter_observed" ",reporter=\"occasional\"" |> shouldEqual 0L
            get "route_observed" ",route=\"personal\"" |> shouldEqual 1L
            get "route_observed" ",route=\"discussion\"" |> shouldEqual 0L
            let alert = ",route=\"personal\",fault=\"dkim\",level=\"alert\""
            get "route_finding_messages" alert |> shouldEqual 17L

            get "route_finding_messages" (alert.Replace ("alert", "warning"))
            |> shouldEqual 0L

            // Shortening the window clears counts without losing the last known reporter period.
            let later = "2024-05-31T00:00:00Z"
            let after = scan json (output path @ at later @ [ "--days" ; "1" ]) messages
            after.ExitCode |> shouldEqual 2
            let aged = read path
            Map.keys aged |> Seq.toList |> shouldEqual (Map.keys series |> Seq.toList)
            value "route_finding_messages" alert aged |> shouldEqual 0L
            value "route_observed" ",route=\"personal\"" aged |> shouldEqual 0L
            value "window_observed" "" aged |> shouldEqual 0L
            value "window_seconds" "" aged |> shouldEqual 86400L
            value "reporter_observed" ",reporter=\"primary\"" aged |> shouldEqual 1L

            value "reporter_period_end_timestamp_seconds" ",reporter=\"primary\"" aged
            |> shouldEqual 1716767999L

            dir.GetFiles().Length |> shouldEqual 1
        )

    [<Test>]
    let ``Route series use the highest current level and omit superseded evidence`` () =
        inDirectory (fun _ path ->
            let next = "2024-05-28T00:00:00Z"

            let personal =
                report.Replace("192.168.0.1", "192.0.2.7").Replace ("mySelector", "old")

            let broken = personal.Replace ("<dkim>pass", "<dkim>fail")

            let temporary =
                broken.Replace("<result>pass", "<result>temperror").Replace ("<count>1", "<count>7")

            let fixedXml =
                personal
                    .Replace("12345678901234567890", "second")
                    .Replace("1716681600", "1716768000")
                    .Replace ("1716767999", "1716854399")

            let messages =
                [ mail [ plain temporary ] ; mail [ plain broken ] ; mail [ plain fixedXml ] ]

            let entries =
                [
                    delivery 0 messages.[0] primary cutoff
                    delivery 1 messages.[1] "reports.example.org" cutoff
                    delivery 2 messages.[2] "reports.example.org" next
                ]

            for time, alert, warning in [ cutoff, 8L, 0L ; next, 0L, 7L ] do
                let result = scan (manifest time entries) (at time @ output path) messages
                result.ExitCode |> shouldEqual 0
                let current = read path

                let count level =
                    value
                        "route_finding_messages"
                        (",route=\"personal\",fault=\"dkim\",level=\"" + level + "\"")
                        current

                count "alert" |> shouldEqual alert
                count "warning" |> shouldEqual warning
                Assert.That (result.Output, Does.Contain $"fault=DKIM alignment messages={alert + warning}")
        )

    [<Test>]
    let ``An empty first failed collection still records a complete analysis and explicit missing evidence`` () =
        inDirectory (fun _ path ->
            let json = """{"lastAttempt":"failed","lastSuccess":null,"deliveries":[]}"""
            let result = scan json (output path @ at cutoff) []
            result.ExitCode |> shouldEqual 2
            let series = read path

            for metric in
                [
                    "collection_last_attempt_success"
                    "collection_last_success_timestamp_seconds"
                    "collection_has_success"
                    "window_observed"
                    "rows"
                    "reports"
                ] do
                value metric "" series |> shouldEqual 0L

            value "analysis_complete" "" series |> shouldEqual 1L

            value "reporter_period_end_timestamp_seconds" ",reporter=\"primary\"" series
            |> shouldEqual 0L

            value "reporter_regular" ",reporter=\"primary\"" series |> shouldEqual 1L
            value "input_issues" ",reason=\"MissingDelivery\"" series |> shouldEqual 0L
        )

    [<Test>]
    let ``Only configured labels reach the textfile and their quotes and backslashes round trip`` () =
        inDirectory (fun _ path ->
            let name = "mé\"tr\\ic"

            let config =
                TestRoutes.example.Replace ("\"personal\"", JsonSerializer.Serialize name)

            let result = scanWith config (manifest cutoff []) (output path @ at cutoff) []
            result.ExitCode |> shouldEqual 0

            read path
            |> value "route_observed" ",route=\"mé\\\"tr\\\\ic\""
            |> shouldEqual 0L
        )

    [<Test>]
    let ``An offline replay or a fatal scan cannot overwrite a previous snapshot`` () =
        inDirectory (fun dir path ->
            File.WriteAllText (path, "previous")

            for result in
                [
                    run (output path) []
                    TestRoutes.configured TestRoutes.example (output path @ [ "--findings" ]) []
                    scan (manifest cutoff []) (output path @ output path) []
                    scan "invalid" (output path) []
                ] do
                result.ExitCode |> shouldEqual 1
                result.Output |> shouldEqual ""

            File.ReadAllText path |> shouldEqual "previous"

            let blocked =
                Directory.CreateDirectory (Path.Combine (dir.FullName, "PRIVATE.prom"))

            let failure = scan (manifest cutoff []) (output blocked.FullName) []
            failure.ExitCode |> shouldEqual 1
            failure.Output |> shouldEqual ""
            Assert.That (failure.Errors, Does.Contain "metrics")
            Assert.That (failure.Errors, Does.Not.Contain "PRIVATE")
            dir.GetFiles().Length |> shouldEqual 1
        )

    [<Test>]
    let ``Metrics cannot replace collector inputs or write into the archive`` () =
        inDirectory (fun dir path ->
            let config = Path.Combine (dir.FullName, "routes.prom")
            let mailbox = dir.CreateSubdirectory "archive"
            let message = Path.Combine (mailbox.FullName, "0.prom")
            File.WriteAllText (message, "untouched")
            File.WriteAllText (config, TestRoutes.example)
            File.WriteAllText (path, manifest cutoff [])

            let alias =
                Directory.CreateSymbolicLink (Path.Combine (dir.FullName, "link"), mailbox.FullName)

            for destination in
                [
                    config
                    path
                    message
                    Path.Combine (mailbox.FullName, "new.prom")
                    Path.Combine (dir.FullName, "wrong.txt")
                    Path.Combine (alias.FullName, "0.prom")
                ] do
                let args =
                    [ "--config" ; config ; "--unattended" ; path ] @ at cutoff @ output destination

                let result = runIn mailbox.FullName args
                result.ExitCode |> shouldEqual 1
                result.Output |> shouldEqual ""

            File.ReadAllText message |> shouldEqual "untouched"
            File.ReadAllText config |> shouldEqual TestRoutes.example
            File.ReadAllText path |> shouldEqual (manifest cutoff [])
            mailbox.GetFiles().Length |> shouldEqual 1
        )

    [<Test>]
    let ``Thousands of unknown addresses, selectors and IDs change values but never the set of series`` () =
        inDirectory (fun _ path ->
            let random = Random 4538
            let mutable passed = 0L
            let mutable rejected = 0L
            let mutable unknown = 0L
            let options = at cutoff @ output path
            let empty = scan (manifest cutoff []) options []
            empty.ExitCode |> shouldEqual 0
            let baseline = read path

            let messages =
                [
                    for i in 1..2048 do
                        let count = random.Next (1, 20)
                        let ip = $"198.18.{i / 256}.{i % 256}"

                        let xml =
                            report
                                .Replace("12345678901234567890", $"PRIVATE-id-{i}")
                                .Replace("1716681600", string (1716681600 + 2 * i))
                                .Replace("1716767999", string (1716681601 + 2 * i))
                                .Replace("192.168.0.1", ip)
                                .Replace("mySelector", $"PRIVATE-key-{i}")
                                .Replace ("<count>1", $"<count>{count}")

                        if random.Next 2 = 0 then
                            passed <- passed + int64 count
                            unknown <- unknown + 1L
                            yield plain xml
                        else
                            rejected <- rejected + int64 count

                            yield
                                plain (
                                    xml
                                        .Replace(">pass<", ">fail<")
                                        .Replace ("<disposition>none", "<disposition>reject")
                                )
                ]
                |> List.chunkBySize 20
                |> List.map mail

            let entries = messages |> List.mapi (fun i body -> delivery i body primary cutoff)
            let result = scan (manifest cutoff entries) options messages
            result.ExitCode |> shouldEqual 0
            let actual = read path
            Map.keys actual |> Seq.toList |> shouldEqual (Map.keys baseline |> Seq.toList)
            value "messages" ",outcome=\"pass\"" actual |> shouldEqual passed
            value "messages" ",outcome=\"fail\"" actual |> shouldEqual rejected

            value "disposition_messages" ",disposition=\"reject\"" actual
            |> shouldEqual rejected

            value "unresolved_sources" "" actual |> shouldEqual unknown
            value "reports" "" actual |> shouldEqual 2048L
            Assert.That (unknown, Is.InRange (900L, 1150L))

            for secret in [ "PRIVATE" ; "198.18." ; "google.com" ; ".eml" ] do
                Assert.That (File.ReadAllText path, Does.Not.Contain secret)
        )

    [<Test>]
    let ``An interrupted write leaves only the previous complete scrape visible`` () =
        inDirectory (fun dir path ->
            File.WriteAllText (path, "previous\n")

            let interrupted =
                seq {
                    yield String.replicate 65536 "x"
                    dir.GetFiles("*.prom").Length |> shouldEqual 1
                    dir.GetFiles().Length |> shouldEqual 2
                    File.ReadAllText path |> shouldEqual "previous\n"
                    raise (OperationCanceledException ())
                }

            Assert.Throws<OperationCanceledException> (fun () -> Dmarc.App.Textfile.publish path interrupted)
            |> ignore

            File.ReadAllText path |> shouldEqual "previous\n"
            dir.GetFiles().Length |> shouldEqual 1
            Dmarc.App.Textfile.publish path [ "new" ; "complete" ]

            File.ReadAllBytes path
            |> shouldEqual (Text.Encoding.UTF8.GetBytes "new\ncomplete\n")

            dir.GetFiles().Length |> shouldEqual 1
        )
