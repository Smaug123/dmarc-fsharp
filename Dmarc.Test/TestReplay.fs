namespace Dmarc.Test

open System
open System.IO
open System.Globalization
open FsUnitTyped
open NUnit.Framework

[<TestFixture>]
module TestReplay =
    open Mailbox
    open TestInput

    let private at seconds =
        DateTimeOffset.FromUnixTimeSeconds(seconds).ToString ("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)

    let private window = [ "--as-of" ; at 1716768000L ; "--days" ; "1" ]

    let private identify id =
        report.Replace ("12345678901234567890", id)

    let private period id first last =
        (identify id).Replace("1716681600", string first).Replace ("1716767999", string last)

    [<Test>]
    let ``Same report via different encodings and files counts once`` () =
        let original = run window [ mail [ plain report ] ]
        original.ExitCode |> shouldEqual 0
        Assert.That (original.Output, Does.Contain "Reports: 1, rows: 1, messages: 1")

        let zipped =
            mail [ "application/zip", zip [ report ] ; "application/gzip", gzip report ]

        run window [ zipped ; mail [ plain report ] ] |> shouldEqual original

    [<Test>]
    let ``Different reporters can reuse an ID and show a separate unverified inventory`` () =
        let other = report.Replace ("google.com", "example.net")
        let result = run window [ mail [ plain report ; plain other ] ]
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "Reports: 2, rows: 2, messages: 2")

        for needle in
            [
                "unverified"
                "example.net"
                "google.com"
                "192.168.0.1"
                "example.com"
                "mySelector"
                "2024-05-26"
            ] do
            Assert.That (result.Output, Does.Contain needle)

    [<Test>]
    let ``Conflicts exclude every version independently of traversal order`` () =
        let version1 = plain report
        let version2 = plain (report.Replace ("<count>1", "<count>42"))
        let scan a b = run window [ mail [ a ] ; mail [ b ] ]
        let result = scan version1 version2
        result.ExitCode |> shouldEqual 2
        result |> shouldEqual (scan version2 version1)
        Assert.That (result.Output, Does.Contain "No observations")

        for needle in [ "Conflict" ; "12345678901234567890" ; "0.eml" ; "1.eml" ] do
            Assert.That (result.Errors, Does.Contain needle)

    [<Test>]
    let ``Overlap is visible and neither report is prorated`` () =
        let result = run window [ mail [ plain report ; plain (identify "other") ] ]
        Assert.That (result.Errors, Does.Contain "Overlap")
        Assert.That (result.Output, Does.Contain "Reports: 2, rows: 2, messages: 2")

    [<Test>]
    let ``Only period ends in the open-closed UTC window are included`` () =
        let edge = 1716681600L

        let reports =
            [
                period "before" (edge - 10L) edge
                period "early" (edge - 10L) (edge + 1L)
                period "late" (edge + 100L) (edge + 86400L)
                period "after" (edge + 101L) (edge + 86401L)
            ]

        let result = run window [ mail (List.map plain reports) ]
        result.ExitCode |> shouldEqual 0
        result.Errors |> shouldEqual ""
        Assert.That (result.Output, Does.Contain "Reports: 2, rows: 2, messages: 2")

        for included in [ "early" ; "late" ] do
            Assert.That (result.Output, Does.Contain included)

        for excluded in [ "before" ; "after" ] do
            Assert.That (result.Output, Does.Not.Contain excluded)

    [<Test>]
    let ``An explicit receipt timestamp can exclude a late delivery`` () =
        let dir = Directory.CreateTempSubdirectory ()

        try
            let file = Path.Combine (dir.FullName, "delivery")
            File.WriteAllText (file, mail [ plain report ])

            let setReceipt time =
                File.SetLastWriteTimeUtc (file, DateTimeOffset.FromUnixTimeSeconds(time).UtcDateTime)

            let scan () =
                runIn dir.FullName (window @ [ "--received-from-mtime" ])

            setReceipt 1716768001L
            Assert.That ((scan ()).Output, Does.Contain "No observations")
            Assert.That ((runIn dir.FullName window).Output, Does.Contain "messages: 1")
            setReceipt 1716768000L
            Assert.That ((scan ()).Output, Does.Contain "messages: 1")
            setReceipt 1716767998L
            (scan ()).ExitCode |> shouldEqual 2
        finally
            dir.Delete true

    [<Test>]
    let ``Report errors and other domains stay attributable`` () =
        let flagged =
            report.Replace ("</report_metadata>", "<error>Invalid policy</error></report_metadata>")

        let result =
            run
                []
                [
                    mail
                        [
                            plain flagged
                            plain (report.Replace ("example.com", "other.net"))
                            plain (period "backwards" 20L 10L)
                        ]
                ]

        result.ExitCode |> shouldEqual 2
        Assert.That (result.Output, Does.Contain "messages: 1")

        for needle in [ "Invalid policy" ; "google.com" ; "0.eml" ; "other.net" ; "Invalid period" ] do
            Assert.That (result.Errors, Does.Contain needle)

    [<Test>]
    let ``Invalid time options fail without scanning`` () =
        for args in
            [
                [ "--as-of" ; "2024-05-26" ]
                [ "--as-of" ; at 1716768000L ; "--days" ; "0" ]
                [ "--days" ; "-1" ]
                window @ window
            ] do
            let result = run args []
            result.ExitCode |> shouldEqual 1
            result.Output |> shouldEqual ""
            Assert.That (result.Errors, Does.Contain "Usage: dmarc ")

    [<Test>]
    let ``Replays ignore permutations and repeated rows in transit without discarding distinct IDs`` () =
        let random = Random 92851
        let original = TestParse.expectedFeedback

        for count in 1..40 do
            let observations =
                [
                    for i in 1..count ->
                        let record = TestParse.expectedRecord

                        let rows =
                            [
                                for n in 1 .. random.Next (2, 7) ->
                                    { record with
                                        Row =
                                            { record.Row with
                                                Count = n
                                            }
                                    }
                            ]

                        let metadata =
                            { original.ReportMetadata with
                                ReportId = string i
                            }

                        let input =
                            { original with
                                ReportMetadata = metadata
                                Records = rows
                            }

                        let source : Dmarc.App.Source =
                            {
                                File = string i
                                Part = Some 1
                                Received = None
                            }

                        source, Ok input
                ]

            let replay inputs =
                Dmarc.App.Replay.analyse "example.com" Dmarc.App.Window.All inputs

            let expected = replay observations
            expected.Reports.Length |> shouldEqual count

            let shuffled =
                observations
                |> List.collect (fun (source, report) ->
                    let copy =
                        report
                        |> Result.map (fun (r : Dmarc.Feedback) ->
                            { r with
                                Records = List.rev r.Records
                            }
                        )

                    (source, report) :: List.replicate (random.Next (1, 4)) (source, copy)
                )
                |> List.sortBy (fun _ -> random.Next ())

            replay shuffled |> shouldEqual expected

    [<Test>]
    let ``The default seven days accept a full week and exclude the prior day`` () =
        let cutoff = 1716768000L

        let inputs =
            [
                for i in 1L .. 8L do
                    let first = cutoff - i * 86400L
                    yield plain (period (string i) first (first + 86399L))
            ]

        let result = run [ "--as-of" ; at cutoff ] [ mail inputs ]
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "Reports: 7, rows: 7, messages: 7")

    [<Test>]
    let ``A reporter error cannot forge a second diagnostic line`` () =
        let flagged =
            report.Replace ("</report_metadata>", "<error>problem&#10;fake</error></report_metadata>")

        let result = run [] [ mail [ plain flagged ] ]
        result.ExitCode |> shouldEqual 2
        result.Errors.Split('\n').Length |> shouldEqual 1
        Assert.That (result.Errors, Does.Contain "problem\\nfake")
