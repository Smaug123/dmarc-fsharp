namespace Dmarc.Test

open System
open System.IO
open System.Text
open NUnit.Framework
open FsUnitTyped

[<TestFixture>]
module TestInput =
    open Mailbox

    let plain (xml : string) = "text/xml", Encoding.UTF8.GetBytes xml

    [<Test>]
    let ``Sniff the payload after MIME decoding`` () =
        let scan a = run [] [ mail [ a ] ]
        let expected = scan ("application/gzip", gzip report)
        scan (plain report) |> shouldEqual expected
        scan ("application/octet-stream", zip [ report ]) |> shouldEqual expected

    [<Test>]
    let ``Reject individual bad attachments while keeping siblings and later messages`` () =
        let broken = gzip report
        let dtd = report.Replace ("<feedback>", "<!DOCTYPE feedback><feedback>")
        let tooDeep = String.replicate 33 "<a>" + String.replicate 33 "</a>"

        let result =
            run
                []
                [
                    mail
                        [
                            "application/zip", zip [ report ; report ]
                            "application/gzip", broken.[.. broken.Length - 5]
                            plain dtd
                            "application/gzip", gzip (report.PadRight (8 * 1024 * 1024 + 1))
                            plain tooDeep
                            plain report
                            plain "<feedback><PRIVATE-XML /></feedback>"
                        ]
                    let nextDay =
                        report
                            .Replace("12345678901234567890", "second")
                            .Replace("1716681600", "1716768000")
                            .Replace ("1716767999", "1716854399")

                    mail [ plain nextDay ]
                ]

        result.ExitCode |> shouldEqual 2
        Assert.That (result.Output, Does.Contain "Reports: 2, rows: 2, messages: 2")
        result.Errors.Split('\n').Length |> shouldEqual 6

        for reason in
            [
                "InvalidArchive"
                "InvalidXml"
                "ExpandedTooLarge"
                "XmlTooDeep"
                "InvalidReport"
                "0.eml"
            ] do
            Assert.That (result.Errors, Does.Contain reason)

        Assert.That (result.Errors, Does.Not.Contain "PRIVATE")

    [<Test>]
    let ``Reject nonpositive message counts, invalid addresses and impossible dates`` () =
        let result =
            run
                []
                [
                    mail
                        [
                            plain (report.Replace ("<count>1", "<count>0"))
                            plain (report.Replace ("<count>1", "<count>-1"))
                            plain (report.Replace ("192.168.0.1", "invalid"))
                            plain (report.Replace ("1716681600", "9223372036854775807"))
                        ]
                ]

        result.ExitCode |> shouldEqual 2
        result.Errors.Split('\n').Length |> shouldEqual 4
        Assert.That (result.Output, Does.Contain "No observations")

    [<Test>]
    let ``Missing mailbox is a fatal scan error`` () =
        let result =
            runIn (Path.Combine (Path.GetTempPath (), Path.GetRandomFileName ())) []

        result.ExitCode |> shouldEqual 1
        result.Output |> shouldEqual ""

    [<Test>]
    let ``Recipient with no report attachments is a gap`` () =
        let result = run [] [ mail [] ]
        result.ExitCode |> shouldEqual 2
        Assert.That (result.Errors, Does.Contain "NoAttachment")

    [<Test>]
    let ``Check both sides of byte and part limits`` () =
        let limit = 8 * 1024 * 1024
        let payload = "application/gzip", gzip (report.PadRight limit)
        let atLimit = (mail [ payload ]).PadRight limit

        let messages =
            [
                atLimit
                atLimit + " "
                mail (List.replicate 31 (plain report))
                mail (List.replicate 32 (plain report))
            ]

        let result = run [] messages
        result.ExitCode |> shouldEqual 2
        result.Errors.Split('\n').Length |> shouldEqual 2
        Assert.That (result.Errors, Does.Contain "1.eml")
        Assert.That (result.Errors, Does.Contain "3.eml")
        Assert.That (result.Errors, Does.Contain "MessageTooLarge")
        Assert.That (result.Errors, Does.Contain "TooManyParts")
        Assert.That (result.Output, Does.Not.Contain "No observations")

    [<Test>]
    let ``A raw XML message selected by original recipient is readable`` () =
        let body =
            String.concat
                "\r\n"
                [
                    "From: reporter@example.org"
                    "To: reports@example.net"
                    "X-Original-To: " + address
                    "MIME-Version: 1.0"
                    "Content-Type: text/xml"
                    ""
                    report
                ]

        let result = run [] [ body ]
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "messages: 1")

    [<Test>]
    let ``Stop just beyond the XML depth limit`` () =
        let nested n =
            String.replicate n "<a>" + String.replicate n "</a>"

        let result = run [] [ mail [ plain (nested 32) ; plain (nested 33) ] ]
        result.ExitCode |> shouldEqual 2
        Assert.That (result.Errors, Does.Contain "attachment 1: InvalidReport")
        Assert.That (result.Errors, Does.Contain "attachment 2: XmlTooDeep")
