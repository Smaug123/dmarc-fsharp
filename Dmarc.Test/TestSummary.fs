namespace Dmarc.Test

open System.Xml.Linq
open Dmarc
open NUnit.Framework
open FsUnitTyped

[<TestFixture>]
module TestSummary =
    open Mailbox

    [<Test>]
    let ``One DKIM failure among 100 messages still gives 100 DMARC passes via SPF`` () =
        let doc = XElement.Parse report
        let row = doc.Element (XName.Get "record")
        let other = XElement row

        other.Descendants (XName.Get "count")
        |> Seq.exactlyOne
        |> fun count -> count.Value <- "99"

        doc.Add other
        row.Element(XName.Get "row").Element(XName.Get "policy_evaluated").Element(XName.Get "dkim").Value <- "fail"
        row.Element(XName.Get "auth_results").Element(XName.Get "dkim").Element(XName.Get "result").Value <- "fail"
        let result = run [] [ mail [ "application/gzip", gzip (doc.ToString ()) ] ]
        Assert.That (result.Output, Does.Contain "Reports: 1, rows: 2, messages: 100")
        Assert.That (result.Output, Does.Contain "DMARC pass: 100, fail: 0")
        Assert.That (result.Output, Does.Contain "Alignment failures: DKIM 1, SPF 0")
        result.ExitCode |> shouldEqual 0

    [<Test>]
    let ``Empty scan gives no evidence`` () =
        let result = run [] []
        Assert.That (result.Output, Does.Contain "No observations")
        result.ExitCode |> shouldEqual 0

    [<Test>]
    let ``Weighted counts agree with expanding into individual messages`` () =
        let random = System.Random 75456

        let pick options =
            options |> List.item (random.Next (List.length options))

        let template = TestParse.expectedRecord

        let cases =
            [
                for dkim in [ DmarcResult.Pass ; DmarcResult.Fail ] do
                    for spf in [ DmarcResult.Pass ; DmarcResult.Fail ] do
                        for disposition in [ Disposition.None ; Disposition.Quarantine ; Disposition.Reject ] do
                            { template.Row.Policy with
                                Dkim = dkim
                                Spf = spf
                                Disposition = disposition
                            }
            ]

        let generate policy =
            let signatures =
                [
                    TestParse.expectedDkim
                    { TestParse.expectedDkim with
                        Selector = None
                    }
                ]

            { template with
                Row =
                    { template.Row with
                        Count = random.Next (2, 32)
                        Policy = policy
                    }
                AuthResults =
                    { template.AuthResults with
                        Dkim = signatures
                    }
            }

        for _ in 1..200 do
            let records =
                [ for _ in 1 .. random.Next (1, 25) -> generate (pick cases) ]
                @ List.map generate cases

            let expanded =
                [
                    for r in records do
                        for _ in 1 .. r.Row.Count -> r.Row.Policy
                ]

            let count f =
                expanded |> List.filter f |> List.length |> int64

            let actual = Dmarc.App.Summary.ofRecords records
            actual.Messages |> shouldEqual (int64 expanded.Length)

            actual.DmarcFailures
            |> shouldEqual (count (fun p -> p.Dkim = DmarcResult.Fail && p.Spf = DmarcResult.Fail))

            actual.DkimFailures |> shouldEqual (count (fun p -> p.Dkim = DmarcResult.Fail))
            actual.SpfFailures |> shouldEqual (count (fun p -> p.Spf = DmarcResult.Fail))

            actual.Rejected
            |> shouldEqual (count (fun p -> p.Disposition = Disposition.Reject))

            actual.Quarantined
            |> shouldEqual (count (fun p -> p.Disposition = Disposition.Quarantine))

            let split =
                records
                |> List.collect (fun r ->
                    let resize n =
                        { r with
                            Row =
                                { r.Row with
                                    Count = n
                                }
                            AuthResults =
                                { r.AuthResults with
                                    Dkim = List.rev r.AuthResults.Dkim
                                }
                        }

                    [ resize 1 ; resize (r.Row.Count - 1) ]
                )

            Dmarc.App.Summary.ofRecords split |> shouldEqual actual

    [<Test>]
    let ``Message counts can exceed a signed 32 bit integer`` () =
        let record = TestParse.expectedRecord

        let row =
            { record.Row with
                Count = System.Int32.MaxValue
            }

        let summary =
            Dmarc.App.Summary.ofRecords (
                List.replicate
                    2
                    { record with
                        Row = row
                    }
            )

        summary.Messages |> shouldEqual 4294967294L
