namespace Dmarc.Test

open System
open System.Net
open System.Xml.Linq
open Dmarc
open Dmarc.App
open FsUnitTyped
open NUnit.Framework

[<TestFixture>]
module TestAssessment =
    open TestParse
    open Mailbox
    open TestInput

    let private example = TestRoutes.example

    [<Test>]
    let ``Dry run groups two reports without changing counts, diagnostics or exit status`` () =
        let doc = XElement.Parse (report.Replace ("192.168.0.1", "192.0.2.10"))
        let record = doc.Element (XName.Get "record")
        record.Element(XName.Get "auth_results").Element(XName.Get "dkim").Remove ()

        record.Descendants (XName.Get "dkim")
        |> Seq.exactlyOne
        |> fun d -> d.Value <- "fail"

        record.Descendants (XName.Get "count")
        |> Seq.exactlyOne
        |> fun c -> c.Value <- "7"

        let first = doc.ToString ()

        let second =
            first.Replace("google.com", "other.example").Replace ("12345678901234567890", "other-id")

        let messages =
            [ mail [ plain first ; plain second ; "application/gzip", gzip first ] ]

        let scan flags =
            TestRoutes.configured example flags messages

        let baseline = scan []
        let assessed = scan [ "--findings" ; "--as-of" ; "2024-05-27T00:00:00Z" ]
        assessed.ExitCode |> shouldEqual 0
        assessed.Errors |> shouldEqual ""
        Assert.That (assessed.Output, Does.StartWith baseline.Output)
        Assert.That (baseline.Output, Does.Not.Contain "Current findings")
        Assert.That (assessed.Output, Does.Contain "dry run")
        Assert.That (assessed.Output, Does.Contain "ALERT route=\"personal\" fault=DKIM alignment")
        Assert.That (assessed.Output, Does.Contain "messages=14 DMARC passed=14 reporters=2")
        Assert.That (assessed.Output, Does.Contain "signing key")
        let history = assessed.Output.Split("Finding history").[1]

        for detail in
            [
                "google.com"
                "other-id"
                "2024-05-26"
                "0.eml"
                "attachment 2"
                "messages=7"
            ] do
            Assert.That (history, Does.Contain detail)

        let clean =
            report
                .Replace("192.168.0.1", "192.0.2.10")
                .Replace("mySelector", "new")
                .Replace("12345678901234567890", "later")
                .Replace("1716681600", "1716768000")
                .Replace ("1716767999", "1716854399")

        let recovered =
            TestRoutes.configured example [ "--findings" ] (mail [ plain clean ] :: messages)

        recovered.ExitCode |> shouldEqual 0
        let details = recovered.Output.Split ("Finding history")
        Assert.That (details.[0], Does.Contain "messages=7 DMARC passed=7 reporters=1")
        Assert.That (details.[1], Does.Contain "earlier reporter=\"google.com\"")
        Assert.That (details.[1], Does.Contain "current reporter=\"other.example\"")

    [<Test>]
    let ``Dry run requires private configuration and labels missing evidence unknown`` () =
        (run [ "--findings" ] []).ExitCode |> shouldEqual 1

        (TestRoutes.configured example [ "--findings" ; "--findings" ] []).ExitCode
        |> shouldEqual 1

        let result = TestRoutes.configured example [ "--findings" ] []
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "UNKNOWN route=\"personal\"")
        Assert.That (result.Output, Does.Not.Contain "ALERT")

    [<Test>]
    let ``Policy review prints the observed value, interval and escaped error on a partial scan`` () =
        let config =
            example.Replace ("\"policyDomain\":", "\"expectedPolicy\":\"reject\",\"policyDomain\":")

        let flagged =
            report.Replace ("</report_metadata>", "<error>problem&#10;injected</error></report_metadata>")

        let result =
            TestRoutes.configured config [ "--findings" ] [ mail [ plain flagged ] ]

        result.ExitCode |> shouldEqual 2
        Assert.That (result.Errors, Does.Contain "problem\\ninjected")
        let policy = result.Output.Split("Policy review").[1]

        for needle in [ "p=none" ; "expected p=reject" ; "2024-05-26" ; "problem\\ninjected" ; "DNS" ] do
            Assert.That (policy, Does.Contain needle)

    open Assessment

    let private parse json =
        match Routes.parse "example.com" json with
        | Ok settings -> settings
        | Error reason -> failwith reason

    let private settings = parse example

    let private signature selector result =
        { expectedDkim with
            Selector = Some selector
            Result = result
        }

    let private sender (ip : string) count =
        { expectedRecord with
            Row =
                { expectedRow with
                    SourceIp = IPAddress.Parse ip
                    Count = count
                }
            AuthResults =
                { expectedAuthResults with
                    Dkim = [ signature "old" DkimResult.Pass ]
                }
        }

    let private direct = sender "192.0.2.1" 7
    let private dkim = LostAlignment Routes.Dkim
    let private spf = LostAlignment Routes.Spf

    let private withoutDkim results (r : Record) =
        { r with
            Row =
                { r.Row with
                    Policy =
                        { r.Row.Policy with
                            Dkim = DmarcResult.Fail
                        }
                }
            AuthResults =
                { r.AuthResults with
                    Dkim = results
                }
        }

    let private withoutSpf results (r : Record) =
        { r with
            Row =
                { r.Row with
                    Policy =
                        { r.Row.Policy with
                            Spf = DmarcResult.Fail
                        }
                }
            AuthResults =
                { r.AuthResults with
                    Spf = results
                }
        }

    let private action disposition (r : Record) =
        { r with
            Row =
                { r.Row with
                    Policy =
                        { r.Row.Policy with
                            Disposition = disposition
                        }
                }
        }

    let private temp = signature "new" DkimResult.TempError
    let private temporary = direct |> withoutDkim [ temp ]
    let private broken = direct |> withoutDkim []

    let private faults record =
        Assessment.classify settings record |> snd |> Set.ofList

    [<Test>]
    let ``Only nonempty, entirely temporary evidence qualifies for a warning`` () =
        let unrelated =
            { temp with
                Domain = "unrelated.test"
            }

        let permanent = signature "old" DkimResult.PermError

        for results in [ [] ; [ unrelated ] ; [ permanent ; temp ] ; [ temp ; permanent ] ] do
            faults (withoutDkim results direct) |> shouldEqual (Set.singleton (dkim, Alert))

        faults temporary |> shouldEqual (Set.singleton (dkim, Warning))

        let spfTemp =
            { expectedSpf with
                Result = SpfResult.TempError
            }

        faults (withoutSpf [ spfTemp ] direct)
        |> shouldEqual (Set.singleton (spf, Warning))

        for results in
            [
                []
                [ spfTemp ; expectedSpf ]
                [
                    { spfTemp with
                        Scope = Some SpfDomainScope.Helo
                    }
                ]
            ] do
            faults (withoutSpf results direct) |> shouldEqual (Set.singleton (spf, Alert))

        let envelope =
            { direct with
                Identifiers =
                    { direct.Identifiers with
                        EnvelopeFrom = Some "example.com"
                    }
            }

        faults (
            withoutSpf
                [
                    { spfTemp with
                        Domain = "unrelated.test"
                    }
                ]
                envelope
        )
        |> shouldEqual (Set.singleton (spf, Alert))

        faults (withoutSpf [] broken) |> shouldEqual (set [ dkim, Alert ; spf, Alert ])
        let dkimOnly = parse (example.Replace ("\"dkim\", \"spf\"", "\"dkim\""))
        Assessment.classify dkimOnly (withoutSpf [] direct) |> snd |> shouldEqual []

    [<Test>]
    let ``Receiver actions on a direct route alert independently of temporary failures`` () =
        for disposition, fault in [ Disposition.Reject, Rejected ; Disposition.Quarantine, Quarantined ] do
            faults (action disposition temporary)
            |> shouldEqual (set [ fault, Alert ; dkim, Warning ])

    [<Test>]
    let ``Unknown failures remain in totals and unexplained passes deserve review`` () =
        let unknown = sender "203.0.113.6" 10000

        let rejected =
            unknown |> withoutDkim [] |> withoutSpf [] |> action Disposition.Reject

        faults rejected |> shouldEqual Set.empty
        (Summary.ofRecords [ rejected ]).Rejected |> shouldEqual 10000L

        faults (withoutDkim [] unknown)
        |> shouldEqual (Set.singleton (UnexplainedPass, Review))

        let overlap = parse (example.Replace ("198.51.100.7/32", "192.0.2.1/32"))

        Assessment.classify overlap broken
        |> snd
        |> shouldEqual [ UnexplainedPass, Review ]

    [<Test>]
    let ``Forwarding with retained DKIM, list traffic and either rotating key stay quiet`` () =
        for address in [ "198.51.100.7" ; "2001:db8:2::1" ] do
            sender address 1 |> withoutSpf [] |> faults |> shouldEqual Set.empty

        let signed signatures =
            { direct with
                AuthResults =
                    { direct.AuthResults with
                        Dkim = signatures
                    }
            }

        let newKey = signature "new" DkimResult.Pass
        let other = signature "unexpected" DkimResult.Pass

        for signatures in [ direct.AuthResults.Dkim ; [ newKey ] ; [ other ; newKey ] ] do
            signed signatures |> faults |> shouldEqual Set.empty

        for signatures in
            [
                []
                [ other ]
                [
                    { newKey with
                        Domain = "other.test"
                    }
                ]
            ] do
            signed signatures
            |> faults
            |> shouldEqual (Set.singleton (UnconfirmedSigner, Review))

    let private reportFor reporter day id rows =
        let period =
            {
                Begin = expectedDateRange.Begin.AddDays day
                End = expectedDateRange.End.AddDays day
            }

        { expectedFeedback with
            Records = rows
            ReportMetadata =
                { expectedReportMetadata with
                    OrgName = Some reporter
                    DateRange = period
                    ReportId = id
                }
        }

    let private period day = reportFor "one" day (string day)

    let private replay window reports =
        reports
        |> List.map (fun (r : Feedback) ->
            let source =
                {
                    File = r.ReportMetadata.ReportId
                    Part = Some 1
                    Received = None
                }

            source, Ok r
        )
        |> Replay.analyse "example.com" window

    let private assess reports =
        reports |> replay Window.All |> Assessment.analyse settings

    [<Test>]
    let ``Duplicate deliveries, rows, reporters and report IDs in one period cannot escalate`` () =
        let first = period 0. [ temporary ; temporary ]
        let same = reportFor "one" 0. "second" [ temporary ]
        let other = reportFor "two" 1. "other" [ temporary ]
        let group = (assess [ first ; first ; same ; other ]).Current |> List.exactlyOne
        group.Level |> shouldEqual Warning
        group.Messages |> shouldEqual 28L
        let again = period 1. [ temporary ; direct ]
        let recurring = (assess [ again ; first ]).Current |> List.exactlyOne
        recurring.Level |> shouldEqual Alert
        recurring.Messages |> shouldEqual 7L

        (assess [ first ; period 1. [ direct ] ; period 2. [ temporary ] ]).Current.Head.Level
        |> shouldEqual Warning

    [<Test>]
    let ``Only the same reporter with later complete evidence clears a check`` () =
        let first = period 0. [ broken ]
        let clean = period 1. [ direct ]
        let other = reportFor "two" 1. "other" [ direct ]

        let partial =
            { clean with
                ReportMetadata =
                    { clean.ReportMetadata with
                        Error = [ "partial" ]
                    }
            }

        let otherRoute = period 1. [ sender "198.51.100.7" 1 ]

        let overlapping =
            let range =
                { clean.ReportMetadata.DateRange with
                    Begin = first.ReportMetadata.DateRange.Begin.AddHours 6.
                }

            { clean with
                ReportMetadata =
                    { clean.ReportMetadata with
                        DateRange = range
                    }
            }

        let corrected = assess [ clean ; first ]
        corrected |> shouldEqual (assess [ first ; clean ])
        corrected.Current |> shouldEqual []
        corrected.History.Head.Messages |> shouldEqual 7L

        for later in [ other ; partial ; overlapping ; otherRoute ; period 1. [ direct ; broken ] ] do
            (assess [ later ; first ]).Current.Head.Fault |> shouldEqual dkim

        let independent = assess [ period 1. [ withoutSpf [] direct ] ; first ]
        independent.Current |> List.map (fun g -> g.Fault) |> shouldEqual [ spf ]

        let expired =
            replay (Window.Ending (expectedDateRange.End, expectedDateRange.End.AddDays 1.)) [ first ]

        let absent = Assessment.analyse settings expired
        Assert.That (absent.UnknownRoutes, Does.Contain "personal")

    [<Test>]
    let ``An override does not change the reported alignment result`` () =
        let row = withoutSpf [] broken

        let reason =
            {
                Type = PolicyOverride.LocalPolicy
                Comment = None
            }

        let overridden =
            { row with
                Row =
                    { row.Row with
                        Policy =
                            { row.Row.Policy with
                                Reason = [ reason ]
                            }
                    }
            }

        let result = assess [ period 0. [ overridden ] ]
        result.Current.Length |> shouldEqual 2

        for group in result.Current do
            group.Passed |> shouldEqual 0L
            group.Messages |> shouldEqual 7L

    [<Test>]
    let ``Policy reviews preserve reporter errors and the policy in the affected period`` () =
        let changed =
            example.Replace ("\"policyDomain\":", "\"expectedPolicy\":\"reject\",\"policyDomain\":")

        let expected = parse changed

        Routes.parse "example.com" (changed.Replace ("reject", "oops"))
        |> Result.isError
        |> shouldEqual true

        let one = period 0. [ direct ]

        let different =
            { one with
                PolicyPublished =
                    { expectedPolicyPublished with
                        Policy = DomainPolicy.Reject
                    }
            }

        let two = period 1. [ direct ]

        let error =
            { two with
                ReportMetadata =
                    { two.ReportMetadata with
                        Error = [ "policy error" ]
                    }
            }

        let actual = replay Window.All [ one ; error ] |> Assessment.analyse expected
        actual.PolicyReviews.Length |> shouldEqual 2
        (assess [ different ; two ]).PolicyReviews.Length |> shouldEqual 2
        (assess [ error ]).PolicyReviews.Length |> shouldEqual 1
        (assess [ one ]).PolicyReviews |> shouldEqual []

    [<Test>]
    let ``Reordered and redelivered reports agree with a chronological per-receiver model`` () =
        let rng = Random 74329
        let mutable escalations = 0
        let mutable cleared = 0
        let mutable warnings = 0

        for _ in 1..100 do
            let mutable total = 0L
            let mutable active = 0L
            let mutable highest = None

            let reports =
                [
                    for receiver in [ "a" ; "b" ; "c" ] do
                        let mutable streak = 0
                        let mutable latest = 0L

                        for day in 0..6 do
                            let n = rng.Next (0, 5)

                            if n > 0 then
                                streak <- streak + 1

                                if streak = 2 then
                                    escalations <- escalations + 1
                            else
                                if streak > 0 then
                                    cleared <- cleared + 1

                                streak <- 0

                            latest <- int64 n * 7L
                            total <- total + latest
                            let rows = direct :: List.replicate n temporary
                            yield reportFor receiver (float day) $"%s{receiver}-%i{day}" rows

                        active <- active + latest

                        if streak = 1 then
                            warnings <- warnings + 1

                        if streak > 0 then
                            let level = if streak = 1 then Warning else Alert
                            highest <- max highest (Some level)
                ]

            let shuffled =
                reports
                |> List.collect (fun r -> List.replicate (rng.Next (1, 4)) r)
                |> List.sortBy (fun _ -> rng.Next ())

            let actual = assess shuffled
            actual |> shouldEqual (assess reports)
            actual.History |> List.sumBy (fun g -> g.Messages) |> shouldEqual total
            actual.Current |> List.sumBy (fun g -> g.Messages) |> shouldEqual active

            actual.Current
            |> List.tryHead
            |> Option.map (fun g -> g.Level)
            |> shouldEqual highest

        for cases in [ escalations ; cleared ; warnings ] do
            Assert.That (cases, Is.GreaterThan 20)
