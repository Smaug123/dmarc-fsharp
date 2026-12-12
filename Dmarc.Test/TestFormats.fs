namespace Dmarc.Test

open System.IO
open System.Xml
open FsUnitTyped
open NUnit.Framework
open Dmarc

[<TestFixture>]
module TestFormats =
    let current =
        use reader = new StreamReader (EmbeddedResource.read "current.xml")
        reader.ReadToEnd ()

    let parse (text : string) =
        let doc = XmlDocument ()
        doc.LoadXml text
        Feedback.ofXml doc.DocumentElement

    [<Test>]
    let ``Current XML can omit percentage and raw SPF and describe two signatures`` () =
        let result = parse current
        let record = List.exactlyOne result.Records
        record.Row.Count |> shouldEqual 1
        record.AuthResults.Dkim.Length |> shouldEqual 2
        record.Identifiers |> shouldEqual TestParse.expectedIdentifier
        record.Row.Policy.Disposition |> shouldEqual Disposition.Pass
        record.AuthResults.Spf |> shouldEqual []
        result.ReportMetadata.Generator |> shouldEqual (Some "sample")
        result.ReportMetadata.ExtraContactInfo |> shouldEqual (Some "Contact support")
        result.PolicyPublished.Percentage |> shouldEqual None

        result.PolicyPublished.NonexistentSubdomainPolicy
        |> shouldEqual (Some DomainPolicy.Reject)

        result.PolicyPublished.Discovery |> shouldEqual (Some DiscoveryMethod.TreeWalk)
        result.PolicyPublished.Testing |> shouldEqual (Some false)

    [<Test>]
    let ``An empty authentication section carries no positive or temporary evidence`` () =
        let empty =
            System.Text.RegularExpressions.Regex.Replace (
                current,
                "(?s)<auth_results>.*?</auth_results>",
                "<auth_results/>"
            )

        (parse empty).Records.Head.AuthResults
        |> shouldEqual
            {
                Dkim = []
                Spf = []
            }

    [<Test>]
    let ``Preserve policy overrides and raw SPF details independently of alignment`` () =
        let report =
            current
                .Replace("</policy_evaluated>", "<reason><type>policy_test_mode</type></reason></policy_evaluated>")
                .Replace (
                    "</auth_results>",
                    "<spf><domain>example.org</domain><scope>mfrom</scope><result>policy</result><human_result>local</human_result></spf></auth_results>"
                )

        let row = (parse report).Records.Head
        row.Row.Policy.Reason.Head.Type |> shouldEqual PolicyOverride.PolicyTestMode

        row.AuthResults.Spf
        |> shouldEqual
            [
                {
                    Domain = "example.org"
                    Scope = Some SpfDomainScope.Mfrom
                    Result = SpfResult.Policy
                    HumanResult = Some "local"
                }
            ]

    [<Test>]
    let ``Core fields respect the namespace even with a prefix`` () =
        let withPrefix =
            current
                .Replace("<feedback ", "<feedback xmlns:d=\"urn:ietf:params:xml:ns:dmarc-2.0\" ")
                .Replace("<count>", "<d:count>")
                .Replace ("</count>", "</d:count>")

        parse withPrefix |> shouldEqual (parse current)

    [<Test>]
    let ``Legacy and current envelopes give identical counts for the same evaluations`` () =
        let legacy = Mailbox.report.Replace ("<spf>pass", "<spf>fail")

        let summary text =
            (parse text).Records |> Dmarc.App.Summary.ofRecords

        summary current |> shouldEqual (summary legacy)

    [<Test>]
    let ``Missing or malformed core fields are still errors`` () =
        let broken =
            [
                current.Replace ("<count>1</count>", "<ext:count>1</ext:count>")
                current.Replace ("<count>1</count>", "<count>0</count>")
                current.Replace ("<count>1</count>", "<count>1</count><count>2</count>")
                current.Replace ("<p>reject", "<p>pass")
                current.Replace ("<testing>n", "<testing>maybe")
                current.Replace ("treewalk", "typo")
                current.Replace ("<version>1.0", "<version>9.0")
                current.Replace ("<org_name>google.com</org_name>", "")
                current.Replace ("<count>1</count>", "<count xmlns=\"\">1</count>")
                current.Replace ("dmarc-2.0", "unknown")
                current.Replace ("<selector>other</selector>", "")
                current.Replace ("<dkim>pass</dkim>", "<dkim><empty/></dkim>")
                Mailbox.report.Replace ("<header_from>example.com</header_from>", "<header_from><empty/></header_from>")
            ]

        let input = Mailbox.mail (List.map TestInput.plain broken)
        let result = Mailbox.run [] [ input ]
        result.ExitCode |> shouldEqual 2
        result.Errors.Split('\n').Length |> shouldEqual broken.Length
        Assert.That (result.Output, Does.Contain "No observations")
