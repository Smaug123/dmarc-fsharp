namespace Dmarc.Test

open System
open System.IO
open System.IO.Compression
open System.Diagnostics
open System.Text
open FsUnitTyped
open NUnit.Framework

module Mailbox =
    let report =
        use reader = new StreamReader (EmbeddedResource.read "example.xml")
        reader.ReadToEnd ()

    let gzip (text : string) =
        use bytes = new MemoryStream ()

        do
            use gz = new GZipStream (bytes, CompressionMode.Compress, true)
            gz.Write (Encoding.UTF8.GetBytes text)

        bytes.ToArray ()

    let zip (texts : string list) =
        use bytes = new MemoryStream ()

        do
            use archive = new ZipArchive (bytes, ZipArchiveMode.Create, true)

            for index, text in List.indexed texts do
                use stream = archive.CreateEntry($"report-{index}.xml").Open ()
                stream.Write (Encoding.UTF8.GetBytes text)

        bytes.ToArray ()

    let address = "dmarc@example.com"

    let message recipient sender (attachments : (string * byte array) list) =
        [
            $"From: {sender}"
            $"To: {recipient}"
            "MIME-Version: 1.0"
            "Content-Type: multipart/mixed; boundary=parts"
            ""
            "--parts"
            "Content-Type: text/plain"
            ""
            "PRIVATE-BODY"
            for mime, payload in attachments do
                "--parts"
                $"Content-Type: {mime}"
                "Content-Disposition: attachment; filename=report"
                "Content-Transfer-Encoding: base64"
                ""
                Convert.ToBase64String (payload, Base64FormattingOptions.InsertLineBreaks)
            "--parts--"
            ""
        ]
        |> String.concat "\r\n"

    let mail attachments =
        message address "reporter@example.net" attachments

    type Run =
        {
            ExitCode : int
            Output : string
            Errors : string
        }

    let runIn directory args =
        let start =
            ProcessStartInfo ("dotnet", RedirectStandardOutput = true, RedirectStandardError = true)

        start.ArgumentList.Add (Path.Combine (AppContext.BaseDirectory, "Dmarc.App.dll"))

        for arg in [ directory ; "example.com" ; address ] @ args do
            start.ArgumentList.Add arg

        use child = Process.Start start
        let output = child.StandardOutput.ReadToEndAsync ()
        let errors = child.StandardError.ReadToEndAsync ()

        if not (child.WaitForExit 30000) then
            child.Kill true
            failwith "Mailbox scan timed out"

        {
            ExitCode = child.ExitCode
            Output = output.Result.Trim ()
            Errors = errors.Result.Trim ()
        }

    let run args (messages : string list) =
        let dir = Directory.CreateTempSubdirectory ()

        try
            for i, body in List.indexed messages do
                File.WriteAllText (Path.Combine (dir.FullName, $"{i}.eml"), body)

            runIn dir.FullName args
        finally
            dir.Delete true

[<TestFixture>]
module TestMailbox =
    open Mailbox

    [<Test>]
    let ``Reads gzip only for the selected address`` () =
        let attachments = [ "application/gzip", gzip report ]

        let other =
            message "other@example.com" "reporter@example.net" [ "application/gzip", gzip "invalid" ]

        let result = run [] [ mail attachments ; other ]
        result.Errors |> shouldEqual ""
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "Reports: 1, rows: 1, messages: 1")

    [<TestCase("application/zip")>]
    [<TestCase("application/gzip")>]
    let ``Reads Mimecast ZIP despite its label`` (mime : string) =
        let msg = message address "report@eu.mimecastreport.com" [ mime, zip [ report ] ]
        let result = run [] [ msg ]
        result.Errors |> shouldEqual ""
        result.ExitCode |> shouldEqual 0
        Assert.That (result.Output, Does.Contain "Reports: 1, rows: 1, messages: 1")
