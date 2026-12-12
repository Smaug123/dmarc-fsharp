namespace Dmarc.App

open System
open System.Buffers.Binary
open System.IO
open System.IO.Compression
open System.Security.Cryptography
open System.Xml
open Dmarc
open MimeKit

type InputError =
    | MissingDelivery
    | MissingMessage
    | NoDmarcPass
    | UnknownReporter
    | WrongRecipient
    | DigestMismatch
    | MessageTooLarge
    | InvalidMessage
    | NoAttachment
    | TooManyParts
    | InvalidArchive
    | ExpandedTooLarge
    | XmlTooDeep
    | InvalidXml
    | InvalidReport

type Source =
    {
        File : string
        Part : int option
        Received : DateTimeOffset option
    }

    override this.ToString () =
        let file = System.Text.Json.JsonSerializer.Serialize this.File

        match this.Part with
        | Some n -> $"%s{file} attachment %i{n}"
        | None -> file

[<RequireQualifiedAccess>]
module Input =
    let private maxBytes = 8 * 1024 * 1024
    let private maxParts = 32

    let private parseReport (doc : XmlDocument) =
        try
            Ok (Feedback.ofXml doc.DocumentElement)
        with
        // The legacy parser reports invalid fields via failwith, Parse and FromUnixTimeSeconds.
        | Failure _
        | :? FormatException
        | :? ArgumentOutOfRangeException -> Error InvalidReport

    let private xml (stream : MemoryStream) =
        let settings =
            XmlReaderSettings (
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true
            )

        let reader () =
            stream.Position <- 0L
            XmlReader.Create (stream, settings)

        try
            // Bound nesting before creating a DOM or traversing any unknown elements.
            use check = reader ()

            while check.Read () && check.Depth < 32 do
                ()

            if check.Depth >= 32 then
                Error XmlTooDeep
            else
                use input = reader ()
                let doc = XmlDocument (XmlResolver = null)
                doc.Load input
                parseReport doc
        with :? XmlException ->
            Error InvalidXml

    let private expand (expectedSize : int64) (stream : Stream) =
        use buffer = new MemoryStream ()
        let chunk = Array.zeroCreate 16384
        let mutable read = stream.Read (chunk, 0, chunk.Length)

        while read > 0 && buffer.Length + int64 read <= int64 maxBytes do
            buffer.Write (chunk, 0, read)
            read <- stream.Read (chunk, 0, chunk.Length)

        if read > 0 then Error ExpandedTooLarge
        elif buffer.Length <> expectedSize then Error InvalidArchive
        else xml buffer

    let private decode (part : MimePart) =
        try
            use decoded = part.Content.Open ()
            use payload = new MemoryStream ()
            // Transfer decoding cannot expand beyond the enclosing message size.
            decoded.CopyTo payload
            payload.Position <- 0L
            let bytes = payload.GetBuffer ()

            let startsWith first second =
                payload.Length >= 2L && bytes.[0] = first && bytes.[1] = second

            if startsWith 0x50uy 0x4buy then
                use archive = new ZipArchive (payload, ZipArchiveMode.Read)

                match Seq.tryExactlyOne archive.Entries with
                | Some entry when entry.Name <> "" ->
                    use stream = entry.Open ()
                    expand entry.Length stream
                | _ -> Error InvalidArchive
            elif startsWith 0x1fuy 0x8buy then
                if payload.Length < 18L then
                    Error InvalidArchive
                else
                    // GZipStream can reach EOF on truncated input without throwing.
                    let size =
                        BinaryPrimitives.ReadUInt32LittleEndian (bytes.AsSpan (int payload.Length - 4, 4))

                    use stream = new GZipStream (payload, CompressionMode.Decompress)
                    expand (int64 size) stream
            else
                xml payload
        with
        | :? InvalidDataException -> Error InvalidArchive
        | :? FormatException -> Error InvalidMessage

    let private addressedTo address (message : MimeMessage) =
        message.To.Mailboxes |> Seq.exists (fun mailbox -> mailbox.Address = address)
        || message.Headers.["X-Original-To"] = address

    let private parseMessage (source : Source) address (stream : Stream) =
        let reject reason = [ source, Error reason ]
        let options = ParserOptions (MaxMimeDepth = 16)

        try
            use message = MimeMessage.Load (options, stream, true)

            if address |> Option.exists (fun a -> not (addressedTo a message)) then
                []
            elif message.BodyParts |> Seq.truncate (maxParts + 1) |> Seq.length > maxParts then
                reject TooManyParts
            else
                let parts =
                    message.BodyParts
                    |> Seq.filter (fun part ->
                        part.IsAttachment
                        || match part.ContentType.MimeType.ToLowerInvariant () with
                           | "text/xml"
                           | "application/xml"
                           | "application/zip"
                           | "application/gzip" -> true
                           | _ -> false
                    )
                    |> Seq.toList

                if parts.IsEmpty then
                    reject NoAttachment
                else
                    parts
                    |> List.mapi (fun i part ->
                        let result =
                            match part with
                            | :? MimePart as p when not (isNull p.Content) -> decode p
                            | _ -> Error InvalidMessage

                        { source with
                            Part = Some (i + 1)
                        },
                        result
                    )
        with :? FormatException ->
            reject InvalidMessage

    let internal files (directory : DirectoryInfo) =
        directory.EnumerateFileSystemInfos ()
        |> Seq.sortBy (fun entry -> entry.Name)
        |> Seq.map (
            function
            | :? FileInfo as file when isNull file.LinkTarget -> file
            | _ -> raise (IOException "Expected a flat folder containing only message files")
        )
        |> Seq.toList

    let internal readDelivered (file : FileInfo) source digest =
        use stream = file.OpenRead ()
        let length = stream.Length

        if length > int64 maxBytes then
            [ source, Error MessageTooLarge ]
        else
            // Parse exactly the bytes checked against the collector's digest, even if the file changes.
            let bytes = Array.zeroCreate<byte> (int length)
            stream.ReadExactly (bytes.AsSpan ())

            if
                stream.ReadByte () <> -1
                || Convert.ToHexString (SHA256.HashData bytes) <> digest
            then
                [ source, Error DigestMismatch ]
            else
                use buffer = new MemoryStream (bytes, false)
                parseMessage source None buffer

    let read address receivedBy directory =
        files directory
        |> List.collect (fun file ->
            let received =
                receivedBy |> Option.map (fun _ -> DateTimeOffset file.LastWriteTimeUtc)

            if received > receivedBy then
                []
            else
                let source =
                    {
                        File = file.Name
                        Part = None
                        Received = received
                    }

                use stream = file.OpenRead ()

                if stream.Length > int64 maxBytes then
                    [ source, Error MessageTooLarge ]
                else
                    parseMessage source (Some address) stream
        )
