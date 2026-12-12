namespace Dmarc.App

open System
open System.IO
open System.Text

[<RequireQualifiedAccess>]
module Textfile =
    // FullName normalises ".." but a parent can still be a link into the archive.
    let rec private directoryPath (dir : DirectoryInfo) =
        match dir.Parent with
        | null -> dir.FullName
        | parent ->
            match dir.ResolveLinkTarget true with
            | null -> Path.Combine (directoryPath parent, dir.Name)
            | target -> directoryPath (DirectoryInfo target.FullName)

    let internal separateFrom mailbox inputs (file : FileInfo) =
        let comparer =
            if OperatingSystem.IsMacOS () || OperatingSystem.IsWindows () then
                StringComparer.OrdinalIgnoreCase
            else
                StringComparer.Ordinal

        let folder = directoryPath file.Directory
        let destination = Path.Combine (folder, file.Name)

        let overlaps path =
            let input = FileInfo path

            let source =
                match input.ResolveLinkTarget true with
                | null -> input
                | target -> FileInfo target.FullName

            comparer.Equals (destination, Path.Combine (directoryPath source.Directory, source.Name))

        isNull file.LinkTarget
        && not (comparer.Equals (folder, directoryPath mailbox))
        && not (List.exists overlaps inputs)

    /// Write and close a sibling file before exposing it to the textfile collector.
    let publish (path : string) (lines : string seq) =
        let destination = Path.GetFullPath path

        let temp =
            Path.Combine (Path.GetDirectoryName destination, Path.GetRandomFileName () + ".tmp")

        let stream =
            new FileStream (temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)

        try
            do
                use file = stream
                use writer = new StreamWriter (file, UTF8Encoding (false, true), leaveOpen = true)
                writer.NewLine <- "\n"

                for line in lines do
                    writer.WriteLine line

                writer.Flush ()
                file.Flush true

            File.Move (temp, destination, true)
        with _ ->
            File.Delete temp
            reraise ()
