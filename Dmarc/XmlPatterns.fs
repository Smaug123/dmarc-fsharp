namespace Dmarc

open System.Xml

[<AutoOpen>]
module internal XmlPatterns =
    [<Literal>]
    let CurrentNamespace = "urn:ietf:params:xml:ns:dmarc-2.0"

    let isCurrent (node : XmlNode) = node.NamespaceURI = CurrentNamespace

    let private named name (node : XmlNode) =
        node.NodeType = XmlNodeType.Element
        && node.LocalName = name
        && node.NamespaceURI = node.ParentNode.NamespaceURI


    [<return : Struct>]
    let (|NodeWithChildren|_|) (expectedName : string) (node : XmlNode) : unit voption =
        if named expectedName node && node.HasChildNodes then
            ValueSome ()
        else
            ValueNone

    let (|OneChildNode|_|) (expectedName : string) (node : XmlNode) : XmlNode option =
        if named expectedName node && node.HasChildNodes && node.ChildNodes.Count = 1 then
            Some (node.FirstChild)
        else
            None

    let (|NoChildrenNode|_|) (node : XmlNode) : string option =
        match node.NodeType with
        | XmlNodeType.Text
        | XmlNodeType.CDATA when not (System.String.IsNullOrWhiteSpace node.Value) -> Some node.Value
        | _ -> None

    [<return : Struct>]
    let (|NamedNoChildren|_|) (name : string) (node : XmlNode) : unit voption =
        if node.HasChildNodes then ValueNone
        elif named name node then ValueSome ()
        else ValueNone

    [<return : Struct>]
    let (|Int64|_|) (s : string) : int64 voption =
        match System.Int64.TryParse s with
        | false, _ -> ValueNone
        | true, v -> ValueSome v

    [<return : Struct>]
    let (|Int|_|) (s : string) : int voption =
        match System.Int32.TryParse s with
        | false, _ -> ValueNone
        | true, v -> ValueSome v
