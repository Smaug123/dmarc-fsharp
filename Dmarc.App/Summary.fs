namespace Dmarc.App

open Dmarc

type Summary =
    {
        Messages : int64
        DmarcFailures : int64
        DkimFailures : int64
        SpfFailures : int64
        Quarantined : int64
        Rejected : int64
    }

    member this.Passed = this.Messages - this.DmarcFailures
    member this.NoAction = this.Messages - this.Quarantined - this.Rejected

[<RequireQualifiedAccess>]
module Summary =
    let ofRecords (records : Record seq) =
        let empty =
            {
                Messages = 0L
                DmarcFailures = 0L
                DkimFailures = 0L
                SpfFailures = 0L
                Quarantined = 0L
                Rejected = 0L
            }

        (empty, records)
        ||> Seq.fold (fun totals record ->
            let policy = record.Row.Policy
            let dkim = policy.Dkim = DmarcResult.Fail
            let spf = policy.Spf = DmarcResult.Fail

            let add condition n =
                if condition then
                    Checked.(+) n (int64 record.Row.Count)
                else
                    n

            {
                Messages = add true totals.Messages
                DmarcFailures = add (dkim && spf) totals.DmarcFailures
                DkimFailures = add dkim totals.DkimFailures
                SpfFailures = add spf totals.SpfFailures
                Quarantined = add (policy.Disposition = Disposition.Quarantine) totals.Quarantined
                Rejected = add (policy.Disposition = Disposition.Reject) totals.Rejected
            }
        )
