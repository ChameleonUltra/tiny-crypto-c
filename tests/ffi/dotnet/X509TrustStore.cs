// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckTrustStore(bool available, ValidationTrust trust, byte[] leaf, DateTimeOffset at)
    {
        static void Closed(Action operation)
        {
            try { operation(); }
            catch (ObjectDisposedException) { return; }
            throw new InvalidOperationException("Used a closed store or lease.");
        }

        if (!available)
        {
            RequireUnsupported(() => new X509TrustStore(2, 16384));
            return;
        }

        CheckStoreRecords();
        RequireArgumentError(() => new X509TrustStore(0, 1));
        RequireArgumentError(() => new X509TrustStore(1, 0));
        using var small = new X509TrustStore(2, 1);
        RequireOverflow(() => small.Prepare(trust));
        using var store = new X509TrustStore(2, 16384);
        Require(store.Acquire() is null, "Unexpected initial publication.");
        using var first = store.Prepare(trust);
        using var update = store.Prepare(null);
        Require(store.Acquire() is null && first.Publish(0), "Initial publication failed.");
        Closed(() => first.Publish(1));
        Require(!update.Publish(0), "Stale writer replaced current trust.");
        update.Dispose();
        update.Dispose();
        Closed(() => update.Publish(1));

        using var old = store.Acquire() ?? throw new InvalidOperationException("Missing reader.");
        using var second = store.Acquire() ?? throw new InvalidOperationException("Missing second reader.");
        using var removal = store.Prepare(null);
        Require(old.Revision == 1 && removal.Publish(1), "Removal failed.");
        using var empty = store.Acquire() ?? throw new InvalidOperationException("Missing empty snapshot.");
        Require(empty.Revision == 2 && empty.CopyTrust() is null, "Unexpected trust after removal.");
        RequireOverflow(() => store.Prepare(trust));

        var copy = old.CopyTrust() ?? throw new InvalidOperationException("Lost retired snapshot.");
        Require(ReferenceEquals(copy, old.CopyTrust()), "Repeated reads copied the trust set.");
        var records = old.CopyRecords();
        Require(records.AnchorCount == 1 && records.CandidateCount == 2 && records.CrlCount == 2,
            "Retired snapshot lost records.");
        records.CopyAnchor(0)[0] ^= 1;
        Require(Validation.ValidateCertificate(leaf, copy, at).RevocationChecked, "Retired trust rejected.");
        old.Dispose();
        old.Dispose();
        Closed(() => old.CopyTrust());
        Closed(() => old.CopyRecords());
        RequireOverflow(() => store.Prepare(null));
        second.Dispose();
        using var reuse = store.Prepare(null);
        Require(!reuse.Publish(1) && reuse.Publish(2), "Stale retry or slot reuse failed.");
        Require(Validation.ValidateCertificate(leaf, copy, at).RevocationChecked, "Copy depended on slot.");
        empty.Dispose();
        using var pending = store.Prepare(trust);
        using var last = store.Acquire() ?? throw new InvalidOperationException("Missing final reader.");
        store.Dispose();
        Closed(() => pending.Publish(3));
        pending.Dispose();
        Closed(() => store.Acquire());
        Closed(() => store.Prepare(null));
        Require(last.CopyTrust() is null, "Store disposal invalidated a reader.");
    }

    private static void CheckStoreRecords()
    {
        using var store = new X509TrustStore(2, 8);
        RequireArgumentError(() => store.PrepareRecords(candidates: new ReadOnlyMemory<byte>[129]));
        RequireArgumentError(() => store.PrepareRecords(crls: new ReadOnlyMemory<byte>[129]));
        RequireArgumentError(() => store.PrepareRecords(anchors: new ReadOnlyMemory<byte>[33]));
        byte[] candidate = [1, 2, 3];
        using var initial = store.PrepareRecords(candidates: [candidate]);
        candidate[0] = 99;
        Require(initial.Publish(0), "Candidate-only publication failed.");
        using var first = store.Acquire() ?? throw new InvalidOperationException("No candidate snapshot.");
        var records = first.CopyRecords();
        Require(ReferenceEquals(records, first.CopyRecords()) && first.CopyTrust() is null &&
            records.AnchorCount == 0 && records.CandidateCount == 1 && records.CrlCount == 0 &&
            records.CopyCandidate(0)[0] == 1, "Unexpected candidate records.");
        records.CopyCandidate(0)[0] = 42;
        first.Dispose();

        using var evidence = store.PrepareRecords(crls: [new byte[] { 4, 5 }]);
        Require(evidence.Publish(1), "CRL-only publication failed.");
        using var second = store.Acquire() ?? throw new InvalidOperationException("No CRL snapshot.");
        var crls = second.CopyRecords();
        Require(second.CopyTrust() is null && crls.CrlCount == 1 && crls.CopyCrl(0)[1] == 5 &&
            crls.CandidateCount == 0 && crls.AnchorCount == 0, "Unexpected CRL records.");
        second.Dispose();

        using var clear = store.PrepareRecords();
        Require(clear.Publish(2), "Empty publication failed.");
        using var empty = store.Acquire() ?? throw new InvalidOperationException("Missing empty snapshot.");
        var none = empty.CopyRecords();
        Require(empty.CopyTrust() is null && none.AnchorCount == 0 && none.CandidateCount == 0 &&
            none.CrlCount == 0, "Empty snapshot retained records.");
        using var restore = store.PrepareRecords(records);
        Require(restore.Publish(3), "Candidate re-publication failed.");
        using var latest = store.Acquire() ?? throw new InvalidOperationException("No restored candidate.");
        Require(latest.CopyTrust() is null &&
            latest.CopyRecords().CopyCandidate(0).AsSpan().SequenceEqual(new byte[] { 1, 2, 3 }),
            "Candidate bytes changed during re-publication.");
    }
}
