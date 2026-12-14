// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Threading.Tasks;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckTwicCcl(bool full)
    {
        byte[] fascn = new byte[25];
        byte[] row = "00000000000000000000000000000000000000000000000000,01Jan2025\n"u8.ToArray();
        RequireArgumentError(() => TwicCcl.Contains(row, fascn, -1));
        if (!full)
        {
            RequireUnsupported(() => TwicCcl.Read(row.AsSpan(0, 60)));
            RequireUnsupported(() => new TwicCclStream(61, 1));
            RequireUnsupported(() => new TwicCclIndex(fascn, 1));
            RequireUnsupported(() => new TwicCclIndex(1, 1, _ => fascn));
            RequireUnsupported(() => new TwicCclStore(2, 1));
            RequireUnsupported(() => TwicCcl.Contains(row, fascn, 1));
            RequireUnsupported(() => TwicCcl.IsFresh(1, 1, 1, 0, 1));
            return;
        }

        CheckTwicCclImport();
        Require(TwicCcl.Contains(row, fascn, 1), "CCL match missing.");
        RequireOverflow(() => TwicCcl.Contains(row, fascn, 0));
        RequireArgumentError(() => TwicCcl.Contains(row, new byte[24], 1));
        RequireArgumentError(() => TwicCcl.Contains(default, fascn, 1));
        RequireArgumentError(() => TwicCcl.Contains([..row, .."bad\n"u8], fascn, 2));
        fascn[24] = 1;
        Require(!TwicCcl.Contains(row, fascn, 1), "CCL false match.");
        const ulong publication = 1UL << 40;
        Require(TwicCcl.IsFresh(publication, publication, publication + 2, 2, publication),
                "CCL freshness boundary rejected.");
        Require(!TwicCcl.IsFresh(1, 1, publication + 1, 2, 1), "CCL age truncated.");
        Require(!TwicCcl.IsFresh(1, 1, 1, 0, 2), "CCL rollback accepted.");
        RequireArgumentError(() => TwicCcl.IsFresh(2, 1, 3, 2, 0));
        RequireArgumentError(() => TwicCcl.IsFresh(1, 3, 2, 2, 0));
    }

    private static void CheckTwicCclImport()
    {
        static void Expect<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new InvalidOperationException($"Expected {typeof(T).Name}.");
        }
        byte[] first = new byte[25], second = new byte[25];
        Array.Fill(first, (byte)0x11);
        Array.Fill(second, (byte)0x22);
        byte[] image = [..first, ..second];
        byte[] line = "11111111111111111111111111111111111111111111111111,29Feb2024"u8.ToArray();
        byte[] csv = [..line, 13, 10, .."22222222222222222222222222222222222222222222222222,01Mar2024\n"u8];
        var record = TwicCcl.Read(line);
        Require(record.Fascn.SequenceEqual(first) && record.ListedOn == new DateOnly(2024, 2, 29), "CCL row.");
        RequireArgumentError(() => TwicCcl.Read(csv));
        RequireArgumentError(() => TwicCcl.Read([..line.AsSpan(0, 59), (byte)'3']));

        using var stream = new TwicCclStream((nuint)csv.Length, 2);
        int seen = 0;
        bool Visit(TwicCclRecord row)
        {
            if (!row.Fascn.SequenceEqual(image.AsSpan(seen * 25, 25)) ||
                row.ListedOn != new DateOnly(2024, 2, 29).AddDays(seen)) return false;
            ++seen;
            return true;
        }
        stream.AppendData(csv.AsSpan(0, 61), Visit);
        stream.AppendData(csv.AsSpan(61), Visit);
        stream.Finish();
        Require(seen == 2, "Split CRLF import.");
        stream.Dispose();
        Expect<ObjectDisposedException>(stream.Finish);
        using var reject = new TwicCclStream(123, 2);
        Expect<InvalidOperationException>(() => reject.AppendData(csv, _ => false));
        Expect<InvalidOperationException>(reject.Finish);
        Expect<InvalidOperationException>(() => reject.AppendData([], _ => true));
        using var reenter = new TwicCclStream(123, 2);
        Expect<InvalidOperationException>(() => reenter.AppendData(csv, _ => { reenter.Dispose(); return true; }));
        Expect<InvalidOperationException>(reenter.Finish);
        using var concurrent = new TwicCclStream(123, 2);
        concurrent.AppendData(csv, _ =>
        {
            // Waiting for a worker inside the visitor must not deadlock either thread.
            Task.Run(() =>
            {
                Expect<InvalidOperationException>(concurrent.Finish);
                Expect<InvalidOperationException>(() => concurrent.AppendData([], _ => true));
                Expect<InvalidOperationException>(concurrent.Dispose);
            }).WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            return true;
        });
        concurrent.Finish();
        using var partial = new TwicCclStream(123, 2);
        partial.AppendData(line, _ => true);
        RequireArgumentError(partial.Finish);
        using var byteLimited = new TwicCclStream((nuint)csv.Length - 1, 2);
        RequireOverflow(() => byteLimited.AppendData(csv, _ => true));
        using var limited = new TwicCclStream(123, 1);
        RequireOverflow(() => limited.AppendData(csv, _ => true));
        RequireOverflow(limited.Finish);

        RequireArgumentError(() => new TwicCclIndex([], 1));
        RequireArgumentError(() => new TwicCclIndex(first.AsSpan(1), 1));
        RequireArgumentError(() => new TwicCclIndex([..second, ..first], 2));
        RequireOverflow(() => new TwicCclIndex(image, 1));
        int calls = 0;
        ReadOnlyMemory<byte> Source(int i) { ++calls; return image.AsMemory(i * 25, 25); }
        RequireOverflow(() => new TwicCclIndex(int.MaxValue, 2, Source));
        Require(calls == 0, "Queried an over-budget source.");
        Expect<InvalidOperationException>(() => new TwicCclIndex(1, 1, _ => default));
        Expect<InvalidOperationException>(() => new TwicCclIndex(1, 1, _ => throw new FormatException()));
        using var packed = new TwicCclIndex(image, 2);
        using var sourced = new TwicCclIndex(2, 2, Source);
        Array.Clear(image);
        Require(packed.Contains(first, 2) && !packed.Contains(new byte[25], 2) &&
            sourced.Contains(second, 2) && calls == 2, "Index borrowed keys or retained callback.");
        RequireArgumentError(() => sourced.Contains(first.AsSpan(1), 2));
        RequireOverflow(() => sourced.Contains(second, 0));
        sourced.Dispose();
        Expect<ObjectDisposedException>(() => sourced.Contains(first, 2));

        RequireArgumentError(() => new TwicCclStore(0, 1));
        RequireArgumentError(() => new TwicCclStore(1, 0));
        using var store = new TwicCclStore(2, 2);
        Require(store.Acquire() is null, "Unexpected initial list.");
        RequireArgumentError(() => store.Prepare(0, first, 2, 1));
        RequireArgumentError(() => store.Prepare(2, first, 1, 2));
        RequireOverflow(() => store.Prepare(0, [..first, ..second, ..second], 1, 2));
        const ulong time = 1UL << 40;
        image = [..first, ..second];
        using var initial = store.Prepare(0, image, time, time + 1);
        Array.Clear(image);
        Require(initial.Publish(0), "Initial CCL publication.");
        Expect<ObjectDisposedException>(() => initial.Publish(1));
        using var reader = store.Acquire() ?? throw new InvalidOperationException("Missing CCL.");
        using var peer = store.Acquire() ?? throw new InvalidOperationException("Missing second reader.");
        Require(peer.Slot == reader.Slot && peer.Revision == reader.Revision, "Readers disagree on CCL revision.");
        RequireOverflow(() => reader.Contains(first, 0));
        Require(reader.Slot == 0 && reader.Revision == 1 && reader.PublishedAt == time && reader.ReceivedAt == time + 1 &&
            reader.Contains(first, 2), "Incorrect first CCL.");
        using (var rollback = store.Prepare(1, second, time - 1, time + 2))
            Expect<TwicCclStaleException>(() => rollback.Publish(1));
        using var next = store.Prepare(1, second, time + 2, time + 3);
        Require(!next.Publish(0) && next.Publish(1), "Wrong CCL revision check.");
        Expect<TwicCclStaleException>(() => reader.Contains(first, 2));
        RequireOverflow(() => store.Prepare(0, first, time + 4, time + 5));
        reader.Dispose();
        reader.Dispose();
        Expect<ObjectDisposedException>(() => reader.Contains(first, 2));
        Expect<TwicCclStaleException>(() => peer.Contains(first, 2));
        RequireOverflow(() => store.Prepare(0, first, time + 4, time + 5));
        peer.Dispose();
        using var abandoned = store.Prepare(0, first, time + 4, time + 5);
        abandoned.Dispose();
        Expect<ObjectDisposedException>(() => abandoned.Publish(2));
        using var current = store.Acquire() ?? throw new InvalidOperationException("Lost CCL.");
        using var pending = store.Prepare(0, first, time + 4, time + 5);
        store.Dispose();
        Expect<ObjectDisposedException>(() => pending.Publish(2));
        Expect<ObjectDisposedException>(() => store.Acquire());
        Require(current.Revision == 2 && !current.Contains(first, 2) && current.Contains(second, 2),
            "CCL slot reuse or disposal invalidated current reader.");
        current.Dispose();
        pending.Dispose();
    }
}
