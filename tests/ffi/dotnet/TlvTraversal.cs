// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Threading.Tasks;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static TException ExpectTlvFailure<TException>(Action operation) where TException : Exception
    {
        try { operation(); }
        catch (TException error) { return error; }
        throw new InvalidOperationException($"Expected {typeof(TException).Name}.");
    }

    private static void CheckTlvTraversal(bool enabled, bool full)
    {
        const TlvProfile der = TlvProfile.Der;
        var limits = new ParseLimits(32, 16, 8, 4, 0);
        byte[] input = [0x30, 4, 4, 2, 0x41, 0x42, 5, 0];
        if (!full)
            RequireUnsupported(() => new TlvStream(der, limits).Dispose());
        if (!enabled)
        {
            RequireUnsupported(() => Tlv.ReadElements(der, input, limits).MoveNext());
            RequireUnsupported(() => Tlv.ReadChildren(der, input.AsSpan(0, 6), limits).MoveNext());
            RequireUnsupported(() => Tlv.Walk(der, input, limits));
            return;
        }

        var roots = Tlv.ReadElements(der, input, limits);
        Require(roots.MoveNext() && roots.Current.Header.Number == 16 &&
            roots.Current.Encoded.SequenceEqual(input.AsSpan(0, 6)), "Wrong first root.");
        var children = Tlv.ReadChildren(der, roots.Current.Encoded, limits);
        Require(children.MoveNext() && children.Current.Header.Number == 4 &&
            children.Current.Value.SequenceEqual("AB"u8) &&
            input.AsSpan().Overlaps(children.Current.Value, out int offset) && offset == 4 &&
            !children.MoveNext(), "Child bytes should borrow the original input.");
        Require(roots.MoveNext() && roots.Current.Header.Number == 5 && !roots.MoveNext() &&
            !roots.MoveNext(), "Sibling traversal lost the final NULL.");
        RequireArgumentError(() => Tlv.ReadChildren(der, input, limits).MoveNext());
        RequireArgumentError(() => Tlv.ReadChildren(der, new byte[] { 5, 0 }, limits).MoveNext());
        RequireArgumentError(() => Tlv.ReadElements(der, new byte[] { 4, 1 }, limits).MoveNext());
        const TlvProfile padded = TlvProfile.Iso7816PadZeroFf;
        byte[] data = [0, 0xff, 0x53, 1, 1, 0, 0x53, 0, 0xff];
        int count = 0;
        foreach (var field in Tlv.ReadElements(padded, data, limits))
        {
            Require(field.Header.Tag[0] == 0x53 && field.Value.Length == 1 - count, "Root padding.");
            count++;
        }
        Require(count == 2, "Lost padded siblings.");
        RequireArgumentError(() => Tlv.ReadChildren(padded, new byte[] { 0xe1, 1, 0 }, limits).MoveNext());
        RequireOverflow(() =>
        {
            foreach (var field in Tlv.ReadElements(der, input, limits with { MaxElements = 1 })) { }
        });
        Tlv.Walk(der, input, limits);
        RequireOverflow(() => Tlv.Walk(der, input, limits with { MaxElements = 2 }));
        RequireArgumentError(() => Tlv.Walk(der, input.AsSpan(0, 7), limits));

        CheckTlvEvents(der, limits, input, full);
    }

    private static void CheckTlvEvents(TlvProfile der, ParseLimits limits, byte[] input, bool full)
    {
        int begins = 0, closes = 0, values = 0;
        bool Visit(TlvEvent item)
        {
            if (item.Kind == TlvEventKind.Begin)
            {
                Require(item.Offset == (nuint)(begins == 0 ? 0 : begins == 1 ? 2 : 6) &&
                    item.Depth == (nuint)(begins == 1 ? 1 : 0), "Wrong begin position.");
                Require(item.Header.Tag.SequenceEqual(item.Bytes[..1]) && item.Header.HeaderLength == 2 &&
                    item.Bytes.SequenceEqual(input.AsSpan((int)item.Offset, 2)), "Wrong header view.");
                begins++;
            }
            else if (item.Kind == TlvEventKind.Value)
            {
                Require(item.Depth == 1 && item.Offset == (nuint)(4 + values) &&
                    item.Bytes.SequenceEqual("AB"u8.Slice(values, item.Bytes.Length)), "Wrong value chunk.");
                values += item.Bytes.Length;
            }
            else
            {
                Require(item.Kind == TlvEventKind.Close && item.Bytes.IsEmpty &&
                    item.Offset == (nuint)(closes == 2 ? 8 : 6), "Wrong close.");
                closes++;
            }
            return true;
        }
        Tlv.Walk(der, input, limits, Visit);
        Require(begins == 3 && closes == 3 && values == 2, "Walk missed events.");
        int called = 0;
        ExpectTlvFailure<InvalidOperationException>(() =>
            Tlv.Walk(der, input, limits, _ => { called++; return false; }));
        Require(called == 1, "Rejected visitor continued.");
        if (!full) return;

        using var stream = new TlvStream(der, limits);
        begins = closes = values = 0;
        for (int i = 0; i < input.Length; ++i)
            Require(stream.AppendData(input.AsSpan(i, 1), Visit) == (i == 5 || i == 7),
                "Incorrect stream boundary.");
        stream.Finish();
        Require(begins == 3 && closes == 3 && values == 2, "Stream missed events.");
        RequireArgumentError(() => stream.AppendData(input));
        stream.Dispose();
        ExpectTlvFailure<ObjectDisposedException>(() => stream.AppendData(input));
        CheckTlvStreamErrors(der, limits, input);

        using var ber = new TlvStream(TlvProfile.Ber, limits);
        bool closed = false;
        Require(!ber.AppendData([0x30, 0x80, 5, 0, 0]), "Lost split BER terminator.");
        Require(ber.AppendData([0], item => closed = item.Kind == TlvEventKind.Close &&
            item.Bytes.SequenceEqual("\0\0"u8) && item.Offset == 4) && closed, "Missing BER terminator.");
        ber.Finish();
    }

    private static void CheckTlvStreamErrors(TlvProfile der, ParseLimits limits, byte[] input)
    {
        using var truncated = new TlvStream(der, limits);
        Require(!truncated.AppendData(input.AsSpan(0, 7)), "Lost partial header.");
        RequireArgumentError(truncated.Finish);
        RequireArgumentError(() => truncated.AppendData([0]));
        using var limited = new TlvStream(der, limits with { MaxInput = 7 });
        RequireOverflow(() => limited.AppendData(input));
        RequireOverflow(limited.Finish);
        using var rejected = new TlvStream(der, limits);
        var visitorError = new FormatException("Visitor error.");
        var caught = ExpectTlvFailure<FormatException>(() =>
            rejected.AppendData(input, _ =>
            {
                ExpectTlvFailure<InvalidOperationException>(rejected.Dispose);
                ExpectTlvFailure<InvalidOperationException>(rejected.Finish);
                ExpectTlvFailure<InvalidOperationException>(() => rejected.AppendData(input));
                // A visitor waiting for a worker must never deadlock the reader.
                Task.Run(() => ExpectTlvFailure<InvalidOperationException>(rejected.Finish))
                    .WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
                throw visitorError;
            }));
        Require(ReferenceEquals(visitorError, caught), "Visitor error was replaced.");
        ExpectTlvFailure<InvalidOperationException>(rejected.Finish);
    }
}
