// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Record format declared by a CBEFF header.</summary>
public enum PivCbeffFormat : uint
{
    /// <summary>Unrecognized combination of identifiers.</summary>
    Unknown = NativeConstants.PivCbeffFormatUnknown,
    /// <summary>Fingerprint image.</summary>
    FingerprintImage = NativeConstants.PivCbeffFingerprintImage,
    /// <summary>Fingerprint minutiae template.</summary>
    FingerprintTemplate = NativeConstants.PivCbeffFingerprintTemplate,
    /// <summary>Iris image.</summary>
    IrisImage = NativeConstants.PivCbeffIrisImage,
    /// <summary>Facial image.</summary>
    FaceImage = NativeConstants.PivCbeffFaceImage
}

/// <summary>Borrowed sections of a version 3 CBEFF container. Signature verification is separate.</summary>
public readonly unsafe ref struct PivCbeff
{
    [InlineArray(HostConstants.PivCbeffEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Header and record in their original encoding.</summary>
    public ReadOnlySpan<byte> SignedContent { get; }
    /// <summary>Biometric data block, possibly encrypted.</summary>
    public ReadOnlySpan<byte> Record { get; }
    /// <summary>Signature block as supplied.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>25-byte Federal Agency Smart Credential Number in the header.</summary>
    public ReadOnlySpan<byte> Fascn { get; }

    private PivCbeff(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        SignedContent = ParsedFields.Field(input, row, 0);
        Record = ParsedFields.Field(input, row, 2);
        Signature = ParsedFields.Field(input, row, 4);
        Fascn = ParsedFields.Field(input, row, 6);
    }

    /// <summary>Read a complete BC value from a stable input buffer.</summary>
    /// <param name="encoded">Complete value bytes of the BC field, including the CBEFF header.</param>
    /// <returns>Borrowed signed data, biometric record and signature. Check the signature before use.</returns>
    public static PivCbeff Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_cbeff_read(new(data, encoded.Length),
                output, (nuint)row.Length), "a complete BC value");
        return new PivCbeff(encoded, row);
    }
}

/// <summary>Checked header fields with creator text borrowed from the input.</summary>
public readonly unsafe ref struct PivCbeffMetadata
{
    [InlineArray(HostConstants.PivCbeffMetadataEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Printable creator bytes excluding the terminator.</summary>
    public ReadOnlySpan<byte> Creator { get; }
    /// <summary>Registered format owner.</summary>
    public ushort FormatOwner { get; }
    /// <summary>Record format under that owner.</summary>
    public ushort FormatType { get; }
    /// <summary>Biometric type mask.</summary>
    public uint BiometricType { get; }
    /// <summary>Processing level.</summary>
    public byte DataType { get; }
    /// <summary>Signed quality value from -2 to 100.</summary>
    public int Quality { get; }
    /// <summary>Whether the security options mark the record as encrypted.</summary>
    public bool Encrypted { get; }
    /// <summary>Creation time in UTC.</summary>
    public DateTimeOffset Created { get; }
    /// <summary>Start of biometric validity in UTC.</summary>
    public DateTimeOffset ValidFrom { get; }
    /// <summary>End of biometric validity in UTC. Credential expiration is separate.</summary>
    public DateTimeOffset ValidUntil { get; }

    private PivCbeffMetadata(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Creator = ParsedFields.Field(input, row, 0);
        FormatOwner = checked((ushort)row[2]);
        FormatType = checked((ushort)row[3]);
        BiometricType = checked((uint)row[4]);
        DataType = checked((byte)row[5]);
        Quality = row[6] <= 102 ? (int)row[6] - 2 : throw new InvalidOperationException("Invalid native quality.");
        Encrypted = row[7] != 0;
        Created = ParsedFields.Utc(row[8..]);
        ValidFrom = ParsedFields.Utc(row[14..]);
        ValidUntil = ParsedFields.Utc(row[20..]);
    }

    /// <summary>Read the metadata of a complete BC value from a stable input buffer.</summary>
    /// <param name="encoded">Complete value bytes of the BC field, including the CBEFF header.</param>
    /// <returns>CBEFF metadata describing the record and its encoding.</returns>
    public static PivCbeffMetadata Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_cbeff_metadata_read(new(data, encoded.Length),
                output, (nuint)row.Length), "the metadata of a complete BC value");
        return new PivCbeffMetadata(encoded, row);
    }

    /// <summary>Classify the header identifiers independently of the record contents.</summary>
    /// <returns>Recognized biometric format or Unknown for an unmatched tuple.</returns>
    public PivCbeffFormat IdentifyFormat() => IdentifyFormat(FormatOwner, FormatType, BiometricType, DataType);

    /// <summary>Classify an SP 800-76-2 Table 15 tuple. An unrecognized tuple returns Unknown.</summary>
    /// <param name="owner">Registered CBEFF format owner.</param>
    /// <param name="type">Record format assigned by the owner.</param>
    /// <param name="biometricType">Biometric modality encoded in the header.</param>
    /// <param name="dataType">CBEFF data type from the same header.</param>
    /// <returns>Recognized biometric format or Unknown for an unmatched tuple.</returns>
    public static PivCbeffFormat IdentifyFormat(ushort owner, ushort type, uint biometricType, byte dataType)
    {
        NativeAbi.CheckAbi();
        PivCbeffFormat format;
        FfiStatus.Check(NativeCrypto.TC_FFI_piv_cbeff_format_identify(owner, type, biometricType, dataType,
            &format), "CBEFF format");
        return format;
    }
}

/// <summary>Structural fields of a PIV fingerprint template.</summary>
public readonly unsafe ref struct PivFingerprint
{
    [InlineArray(HostConstants.PivFingerprintEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Complete borrowed record.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Product owner identifier.</summary>
    public ushort ProductOwner { get; }
    /// <summary>Product type identifier.</summary>
    public ushort ProductType { get; }
    /// <summary>Capture equipment identifier and compliance bits.</summary>
    public ushort CaptureEquipment { get; }
    /// <summary>Image width in pixels.</summary>
    public ushort Width { get; }
    /// <summary>Image height in pixels.</summary>
    public ushort Height { get; }
    /// <summary>Number of finger views.</summary>
    public byte ViewCount { get; }

    private PivFingerprint(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Encoded = input;
        ProductOwner = checked((ushort)row[0]);
        ProductType = checked((ushort)row[1]);
        CaptureEquipment = checked((ushort)row[2]);
        Width = checked((ushort)row[3]);
        Height = checked((ushort)row[4]);
        ViewCount = checked((byte)row[5]);
    }

    /// <summary>Read an INCITS 378 minutiae record from a stable input buffer.</summary>
    /// <param name="encoded">One complete INCITS 378 record.</param>
    /// <returns>Minutiae record fields backed by the original bytes.</returns>
    public static PivFingerprint Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_fingerprint_read(new(data, encoded.Length),
                output, (nuint)row.Length), "an INCITS 378 minutiae record");
        return new PivFingerprint(encoded, row);
    }
}

/// <summary>Facial record checked against the selected profile.</summary>
public readonly unsafe ref struct PivFace
{
    [InlineArray(HostConstants.PivFaceEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Complete borrowed record.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Profile used for every image.</summary>
    public PivObjectProfile Profile { get; }
    /// <summary>Number of validated image blocks.</summary>
    public ushort ImageCount { get; }

    private PivFace(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, PivObjectProfile profile)
    {
        Encoded = input;
        Profile = profile;
        ImageCount = checked((ushort)row[0]);
    }

    /// <summary>Read an INCITS 385 facial record from a stable input buffer.</summary>
    /// <param name="encoded">One complete INCITS 385 record.</param>
    /// <param name="profile">Rules for checking the facial record metadata.</param>
    /// <returns>A view over the record and its images.</returns>
    public static PivFace Read(ReadOnlySpan<byte> encoded, PivObjectProfile profile)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_face_read(new(data, encoded.Length),
                profile, output, (nuint)row.Length), "an INCITS 385 facial record");
        return new PivFace(encoded, row, profile);
    }

    /// <summary>Recheck the record and borrow the image at a zero-based index.</summary>
    /// <param name="index">Zero-based image position within the record.</param>
    /// <returns>Image bytes and metadata borrowed from the record.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The image position is negative.</exception>
    public PivFaceImage GetImage(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        return PivFaceImage.Read(Encoded, Profile, index);
    }
}

/// <summary>Image bytes and descriptive fields from a facial record.</summary>
public readonly unsafe ref struct PivFaceImage
{
    [InlineArray(HostConstants.PivFaceImageEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Borrowed encoded image bytes.</summary>
    public ReadOnlySpan<byte> Image { get; }
    /// <summary>Number of feature points.</summary>
    public ushort FeatureCount { get; }
    /// <summary>Image width in pixels.</summary>
    public ushort Width { get; }
    /// <summary>Image height in pixels.</summary>
    public ushort Height { get; }
    /// <summary>Capture device type.</summary>
    public ushort DeviceType { get; }
    /// <summary>Image quality field.</summary>
    public ushort Quality { get; }
    /// <summary>Facial image type.</summary>
    public byte ImageType { get; }
    /// <summary>Image data encoding.</summary>
    public byte Encoding { get; }
    /// <summary>Color space code.</summary>
    public byte ColorSpace { get; }
    /// <summary>Image source type.</summary>
    public byte SourceType { get; }

    private PivFaceImage(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Image = ParsedFields.Field(input, row, 0);
        FeatureCount = checked((ushort)row[2]);
        Width = checked((ushort)row[3]);
        Height = checked((ushort)row[4]);
        DeviceType = checked((ushort)row[5]);
        Quality = checked((ushort)row[6]);
        ImageType = checked((byte)row[7]);
        Encoding = checked((byte)row[8]);
        ColorSpace = checked((byte)row[9]);
        SourceType = checked((byte)row[10]);
    }

    internal static PivFaceImage Read(ReadOnlySpan<byte> encoded, PivObjectProfile profile, int index)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_face_image_read(new(data, encoded.Length),
                profile, (nuint)index, output, (nuint)row.Length), "a facial image block");
        return new PivFaceImage(encoded, row);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cbeff_read(NativeBytes encoded,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cbeff_metadata_read(NativeBytes encoded,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cbeff_format_identify(uint owner, uint type, uint biometricType,
        uint dataType, PivCbeffFormat* format);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_fingerprint_read(NativeBytes encoded,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_face_read(NativeBytes encoded, PivObjectProfile profile,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_face_image_read(NativeBytes encoded, PivObjectProfile profile, nuint index,
        nuint* layout, nuint capacity);
}
