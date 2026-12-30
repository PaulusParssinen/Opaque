using System.Formats.Asn1;

namespace Opaque.Tests;

internal sealed record Cursor(long Id, string Name) : IAsnToken<Cursor>
{
    public static void Write(AsnWriter writer, Cursor value)
    {
        using (writer.PushSequence())
        {
            writer.WriteInteger(value.Id);
            writer.WriteCharacterString(UniversalTagNumber.UTF8String, value.Name);
        }
    }

    public static Cursor Read(AsnReader reader)
    {
        AsnReader sequence = reader.ReadSequence();
        if (!sequence.TryReadInt64(out long id)) throw new AsnContentException();
        string name = sequence.ReadCharacterString(UniversalTagNumber.UTF8String);
        sequence.ThrowIfNotEmpty();
        return new Cursor(id, name);
    }
}

internal sealed record CursorId(long Id) : IAsnToken<CursorId>
{
    public static void Write(AsnWriter writer, CursorId value) => writer.WriteInteger(value.Id);

    public static CursorId Read(AsnReader reader) => reader.TryReadInt64(out long id) ? new CursorId(id) : throw new AsnContentException();
}

internal sealed record CursorIdWithTrailingData(long Id) : IAsnToken<CursorIdWithTrailingData>
{
    public static void Write(AsnWriter writer, CursorIdWithTrailingData value)
    {
        writer.WriteInteger(value.Id);
        writer.WriteNull();
    }

    public static CursorIdWithTrailingData Read(AsnReader reader) => throw new NotSupportedException();
}

public class AsnTokenTests
{
    private static ReadOnlySpan<byte> Key => "TESTINGKEY123456TESTINGKEY123456"u8;

    [Test]
    public async Task EncodeAndDecode_Sequence_Succeeds()
    {
        Span<byte> buffer = stackalloc byte[128];
        var value = new Cursor(Id: 1033, Name: "Bar");

        int bytesWritten = AsnTokenEncoder.Encode(Key, value, buffer);
        bool success = AsnTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), out Cursor? decodedValue);

        await Assert.That(success).IsTrue();
        await Assert.That(decodedValue).IsEqualTo(value);
    }

    [Test]
    public async Task TryDecode_TrailingData_ReturnsFalse()
    {
        Span<byte> buffer = stackalloc byte[128];

        int bytesWritten = AsnTokenEncoder.Encode(Key, new CursorIdWithTrailingData(1033), buffer);
        bool success = AsnTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), out CursorId? _);

        await Assert.That(success).IsFalse();
    }

    [Test]
    public async Task TryDecode_JsonToken_ReturnsFalse()
    {
        Span<byte> buffer = stackalloc byte[128];

        int bytesWritten = JsonTokenEncoder.Encode(Key, 1033L, TestJsonContext.Default.Int64, buffer);
        bool success = AsnTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), out CursorId? _);

        await Assert.That(success).IsFalse();
    }

    [Test]
    public async Task JsonTryDecode_AsnToken_ReturnsFalse()
    {
        Span<byte> buffer = stackalloc byte[128];

        int bytesWritten = AsnTokenEncoder.Encode(Key, new CursorId(1033), buffer);
        bool success = JsonTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), TestJsonContext.Default.Int64, out long _);

        await Assert.That(success).IsFalse();
    }
}
