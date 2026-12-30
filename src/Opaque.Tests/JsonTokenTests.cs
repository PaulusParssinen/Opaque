using System.Text.Json.Serialization;
using TUnit.Assertions.Enums;

namespace Opaque.Tests;

internal sealed record FooBar(string Foo);

[JsonSerializable(typeof(FooBar))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(long))]
[JsonSerializable(typeof(string[]))]
internal sealed partial class TestJsonContext : JsonSerializerContext;

public class JsonTokenTests
{
    private static ReadOnlySpan<byte> Key => "TESTINGKEY123456TESTINGKEY123456"u8;

    [Test]
    public async Task EncodeAndDecode_SimpleObject_Succeeds()
    {
        Span<byte> buffer = stackalloc byte[128];
        var value = new FooBar(Foo: "Bar");

        int bytesWritten = JsonTokenEncoder.Encode(Key, value, TestJsonContext.Default.FooBar, buffer);
        bool success = JsonTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), TestJsonContext.Default.FooBar, out FooBar? decodedValue);

        await Assert.That(success).IsTrue();
        await Assert.That(decodedValue).IsEqualTo(value);
    }

    [Test]
    public async Task EncodeAndDecode_Integer_Succeeds()
    {
        Span<byte> buffer = stackalloc byte[128];
        int value = 1033;

        int bytesWritten = JsonTokenEncoder.Encode(Key, value, TestJsonContext.Default.Int32, buffer);
        bool success = JsonTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), TestJsonContext.Default.Int32, out int decodedValue);

        await Assert.That(success).IsTrue();
        await Assert.That(decodedValue).IsEqualTo(value);
    }

    [Test]
    public async Task EncodeAndDecode_Array_Succeeds()
    {
        Span<byte> buffer = stackalloc byte[128];
        string[] value = ["foo", "bar"];

        int bytesWritten = JsonTokenEncoder.Encode(Key, value, TestJsonContext.Default.StringArray, buffer);
        bool success = JsonTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), TestJsonContext.Default.StringArray, out string[]? decodedValue);

        await Assert.That(success).IsTrue();
        await Assert.That(decodedValue).IsEquivalentTo(value, StringComparer.Ordinal, CollectionOrdering.Matching);
    }

    [Test]
    public async Task TryDecode_AuthenticatedNonJsonPayload_ReturnsFalse()
    {
        Span<byte> buffer = stackalloc byte[128];

        int bytesWritten = SecretBox.Seal(Key, "not json"u8, buffer, TokenFormat.Json);
        bool success = JsonTokenEncoder.TryDecode(Key, buffer.Slice(0, bytesWritten), TestJsonContext.Default.FooBar, out FooBar? _);

        await Assert.That(success).IsFalse();
    }
}
