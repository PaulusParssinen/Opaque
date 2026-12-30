namespace Opaque.Tests;

public class SecretBoxTests
{
    private static readonly byte[] Key = "TESTINGKEY123456TESTINGKEY123456"u8.ToArray();

    [Test]
    public async Task Tokens_StartWithFormatByte()
    {
        byte[] buffer = new byte[128];

        SecretBox.Seal(Key, "raw"u8, buffer);
        await Assert.That(buffer[0]).IsEqualTo((byte)0x01);

        AsnTokenEncoder.Encode(Key, new CursorId(1033), buffer);
        await Assert.That(buffer[0]).IsEqualTo((byte)0x02);

        JsonTokenEncoder.Encode(Key, 1033L, TestJsonContext.Default.Int64, buffer);
        await Assert.That(buffer[0]).IsEqualTo((byte)0x03);
    }

    [Test]
    public async Task Seal_AtMaxTokenSize_Succeeds()
    {
        byte[] plaintext = new byte[SecretBox.MaxTokenSizeInBytes - SecretBox.OverheadInBytes];
        byte[] token = new byte[SecretBox.MaxTokenSizeInBytes];
        byte[] decrypted = new byte[plaintext.Length];

        int bytesWritten = SecretBox.Seal(Key, plaintext, token);

        await Assert.That(bytesWritten).IsEqualTo(SecretBox.MaxTokenSizeInBytes);
        await Assert.That(SecretBox.TryUnseal(Key, token, decrypted)).IsTrue();
    }

    [Test]
    public async Task Seal_AboveMaxTokenSize_Throws()
    {
        byte[] plaintext = new byte[SecretBox.MaxTokenSizeInBytes - SecretBox.OverheadInBytes + 1];
        byte[] token = new byte[SecretBox.MaxTokenSizeInBytes + 1];

        await Assert.That(() => SecretBox.Seal(Key, plaintext, token)).Throws<ArgumentException>();
    }
}
