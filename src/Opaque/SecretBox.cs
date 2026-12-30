using System.Security.Cryptography;

namespace Opaque;

/// <summary>
/// Provides authenticated encryption of arbitrary data using ChaCha20-Poly1305.
/// </summary>
public static class SecretBox
{
    private const int FormatSizeInBytes = 1;
    private const int NonceSizeInBytes = 12;
    private const int TagSizeInBytes = 16;

    private const int NonceOffset = FormatSizeInBytes;
    internal const int PayloadOffset = NonceOffset + NonceSizeInBytes;

    /// <summary>
    /// The number of bytes required in addition to the plaintext length.
    /// <para/>
    /// <code>
    /// Format (1 byte) || Nonce (12 bytes) || Ciphertext || Tag (16 bytes)
    /// </code>
    /// </summary>
    public static readonly int OverheadInBytes = FormatSizeInBytes + NonceSizeInBytes + TagSizeInBytes;

    /// <summary>
    /// The maximum size of a token, including <see cref="OverheadInBytes"/>. Larger inputs are rejected before any work is done.
    /// </summary>
    public static readonly int MaxTokenSizeInBytes = 16 * 1024;

    /// <summary>
    /// Encrypts plaintext using ChaCha20-Poly1305 and writes the result to the <paramref name="output"/> buffer.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <param name="output">The buffer to write the token to.</param>
    /// <exception cref="ArgumentException">The specified <paramref name="output"/> buffer is too small, or the token would exceed <see cref="MaxTokenSizeInBytes"/>.</exception>
    /// <exception cref="CryptographicException">Specified <paramref name="key"/> is not a valid size for the encryption algorithm.</exception>
    /// <returns>The number of bytes written into <paramref name="output"/> buffer.</returns>
    public static int Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, Span<byte> output)
        => Seal(key, plaintext, output, TokenFormat.Raw);

    internal static int Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, Span<byte> output, TokenFormat format)
    {
        int tokenLength = plaintext.Length + OverheadInBytes;
        if (tokenLength > MaxTokenSizeInBytes)
        {
            throw new ArgumentException($"The token would exceed the maximum size of {MaxTokenSizeInBytes} bytes.", nameof(plaintext));
        }

        if (output.Length < tokenLength)
        {
            throw new ArgumentException("The specified output buffer is too small.", nameof(output));
        }

        using var chaCha20Poly1305 = new ChaCha20Poly1305(key);

        Span<byte> formatByte = output.Slice(0, FormatSizeInBytes);
        formatByte[0] = (byte)format;

        // We store the random nonce alongside the encrypted message. We're okay with birthday-bound collision probability.
        Span<byte> nonce = output.Slice(NonceOffset, NonceSizeInBytes);
        RandomNumberGenerator.Fill(nonce);

        Span<byte> ciphertext = output.Slice(PayloadOffset, plaintext.Length);
        Span<byte> tag = output.Slice(PayloadOffset + plaintext.Length, TagSizeInBytes);

        chaCha20Poly1305.Encrypt(nonce, plaintext, ciphertext, tag, associatedData: formatByte);

        return tokenLength;
    }

    /// <summary>
    /// Attempts to decrypt and authenticate ciphertext using ChaCha20-Poly1305.
    /// </summary>
    /// <param name="key">The decryption key.</param>
    /// <param name="input">The input buffer containing the encrypted data, including nonce and tag.</param>
    /// <param name="output">The output buffer to write the decrypted plaintext to.</param>
    /// <returns><see langword="true"/> if decryption and authentication are successful; otherwise, <see langword="false"/>.</returns>
    public static bool TryUnseal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, Span<byte> output)
        => TryUnseal(key, input, output, TokenFormat.Raw);

    internal static bool TryUnseal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, Span<byte> output, TokenFormat format)
    {
        if (!IsPlausibleToken(input, format))
        {
            return false;
        }

        int cipherTextLength = input.Length - OverheadInBytes;
        if (output.Length < cipherTextLength)
        {
            return false;
        }

        using var chaCha20Poly1305 = new ChaCha20Poly1305(key);

        ReadOnlySpan<byte> formatByte = input.Slice(0, FormatSizeInBytes);
        ReadOnlySpan<byte> nonce = input.Slice(NonceOffset, NonceSizeInBytes);
        ReadOnlySpan<byte> ciphertext = input.Slice(PayloadOffset, cipherTextLength);
        ReadOnlySpan<byte> tag = input.Slice(PayloadOffset + cipherTextLength, TagSizeInBytes);

        try
        {
            chaCha20Poly1305.Decrypt(nonce, ciphertext, tag, output.Slice(0, cipherTextLength), associatedData: formatByte);
            return true;
        }
        catch (CryptographicException)
        {
            return false; // Authentication failed.
        }
    }

    /// <summary>
    /// Checks the length and format byte of <paramref name="input"/> so callers can reject it before allocating.
    /// </summary>
    internal static bool IsPlausibleToken(ReadOnlySpan<byte> input, TokenFormat format)
        => input.Length >= OverheadInBytes && input.Length <= MaxTokenSizeInBytes && input[0] == (byte)format;
}
