using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Opaque;

/// <summary>
/// Encodes values as encrypted and authenticated opaque tokens using ASN.1 DER encoding.
/// </summary>
public static class AsnTokenEncoder
{
    /// <inheritdoc cref="JsonTokenEncoder.IsSupported"/>
    public static bool IsSupported => ChaCha20Poly1305.IsSupported;

    /// <summary>
    /// Encodes and encrypts a value into a byte array as an opaque token.
    /// </summary>
    /// <typeparam name="T">The type of the value to encode.</typeparam>
    /// <param name="key">The encryption key.</param>
    /// <param name="value">The value to encode.</param>
    /// <param name="output">The output buffer to write the encoded data to.</param>
    /// <returns>The number of bytes written into <paramref name="output"/> buffer.</returns>
    /// <exception cref="ArgumentException">The specified <paramref name="output"/> buffer is too small.</exception>
    public static int Encode<T>(ReadOnlySpan<byte> key, T value, Span<byte> output) where T : IAsnToken<T>
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        T.Write(writer, value);

        int plaintextLength = writer.GetEncodedLength();
        if (output.Length < plaintextLength + SecretBox.OverheadInBytes)
        {
            throw new ArgumentException("The specified output buffer is too small.", nameof(output));
        }

        // Encode directly into the ciphertext position so that SecretBox encrypts it in place.
        Span<byte> plaintext = output.Slice(SecretBox.PayloadOffset, plaintextLength);
        writer.Encode(plaintext);

        return SecretBox.Seal(key, plaintext, output, TokenFormat.AsnDer);
    }

    /// <summary>
    /// Attempts to decrypt and decode a value from an "opaque" byte array.
    /// </summary>
    /// <typeparam name="T">The type of the value to decode.</typeparam>
    /// <param name="key">The decryption key.</param>
    /// <param name="input">The input buffer containing the encoded data.</param>
    /// <param name="value">When this method returns, contains the decoded value, or <see langword="default"/> if decoding fails.</param>
    /// <returns><see langword="true"/> if decryption, authentication and decoding are successful; otherwise, <see langword="false"/>.</returns>
    public static bool TryDecode<T>(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, [NotNullWhen(true)] out T? value) where T : IAsnToken<T>
    {
        value = default;

        if (!SecretBox.IsPlausibleToken(input, TokenFormat.AsnDer)) return false;

        byte[] plaintext = new byte[input.Length - SecretBox.OverheadInBytes];
        if (!SecretBox.TryUnseal(key, input, plaintext, TokenFormat.AsnDer)) return false;

        try
        {
            var reader = new AsnReader(plaintext, AsnEncodingRules.DER);
            T decoded = T.Read(reader);

            if (reader.HasData) return false; // Trailing data.

            value = decoded;
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
