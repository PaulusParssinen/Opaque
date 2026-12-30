using System.Formats.Asn1;

namespace Opaque;

/// <summary>
/// Defines how a type is written to and read from ASN.1 DER for use with <see cref="AsnTokenEncoder"/>.
/// </summary>
/// <typeparam name="TSelf">The implementing type.</typeparam>
public interface IAsnToken<TSelf> where TSelf : IAsnToken<TSelf>
{
    /// <summary>
    /// Writes <paramref name="value"/> to <paramref name="writer"/>.
    /// </summary>
    /// <param name="writer">The DER writer.</param>
    /// <param name="value">The value to write.</param>
    static abstract void Write(AsnWriter writer, TSelf value);

    /// <summary>
    /// Reads a value from <paramref name="reader"/>.
    /// </summary>
    /// <param name="reader">The DER reader.</param>
    /// <returns>The decoded value.</returns>
    /// <exception cref="AsnContentException">The encoded data is not valid for <typeparamref name="TSelf"/>.</exception>
    static abstract TSelf Read(AsnReader reader);
}
