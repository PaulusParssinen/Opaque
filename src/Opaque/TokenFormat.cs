namespace Opaque;

/// <summary>
/// Identifies the token suite: the cipher, the token layout and the payload encoding.
/// Stored as the first, authenticated byte of every token so that a token produced by one encoder fails when decoded by another.
/// </summary>
/// <remarks>
/// 0x00 and 0xFF are reserved and never produced, so tokens carrying them are always rejected.
/// A new cipher, layout or encoding requires a new value; existing values never change meaning.
/// </remarks>
internal enum TokenFormat : byte
{
    Raw = 0x01,
    AsnDer = 0x02,
    Json = 0x03,
}
