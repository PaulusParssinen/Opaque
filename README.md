# Opaque [![NuGet](https://img.shields.io/nuget/v/Opaque.svg)](https://www.nuget.org/packages/Opaque/)

A .NET library to encode opaque tokens. Inspired by https://github.com/ssoready/hyrumtoken

Tokens are encrypted and authenticated with ChaCha20-Poly1305, so clients can neither read nor forge them.

## Encoders

| Encoder            | Payload   | Notes                                                                          |
| ------------------ | --------- | ------------------------------------------------------------------------------ |
| `AsnTokenEncoder`  | ASN.1 DER | Recommended. Compact, deterministic, trimming and AOT safe.                    |
| `JsonTokenEncoder` | JSON      | Convenient for many. Use the `JsonTypeInfo<T>` overloads for trimming and AOT. |
| `SecretBox`        | Raw       | Bring your own encoding.                                                       |

```csharp
record Cursor(long Id) : IAsnToken<Cursor>
{
    public static void Write(AsnWriter writer, Cursor value) => writer.WriteInteger(value.Id);
    public static Cursor Read(AsnReader reader) => new(reader.TryReadInt64(out long id) ? id : throw new AsnContentException());
}

Span<byte> token = stackalloc byte[64];
int length = AsnTokenEncoder.Encode(key, new Cursor(1033), token);

if (AsnTokenEncoder.TryDecode(key, token[..length], out Cursor? cursor)) 
{ /* ... */ }
```

## Token format

```
Format (1 byte) || Nonce (12 bytes) || Ciphertext || Tag (16 bytes)
```

The format byte identifies the encoder and is authenticated, so a token only decodes with the encoder that produced it.
Tokens are at most 16 KiB.

## Key usage

Nonces are random 96-bit values. Keep it below roughly 2³² tokens per key, and use separate keys for tokens with different purposes.

Opaque is intentionally minimal. For a more mature, interoperable format with per-token key derivation, consider [PASETO](https://paseto.io) `v4.local`.
