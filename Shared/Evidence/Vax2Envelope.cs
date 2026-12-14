using System.Buffers.Binary;
using System.Security.Cryptography;

namespace VaxDrive.Shared.Evidence;

internal sealed record Vax2Evidence(int SchemaVersion, byte[] CollectorBuildDigest, byte[] Plaintext);

internal static class Vax2Envelope
{
    internal const int MaximumPlaintextBytes = 8 * 1024 * 1024;
    private const int HeaderSize = 76;
    private const int KeySize = 32;
    private const int TagSize = 16;
    private const byte RecipientOnlyProfile = 1;

    internal static bool HasMagic(ReadOnlySpan<byte> envelope) => envelope.StartsWith("VAX2"u8);

    internal static Guid ReadRecipientId(ReadOnlySpan<byte> envelope)
    {
        if (envelope.Length < HeaderSize || !HasMagic(envelope) ||
            envelope[4] != RecipientOnlyProfile || envelope[5] != 1)
            throw new CryptographicException("Unsupported VAX2 envelope.");

        return new Guid(envelope[6..22], bigEndian: true);
    }

    // VAX2 magic, profile, content hash algorithm, big-endian recipient GUID,
    // schema, build SHA-256, ciphertext size, wrapped key size and nonce.
    internal static byte[] Encrypt(ReadOnlySpan<byte> plaintext, Guid recipientId, RSA recipient,
        int schemaVersion, ReadOnlySpan<byte> collectorBuildDigest)
    {
        ValidateRecipient(recipientId, recipient);
        if (plaintext.Length is 0 or > MaximumPlaintextBytes || schemaVersion <= 0 ||
            collectorBuildDigest.Length != SHA256.HashSizeInBytes)
            throw new ArgumentException("Invalid VAX2 evidence size or metadata.");

        byte[] contentKey = RandomNumberGenerator.GetBytes(KeySize);
        try
        {
            byte[] wrapped = recipient.Encrypt(contentKey, RSAEncryptionPadding.OaepSHA256);
            byte[] result = new byte[HeaderSize + wrapped.Length + plaintext.Length + TagSize];
            Span<byte> header = result.AsSpan(0, HeaderSize);
            "VAX2"u8.CopyTo(header);
            header[4] = RecipientOnlyProfile;
            header[5] = 1; // SHA-256
            recipientId.TryWriteBytes(header[6..22], bigEndian: true, out _);
            BinaryPrimitives.WriteInt32BigEndian(header[22..26], schemaVersion);
            collectorBuildDigest.CopyTo(header[26..58]);
            BinaryPrimitives.WriteInt32BigEndian(header[58..62], plaintext.Length);
            BinaryPrimitives.WriteUInt16BigEndian(header[62..64], checked((ushort)wrapped.Length));
            RandomNumberGenerator.Fill(header[64..76]);
            wrapped.CopyTo(result.AsSpan(HeaderSize));
            int prefixSize = HeaderSize + wrapped.Length;
            using var aes = new AesGcm(contentKey, TagSize);
            aes.Encrypt(header[64..76], plaintext, result.AsSpan(prefixSize, plaintext.Length),
                result.AsSpan(prefixSize + plaintext.Length), result.AsSpan(0, prefixSize));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    internal static Vax2Evidence Decrypt(ReadOnlySpan<byte> envelope, Guid expectedRecipientId, RSA recipient)
    {
        ValidateRecipient(expectedRecipientId, recipient);
        Guid actualRecipient = ReadRecipientId(envelope);
        int schemaVersion = BinaryPrimitives.ReadInt32BigEndian(envelope[22..26]);
        int ciphertextSize = BinaryPrimitives.ReadInt32BigEndian(envelope[58..62]);
        int wrappedSize = BinaryPrimitives.ReadUInt16BigEndian(envelope[62..64]);
        int prefixSize = HeaderSize + wrappedSize;
        if (actualRecipient != expectedRecipientId || schemaVersion <= 0 ||
            ciphertextSize is <= 0 or > MaximumPlaintextBytes || wrappedSize != recipient.KeySize / 8 ||
            envelope.Length != prefixSize + ciphertextSize + TagSize)
            throw new CryptographicException("Invalid VAX2 recipient, metadata or length.");

        byte[] contentKey = recipient.Decrypt(envelope.Slice(HeaderSize, wrappedSize), RSAEncryptionPadding.OaepSHA256);
        try
        {
            if (contentKey.Length != KeySize)
                throw new CryptographicException("Invalid VAX2 content key.");

            byte[] plaintext = new byte[ciphertextSize];
            try
            {
                using var aes = new AesGcm(contentKey, TagSize);
                aes.Decrypt(envelope[64..76], envelope.Slice(prefixSize, ciphertextSize),
                    envelope[^TagSize..], plaintext, envelope[..prefixSize]);
                return new Vax2Evidence(schemaVersion, envelope[26..58].ToArray(), plaintext);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    private static void ValidateRecipient(Guid recipientId, RSA recipient)
    {
        if (recipientId == Guid.Empty || recipient.KeySize < 3072 || recipient.KeySize / 8 > ushort.MaxValue)
            throw new ArgumentException("VAX2 requires an enrolled recipient and an RSA key of at least 3072 bits.");
    }
}
