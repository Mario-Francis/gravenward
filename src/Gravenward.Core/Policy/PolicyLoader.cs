using System.Security.Cryptography;
using System.Text;

namespace Gravenward.Core.Policy;

/// <summary>
/// Loads the policy file (section 6) and runs every load-time check of section 6.2 (POL-9).
/// Any problem throws <see cref="PolicyLoadException"/> with the file, the problem and the line where known.
/// </summary>
public static class PolicyLoader
{
    private static readonly UTF8Encoding _strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Reads and checks the policy file at <paramref name="path"/>.</summary>
    /// <exception cref="PolicyLoadException">The file cannot be read or fails a check.</exception>
    public static GatewayPolicy Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new PolicyLoadException(path, null, "file not found", ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new PolicyLoadException(path, null, "the file cannot be read", ex);
        }

        return Parse(bytes, path);
    }

    /// <summary>
    /// Checks policy text that is already in memory. <paramref name="displayPath"/> is used as the file path in errors
    /// and in <see cref="GatewayPolicy.FilePath"/>. <c>upstream_ca_file</c> paths are still checked on the real file system.
    /// </summary>
    /// <exception cref="PolicyLoadException">The text fails a check.</exception>
    public static GatewayPolicy Parse(string yamlText, string displayPath)
    {
        ArgumentNullException.ThrowIfNull(yamlText);
        ArgumentNullException.ThrowIfNull(displayPath);
        return Parse(Encoding.UTF8.GetBytes(yamlText), displayPath);
    }

    private static GatewayPolicy Parse(byte[] bytes, string filePath)
    {
        // AUD-5 policy_hash: SHA-256 over the raw bytes, before any decoding.
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));

        if (bytes.Length == 0)
        {
            throw new PolicyLoadException(filePath, null, "the file is empty");
        }

        string text;
        try
        {
            ReadOnlySpan<byte> content = bytes;
            if (content.StartsWith("\uFEFF"u8))
            {
                content = content[3..];
            }

            text = _strictUtf8.GetString(content);
        }
        catch (DecoderFallbackException ex)
        {
            throw new PolicyLoadException(filePath, null, "the file is not valid UTF-8", ex);
        }

        return new PolicyParser(filePath).Parse(text, sha256);
    }
}
