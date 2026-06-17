using System.Net;
using System.Net.Sockets;

namespace CodeWF.Markdown.Helpers;

/// <summary>
/// Security guard shared by the image loader and social-copy renderer. Prevents a Markdown
/// document from reading arbitrary local files (path traversal, absolute paths, file:// and UNC)
/// or driving server-side requests at private/loopback/link-local hosts (SSRF).
/// </summary>
internal static class ImagePathGuard
{
    private static readonly string[] AllowedImageExtensions =
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg", ".avif", ".ico"
    };

    /// <summary>
    /// Resolves the first candidate that is an existing image file contained within
    /// <paramref name="baseDirectory"/>. Rejects traversal, absolute escapes, UNC and non-image files.
    /// </summary>
    public static bool TryResolveContained(IEnumerable<string> candidates, string? baseDirectory, out string resolved)
    {
        resolved = string.Empty;
        if (string.IsNullOrWhiteSpace(baseDirectory))
        {
            return false;
        }

        string baseFull;
        try
        {
            baseFull = Path.GetFullPath(baseDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate) || IsUncPath(candidate))
            {
                continue;
            }

            string combined;
            try
            {
                combined = Path.IsPathRooted(candidate)
                    ? Path.GetFullPath(candidate)
                    : Path.GetFullPath(Path.Combine(baseFull, candidate));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue;
            }

            if (IsUncPath(combined)
                || !IsContainedWithin(combined, baseFull)
                || !IsAllowedImageExtension(combined)
                || !File.Exists(combined))
            {
                continue;
            }

            resolved = combined;
            return true;
        }

        return false;
    }

    public static bool IsAllowedImageExtension(string path)
    {
        var extension = Path.GetExtension(path);
        foreach (var allowed in AllowedImageExtensions)
        {
            if (string.Equals(extension, allowed, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsUncPath(string path)
    {
        return path.StartsWith(@"\\", StringComparison.Ordinal)
               || path.StartsWith("//", StringComparison.Ordinal);
    }

    public static bool IsContainedWithin(string fullPath, string baseDirectory)
    {
        var baseFull = Path.GetFullPath(baseDirectory);
        var withSeparator = baseFull.EndsWith(Path.DirectorySeparatorChar)
            ? baseFull
            : baseFull + Path.DirectorySeparatorChar;

        var comparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        return string.Equals(fullPath, baseFull, comparison)
               || fullPath.StartsWith(withSeparator, comparison);
    }

    /// <summary>
    /// Throws when a remote image host resolves to a loopback, link-local, private or otherwise
    /// non-public address. Defends against SSRF (e.g. cloud-metadata at 169.254.169.254).
    /// </summary>
    public static void EnsureRemoteHostAllowed(Uri uri)
    {
        var host = uri.DnsSafeHost;
        if (string.IsNullOrEmpty(host))
        {
            throw new InvalidOperationException("Blocked image host: empty host.");
        }

        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal))
        {
            addresses = new[] { literal };
        }
        else
        {
            try
            {
                addresses = Dns.GetHostAddresses(host);
            }
            catch (Exception ex) when (ex is SocketException or ArgumentException)
            {
                throw new InvalidOperationException($"Blocked image host: cannot resolve '{host}'.");
            }
        }

        foreach (var address in addresses)
        {
            if (IsBlockedAddress(address))
            {
                throw new InvalidOperationException($"Blocked private/loopback image host '{host}'.");
            }
        }
    }

    private static bool IsBlockedAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 0                                  // 0.0.0.0/8
                   || b[0] == 10                              // 10.0.0.0/8
                   || (b[0] == 169 && b[1] == 254)            // 169.254.0.0/16 link-local (cloud metadata)
                   || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) // 172.16.0.0/12
                   || (b[0] == 192 && b[1] == 168)            // 192.168.0.0/16
                   || (b[0] == 100 && b[1] >= 64 && b[1] <= 127); // 100.64.0.0/10 CGNAT
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                return IsBlockedAddress(address.MapToIPv4());
            }

            return address.IsIPv6LinkLocal
                   || address.IsIPv6SiteLocal
                   || address.IsIPv6UniqueLocal;
        }

        // Unknown address family — fail closed.
        return true;
    }
}
