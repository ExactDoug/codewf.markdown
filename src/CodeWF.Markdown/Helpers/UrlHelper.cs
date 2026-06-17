using System.Diagnostics;

namespace CodeWF.Markdown.Helpers;

internal static class UrlHelper
{
    // Only web/mail schemes may reach the OS shell. Blocks ms-msdt:/search-ms:/file:/
    // javascript:/vbscript: and other registered protocol handlers that turn a single
    // link click into arbitrary command execution (Follina-class, CVE-2022-30190).
    private static readonly string[] AllowedSchemes = { "http", "https", "mailto" };

    /// <summary>
    /// 使用系统默认方式打开链接，控件层只负责触发，不内置浏览器。
    /// 出于安全考虑，仅允许 http/https/mailto 协议，其他协议一律忽略。
    /// </summary>
    public static void Open(string url)
    {
        if (!IsSchemeAllowed(url))
        {
            // Silently ignore disallowed/unsafe schemes; rendering must not be interrupted.
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch
        {
            // Markdown 渲染不能因为外部链接打开失败而中断。
        }
    }

    private static bool IsSchemeAllowed(string url)
    {
        if (string.IsNullOrWhiteSpace(url)
            || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        foreach (var scheme in AllowedSchemes)
        {
            if (string.Equals(uri.Scheme, scheme, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
