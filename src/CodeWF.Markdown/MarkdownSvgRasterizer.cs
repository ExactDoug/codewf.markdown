using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Xml;
using System.Xml.Linq;

using SkiaSharp;
using Svg.Skia;

namespace CodeWF.Markdown;

/// <summary>
/// Rasterizes SVG image bytes for Markdown preview, export, and clipboard scenarios.
/// </summary>
public static class MarkdownSvgRasterizer
{
	public const int DefaultMaxRasterDimension = 4096;

	[UnconditionalSuppressMessage(
		"Trimming",
		"IL2026",
		Justification = "Markdown image sources are runtime content, so build-time SVG generation is not applicable here.")]
	public static byte[] RenderToPngBytes(byte[] svgBytes, int maxRasterDimension = DefaultMaxRasterDimension)
	{
		ArgumentNullException.ThrowIfNull(svgBytes);

		using var svg = new SKSvg();
		using var svgStream = new MemoryStream(PrepareForSkia(svgBytes));
		var picture = svg.Load(svgStream) ?? svg.Picture;
		if (picture is null)
		{
			throw new InvalidDataException("SVG picture could not be loaded.");
		}

		var bounds = picture.CullRect;
		var width = Math.Max(1, (int)Math.Ceiling(bounds.Width));
		var height = Math.Max(1, (int)Math.Ceiling(bounds.Height));
		var scale = Math.Min(1d, Math.Max(1, maxRasterDimension) / (double)Math.Max(width, height));
		var scaledWidth = Math.Max(1, (int)Math.Ceiling(width * scale));
		var scaledHeight = Math.Max(1, (int)Math.Ceiling(height * scale));

		using var surface = SKSurface.Create(new SKImageInfo(scaledWidth, scaledHeight, SKColorType.Rgba8888, SKAlphaType.Premul));
		if (surface is null)
		{
			throw new InvalidDataException("SVG rendering surface could not be created.");
		}

		var canvas = surface.Canvas;
		canvas.Clear(SKColors.Transparent);
		canvas.Scale((float)scale);
		canvas.Translate(-bounds.Left, -bounds.Top);
		canvas.DrawPicture(picture);
		canvas.Flush();

		using var image = surface.Snapshot();
		using var data = image.Encode(SKEncodedImageFormat.Png, 100);
		return data?.ToArray() ?? throw new InvalidDataException("SVG picture could not be encoded.");
	}

	private static byte[] PrepareForSkia(byte[] svgBytes)
	{
		XDocument document;
		try
		{
			using var stream = new MemoryStream(svgBytes);
			// Parse with DTD processing and external resolution disabled, defeating XXE and
			// external-entity expansion regardless of any DOCTYPE the SVG declares.
			using var reader = XmlReader.Create(stream, new XmlReaderSettings
			{
				DtdProcessing = DtdProcessing.Ignore,
				XmlResolver = null
			});
			document = XDocument.Load(reader, LoadOptions.PreserveWhitespace);
		}
		catch (Exception ex) when (ex is XmlException or InvalidOperationException or IOException or ArgumentException)
		{
			// Fail closed: never hand un-sanitized bytes (which could carry a DTD/XXE payload
			// or external resource references) straight to the SVG renderer.
			throw new InvalidDataException("SVG could not be parsed safely.", ex);
		}

		SanitizeSvg(document);
		return Encoding.UTF8.GetBytes(document.ToString(SaveOptions.DisableFormatting));
	}

	private static void SanitizeSvg(XDocument document)
	{
		// Drop elements that can embed scripts or foreign (HTML) content.
		foreach (var element in document.Descendants()
					 .Where(element =>
						 string.Equals(element.Name.LocalName, "script", StringComparison.OrdinalIgnoreCase)
						 || string.Equals(element.Name.LocalName, "foreignObject", StringComparison.OrdinalIgnoreCase))
					 .ToArray())
		{
			element.Remove();
		}

		foreach (var attribute in document.Descendants()
					 .SelectMany(element => element.Attributes())
					 .ToArray())
		{
			var localName = attribute.Name.LocalName;

			// Preserve existing behavior: strip filter attributes.
			if (string.Equals(localName, "filter", StringComparison.OrdinalIgnoreCase))
			{
				attribute.Remove();
				continue;
			}

			// Block external resource references (SSRF / local-file read via the SVG renderer):
			// both plain href and xlink:href. Permit only same-document fragments (#id) and
			// inline data: URIs.
			if (string.Equals(localName, "href", StringComparison.OrdinalIgnoreCase)
				&& !IsSafeSvgReference(attribute.Value))
			{
				attribute.Remove();
			}
		}
	}

	private static bool IsSafeSvgReference(string? value)
	{
		if (string.IsNullOrWhiteSpace(value))
		{
			return true;
		}

		var trimmed = value.TrimStart();
		return trimmed.StartsWith("#", StringComparison.Ordinal)
			   || trimmed.StartsWith("data:", StringComparison.OrdinalIgnoreCase);
	}
}
