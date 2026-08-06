using System.Drawing.Drawing2D;

namespace BiggerBrother.App;

/// <summary>
/// Draws the eye mark at runtime rather than shipping .ico files, so the icon
/// cannot drift from the logo and the repository stays free of binary assets.
/// </summary>
internal static class EyeIcon
{
    private static readonly Color Accent = Color.FromArgb(0x4A, 0xDE, 0x80);
    private static readonly Color Idle = Color.FromArgb(0x7B, 0x87, 0x98);
    private static readonly Color Alarm = Color.FromArgb(0xF8, 0x71, 0x71);

    public enum Mood { Capturing, Idle, Blocking }

    public static Icon Create(Mood mood, int size = 32)
    {
        var colour = mood switch
        {
            Mood.Capturing => Accent,
            Mood.Blocking => Alarm,
            _ => Idle,
        };

        using var bitmap = new Bitmap(size, size);
        using (var g = Graphics.FromImage(bitmap))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            var s = size / 32f;
            using var pen = new Pen(colour, 2.4f * s) { LineJoin = LineJoin.Round };
            using var brush = new SolidBrush(colour);

            // Almond outline, drawn as two mirrored curves.
            using var almond = new GraphicsPath();
            almond.AddBezier(3 * s, 16 * s, 10 * s, 5 * s, 22 * s, 5 * s, 29 * s, 16 * s);
            almond.AddBezier(29 * s, 16 * s, 22 * s, 27 * s, 10 * s, 27 * s, 3 * s, 16 * s);
            g.DrawPath(pen, almond);

            // Iris and pupil.
            using var faint = new SolidBrush(Color.FromArgb(70, colour));
            g.FillEllipse(faint, 10 * s, 9 * s, 12 * s, 14 * s);
            g.FillEllipse(brush, 13 * s, 12 * s, 6 * s, 8 * s);

            // Reticle ticks — the mark is a scanner, not a mascot.
            using var thin = new Pen(Color.FromArgb(160, colour), 1.8f * s) { StartCap = LineCap.Round, EndCap = LineCap.Round };
            g.DrawLine(thin, 16 * s, 1 * s, 16 * s, 4 * s);
            g.DrawLine(thin, 16 * s, 28 * s, 16 * s, 31 * s);
        }

        return Icon.FromHandle(bitmap.GetHicon());
    }
}
