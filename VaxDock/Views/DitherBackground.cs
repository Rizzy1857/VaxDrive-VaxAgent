using System;
using System.Diagnostics;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace VaxDrive.VaxDock.Views;

/// <summary>Paints low contrast waves with ordered Bayer dithering behind the dashboard.</summary>
public sealed class DitherBackground : FrameworkElement
{
    private static readonly byte[] Bayer =
    [
         0,  8,  2, 10,
        12,  4, 14,  6,
         3, 11,  1,  9,
        15,  7, 13,  5
    ];

    private static readonly Color[] Shades =
    [
        Color.FromRgb(15, 13, 22),
        Color.FromRgb(20, 17, 31),
        Color.FromRgb(26, 22, 40),
        Color.FromRgb(32, 26, 48)
    ];

    private readonly Stopwatch clock = new();
    private readonly DispatcherTimer timer = new(DispatcherPriority.Background)
    {
        Interval = TimeSpan.FromMilliseconds(66)
    };
    private WriteableBitmap? texture;
    private byte[] pixels = [];

    public DitherBackground()
    {
        RenderOptions.SetBitmapScalingMode(this, BitmapScalingMode.NearestNeighbor);
        timer.Tick += (_, _) => InvalidateVisual();
        Loaded += (_, _) => UpdateAnimation();
        Unloaded += (_, _) => StopAnimation();
        IsVisibleChanged += (_, _) => UpdateAnimation();
    }

    private void UpdateAnimation()
    {
        if (IsLoaded && IsVisible && SystemParameters.ClientAreaAnimation)
        {
            clock.Start();
            timer.Start();
        }
        else
        {
            StopAnimation();
        }
    }

    private void StopAnimation()
    {
        timer.Stop();
        clock.Stop();
    }

    protected override void OnRenderSizeChanged(SizeChangedInfo sizeInfo)
    {
        base.OnRenderSizeChanged(sizeInfo);
        // WPF can render a new size before this notification arrives.
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext drawingContext)
    {
        base.OnRender(drawingContext);
        if (ActualWidth <= 0 || ActualHeight <= 0)
            return;

        UpdateTexture();
        drawingContext.DrawImage(texture, new Rect(RenderSize));
    }

    private void UpdateTexture()
    {
        // Keep the pixels square and cap work on large windows.
        double cell = Math.Max(3, Math.Max(ActualWidth, ActualHeight) / 320);
        int width = (int)Math.Ceiling(ActualWidth / cell);
        int height = (int)Math.Ceiling(ActualHeight / cell);
        int stride = width * 4;
        if (texture is null || texture.PixelWidth != width || texture.PixelHeight != height)
        {
            texture = new WriteableBitmap(width, height, 96, 96, PixelFormats.Bgra32, null);
            pixels = new byte[stride * height];
        }

        double phase = clock.Elapsed.TotalSeconds * 0.24;

        for (int y = 0; y < height; y++)
        {
            double v = (double)y / height;
            for (int x = 0; x < width; x++)
            {
                double u = (double)x / width;
                double bend = 0.15 * Math.Sin(u * 6.2 + v * 2.2 + phase);
                double wave = 0.5 + 0.5 * Math.Cos((v + bend - 0.35 * u) * 15 - phase);
                double falloff = Math.Clamp(0.20 + u * 0.85 + v * 0.35, 0, 1);
                double shade = 0.25 + falloff * wave * wave * 2.65;
                double threshold = (Bayer[(y % 4) * 4 + x % 4] + 0.5) / 16;
                Color color = Shades[Math.Clamp((int)(shade + threshold), 0, Shades.Length - 1)];
                int offset = y * stride + x * 4;
                pixels[offset] = color.B;
                pixels[offset + 1] = color.G;
                pixels[offset + 2] = color.R;
                pixels[offset + 3] = 255;
            }
        }

        texture.WritePixels(new Int32Rect(0, 0, width, height), pixels, stride, 0);
    }
}
