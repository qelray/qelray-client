using Avalonia;
using Avalonia.Interactivity;
using Ma.Vpn.Desktop;

namespace Ma.Vpn.Mobile;

public sealed partial class MainView
{
    private IReadOnlyList<string> notices = [];
    private int noticeIndex;

    private async void ToggleNotices(object? sender, RoutedEventArgs args)
    {
        if (NoticePanel.IsVisible)
        {
            NoticePanel.IsVisible = false;
            ShowNotices.Content = "Third-party notices";
            return;
        }

        ShowNotices.IsEnabled = false;
        try
        {
            if (notices.Count == 0) notices = await Task.Run(ReadNotices);
            DisplayNoticePage(0);
            ShowNotices.Content = "Hide third-party notices";
            NoticePanel.IsVisible = true;
        }
        finally { ShowNotices.IsEnabled = true; }
    }

    private static IReadOnlyList<string> ReadNotices()
    {
        try
        {
            using Stream input = Android.App.Application.Context.Assets!.Open("THIRD-PARTY-NOTICES.txt");
            using var reader = new StreamReader(input);
            return NoticePages.Split(reader.ReadToEnd());
        }
        catch (Exception ex) when (ex is IOException or Java.IO.IOException or InvalidDataException)
        {
            return ["Third-party notices are unavailable in this build."];
        }
    }

    private void PreviousNoticePage(object? sender, RoutedEventArgs args) => DisplayNoticePage(noticeIndex - 1);
    private void NextNoticePage(object? sender, RoutedEventArgs args) => DisplayNoticePage(noticeIndex + 1);

    private void DisplayNoticePage(int index)
    {
        noticeIndex = Math.Clamp(index, 0, notices.Count - 1);
        NoticeText.Text = notices[noticeIndex];
        NoticeScroll.Offset = Vector.Zero;
        NoticeCount.Text = $"{noticeIndex + 1} / {notices.Count}";
        PreviousNotice.IsEnabled = noticeIndex > 0;
        NextNotice.IsEnabled = noticeIndex + 1 < notices.Count;
    }
}
