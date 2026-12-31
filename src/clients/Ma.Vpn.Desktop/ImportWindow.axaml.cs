using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Ma.Vpn.Desktop;

internal partial class ImportWindow : Window
{
    private readonly CliSession cli;
    private bool saving;

    public ImportWindow(CliSession session)
    {
        cli = session;
        InitializeComponent();
        if (OperatingSystem.IsWindows()) ImportHint.Text = "Paste one strict hybrid VLESS link. It stays in memory until you close Qelray.";
        Opened += (_, _) => Link.Focus();
        Closing += (_, e) => { e.Cancel = saving; Link.Text = null; };
    }

    private void Cancel(object? sender, RoutedEventArgs e) => Close();

    private async void Submit(object? sender, RoutedEventArgs e)
    {
        if (saving) return;
        var value = Link.Text;
        Link.Text = null;
        saving = true;
        Save.IsEnabled = Link.IsEnabled = false;
        string? error;
        try { error = await cli.ImportAsync(value); }
        catch (Exception) { error = "Could not run the bundled CLI. Verify the package."; }
        finally { saving = false; }
        if (error == null) { Close(); return; }
        Error.Text = error;
        Save.IsEnabled = Link.IsEnabled = true;
        Link.Focus();
    }
}
