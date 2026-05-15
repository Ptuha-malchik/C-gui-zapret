using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using ZapretAdvisor.Models;
using ZapretAdvisor.ViewModels;

namespace ZapretAdvisor.Views;

public partial class MainWindow : Window
{
    private MainViewModel VM => (MainViewModel)DataContext;

    public MainWindow()
    {
        InitializeComponent();

        // Auto-scroll log to bottom on new item
        ((System.Collections.Specialized.INotifyCollectionChanged)LogListBox.Items)
            .CollectionChanged += (_, _) =>
            {
                if (LogListBox.Items.Count > 0)
                    LogListBox.ScrollIntoView(LogListBox.Items[^1]);
            };
    }

    private void BrowseWinws2_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "winws2.exe|winws2.exe|All executables|*.exe",
            Title  = "Select winws2.exe"
        };
        if (dlg.ShowDialog() == true)
            VM.Winws2Path = dlg.FileName;
    }

    private void BrowseConfig_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "Config files|*.conf;*.txt|All files|*.*",
            Title  = "Select winws2 config"
        };
        if (dlg.ShowDialog() == true)
            VM.ConfigPath = dlg.FileName;
    }

    private void Start_Click(object sender, RoutedEventArgs e)   => VM.StartWinws2();
    private void Stop_Click(object sender, RoutedEventArgs e)    => VM.StopWinws2();
    private void Restart_Click(object sender, RoutedEventArgs e) => VM.RestartWinws2();

    private void SaveConfig_Click(object sender, RoutedEventArgs e) =>
        VM.SaveConfig(VM.ConfigText);

    private void CopyDiagnostic_Click(object sender, RoutedEventArgs e) =>
        VM.CopyDiagnosticPrompt();

    private void ApplySuggestion_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: Suggestion s })
        {
            var result = MessageBox.Show(
                $"Apply suggestion '{s.Rule}'?\n\nThis will modify the config text.\nRestart winws2 manually to apply.",
                "Apply suggestion",
                MessageBoxButton.OKCancel,
                MessageBoxImage.Question);

            if (result == MessageBoxResult.OK)
                VM.ApplySuggestion(s);
        }
    }

    private void SuggestionsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SuggestionsGrid.SelectedItem is Suggestion s)
        {
            RootCauseText.Text  = $"Root cause: {s.RootCause}";
            FixPreviewText.Text = s.FixPreview;
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        VM.Dispose();
        base.OnClosed(e);
    }
}
