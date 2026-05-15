using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using ZapretAdvisor.Models;
using ZapretAdvisor.Services;

namespace ZapretAdvisor.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
{
    // ---- services ---------------------------------------------------------
    private readonly IpHelperPoller _poller;
    private readonly PcapMonitor    _pcap     = new();
    private readonly ProcessManager _procMgr  = new();
    private readonly AppSettings    _settings = AppSettings.Load();
    private SessionDb?              _db;
    private long                    _currentSessionId;

    // ---- observable state -------------------------------------------------
    public ObservableCollection<FlowMetrics>  Flows       { get; } = [];
    public ObservableCollection<Suggestion>   Suggestions { get; } = [];
    public ObservableCollection<string>       LogLines    { get; } = [];

    private string _winws2Path  = string.Empty;
    private string _configPath  = string.Empty;
    private string _configText  = string.Empty;
    private string _winwsVersion = "unknown";
    private bool   _isRunning;
    private bool   _hasConfigError;

    public string Winws2Path
    {
        get => _winws2Path;
        set
        {
            _winws2Path = value;
            OnPropertyChanged();
            _settings.Winws2Path = value;
            _settings.Save();
        }
    }

    public string ConfigPath
    {
        get => _configPath;
        set
        {
            _configPath = value;
            OnPropertyChanged();
            _settings.ConfigPath = value;
            _settings.Save();
            LoadConfig();
        }
    }

    public string ConfigText
    {
        get => _configText;
        set { _configText = value; OnPropertyChanged(); RunAnalysis(); }
    }

    public bool IsRunning
    {
        get => _isRunning;
        private set { _isRunning = value; OnPropertyChanged(); }
    }

    public bool HasConfigError
    {
        get => _hasConfigError;
        private set { _hasConfigError = value; OnPropertyChanged(); }
    }

    // ---- init -------------------------------------------------------------

    public MainViewModel()
    {
        _poller = new IpHelperPoller { Pcap = _pcap };

        // Restore saved paths
        _winws2Path = _settings.Winws2Path;
        _configPath = _settings.ConfigPath;

        string dbPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ZapretAdvisor", "sessions.db");

        Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
        _db = new SessionDb(dbPath);

        _poller.FlowsUpdated += OnFlowsUpdated;
        _procMgr.OutputReceived += line => App.Current.Dispatcher.BeginInvoke(() =>
        {
            LogLines.Add(line);
            ExtractVersion(line);
        });
        _procMgr.ProcessExited += code =>
        {
            App.Current.Dispatcher.BeginInvoke(() =>
            {
                IsRunning = false;
                HasConfigError = code == 1 || code == 87;
            });
        };

        _poller.Start();
        try { _pcap.Start(); }
        catch (Exception ex) { LogLines.Add($"[WARN] Pcap not available: {ex.Message}. Install Npcap to enable packet counting."); }

        if (!string.IsNullOrWhiteSpace(_configPath))
            LoadConfig();
    }

    // ---- commands ---------------------------------------------------------

    public void StartWinws2()
    {
        if (string.IsNullOrWhiteSpace(_winws2Path) || string.IsNullOrWhiteSpace(_configPath)) return;
        HasConfigError = false;
        _procMgr.Start(_winws2Path, _configPath);
        IsRunning = true;

        string hash = ComputeConfigHash(_configText);
        _currentSessionId = _db!.StartSession(
            Flows.FirstOrDefault(f => f.Profile != "unknown")?.Profile,
            hash);
    }

    public void StopWinws2()
    {
        _procMgr.Stop();
        IsRunning = false;
        _db?.EndSession(_currentSessionId, "unknown");
    }

    public void RestartWinws2()
    {
        StopWinws2();
        StartWinws2();
    }

    public void ApplySuggestion(Suggestion s)
    {
        if (s.Action == "suppress") return;

        foreach (string blockText in s.FixPreview.Split(["\n--new\n"], StringSplitOptions.None))
        {
            var (valid, err) = BlockValidator.Validate(blockText);
            if (!valid)
            {
                LogLines.Add($"[WARN] Generated block failed validation: {err}");
                return;
            }
        }

        string newConfig = ConfigParser.InsertAfter(_configText, s.AfterBlockIndex, s.FixPreview);
        ConfigText = newConfig;
        SaveConfig(newConfig);

        LogLines.Add($"[APPLIED] {s.Rule}: {s.FlowDesc}");
    }

    public void CopyDiagnosticPrompt()
    {
        string prompt = DiagnosticPromptBuilder.Build(_winwsVersion, Flows, _configText);
        Clipboard.SetText(prompt);
        LogLines.Add("[INFO] Diagnostic prompt copied to clipboard.");
    }

    public void SaveConfig(string text)
    {
        if (string.IsNullOrWhiteSpace(_configPath)) return;
        File.WriteAllText(_configPath, text, Encoding.UTF8);
    }

    // ---- private ----------------------------------------------------------

    private void LoadConfig()
    {
        if (string.IsNullOrWhiteSpace(_configPath) || !File.Exists(_configPath)) return;
        _configText = File.ReadAllText(_configPath, Encoding.UTF8);
        OnPropertyChanged(nameof(ConfigText));
        RunAnalysis();
    }

    private void OnFlowsUpdated(IReadOnlyList<FlowMetrics> flows)
    {
        // UI work: async marshal, don't block the poller thread.
        App.Current.Dispatcher.BeginInvoke(() =>
        {
            Flows.Clear();
            foreach (var f in flows) Flows.Add(f);
            RunAnalysis();
        });

        // Persistence: off the UI thread entirely.
        if (_currentSessionId > 0 && _db != null)
        {
            long sid = _currentSessionId;
            var db = _db;
            Task.Run(() =>
            {
                foreach (var f in flows)
                {
                    try { db.SaveFlowSnapshot(sid, f); } catch { }
                }
            });
        }
    }

    private void RunAnalysis()
    {
        if (string.IsNullOrWhiteSpace(_configText)) return;
        var blocks = ConfigParser.Parse(_configText);
        var suggestions = Suggester.Analyze(Flows, blocks, _configText);

        Suggestions.Clear();
        foreach (var s in suggestions) Suggestions.Add(s);
    }

    private void ExtractVersion(string line)
    {
        // e.g. "zapret v0.9.5 ..."
        if (line.Contains("zapret v", StringComparison.OrdinalIgnoreCase))
        {
            int idx = line.IndexOf("zapret v", StringComparison.OrdinalIgnoreCase);
            string ver = new string(line.Skip(idx + "zapret ".Length)
                .TakeWhile(c => !char.IsWhiteSpace(c)).ToArray());
            if (!string.IsNullOrEmpty(ver)) _winwsVersion = ver;
        }
    }

    private static string ComputeConfigHash(string text)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(hash)[..16];
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    public void Dispose()
    {
        _poller.Dispose();
        _pcap.Dispose();
        _procMgr.Dispose();
        _db?.Dispose();
    }
}
