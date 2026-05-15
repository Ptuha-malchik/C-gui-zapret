using System.Diagnostics;
using System.IO;

namespace ZapretAdvisor.Services;

/// <summary>
/// Manages the winws2 child process — start, stop, restart, stdout streaming.
/// </summary>
public sealed class ProcessManager : IDisposable
{
    private Process? _process;
    private CancellationTokenSource? _readCts;

    public event Action<string>? OutputReceived;
    public event Action<int>?    ProcessExited;
    public bool IsRunning => _process is { HasExited: false };

    // Exit codes that indicate a config error
    private static readonly HashSet<int> ConfigErrorCodes = [1, 87];

    public void Start(string winws2Path, string configPath)
    {
        Stop();

        string workDir = Path.GetDirectoryName(winws2Path)!;

        var psi = new ProcessStartInfo
        {
            FileName               = winws2Path,
            Arguments              = $"@{configPath}",
            WorkingDirectory       = workDir,
            RedirectStandardOutput = true,
            RedirectStandardError  = true,
            UseShellExecute        = false,
            CreateNoWindow         = true
        };

        _process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        _process.Exited += OnProcessExited;
        _process.Start();

        _readCts = new CancellationTokenSource();
        var token = _readCts.Token;

        // Stream stdout
        Task.Run(() => StreamOutput(_process.StandardOutput, token), token);
        Task.Run(() => StreamOutput(_process.StandardError, token), token);
    }

    public void Stop()
    {
        _readCts?.Cancel();
        if (_process is { HasExited: false })
        {
            try { _process.Kill(entireProcessTree: true); }
            catch { }
        }
        _process?.Dispose();
        _process = null;
    }

    public void Restart(string winws2Path, string configPath)
    {
        Stop();
        Start(winws2Path, configPath);
    }

    private void OnProcessExited(object? sender, EventArgs e)
    {
        int code = _process?.ExitCode ?? -1;

        if (ConfigErrorCodes.Contains(code))
            OutputReceived?.Invoke($"[ERROR] winws2 exited with code {code} — config error (forbidden parameter used)");
        else
            OutputReceived?.Invoke($"[INFO] winws2 exited with code {code}");

        ProcessExited?.Invoke(code);
    }

    private async Task StreamOutput(System.IO.StreamReader reader, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line == null) break;
                OutputReceived?.Invoke(line);
            }
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    public void Dispose()
    {
        Stop();
    }
}
