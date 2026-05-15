using System.Text;
using ZapretAdvisor.Models;

namespace ZapretAdvisor.Services;

/// <summary>
/// Assembles the diagnostic clipboard text from current flows + config.
/// </summary>
public static class DiagnosticPromptBuilder
{
    private const string ValidBlockFormat = """
        --filter-udp=<ports>          # OR --filter-tcp=<ports>
        --payload=<type>              # optional
        --out-range=<spec>            # e.g. -n5, a, -d10
        --in-range=<spec>             # optional
        --lua-desync=<function>
        --new
        """;

    private const string ForbiddenList = """
        --dpi-desync, --dpi-desync-repeats, --desync-ttl,
        --ipset-ip, --dpi-desync-autottl, --dpi-desync-fake-sniext,
        --dpi-desync-seqovl
        Forbidden lua-desync: disorder, split, ipfrag
        """;

    public static string Build(
        string winwsVersion,
        IReadOnlyList<FlowMetrics> flows,
        string configText)
    {
        var sb = new StringBuilder();

        sb.AppendLine($"winws version: {winwsVersion}");
        sb.AppendLine();

        sb.AppendLine("## Problem flows");
        sb.AppendLine("| Profile | Port pattern | Loss% | RST% | Retx% | Process |");
        sb.AppendLine("|---------|-------------|-------|------|-------|---------|");

        foreach (var f in flows.Where(f => f.UdpLossPct > 10 || f.RstPct > 5 || f.RetxPct > 10))
        {
            sb.AppendLine(
                $"| {f.Profile} | {f.PortPattern} | {f.UdpLossPct:F0} | {f.RstPct:F0} | {f.RetxPct:F0} | {f.Process} |");
        }

        sb.AppendLine();
        sb.AppendLine("## Current config");
        sb.AppendLine("```");
        sb.AppendLine(configText.Trim());
        sb.AppendLine("```");

        sb.AppendLine();
        sb.AppendLine("## VALID BLOCK FORMAT — LUA MODE ONLY");
        sb.AppendLine("```");
        sb.AppendLine(ValidBlockFormat);
        sb.AppendLine("```");

        sb.AppendLine();
        sb.AppendLine("## STRICTLY FORBIDDEN");
        sb.AppendLine("```");
        sb.AppendLine(ForbiddenList);
        sb.AppendLine("```");

        sb.AppendLine();
        sb.AppendLine("## Task");
        sb.AppendLine(
            "Identify root cause and propose config changes using ONLY the valid block format. " +
            "Output the full updated config. Do not use any forbidden parameter.");

        return sb.ToString();
    }
}
