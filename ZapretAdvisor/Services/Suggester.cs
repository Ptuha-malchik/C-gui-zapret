using ZapretAdvisor.Models;

namespace ZapretAdvisor.Services;

/// <summary>
/// Runs 7 diagnostic rules against current flows + config.
/// Rules fire only when config is in LUA mode.
/// </summary>
public static class Suggester
{
    public static List<Suggestion> Analyze(
        IReadOnlyList<FlowMetrics> flows,
        List<ConfigBlock> blocks,
        string configText)
    {
        if (!BlockValidator.IsLuaMode(configText))
            return [];

        var raw = new List<Suggestion>();

        foreach (var flow in flows)
        {
            // Rule 7 first — suppress before other rules fire
            var r7 = Rule7_NetbiosFalsePositive(flow);
            if (r7 != null) { raw.Add(r7); continue; }

            var r1 = Rule1_OutRangeTooSmall(flow, blocks);
            if (r1 != null) raw.Add(r1);

            var r2 = Rule2_MissingPortRange(flow, blocks);
            if (r2 != null) raw.Add(r2);

            var r3 = Rule3_DiscordRelayOutOfRange(flow, blocks);
            if (r3 != null) raw.Add(r3);

            var r4 = Rule4_TcpRetransmitNoRst(flow, blocks);
            if (r4 != null) raw.Add(r4);

            var r5 = Rule5_PayloadTooSpecific(flow, blocks);
            if (r5 != null) raw.Add(r5);

            var r6 = Rule6_UnknownProfileHighLoss(flow, blocks);
            if (r6 != null) raw.Add(r6);
        }

        return Dedup(raw).OrderByDescending(s => s.Confidence).ToList();
    }

    // ---- rules ------------------------------------------------------------

    private static Suggestion? Rule1_OutRangeTooSmall(FlowMetrics f, List<ConfigBlock> blocks)
    {
        if (f.UdpLossPct <= 30) return null;

        int matchPort = f.Proto == "udp" ? f.RemotePort : f.Port;
        if (matchPort == 0) return null;

        var block = blocks.FirstOrDefault(b =>
            b.FilterType == "udp" &&
            matchPort >= b.PortLo && matchPort <= b.PortHi &&
            b.OutRange.Any(r => r.Prefix == 'n' && r.Inverted && r.Value < 50));

        if (block == null) return null;

        float conf = Math.Min(1.0f, 0.65f + f.UdpLossPct / 200f);
        conf = ApplyFlowCountScale(conf, f.FlowCount);

        string fix = $"--filter-udp={block.PortsRaw}\n--lua-desync={block.LuaDesync}\n--out-range=a";
        var (valid, err) = BlockValidator.Validate(fix);
        if (!valid) return null;

        return new Suggestion(
            Rule:           "out_range_too_small",
            FlowDesc:       $"{f.Profile} {f.Proto}:{f.PortPattern} {f.UdpLossPct:F0}% loss",
            RootCause:      "Fake covers only handshake; stream packets after N-th are unprotected",
            FixPreview:     fix,
            Action:         "add_block",
            AfterBlockIndex: block.Index,
            BlockIndex:     null,
            Confidence:     conf
        );
    }

    private static Suggestion? Rule2_MissingPortRange(FlowMetrics f, List<ConfigBlock> blocks)
    {
        if (f.Proto != "udp" || f.UdpLossPct <= 50) return null;
        if (f.RemotePort == 0) return null; // wait until ETW has seen at least one send

        bool covered = blocks.Any(b =>
            b.FilterType == "udp" && f.RemotePort >= b.PortLo && f.RemotePort <= b.PortHi);

        if (covered) return null;

        float conf = Math.Min(1.0f, 0.60f + f.UdpLossPct / 200f);
        conf = ApplyFlowCountScale(conf, f.FlowCount);

        string fix =
            $"--filter-udp={f.RemotePort}\n--lua-desync=fake:blob=discord-ip-discovery-without-port\n--out-range=-n5\n--new\n" +
            $"--filter-udp={f.RemotePort}\n--lua-desync=multisplit\n--out-range=a";

        return new Suggestion(
            Rule:           "missing_port_range",
            FlowDesc:       $"{f.Profile} {f.Proto}:{f.PortPattern} {f.UdpLossPct:F0}% loss",
            RootCause:      "WFP intercepts but no desync rule matches this port",
            FixPreview:     fix,
            Action:         "add_block",
            AfterBlockIndex: blocks.LastOrDefault(b => b.FilterType == "udp")?.Index,
            BlockIndex:     null,
            Confidence:     conf
        );
    }

    private static Suggestion? Rule3_DiscordRelayOutOfRange(FlowMetrics f, List<ConfigBlock> blocks)
    {
        if (f.Profile != "discord") return null;
        if (f.RemotePort == 0) return null;
        if (!ProfileDetector.IsRelayPort(f.RemotePort)) return null;

        bool inKnownRange = (f.RemotePort >= 19294 && f.RemotePort <= 19344) || (f.RemotePort >= 50000 && f.RemotePort <= 50100);
        if (inKnownRange) return null;

        // Borrow blob from existing discord block
        string blob = blocks
            .Where(b => b.BlobName != null && b.FilterType == "udp")
            .Select(b => b.BlobName!)
            .FirstOrDefault() ?? "discord-ip-discovery-without-port";

        string fix =
            $"--filter-udp={f.RemotePort}\n--lua-desync=fake:blob={blob}\n--out-range=-n5\n--new\n" +
            $"--filter-udp={f.RemotePort}\n--lua-desync=multisplit\n--out-range=a";

        return new Suggestion(
            Rule:           "discord_relay_out_of_range",
            FlowDesc:       $"discord udp:relay({f.RemotePort})",
            RootCause:      "Discord dynamically assigned relay port outside configured ranges",
            FixPreview:     fix,
            Action:         "add_block",
            AfterBlockIndex: blocks.LastOrDefault(b => b.FilterType == "udp")?.Index,
            BlockIndex:     null,
            Confidence:     0.80f
        );
    }

    private static Suggestion? Rule4_TcpRetransmitNoRst(FlowMetrics f, List<ConfigBlock> blocks)
    {
        if (f.Proto != "tcp" || f.RetxPct <= 25 || f.RstPct >= 5) return null;

        float conf = Math.Min(1.0f, 0.55f + f.RetxPct / 200f);
        conf = ApplyFlowCountScale(conf, f.FlowCount);

        // Find last TCP block for this port; suggest adding missing chain links
        var lastTcp = blocks.LastOrDefault(b => b.FilterType == "tcp" && f.Port >= b.PortLo && f.Port <= b.PortHi);
        string blobName = blocks
            .Where(b => b.BlobName != null && b.FilterType == "tcp")
            .Select(b => b.BlobName!)
            .FirstOrDefault() ?? "tls_clienthello_www_google_com";

        string fix =
            $"--filter-tcp={f.Port}\n--lua-desync=fake:blob={blobName}\n--out-range=-n5\n--new\n" +
            $"--filter-tcp={f.Port}\n--lua-desync=multisplit\n--new\n" +
            $"--filter-tcp={f.Port}\n--lua-desync=hostfakesplit:host=example.com";

        var (valid, _) = BlockValidator.Validate(fix.Split(new[] { "\n--new\n" }, StringSplitOptions.None)[0]);
        if (!valid) return null;

        return new Suggestion(
            Rule:           "tcp_retransmit_no_rst",
            FlowDesc:       $"{f.Profile} tcp:{f.Port} {f.RetxPct:F0}% retx",
            RootCause:      "Incomplete 3-block TCP chain (fake→multisplit→hostfakesplit)",
            FixPreview:     fix,
            Action:         "add_block",
            AfterBlockIndex: lastTcp?.Index,
            BlockIndex:     null,
            Confidence:     conf
        );
    }

    private static Suggestion? Rule5_PayloadTooSpecific(FlowMetrics f, List<ConfigBlock> blocks)
    {
        if (f.UdpLossPct <= 60) return null;

        int matchPort = f.Proto == "udp" ? f.RemotePort : f.Port;
        if (matchPort == 0) return null;

        var block = blocks.FirstOrDefault(b =>
            b.FilterType == "udp" &&
            matchPort >= b.PortLo && matchPort <= b.PortHi &&
            b.Payload == "discord_ip_discovery");

        if (block == null) return null;

        float conf = Math.Min(1.0f, 0.65f + f.UdpLossPct / 200f);
        conf = ApplyFlowCountScale(conf, f.FlowCount);

        string fix = $"--filter-udp={block.PortsRaw}\n--lua-desync={block.LuaDesync}\n--out-range=a";

        return new Suggestion(
            Rule:           "payload_too_specific",
            FlowDesc:       $"{f.Profile} udp:{f.PortPattern} {f.UdpLossPct:F0}% loss",
            RootCause:      "Payload filter matches only handshake; stream packets have different signature",
            FixPreview:     fix,
            Action:         "add_block",
            AfterBlockIndex: block.Index,
            BlockIndex:     null,
            Confidence:     conf
        );
    }

    private static Suggestion? Rule6_UnknownProfileHighLoss(FlowMetrics f, List<ConfigBlock> blocks)
    {
        if (f.Profile != "unknown") return null;
        if (f.UdpLossPct <= 70 && f.RetxPct <= 40) return null;

        float severity = Math.Max(f.UdpLossPct, f.RetxPct);
        float conf = Math.Min(1.0f, 0.45f + severity / 400f);
        conf = ApplyFlowCountScale(conf, f.FlowCount);

        // Broad block goes AFTER specific service blocks
        int? afterIdx = blocks.Count > 0 ? blocks[^1].Index : null;

        // Use specific remote port if known, otherwise broad dynamic range
        string portFilter = (f.Proto == "udp" && f.RemotePort > 0)
            ? f.RemotePort.ToString()
            : "1024-65535";
        string fix = $"--filter-udp={portFilter}\n--lua-desync=multisplit\n--out-range=a";

        return new Suggestion(
            Rule:           "unknown_profile_high_loss",
            FlowDesc:       $"unknown {f.Proto}:{f.PortPattern} {Math.Max(f.UdpLossPct, f.RetxPct):F0}% loss/retx",
            RootCause:      "No block covers dynamic ports for unrecognised process",
            FixPreview:     fix,
            Action:         "add_block",
            AfterBlockIndex: afterIdx,
            BlockIndex:     null,
            Confidence:     conf
        );
    }

    private static Suggestion? Rule7_NetbiosFalsePositive(FlowMetrics f)
    {
        if (f.Port != 138) return null;
        if (!f.Process.Contains("system", StringComparison.OrdinalIgnoreCase)) return null;

        return new Suggestion(
            Rule:           "netbios_false_positive",
            FlowDesc:       $"NetBIOS broadcast on port 138 (process: {f.Process})",
            RootCause:      "Local NetBIOS broadcast — not ТСПУ-related",
            FixPreview:     string.Empty,
            Action:         "suppress",
            AfterBlockIndex: null,
            BlockIndex:     null,
            Confidence:     1.0f
        );
    }

    // ---- helpers ----------------------------------------------------------

    private static float ApplyFlowCountScale(float base_, int flowCount)
    {
        float scale = Math.Min(1.0f, 0.7f + 0.3f * Math.Min(1.0f, flowCount / 5.0f));
        return Math.Min(1.0f, base_ * scale);
    }

    private static List<Suggestion> Dedup(List<Suggestion> suggestions)
    {
        // Keep highest confidence per (Rule, FixPreview) pair
        return suggestions
            .GroupBy(s => (s.Rule, s.FixPreview))
            .Select(g => g.MaxBy(s => s.Confidence)!)
            .ToList();
    }
}
