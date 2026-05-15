using ZapretAdvisor.Models;

namespace ZapretAdvisor.Services;

/// <summary>
/// Parses winws .conf text into List&lt;ConfigBlock&gt;.
/// Guarantee: serialize(parse(text)) == text for unchanged blocks.
/// </summary>
public static class ConfigParser
{
    private static readonly char[] NewlineSeparators = ['\r', '\n'];

    public static List<ConfigBlock> Parse(string text)
    {
        var blocks = new List<ConfigBlock>();

        // Split on --new (block separator), preserving the delimiter position
        var rawBlocks = SplitOnNew(text);

        for (int i = 0; i < rawBlocks.Count; i++)
        {
            string raw = rawBlocks[i].Trim();
            if (string.IsNullOrWhiteSpace(raw)) continue;

            var block = ParseBlock(i, rawBlocks[i]);
            if (block != null) blocks.Add(block);
        }

        return blocks;
    }

    public static string Serialize(List<ConfigBlock> blocks)
    {
        return string.Join("\n--new\n", blocks.Select(b => b.RawText.Trim()));
    }

    // ---- analysis helpers ------------------------------------------------

    public static List<(int A, int B)> DetectPortOverlap(List<ConfigBlock> blocks)
    {
        var result = new List<(int, int)>();
        for (int i = 0; i < blocks.Count; i++)
        for (int j = i + 1; j < blocks.Count; j++)
        {
            var a = blocks[i];
            var b = blocks[j];
            if (a.FilterType != b.FilterType) continue;
            if (a.PortHi >= b.PortLo && b.PortHi >= a.PortLo)
                result.Add((i, j));
        }
        return result;
    }

    public static List<int> DetectIncompleteTcpChains(List<ConfigBlock> blocks)
    {
        // A fake:blob block should be followed (somewhere) by multisplit and hostfakesplit
        var incomplete = new List<int>();
        for (int i = 0; i < blocks.Count; i++)
        {
            if (blocks[i].BlobName == null) continue;
            bool hasMultisplit    = false;
            bool hasHostfakesplit = false;
            for (int j = i + 1; j < blocks.Count; j++)
            {
                if (blocks[j].LuaDesync == "multisplit") hasMultisplit = true;
                if (blocks[j].LuaDesync?.StartsWith("hostfakesplit") == true) hasHostfakesplit = true;
                // Stop looking at next blob block
                if (blocks[j].BlobName != null) break;
            }
            if (!hasMultisplit || !hasHostfakesplit) incomplete.Add(i);
        }
        return incomplete;
    }

    public static List<int> DetectSmallNRange(List<ConfigBlock> blocks, int threshold = 50)
    {
        return blocks
            .Select((b, i) => (b, i))
            .Where(x => x.b.OutRange.Any(r => r.Prefix == 'n' && r.Inverted && r.Value < threshold))
            .Select(x => x.i)
            .ToList();
    }

    /// <summary>
    /// Inserts newBlockText after the raw block at afterRawIndex.
    /// If afterRawIndex is null, appends at the end.
    /// </summary>
    public static string InsertAfter(string configText, int? afterRawIndex, string newBlockText)
    {
        var parts = SplitOnNew(configText);
        var sb = new System.Text.StringBuilder();
        bool inserted = false;
        bool first = true;

        void Append(string blockText)
        {
            string t = blockText.Trim();
            if (string.IsNullOrWhiteSpace(t)) return;
            if (!first) sb.Append("\n--new\n");
            sb.Append(t);
            first = false;
        }

        for (int i = 0; i < parts.Count; i++)
        {
            Append(parts[i]);
            if (!inserted && afterRawIndex.HasValue && i == afterRawIndex.Value)
            {
                foreach (string nb in newBlockText.Split(["\n--new\n"], StringSplitOptions.None))
                    Append(nb);
                inserted = true;
            }
        }

        if (!inserted)
            foreach (string nb in newBlockText.Split(["\n--new\n"], StringSplitOptions.None))
                Append(nb);

        return sb.ToString();
    }

    // ---- private ----------------------------------------------------------

    private static List<string> SplitOnNew(string text)
    {
        var result = new List<string>();
        // --new can appear as "--new" on its own line (possibly with leading spaces)
        var parts = System.Text.RegularExpressions.Regex.Split(text, @"(?m)^[ \t]*--new[ \t]*$");
        result.AddRange(parts);
        return result;
    }

    private static ConfigBlock? ParseBlock(int index, string rawText)
    {
        string filterType = "tcp";
        string portsRaw   = "0";
        int portLo = 0, portHi = 0;
        string? payload    = null;
        string? luaDesync  = null;
        string? blobName   = null;
        var outRange = new List<OutRangeSpec>();
        var inRange  = new List<OutRangeSpec>();

        foreach (string line in rawText.Split(NewlineSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            string l = line.Trim();

            if (TryGetParam(l, "--filter-udp=", out string? v))
            {
                filterType = "udp";
                portsRaw = v!;
                (portLo, portHi) = ParsePortRange(v!);
            }
            else if (TryGetParam(l, "--filter-tcp=", out v))
            {
                filterType = "tcp";
                portsRaw = v!;
                (portLo, portHi) = ParsePortRange(v!);
            }
            else if (TryGetParam(l, "--payload=", out v))
            {
                payload = v;
            }
            else if (TryGetParam(l, "--out-range=", out v))
            {
                outRange.AddRange(ParseRangeSpec(v!));
            }
            else if (TryGetParam(l, "--in-range=", out v))
            {
                inRange.AddRange(ParseRangeSpec(v!));
            }
            else if (TryGetParam(l, "--lua-desync=", out v))
            {
                luaDesync = v;
                if (v!.StartsWith("fake:blob="))
                    blobName = v.Substring("fake:blob=".Length);
            }
        }

        if (portLo == 0 && portHi == 0 && portsRaw == "0")
            return null; // skip empty/comment-only blocks

        return new ConfigBlock(
            Index:      index,
            FilterType: filterType,
            PortsRaw:   portsRaw,
            PortLo:     portLo,
            PortHi:     portHi,
            Payload:    payload,
            OutRange:   outRange,
            InRange:    inRange,
            LuaDesync:  luaDesync,
            BlobName:   blobName,
            RawText:    rawText
        );
    }

    private static bool TryGetParam(string line, string prefix, out string? value)
    {
        if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            value = line.Substring(prefix.Length).Trim();
            return true;
        }
        value = null;
        return false;
    }

    private static (int lo, int hi) ParsePortRange(string raw)
    {
        var parts = raw.Split('-');
        if (parts.Length == 2 && int.TryParse(parts[0], out int lo) && int.TryParse(parts[1], out int hi))
            return (lo, hi);
        if (int.TryParse(raw, out int single))
            return (single, single);
        return (0, 65535);
    }

    private static List<OutRangeSpec> ParseRangeSpec(string raw)
    {
        var specs = new List<OutRangeSpec>();
        foreach (string part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            string p = part.Trim();
            if (p.Length == 0) continue;

            bool inverted = p.StartsWith('-');
            string rest = inverted ? p.Substring(1) : p;

            if (rest.Length == 0) continue;
            char prefix = rest[0];
            int? value = null;
            if (rest.Length > 1 && int.TryParse(rest.Substring(1), out int v))
                value = v;

            specs.Add(new OutRangeSpec(prefix, value, inverted, p));
        }
        return specs;
    }
}
