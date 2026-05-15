namespace ZapretAdvisor.Services;

/// <summary>
/// Validates a generated block text before showing it to the user.
/// </summary>
public static class BlockValidator
{
    private static readonly HashSet<string> ForbiddenParams = new(StringComparer.OrdinalIgnoreCase)
    {
        "--dpi-desync", "--dpi-desync-repeats", "--desync-ttl",
        "--ipset-ip", "--dpi-desync-autottl", "--dpi-desync-fake-sniext",
        "--dpi-desync-seqovl"
    };

    private static readonly HashSet<string> ForbiddenLuaFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "disorder", "split", "ipfrag"
    };

    private static readonly HashSet<string> ValidPayloads = new(StringComparer.OrdinalIgnoreCase)
    {
        "stun", "discord_ip_discovery", "quic_initial", "wireguard_initiation",
        "http_req", "tls_client_hello", "dtls_client_hello", "dns_query", "bt_handshake"
    };

    public static (bool Valid, string? Error) Validate(string blockText)
    {
        var lines = blockText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

        bool hasTcp = false, hasUdp = false;
        string? payloadValue = null;
        string? luaDesyncValue = null;

        foreach (string line in lines)
        {
            string l = line.Trim();

            foreach (string fp in ForbiddenParams)
            {
                if (l.StartsWith(fp, StringComparison.OrdinalIgnoreCase))
                    return (false, $"Forbidden parameter: {fp}");
            }

            if (l.StartsWith("--filter-tcp=")) hasTcp = true;
            if (l.StartsWith("--filter-udp=")) hasUdp = true;

            if (l.StartsWith("--payload="))
                payloadValue = l.Substring("--payload=".Length).Trim();

            if (l.StartsWith("--lua-desync="))
                luaDesyncValue = l.Substring("--lua-desync=".Length).Trim();
        }

        if (hasTcp && hasUdp)
            return (false, "--filter-tcp and --filter-udp cannot appear in the same block");

        if (payloadValue != null && !ValidPayloads.Contains(payloadValue))
            return (false, $"Unknown --payload value: {payloadValue}");

        if (luaDesyncValue != null)
        {
            foreach (string ff in ForbiddenLuaFunctions)
            {
                if (luaDesyncValue.Equals(ff, StringComparison.OrdinalIgnoreCase))
                    return (false, $"Forbidden --lua-desync function: {ff}");
            }
        }

        return (true, null);
    }

    public static bool IsLuaMode(string configText) =>
        configText.Contains("--lua-desync", StringComparison.OrdinalIgnoreCase);
}
