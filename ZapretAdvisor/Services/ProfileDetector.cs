using ZapretAdvisor.Models;

namespace ZapretAdvisor.Services;

public static class ProfileDetector
{
    private static readonly HashSet<int> RelayPorts = new()
    {
        16331
    };

    private static readonly (int Lo, int Hi)[] RelayRanges =
    {
        (30000, 30010),
        (19280, 19400),
        (3478,  3481)
    };

    public static string Detect(string processName, string proto, int port)
    {
        string name = processName.ToLowerInvariant();

        if (proto == "udp")
        {
            if ((name.Contains("discord")) &&
                (InRange(port, 19294, 19344) || InRange(port, 50000, 50100) || InRange(port, 3478, 3481)))
                return "discord";

            if ((name == "rainbowsix.exe" || name == "upc.exe") && InRange(port, 10000, 10099))
                return "r6s";

            if ((name == "steam.exe" || name == "steamwebhelper.exe") &&
                (port == 27005 || InRange(port, 27015, 27030)))
                return "steam";
        }
        else if (proto == "tcp")
        {
            if (name.Contains("discord") && (port == 443 || port == 80))
                return "discord";

            if ((name == "rainbowsix.exe" || name == "upc.exe") && port == 443)
                return "r6s";

            if ((name == "steam.exe" || name == "steamwebhelper.exe") && port == 443)
                return "steam";
        }

        return "unknown";
    }

    public static string BuildPortPattern(string profile, string proto, int port)
    {
        if (proto == "udp" && IsRelayPort(port))
            return $"relay({port})";

        return port.ToString();
    }

    public static bool IsRelayPort(int port) =>
        RelayPorts.Contains(port) || RelayRanges.Any(r => port >= r.Lo && port <= r.Hi);

    private static bool InRange(int port, int lo, int hi) => port >= lo && port <= hi;
}
