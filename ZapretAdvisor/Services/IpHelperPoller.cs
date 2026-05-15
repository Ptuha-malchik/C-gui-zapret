using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ZapretAdvisor.Models;

namespace ZapretAdvisor.Services;

/// <summary>
/// Polls GetExtendedTcpTable / GetExtendedUdpTable every ~1-2 s.
/// Derives per-flow metrics by diffing consecutive snapshots.
/// </summary>
public sealed class IpHelperPoller : IDisposable
{
    // ---- P/Invoke ---------------------------------------------------------

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref uint dwOutBufLen, bool sort,
        uint ipVersion, TCP_TABLE_CLASS tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable, ref uint dwOutBufLen, bool sort,
        uint ipVersion, UDP_TABLE_CLASS tableClass, uint reserved);

    private enum TCP_TABLE_CLASS { TCP_TABLE_OWNER_PID_ALL = 5 }
    private enum UDP_TABLE_CLASS { UDP_TABLE_OWNER_PID = 1 }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    // ---- fields -----------------------------------------------------------

    private readonly CancellationTokenSource _cts = new();
    private readonly Dictionary<(uint pid, uint remoteAddr, uint remotePort), uint> _prevTcpStates = new();
    private readonly Dictionary<(uint pid, uint localPort), int> _udpSendCounts = new();

    // Accumulated per-(pid,remoteAddr,remotePort) retransmit/rst counters
    private readonly Dictionary<(uint pid, uint remoteAddr, uint remotePort), int> _rstCounts = new();
    private readonly Dictionary<(uint pid, uint remoteAddr, uint remotePort), int> _connCounts = new();

    // Previous ETW packet counters for heartbeat delta
    private readonly Dictionary<(string proto, int pid, int port), (int sent, int recv)> _prevPkt = new();

    public PcapMonitor? Pcap { get; set; }

    public event Action<IReadOnlyList<FlowMetrics>>? FlowsUpdated;

    // ---- public API -------------------------------------------------------

    public void Start(int intervalMs = 1500)
    {
        Task.Run(() => PollLoop(intervalMs, _cts.Token));
    }

    public void Dispose() => _cts.Cancel();

    // ---- private ----------------------------------------------------------

    private async Task PollLoop(int intervalMs, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var flows = Snapshot();
                FlowsUpdated?.Invoke(flows);
            }
            catch { /* swallow; poller must not crash */ }

            await Task.Delay(intervalMs, ct).ConfigureAwait(false);
        }
    }

    private List<FlowMetrics> Snapshot()
    {
        var tcpRows = GetTcpRows();
        var udpRows = GetUdpRows();

        // Build (proto, localPort) → pid map and feed it to PcapMonitor so it can
        // attribute incoming packets to processes.
        if (Pcap != null)
        {
            var portMap = new Dictionary<(string proto, int port), int>(tcpRows.Count + udpRows.Count);
            foreach (var r in tcpRows)
            {
                int lp = (int)System.Net.IPAddress.NetworkToHostOrder((short)r.dwLocalPort) & 0xFFFF;
                portMap[("tcp", lp)] = (int)r.dwOwningPid;
            }
            foreach (var r in udpRows)
            {
                int lp = (int)System.Net.IPAddress.NetworkToHostOrder((short)r.dwLocalPort) & 0xFFFF;
                portMap[("udp", lp)] = (int)r.dwOwningPid;
            }
            Pcap.UpdatePortMap(portMap);
        }

        // Track state transitions → RST/TIME_WAIT
        var current = new Dictionary<(uint, uint, uint), uint>();
        foreach (var row in tcpRows)
        {
            var key = (row.dwOwningPid, row.dwRemoteAddr, row.dwRemotePort);
            current[key] = row.dwState;

            if (!_connCounts.ContainsKey(key)) _connCounts[key] = 0;
            _connCounts[key]++;

            if (_prevTcpStates.TryGetValue(key, out uint prev))
            {
                // state 12 = TIME_WAIT, 4 = CLOSE_WAIT
                if (prev == 1 /* ESTABLISHED */ && (row.dwState == 12 || row.dwState == 4))
                {
                    if (!_rstCounts.ContainsKey(key)) _rstCounts[key] = 0;
                    _rstCounts[key]++;
                }
            }
        }
        _prevTcpStates.Clear();
        foreach (var kv in current) _prevTcpStates[kv.Key] = kv.Value;

        var result = new List<FlowMetrics>();

        // Aggregate by (pid, remoteAddr, port)
        var groups = tcpRows
            .GroupBy(r => (r.dwOwningPid, r.dwRemoteAddr, r.dwRemotePort));

        foreach (var g in groups)
        {
            uint pid = g.Key.dwOwningPid;
            uint remotePort = g.Key.dwRemotePort;
            string procName = TryGetProcessName(pid);
            int port = (int)System.Net.IPAddress.NetworkToHostOrder((short)remotePort) & 0xFFFF;
            string profile = ProfileDetector.Detect(procName, "tcp", port);
            int connCount = _connCounts.GetValueOrDefault(g.Key, 1);
            int rstCount  = _rstCounts.GetValueOrDefault(g.Key, 0);
            float rstPct  = connCount > 0 ? 100f * rstCount / connCount : 0f;

            var tcpPkt = Pcap?.GetTcpCounters((int)pid, port) ?? (0, 0);
            var (tcpSent, tcpRecv) = PktDelta("tcp", (int)pid, port, tcpPkt);

            result.Add(new FlowMetrics(
                Profile:     profile,
                Proto:       "tcp",
                PortPattern: ProfileDetector.BuildPortPattern(profile, "tcp", port),
                Port:        port,
                RemotePort:  port,
                InboundPort: 0,
                UdpLossPct:  0f,
                RstPct:      rstPct,
                RetxPct:     0f,
                PktSent:     tcpSent,
                PktRecv:     tcpRecv,
                Process:     procName,
                FlowCount:   g.Count()
            ));
        }

        // UDP rows — loss is tracked via ETW; here just report endpoint count
        var udpGroups = udpRows.GroupBy(r => (r.dwOwningPid, r.dwLocalPort));
        foreach (var g in udpGroups)
        {
            uint pid = g.Key.dwOwningPid;
            uint localPort = g.Key.dwLocalPort;
            string procName = TryGetProcessName(pid);
            int port = (int)System.Net.IPAddress.NetworkToHostOrder((short)localPort) & 0xFFFF;

            // Port we send TO — authoritative for --filter-udp config rules
            int remotePort = Pcap?.GetSendRemotePort((int)pid, port) ?? 0;

            // Ports we receive FROM — may differ (relay servers, multi-port protocols)
            var recvPorts = Pcap?.GetRecvRemotePorts((int)pid, port);
            int inboundPort = 0;
            if (remotePort > 0 && recvPorts != null)
            {
                // If every incoming packet came from a single port different from what we send to
                if (recvPorts.Count == 1 && !recvPorts.Contains(remotePort))
                    inboundPort = recvPorts.First();
            }

            int effectivePort = remotePort > 0 ? remotePort : port;
            string profile = ProfileDetector.Detect(procName, "udp", effectivePort);
            string portPattern = remotePort > 0
                ? (inboundPort > 0
                    ? $"{ProfileDetector.BuildPortPattern(profile, "udp", remotePort)}→/{inboundPort}←"
                    : ProfileDetector.BuildPortPattern(profile, "udp", remotePort))
                : $"local/{port}→?";

            var udpPkt = Pcap?.GetUdpCounters((int)pid, port) ?? (0, 0);
            var (udpSent, udpRecv) = PktDelta("udp", (int)pid, port, udpPkt);
            float udpLoss = Pcap?.GetUdpLoss((int)pid, port) ?? 0f;

            result.Add(new FlowMetrics(
                Profile:     profile,
                Proto:       "udp",
                PortPattern: portPattern,
                Port:        port,
                RemotePort:  remotePort,
                InboundPort: inboundPort,
                UdpLossPct:  udpLoss,
                RstPct:      0f,
                RetxPct:     0f,
                PktSent:     udpSent,
                PktRecv:     udpRecv,
                Process:     procName,
                FlowCount:   g.Count()
            ));
        }

        return result;
    }

    private static List<MIB_TCPROW_OWNER_PID> GetTcpRows()
    {
        uint size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
        var buf = Marshal.AllocHGlobal((int)size);
        try
        {
            uint ret = GetExtendedTcpTable(buf, ref size, false, 2, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 0) return [];

            int count = Marshal.ReadInt32(buf);
            var rows = new List<MIB_TCPROW_OWNER_PID>(count);
            int offset = 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                rows.Add(Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(buf + offset));
                offset += rowSize;
            }
            return rows;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static List<MIB_UDPROW_OWNER_PID> GetUdpRows()
    {
        uint size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, false, 2, UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
        var buf = Marshal.AllocHGlobal((int)size);
        try
        {
            uint ret = GetExtendedUdpTable(buf, ref size, false, 2, UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
            if (ret != 0) return [];

            int count = Marshal.ReadInt32(buf);
            var rows = new List<MIB_UDPROW_OWNER_PID>(count);
            int offset = 4;
            int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                rows.Add(Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(buf + offset));
                offset += rowSize;
            }
            return rows;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private (int sent, int recv) PktDelta(string proto, int pid, int port, (int sent, int recv) current)
    {
        var key = (proto, pid, port);
        _prevPkt.TryGetValue(key, out var prev);
        _prevPkt[key] = current;
        return (Math.Max(0, current.sent - prev.sent), Math.Max(0, current.recv - prev.recv));
    }

    private static string TryGetProcessName(uint pid)
    {
        try { return Process.GetProcessById((int)pid).ProcessName + ".exe"; }
        catch { return $"pid:{pid}"; }
    }
}
