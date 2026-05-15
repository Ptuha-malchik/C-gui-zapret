using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace ZapretAdvisor.Services;

/// <summary>
/// Captures packets via Npcap/SharpPcap (same mechanism as Wireshark).
/// BPF filter "tcp or udp" keeps work cheap at the driver level.
/// Lockless: ConcurrentDictionary + Interlocked counters.
/// PID is resolved via a (proto, localPort) → pid map kept fresh by IpHelperPoller.
/// </summary>
public sealed class PcapMonitor : IDisposable
{
    private readonly List<ILiveDevice> _devices = new();
    private readonly HashSet<IPAddress> _localAddresses = new();

    // (pid, localPort) → counters
    private readonly ConcurrentDictionary<(int pid, int localPort), Counter> _udpCounters = new();
    // (pid, remotePort) → counters
    private readonly ConcurrentDictionary<(int pid, int remotePort), Counter> _tcpCounters = new();

    private readonly ConcurrentDictionary<(int pid, int localPort), int> _udpSendRemotePorts = new();
    private readonly ConcurrentDictionary<(int pid, int localPort), ConcurrentHashSet<int>> _udpRecvRemotePorts = new();

    // Port map: (proto, localPort) → pid. Replaced atomically by IpHelperPoller.
    private volatile Dictionary<(string proto, int port), int> _portToPid = new();

    // ---- pid-map feed from IpHelperPoller ---------------------------------

    public void UpdatePortMap(Dictionary<(string proto, int port), int> map) => _portToPid = map;

    /// <summary>Returns 0-100 loss percentage; 0 if too few samples (≤10).</summary>
    public float GetUdpLoss(int pid, int localPort)
    {
        if (!_udpCounters.TryGetValue((pid, localPort), out var c)) return 0f;
        int sent = c.Sent;
        if (sent <= 10) return 0f;
        return 100f * Math.Max(0, sent - c.Recv) / sent;
    }

    // ---- public queries ---------------------------------------------------

    public int GetSendRemotePort(int pid, int localPort) =>
        _udpSendRemotePorts.TryGetValue((pid, localPort), out int rp) ? rp : 0;

    public IReadOnlySet<int>? GetRecvRemotePorts(int pid, int localPort) =>
        _udpRecvRemotePorts.TryGetValue((pid, localPort), out var s) ? s.Snapshot() : null;

    public (int sent, int recv) GetUdpCounters(int pid, int localPort) =>
        _udpCounters.TryGetValue((pid, localPort), out var c) ? (c.Sent, c.Recv) : (0, 0);

    public (int sent, int recv) GetTcpCounters(int pid, int remotePort) =>
        _tcpCounters.TryGetValue((pid, remotePort), out var c) ? (c.Sent, c.Recv) : (0, 0);

    // ---- lifecycle --------------------------------------------------------

    public void Start()
    {
        CacheLocalAddresses();

        foreach (var device in CaptureDeviceList.Instance)
        {
            if (device is not LibPcapLiveDevice live) continue;

            try
            {
                live.Open(DeviceModes.MaxResponsiveness, 1000);
                live.Filter = "tcp or udp";
                live.OnPacketArrival += OnPacket;
                live.StartCapture();
                _devices.Add(live);
            }
            catch
            {
                // Some adapters (e.g. virtual / unbound) can't be opened — skip
                try { live.Close(); } catch { }
            }
        }
    }

    public void Dispose()
    {
        foreach (var d in _devices)
        {
            try { d.StopCapture(); } catch { }
            try { d.Close();        } catch { }
        }
    }

    // ---- packet handling --------------------------------------------------

    private void OnPacket(object sender, PacketCapture e)
    {
        try
        {
            var raw    = e.GetPacket();
            var parsed = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip     = parsed.Extract<IPPacket>();
            if (ip == null) return;

            bool outgoing = _localAddresses.Contains(ip.SourceAddress);
            // Skip purely-local loopback duplicates (both src and dst local)
            if (outgoing && _localAddresses.Contains(ip.DestinationAddress)) return;

            var tcp = ip.Extract<TcpPacket>();
            if (tcp != null) { HandleTcp(tcp, outgoing); return; }

            var udp = ip.Extract<UdpPacket>();
            if (udp != null) HandleUdp(udp, outgoing);
        }
        catch { /* malformed packet — ignore */ }
    }

    private void HandleTcp(TcpPacket tcp, bool outgoing)
    {
        int localPort  = outgoing ? tcp.SourcePort      : tcp.DestinationPort;
        int remotePort = outgoing ? tcp.DestinationPort : tcp.SourcePort;

        var map = _portToPid;
        if (!map.TryGetValue(("tcp", localPort), out int pid)) return;

        var counter = _tcpCounters.GetOrAdd((pid, remotePort), _ => new Counter());
        if (outgoing) counter.IncSent();
        else          counter.IncRecv();
    }

    private void HandleUdp(UdpPacket udp, bool outgoing)
    {
        int localPort  = outgoing ? udp.SourcePort      : udp.DestinationPort;
        int remotePort = outgoing ? udp.DestinationPort : udp.SourcePort;

        var map = _portToPid;
        if (!map.TryGetValue(("udp", localPort), out int pid)) return;

        var counter = _udpCounters.GetOrAdd((pid, localPort), _ => new Counter());
        if (outgoing)
        {
            counter.IncSent();
            if (remotePort > 0) _udpSendRemotePorts[(pid, localPort)] = remotePort;
        }
        else
        {
            counter.IncRecv();
            if (remotePort > 0)
            {
                var set = _udpRecvRemotePorts.GetOrAdd((pid, localPort), _ => new ConcurrentHashSet<int>());
                set.Add(remotePort);
            }
        }

    }

    private void CacheLocalAddresses()
    {
        _localAddresses.Clear();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                _localAddresses.Add(ua.Address);
        }
        // loopback is always local
        _localAddresses.Add(IPAddress.Loopback);
        _localAddresses.Add(IPAddress.IPv6Loopback);
    }

    // ---- helpers ----------------------------------------------------------

    private sealed class Counter
    {
        private long _sent;
        private long _recv;
        public int Sent => (int)Interlocked.Read(ref _sent);
        public int Recv => (int)Interlocked.Read(ref _recv);
        public void IncSent() => Interlocked.Increment(ref _sent);
        public void IncRecv() => Interlocked.Increment(ref _recv);
    }

    private sealed class ConcurrentHashSet<T> where T : notnull
    {
        private readonly ConcurrentDictionary<T, byte> _set = new();
        public void Add(T item) => _set[item] = 0;
        public IReadOnlySet<T> Snapshot() => _set.Keys.ToHashSet();
    }
}
