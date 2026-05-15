namespace ZapretAdvisor.Models;

public record FlowMetrics(
    string Profile,        // "discord" | "r6s" | "steam" | "unknown"
    string Proto,          // "tcp" | "udp"
    string PortPattern,    // "relay(19323)" | "27015" | "local/55123→?"
    int    Port,           // local port (UDP) or remote port (TCP)
    int    RemotePort,     // UDP: port we send TO (server listening port, 0 = not yet seen); TCP: same as Port
    int    InboundPort,    // UDP: source port of incoming replies if different from RemotePort, else 0
    float  UdpLossPct,     // 0-100
    float  RstPct,         // 0-100
    float  RetxPct,        // 0-100
    int    PktSent,        // packets sent in last poll window (heartbeat delta)
    int    PktRecv,        // packets received in last poll window
    string Process,
    int    FlowCount
);
