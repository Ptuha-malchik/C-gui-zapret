namespace ZapretAdvisor.Models;

public record ConfigBlock(
    int                Index,
    string             FilterType,   // "tcp" | "udp"
    string             PortsRaw,     // original string e.g. "19294-19344"
    int                PortLo,
    int                PortHi,
    string?            Payload,
    List<OutRangeSpec> OutRange,
    List<OutRangeSpec> InRange,
    string?            LuaDesync,
    string?            BlobName,     // extracted from "fake:blob=NAME"
    string             RawText       // original block text for round-trip serialization
);
