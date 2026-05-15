namespace ZapretAdvisor.Models;

public record Suggestion(
    string Rule,            // rule identifier e.g. "out_range_too_small"
    string FlowDesc,        // human-readable e.g. "discord udp:relay(19323) 91% loss"
    string RootCause,
    string FixPreview,      // valid winws block text (may contain --new for multiple blocks)
    string Action,          // "add_block" | "modify_block" | "remove_block" | "suppress"
    int?   AfterBlockIndex,
    int?   BlockIndex,
    float  Confidence       // 0-1
);
