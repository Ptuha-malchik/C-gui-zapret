namespace ZapretAdvisor.Models;

public record OutRangeSpec(
    char  Prefix,     // n | d | s | p | a | x
    int?  Value,
    bool  Inverted,   // true when raw starts with "-"
    string Raw        // original string e.g. "-n5"
);
