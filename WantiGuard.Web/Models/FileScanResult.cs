namespace WantiGuard.Web.Models;

public sealed record FileScanResult(
    string Path,
    string Sha256,
    long SizeBytes,
    double Entropy,
    int RiskScore,
    IReadOnlyList<string> Reasons,
    bool IsThreat,
    bool IsSigned,
    string? Signer
);
