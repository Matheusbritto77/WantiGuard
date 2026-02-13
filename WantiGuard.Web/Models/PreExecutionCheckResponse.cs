namespace WantiGuard.Web.Models;

public sealed record PreExecutionCheckResponse(
    string Path,
    bool Exists,
    bool AllowedToExecute,
    int RiskScore,
    IReadOnlyList<string> Reasons,
    string? Sha256,
    bool? IsSigned,
    string? Signer
);
