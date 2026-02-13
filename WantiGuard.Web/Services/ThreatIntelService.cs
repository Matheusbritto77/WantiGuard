namespace WantiGuard.Web.Services;

public sealed class ThreatIntelService
{
    private readonly HashSet<string> _knownBadHashes;
    private readonly HashSet<string> _blockedIps;
    private readonly HashSet<int> _blockedPorts;
    private readonly List<string> _suspiciousProcessNameFragments;
    private readonly List<string> _suspiciousFileNameFragments;

    public ThreatIntelService(IConfiguration configuration)
    {
        var hashes = configuration.GetSection("ThreatIntel:KnownBadSha256").Get<string[]>() ?? [];
        _knownBadHashes = new HashSet<string>(
            hashes
                .Where(h => !string.IsNullOrWhiteSpace(h))
                .Select(NormalizeHash),
            StringComparer.OrdinalIgnoreCase);

        _blockedIps = new HashSet<string>(
            (configuration.GetSection("ThreatIntel:BlockedRemoteIps").Get<string[]>() ?? [])
                .Where(value => !string.IsNullOrWhiteSpace(value))
                .Select(value => value.Trim()),
            StringComparer.OrdinalIgnoreCase);

        _blockedPorts = new HashSet<int>(
            (configuration.GetSection("ThreatIntel:BlockedRemotePorts").Get<int[]>() ?? [])
                .Where(value => value is > 0 and <= 65535));

        _suspiciousProcessNameFragments = (configuration.GetSection("ThreatIntel:SuspiciousProcessNameFragments").Get<string[]>() ?? [])
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        _suspiciousFileNameFragments = (configuration.GetSection("ThreatIntel:SuspiciousFileNameFragments").Get<string[]>() ?? [])
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public bool IsKnownBad(string sha256)
    {
        return _knownBadHashes.Contains(NormalizeHash(sha256));
    }

    public bool IsBlockedRemote(string ipAddress, int remotePort)
    {
        return _blockedIps.Contains(ipAddress) || _blockedPorts.Contains(remotePort);
    }

    public bool IsSuspiciousProcessName(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        return _suspiciousProcessNameFragments.Any(fragment =>
            processName.Contains(fragment, StringComparison.OrdinalIgnoreCase));
    }

    public bool IsSuspiciousFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        return _suspiciousFileNameFragments.Any(fragment =>
            fileName.Contains(fragment, StringComparison.OrdinalIgnoreCase));
    }

    private static string NormalizeHash(string value)
    {
        return value.Trim().Replace("-", string.Empty, StringComparison.OrdinalIgnoreCase).ToUpperInvariant();
    }
}
