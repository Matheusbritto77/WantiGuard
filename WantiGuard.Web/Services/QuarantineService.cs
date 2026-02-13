using System.Security.Cryptography;
using System.Text.Json;

namespace WantiGuard.Web.Services;

public sealed class QuarantineService
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<QuarantineService> _logger;

    public QuarantineService(IConfiguration configuration, ILogger<QuarantineService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public bool Enabled => _configuration.GetValue<bool>("Quarantine:Enabled");

    public bool TryQuarantine(string sourcePath, int riskScore, IReadOnlyList<string> reasons, out string? quarantinePath)
    {
        quarantinePath = null;
        if (!Enabled)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(sourcePath) || !File.Exists(sourcePath))
        {
            return false;
        }

        try
        {
            var folder = ResolveFolder();
            Directory.CreateDirectory(folder);

            var hash = ComputeShortHash(sourcePath);
            var fileName = Path.GetFileName(sourcePath);
            var safeFileName = string.Concat(fileName.Select(ch => Path.GetInvalidFileNameChars().Contains(ch) ? '_' : ch));
            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd_HHmmss");
            var quarantinedName = $"{stamp}_{hash}_{safeFileName}.quarantine";
            quarantinePath = Path.Combine(folder, quarantinedName);

            File.Move(sourcePath, quarantinePath, overwrite: false);

            var metadata = new
            {
                SourcePath = sourcePath,
                QuarantinedPath = quarantinePath,
                TimestampUtc = DateTimeOffset.UtcNow,
                RiskScore = riskScore,
                Reasons = reasons
            };

            var metadataPath = $"{quarantinePath}.json";
            File.WriteAllText(metadataPath, JsonSerializer.Serialize(metadata, new JsonSerializerOptions
            {
                WriteIndented = true
            }));

            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Falha ao colocar arquivo em quarentena: {File}", sourcePath);
            quarantinePath = null;
            return false;
        }
    }

    private string ResolveFolder()
    {
        var configured = _configuration["Quarantine:FolderPath"];
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return Path.GetFullPath(configured);
        }

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            programData = AppContext.BaseDirectory;
        }

        return Path.Combine(programData, "WantiGuard", "quarantine");
    }

    private static string ComputeShortHash(string filePath)
    {
        using var sha = SHA256.Create();
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var bytes = sha.ComputeHash(stream);
        return Convert.ToHexString(bytes).Substring(0, 16);
    }
}
