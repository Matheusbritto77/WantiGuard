using System.Buffers;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class FileRiskAnalyzer
{
    private static readonly HashSet<string> HighRiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".js",
        ".vbs",
        ".hta"
    };

    private static readonly string[] SuspiciousApiMarkers =
    [
        "VirtualAlloc",
        "VirtualProtect",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtQueueApcThread",
        "URLDownloadToFile",
        "WinExec",
        "CreateProcess",
        "ShellExecute",
        "regsvr32",
        "powershell -enc",
        "vssadmin delete shadows"
    ];

    private static readonly Regex DoubleExtensionRegex = new(
        @"\.(txt|doc|docx|xls|xlsx|pdf|jpg|jpeg|png|gif)\.(exe|scr|bat|cmd|js|vbs)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly ThreatIntelService _threatIntelService;
    private readonly IConfiguration _configuration;
    private readonly ConcurrentDictionary<string, CachedResult> _cache = new(StringComparer.OrdinalIgnoreCase);

    public FileRiskAnalyzer(ThreatIntelService threatIntelService, IConfiguration configuration)
    {
        _threatIntelService = threatIntelService;
        _configuration = configuration;
    }

    public async Task<FileScanResult?> AnalyzeAsync(string path, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch
        {
            return null;
        }

        if (!File.Exists(fullPath))
        {
            return null;
        }

        FileInfo info;
        try
        {
            info = new FileInfo(fullPath);
        }
        catch
        {
            return null;
        }

        var cacheKey = $"{fullPath}|{info.Length}|{info.LastWriteTimeUtc.Ticks}";
        if (_cache.TryGetValue(cacheKey, out var cached))
        {
            cached.LastSeenUtc = DateTimeOffset.UtcNow;
            return cached.Result;
        }

        string sha256;
        double entropy;
        long length;

        try
        {
            (sha256, entropy, length) = await ComputeFingerprintAsync(fullPath, cancellationToken);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }

        var reasons = new List<string>();
        var risk = 0;

        var extension = Path.GetExtension(fullPath);
        var fileName = Path.GetFileName(fullPath);

        if (HighRiskExtensions.Contains(extension))
        {
            risk += 20;
            reasons.Add($"Extensao monitorada: {extension}");
        }

        if (DoubleExtensionRegex.IsMatch(fileName))
        {
            risk += 20;
            reasons.Add("Padrao de dupla extensao com potencial de mascaramento.");
        }

        if (_threatIntelService.IsSuspiciousFileName(fileName))
        {
            risk += 20;
            reasons.Add("Nome de arquivo coincide com IOC de campanha suspeita.");
        }

        if (entropy > 7.2)
        {
            risk += 25;
            reasons.Add("Entropia alta (possivel payload compactado/ofuscado).");
        }

        var isInUserPath = IsInUserWritableSystemLikePath(fullPath);
        if (isInUserPath)
        {
            risk += 15;
            reasons.Add("Executavel em pasta sensivel de usuario.");
        }

        if (_threatIntelService.IsKnownBad(sha256))
        {
            risk = 100;
            reasons.Add("Hash encontrado em base local de ameaças.");
        }

        var attributes = File.GetAttributes(fullPath);
        if (attributes.HasFlag(FileAttributes.Hidden))
        {
            risk += 8;
            reasons.Add("Arquivo oculto.");
        }

        if (attributes.HasFlag(FileAttributes.System))
        {
            risk += 12;
            reasons.Add("Arquivo marcado como sistema.");
        }

        var isSigned = false;
        string? signer = null;
        if (IsExecutableExtension(extension))
        {
            (isSigned, signer) = TryGetSignature(fullPath);
            var isTrustedWindowsPath = IsWindowsTrustedPath(fullPath);

            if (!isSigned)
            {
                risk += isTrustedWindowsPath ? 2 : 18;
                reasons.Add(isTrustedWindowsPath
                    ? "Assinatura embutida nao encontrada (arquivo em path confiavel do Windows)."
                    : "Executavel sem assinatura digital.");
            }
            else if (isInUserPath)
            {
                risk += 4;
                reasons.Add("Executavel assinado em pasta gravavel (confirmar legitimidade).");
            }

            var peIndicators = await AnalyzePortableExecutableIndicatorsAsync(fullPath, cancellationToken);
            if (peIndicators.Count > 0)
            {
                risk += Math.Min(30, peIndicators.Count * 8);
                reasons.AddRange(peIndicators);
            }
        }

        if (length is > 0 and < 2_048 && IsExecutableExtension(extension))
        {
            risk += 10;
            reasons.Add("Executavel com tamanho muito reduzido (stager/payload).");
        }

        risk = Math.Clamp(risk, 0, 100);
        var isThreat = risk >= 70;

        var result = new FileScanResult(
            Path: fullPath,
            Sha256: sha256,
            SizeBytes: length,
            Entropy: entropy,
            RiskScore: risk,
            Reasons: reasons,
            IsThreat: isThreat,
            IsSigned: isSigned,
            Signer: signer);

        _cache[cacheKey] = new CachedResult(result);
        TrimCacheIfNeeded();

        return result;
    }

    private static bool IsInUserWritableSystemLikePath(string filePath)
    {
        var normalizedPath = Path.GetFullPath(filePath);

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var tempPath = Path.GetTempPath();

        return normalizedPath.StartsWith(appData, StringComparison.OrdinalIgnoreCase)
            || normalizedPath.StartsWith(localAppData, StringComparison.OrdinalIgnoreCase)
            || normalizedPath.StartsWith(tempPath, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsExecutableExtension(string extension)
    {
        return extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".sys", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".scr", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsWindowsTrustedPath(string path)
    {
        var windowsPath = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windowsPath))
        {
            return false;
        }

        return path.StartsWith(Path.GetFullPath(windowsPath), StringComparison.OrdinalIgnoreCase);
    }

    private static (bool IsSigned, string? Signer) TryGetSignature(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var signer = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return (!string.IsNullOrWhiteSpace(cert.Thumbprint), signer);
        }
        catch
        {
            return (false, null);
        }
    }

    private static async Task<List<string>> AnalyzePortableExecutableIndicatorsAsync(string path, CancellationToken cancellationToken)
    {
        var output = new List<string>();

        byte[] buffer;
        try
        {
            var takeBytes = 2 * 1024 * 1024;
            buffer = await ReadHeadAsync(path, takeBytes, cancellationToken);
        }
        catch
        {
            return output;
        }

        if (buffer.Length < 512)
        {
            return output;
        }

        if (!(buffer[0] == 'M' && buffer[1] == 'Z'))
        {
            output.Add("Header nao corresponde a executavel PE padrao.");
            return output;
        }

        if (buffer.Length > 3)
        {
            var peOffset = BitConverter.ToInt32(buffer, 0x3C);
            if (peOffset <= 0 || peOffset + 4 >= buffer.Length)
            {
                output.Add("Cabecalho PE inconsistente.");
            }
            else if (!(buffer[peOffset] == 'P' && buffer[peOffset + 1] == 'E' && buffer[peOffset + 2] == 0 && buffer[peOffset + 3] == 0))
            {
                output.Add("Assinatura PE invalida.");
            }
        }

        foreach (var marker in SuspiciousApiMarkers)
        {
            if (ContainsAscii(buffer, marker))
            {
                output.Add($"Import/string suspeita: {marker}");
            }
        }

        return output.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static async Task<byte[]> ReadHeadAsync(string path, int takeBytes, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 1024 * 64,
            options: FileOptions.SequentialScan);

        var max = (int)Math.Min(takeBytes, stream.Length);
        var buffer = new byte[max];
        var read = 0;
        while (read < max)
        {
            var bytes = await stream.ReadAsync(buffer.AsMemory(read, max - read), cancellationToken);
            if (bytes <= 0)
            {
                break;
            }

            read += bytes;
        }

        if (read == max)
        {
            return buffer;
        }

        return buffer[..read];
    }

    private static bool ContainsAscii(byte[] haystack, string needle)
    {
        if (haystack.Length == 0 || string.IsNullOrWhiteSpace(needle))
        {
            return false;
        }

        var pattern = Encoding.ASCII.GetBytes(needle);
        if (pattern.Length == 0 || pattern.Length > haystack.Length)
        {
            return false;
        }

        for (var i = 0; i <= haystack.Length - pattern.Length; i++)
        {
            var matches = true;
            for (var p = 0; p < pattern.Length; p++)
            {
                if (char.ToUpperInvariant((char)haystack[i + p]) != char.ToUpperInvariant((char)pattern[p]))
                {
                    matches = false;
                    break;
                }
            }

            if (matches)
            {
                return true;
            }
        }

        return false;
    }

    private static async Task<(string Hash, double Entropy, long Length)> ComputeFingerprintAsync(
        string path,
        CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 1024 * 64,
            options: FileOptions.SequentialScan);

        using var sha = SHA256.Create();
        var frequencies = new long[256];
        var buffer = ArrayPool<byte>.Shared.Rent(1024 * 64);
        long total = 0;

        try
        {
            while (true)
            {
                var bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
                if (bytesRead <= 0)
                {
                    break;
                }

                sha.TransformBlock(buffer, 0, bytesRead, null, 0);
                total += bytesRead;

                for (var i = 0; i < bytesRead; i++)
                {
                    frequencies[buffer[i]]++;
                }
            }

            sha.TransformFinalBlock([], 0, 0);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        var entropy = CalculateEntropy(frequencies, total);
        var hash = Convert.ToHexString(sha.Hash ?? []);
        return (hash, entropy, total);
    }

    private static double CalculateEntropy(long[] frequencies, long total)
    {
        if (total <= 0)
        {
            return 0;
        }

        double entropy = 0;
        foreach (var count in frequencies)
        {
            if (count == 0)
            {
                continue;
            }

            var probability = (double)count / total;
            entropy -= probability * Math.Log(probability, 2);
        }

        return entropy;
    }

    private void TrimCacheIfNeeded()
    {
        var maxEntries = Math.Clamp(_configuration.GetValue<int?>("Scanner:ResultCacheEntries") ?? 10_000, 500, 100_000);
        if (_cache.Count <= maxEntries)
        {
            return;
        }

        var toRemove = _cache.Count - maxEntries;
        foreach (var key in _cache
                     .OrderBy(item => item.Value.LastSeenUtc)
                     .Take(toRemove)
                     .Select(item => item.Key)
                     .ToArray())
        {
            _cache.TryRemove(key, out _);
        }
    }

    private sealed class CachedResult
    {
        public CachedResult(FileScanResult result)
        {
            Result = result;
        }

        public FileScanResult Result { get; }

        public DateTimeOffset LastSeenUtc { get; set; } = DateTimeOffset.UtcNow;
    }
}
