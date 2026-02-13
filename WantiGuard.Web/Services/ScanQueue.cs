using System.Threading.Channels;
using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class ScanQueue
{
    private readonly Channel<ScanRequest> _channel = Channel.CreateUnbounded<ScanRequest>(
        new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = false
        });

    public ValueTask QueueAsync(ScanRequest request, CancellationToken cancellationToken = default)
    {
        return _channel.Writer.WriteAsync(request, cancellationToken);
    }

    public ValueTask<ScanRequest> DequeueAsync(CancellationToken cancellationToken)
    {
        return _channel.Reader.ReadAsync(cancellationToken);
    }
}
