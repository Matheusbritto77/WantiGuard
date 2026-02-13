using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using WantiGuard.Web.Models;

namespace WantiGuard.Web.Services;

public sealed class TcpConnectionInspector
{
    private const int AfInet = 2;
    private const int ErrorInsufficientBuffer = 122;

    public IReadOnlyList<ConnectionRecord> GetActiveConnections()
    {
        var rows = ReadTcpRows();
        var processNameCache = new Dictionary<int, string>();
        var output = new List<ConnectionRecord>(rows.Count);

        foreach (var row in rows)
        {
            var localPort = ConvertPort(row.localPort);
            var remotePort = ConvertPort(row.remotePort);
            var localAddress = new IPAddress(row.localAddr).ToString();
            var remoteAddress = new IPAddress(row.remoteAddr).ToString();
            var processId = unchecked((int)row.owningPid);
            var processName = ResolveProcessName(processId, processNameCache);
            var state = ParseState(row.state);
            var isExternal = IsExternalConnection(state, remoteAddress, remotePort);

            output.Add(new ConnectionRecord(
                ProcessId: processId,
                ProcessName: processName,
                LocalAddress: localAddress,
                LocalPort: localPort,
                RemoteAddress: remoteAddress,
                RemotePort: remotePort,
                State: state,
                IsExternal: isExternal));
        }

        return output;
    }

    private static List<MibTcpRowOwnerPid> ReadTcpRows()
    {
        var size = 0;
        var callResult = NativeMethods.GetExtendedTcpTable(
            IntPtr.Zero,
            ref size,
            sort: true,
            ipVersion: AfInet,
            tableClass: TcpTableClass.TcpTableOwnerPidAll,
            reserved: 0);

        if (callResult != ErrorInsufficientBuffer || size <= 0)
        {
            return [];
        }

        var tablePointer = Marshal.AllocHGlobal(size);
        try
        {
            callResult = NativeMethods.GetExtendedTcpTable(
                tablePointer,
                ref size,
                sort: true,
                ipVersion: AfInet,
                tableClass: TcpTableClass.TcpTableOwnerPidAll,
                reserved: 0);

            if (callResult != 0)
            {
                return [];
            }

            var rows = Marshal.ReadInt32(tablePointer);
            var rowPointer = IntPtr.Add(tablePointer, sizeof(uint));
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            var output = new List<MibTcpRowOwnerPid>(rows);

            for (var i = 0; i < rows; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPointer);
                output.Add(row);
                rowPointer = IntPtr.Add(rowPointer, rowSize);
            }

            return output;
        }
        finally
        {
            Marshal.FreeHGlobal(tablePointer);
        }
    }

    private static int ConvertPort(byte[] portBytes)
    {
        if (portBytes.Length < 2)
        {
            return 0;
        }

        return (portBytes[0] << 8) + portBytes[1];
    }

    private static string ResolveProcessName(int processId, IDictionary<int, string> cache)
    {
        if (cache.TryGetValue(processId, out var existing))
        {
            return existing;
        }

        string value;
        try
        {
            value = Process.GetProcessById(processId).ProcessName;
        }
        catch
        {
            value = "unknown";
        }

        cache[processId] = value;
        return value;
    }

    private static string ParseState(uint stateValue)
    {
        return stateValue switch
        {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN"
        };
    }

    private static bool IsExternalConnection(string state, string remoteAddress, int remotePort)
    {
        if (string.Equals(state, "LISTEN", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (remotePort <= 0)
        {
            return false;
        }

        if (!IPAddress.TryParse(remoteAddress, out var ip))
        {
            return false;
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return true;
        }

        var octets = ip.GetAddressBytes();
        if (octets.Length != 4)
        {
            return true;
        }

        var isPrivate = octets[0] switch
        {
            10 => true,
            127 => true,
            169 when octets[1] == 254 => true,
            172 when octets[1] is >= 16 and <= 31 => true,
            192 when octets[1] == 168 => true,
            _ => false
        };

        return !isPrivate;
    }

    private enum TcpTableClass
    {
        TcpTableOwnerPidAll = 5
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint state;
        public uint localAddr;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
        public byte[] localPort;

        public uint remoteAddr;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
        public byte[] remotePort;

        public uint owningPid;
    }

    private static class NativeMethods
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        public static extern uint GetExtendedTcpTable(
            IntPtr tcpTable,
            ref int size,
            bool sort,
            int ipVersion,
            TcpTableClass tableClass,
            uint reserved);
    }
}
