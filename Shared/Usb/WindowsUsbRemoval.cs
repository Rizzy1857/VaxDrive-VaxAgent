using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VaxDrive.Shared.Usb;

// Request normal Windows Plug and Play removal. Never dismount, force-close
// handles, disable a device, or eject an entire hub to get around a veto.
internal sealed class WindowsUsbRemoval(string root, string volume) : IUsbRemovalPlatform
{
    private static readonly Guid DiskInterface = new("53f56307-b6bf-11d0-94f2-00a0c91efb8b");
    private const int NoSuchNode = 0x0d, RemoveVetoed = 0x17, AccessDenied = 0x33;
    private const uint HeldForEject = 0x2f;
    private const uint GetDeviceNumber = 0x002d1080, GetLayout = 0x00070050;

    public UsbRemovalTarget Resolve()
    {
        if (!OperatingSystem.IsWindows() || root.Length != 3 || !char.IsAsciiLetter(root[0]) ||
            root[1..] != @":\" || GetDriveTypeW(root) != 2)
            throw Block(UsbRemovalStatus.Unsupported, "removable drive");
        CheckVolume();

        // These two queries require FILE_ANY_ACCESS. A read/write volume handle
        // would unnecessarily require elevated permissions and can block removal.
        using var file = Open(volume.TrimEnd('\\'));
        if (file.IsInvalid) throw LastError("open volume");
        var number = new byte[12];
        if (!Query(file, GetDeviceNumber, number, out int size)) throw LastError("volume number");
        uint disk = BitConverter.ToUInt32(number, 4), partition = BitConverter.ToUInt32(number, 8);
        if (size != 12 || BitConverter.ToUInt32(number) != 7 || disk == uint.MaxValue || partition is 0 or uint.MaxValue)
            throw Block(UsbRemovalStatus.Unsupported, "disk partition");

        uint child = FindDisk(disk, partition);
        CheckConfig(CM_Get_Parent(out uint parent, child, 0), "USB parent");
        string diskId = DeviceId(child), usbId = DeviceId(parent);
        uint length = sizeof(uint);
        CheckConfig(CM_Get_DevNode_Registry_PropertyW(parent, 0x10, out uint type,
            out uint capabilities, ref length, 0), "USB capabilities");
        if (length != sizeof(uint) || type != 4 || !IsDedicatedUsb(diskId, usbId, capabilities) ||
            CM_Get_Child(out uint first, parent, 0) != 0 || first != child ||
            CM_Get_Sibling(out _, child, 0) != NoSuchNode)
            throw Block(UsbRemovalStatus.Unsupported, "shared or non-removable device");
        return new(disk, partition, diskId, usbId, parent);
    }

    internal static bool IsDedicatedUsb(string disk, string parent, uint capabilities) =>
        (capabilities & 4) != 0 && // CM_DEVCAP_REMOVABLE
        (disk.StartsWith(@"USBSTOR\DISK&", StringComparison.OrdinalIgnoreCase) ||
         disk.StartsWith(@"SCSI\DISK&", StringComparison.OrdinalIgnoreCase)) &&
        parent.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
        !parent.Contains("&MI_", StringComparison.OrdinalIgnoreCase);

    public void Request(UsbRemovalTarget target)
    {
        // All probe handles have been released. Recheck the original mapping
        // immediately before requesting removal by devnode, never by drive letter.
        CheckVolume();
        if (DeviceId(target.UsbNode) != target.UsbId)
            throw Block(UsbRemovalStatus.Changed, "USB parent");
        var vetoName = new StringBuilder(260);
        int code = CM_Request_Device_EjectW(target.UsbNode, out int veto, vetoName, 260, 0);
        if (code != 0)
            throw new UsbRemovalException(Refusal(code, veto));
    }

    internal static UsbRemovalResult Refusal(int code, int veto)
    {
        // Open files can result in a veto by the device itself (for example,
        // on exFAT), an application or a service. Never log the veto name.
        var status = code switch
        {
            RemoveVetoed when veto is 1 or 2 or 3 or 5 or 6 => UsbRemovalStatus.Busy,
            AccessDenied => UsbRemovalStatus.Denied,
            NoSuchNode => UsbRemovalStatus.Changed,
            _ => UsbRemovalStatus.Failed
        };
        return new(status, "Windows eject request", code, code == RemoveVetoed ? veto : 0);
    }

    public UsbRemovalObservation Observe(UsbRemovalTarget target)
    {
        // A successful request must also leave the drive letter unused and the
        // original device offline. A missing folder or failed probe is insufficient.
        uint letters = GetLogicalDrives();
        if (letters == 0) return UsbRemovalObservation.Pending;
        if ((letters & (1u << (char.ToUpperInvariant(root[0]) - 'A'))) != 0)
        {
            var name = new StringBuilder(64);
            if (GetVolumeNameForVolumeMountPointW(root, name, 64) &&
                !name.ToString().Equals(volume, StringComparison.OrdinalIgnoreCase))
                return UsbRemovalObservation.Changed;
            return UsbRemovalObservation.Pending;
        }

        int status = CM_Get_DevNode_Status(out _, out uint problem, target.UsbNode, 0);
        return status == NoSuchNode || status == 0 && problem == HeldForEject
            ? UsbRemovalObservation.Removed : UsbRemovalObservation.Pending;
    }

    private void CheckVolume()
    {
        var name = new StringBuilder(64);
        if (!GetVolumeNameForVolumeMountPointW(root, name, 64) ||
            !name.ToString().Equals(volume, StringComparison.OrdinalIgnoreCase))
            throw Block(UsbRemovalStatus.Changed, "volume identity");
    }

    private static uint FindDisk(uint expectedDisk, uint partition)
    {
        const uint PresentInterfaces = 0x12; // DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
        var devices = SetupDiGetClassDevsW(in DiskInterface, IntPtr.Zero, IntPtr.Zero, PresentInterfaces);
        if (devices == new IntPtr(-1)) throw LastError("disk list");
        try
        {
            byte[] descriptor = new byte[4096];
            byte[] number = new byte[12];
            for (uint i = 0; ; i++)
            {
                var entry = new InterfaceData { Size = Marshal.SizeOf<InterfaceData>() };
                if (!SetupDiEnumDeviceInterfaces(devices, IntPtr.Zero, in DiskInterface, i, ref entry))
                {
                    int error = Marshal.GetLastPInvokeError();
                    if (error == 259) break; // ERROR_NO_MORE_ITEMS
                    throw Block(UsbRemovalStatus.Failed, "disk enumeration", error);
                }
                var info = new DeviceData { Size = Marshal.SizeOf<DeviceData>() };
                // SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize includes alignment.
                // The UTF-16 path starts at offset four on both architectures.
                BitConverter.TryWriteBytes(descriptor, IntPtr.Size == 8 ? 8 : 6);
                if (!SetupDiGetDeviceInterfaceDetailW(devices, ref entry, descriptor, descriptor.Length,
                    out int length, ref info) || length < 6 || length > descriptor.Length) continue;
                string path = Encoding.Unicode.GetString(descriptor, 4, length - 4).TrimEnd('\0');
                using var disk = Open(path);
                if (disk.IsInvalid || !Query(disk, GetDeviceNumber, number, out int n) || n != 12 ||
                    BitConverter.ToUInt32(number) != 7 || BitConverter.ToUInt32(number, 4) != expectedDisk)
                    continue;
                var layout = new byte[65536];
                if (!Query(disk, GetLayout, layout, out int used)) throw LastError("disk layout");
                if (!IsSinglePartition(layout.AsSpan(0, used), partition))
                    throw Block(UsbRemovalStatus.Unsupported, "disk layout");
                return info.Node;
            }
            throw Block(UsbRemovalStatus.Unsupported, "disk interface");
        }
        finally { SetupDiDestroyDeviceInfoList(devices); }
    }

    // IOCTL_DISK_GET_DRIVE_LAYOUT_EX, Windows x64 DRIVE_LAYOUT_INFORMATION_EX
    // followed by PARTITION_INFORMATION_EX entries. MBR includes unused slots.
    internal static bool IsSinglePartition(ReadOnlySpan<byte> layout, uint expected)
    {
        const int header = 48, entry = 144;
        if (layout.Length < header || expected == 0 || BitConverter.ToUInt32(layout) > 1) return false;
        uint count = BitConverter.ToUInt32(layout[4..]);
        if (count > (layout.Length - header) / entry) return false;
        bool found = false;
        for (int i = 0; i < count; i++)
        {
            var partition = layout[(header + i * entry)..];
            long length = BitConverter.ToInt64(partition[16..]);
            if (length == 0) continue;
            if (length < 0 || found || BitConverter.ToUInt32(partition[24..]) != expected) return false;
            found = true;
        }
        return found;
    }

    private static string DeviceId(uint node)
    {
        var id = new StringBuilder(200);
        CheckConfig(CM_Get_Device_IDW(node, id, 200, 0), "device ID");
        return id.ToString();
    }

    private static UsbRemovalException Block(UsbRemovalStatus status, string stage, int code = 0) =>
        new(new(status, stage, code));

    private static void CheckConfig(int code, string stage)
    {
        if (code != 0)
            throw Block(code == AccessDenied ? UsbRemovalStatus.Denied : UsbRemovalStatus.Unsupported, stage, code);
    }

    private static UsbRemovalException LastError(string stage)
    {
        int code = Marshal.GetLastPInvokeError();
        return Block(code switch
        {
            5 => UsbRemovalStatus.Denied,
            32 or 33 => UsbRemovalStatus.Busy,
            _ => UsbRemovalStatus.Failed
        }, stage, code);
    }

    private static SafeFileHandle Open(string path) =>
        CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);

    private static bool Query(SafeFileHandle handle, uint code, byte[] data, out int bytes) =>
        DeviceIoControl(handle, code, IntPtr.Zero, 0, data, data.Length, out bytes, IntPtr.Zero);

    [StructLayout(LayoutKind.Sequential)]
    private struct InterfaceData { public int Size; public Guid Class; public uint Flags; public IntPtr Reserved; }
    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceData { public int Size; public Guid Class; public uint Node; public IntPtr Reserved; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetDriveTypeW(string root);
    [DllImport("kernel32.dll")]
    private static extern uint GetLogicalDrives();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string root, StringBuilder name, int capacity);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, IntPtr input,
        uint inputSize, [Out] byte[] output, int outputSize, out int returned, IntPtr overlapped);
    [DllImport("setupapi.dll", SetLastError = true, ExactSpelling = true)]
    private static extern IntPtr SetupDiGetClassDevsW(in Guid guid, IntPtr enumerator, IntPtr owner, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(IntPtr devices, IntPtr device, in Guid guid,
        uint index, ref InterfaceData entry);
    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr devices, ref InterfaceData entry,
        [In, Out] byte[] buffer, int size, out int required, ref DeviceData device);
    [DllImport("setupapi.dll")]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr devices);
    [DllImport("cfgmgr32.dll")]
    private static extern int CM_Get_Parent(out uint parent, uint node, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern int CM_Get_Child(out uint child, uint node, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern int CM_Get_Sibling(out uint sibling, uint node, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CM_Get_Device_IDW(uint node, StringBuilder buffer, int length, uint flags);
    [DllImport("cfgmgr32.dll", ExactSpelling = true)]
    private static extern int CM_Get_DevNode_Registry_PropertyW(uint node, uint property, out uint type,
        out uint buffer, ref uint length, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CM_Request_Device_EjectW(uint node, out int veto, StringBuilder name, int length, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern int CM_Get_DevNode_Status(out uint status, out uint problem, uint node, uint flags);
}
