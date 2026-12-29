<#
.SYNOPSIS
    Embed a multi-resolution Windows .ico file into an executable as RT_GROUP_ICON (ID 1)
    and RT_ICON (IDs 1..N) using pure Win32 BeginUpdateResourceW/UpdateResourceW APIs.
    Requires no external rc.exe, llvm-rc, or windres tool.

.PARAMETER Verify
    After embedding, re-open the executable as a data file and confirm RT_GROUP_ICON id 1
    is present, reporting how many icon images it references.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ExePath,
    [Parameter(Mandatory = $true)][string]$IcoPath,
    [switch]$Verify
)

$ErrorActionPreference = "Stop"
$ExeFull = (Resolve-Path -LiteralPath $ExePath).Path
$IcoFull = (Resolve-Path -LiteralPath $IcoPath).Path

Add-Type @"
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class ArgusIconEmbed {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr BeginUpdateResourceW(string pFileName, bool bDeleteExistingResources);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateResourceW(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool EndUpdateResourceW(IntPtr hUpdate, bool fDiscard);

    private const int RT_ICON = 3;
    private const int RT_GROUP_ICON = 14;
    private const ushort LANG_NEUTRAL = 0x0409;

    public static void Embed(string exePath, string icoPath) {
        byte[] ico = File.ReadAllBytes(icoPath);
        if (ico.Length < 6) throw new InvalidDataException("ICO file too small");
        ushort reserved = BitConverter.ToUInt16(ico, 0);
        ushort type = BitConverter.ToUInt16(ico, 2);
        ushort count = BitConverter.ToUInt16(ico, 4);
        if (reserved != 0 || type != 1 || count == 0) throw new InvalidDataException("Invalid ICO header");
        if (ico.Length < 6 + count * 16) throw new InvalidDataException("Truncated ICO directory");

        IntPtr h = BeginUpdateResourceW(exePath, false);
        if (h == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "BeginUpdateResourceW failed");

        bool ok = false;
        try {
            byte[] grp = new byte[6 + count * 14];
            Buffer.BlockCopy(ico, 0, grp, 0, 6);

            for (int i = 0; i < count; i++) {
                int srcOff = 6 + i * 16;
                int dstOff = 6 + i * 14;
                uint bytesInRes = BitConverter.ToUInt32(ico, srcOff + 8);
                uint imgOffset = BitConverter.ToUInt32(ico, srcOff + 12);
                if (imgOffset + bytesInRes > (uint)ico.Length) throw new InvalidDataException("Truncated ICO image entry");

                byte[] img = new byte[bytesInRes];
                Buffer.BlockCopy(ico, (int)imgOffset, img, 0, (int)bytesInRes);

                ushort iconId = (ushort)(i + 1);
                if (!UpdateResourceW(h, (IntPtr)RT_ICON, (IntPtr)iconId, LANG_NEUTRAL, img, bytesInRes)) {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "UpdateResourceW(RT_ICON) failed");
                }

                // Copy first 12 bytes of ICONDIRENTRY, then write 2-byte resource ID.
                Buffer.BlockCopy(ico, srcOff, grp, dstOff, 12);
                byte[] idBytes = BitConverter.GetBytes(iconId);
                grp[dstOff + 12] = idBytes[0];
                grp[dstOff + 13] = idBytes[1];
            }

            if (!UpdateResourceW(h, (IntPtr)RT_GROUP_ICON, (IntPtr)1, LANG_NEUTRAL, grp, (uint)grp.Length)) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "UpdateResourceW(RT_GROUP_ICON) failed");
            }
            ok = true;
        } finally {
            if (!EndUpdateResourceW(h, !ok) && ok) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "EndUpdateResourceW failed");
            }
        }
    }
}
"@

Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class ArgusIconProbe {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string fileName, IntPtr fileHandle, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindResourceW(IntPtr hModule, IntPtr name, IntPtr type);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);

    [DllImport("kernel32.dll")]
    private static extern bool FreeLibrary(IntPtr hModule);

    private const uint LOAD_LIBRARY_AS_DATAFILE = 0x00000002;
    private const int RT_GROUP_ICON = 14;

    /// Returns the number of images in RT_GROUP_ICON id 1, 0 when absent, -1 when the file cannot be loaded.
    public static int GroupIconImages(string exePath) {
        IntPtr h = LoadLibraryExW(exePath, IntPtr.Zero, LOAD_LIBRARY_AS_DATAFILE);
        if (h == IntPtr.Zero) return -1;
        try {
            IntPtr info = FindResourceW(h, (IntPtr)1, (IntPtr)RT_GROUP_ICON);
            if (info == IntPtr.Zero) return 0;
            uint size = SizeofResource(h, info);
            if (size < 6) return 0;
            IntPtr data = LoadResource(h, info);
            if (data == IntPtr.Zero) return 0;
            byte[] header = new byte[6];
            Marshal.Copy(data, header, 0, 6);
            return (int)BitConverter.ToUInt16(header, 4);
        } finally {
            FreeLibrary(h);
        }
    }
}
"@

[ArgusIconEmbed]::Embed($ExeFull, $IcoFull)
Write-Host "Embedded icon into: $ExeFull"

if ($Verify) {
    $images = [ArgusIconProbe]::GroupIconImages($ExeFull)
    if ($images -gt 0) {
        Write-Host "Verified RT_GROUP_ICON id 1 ($images image(s)) in: $ExeFull"
    } elseif ($images -eq 0) {
        throw "Icon verification failed: RT_GROUP_ICON id 1 is absent from $ExeFull"
    } else {
        throw "Icon verification failed: could not reload $ExeFull as a data file"
    }
}
