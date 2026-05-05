# WiFi Info

WiFi Info is a read-only Windows console tool for inspecting the current Wi-Fi connection, nearby LAN neighbors, saved Wi-Fi profiles, and visible wireless network security.

It does not disconnect devices, block clients, change router settings, or print saved Wi-Fi passwords.

## Features

- Current SSID, access point BSSID, authentication, cipher, signal, band, channel, radio type, and RX/TX rate.
- LAN neighbors visible in the Windows ARP table.
- Optional vendor lookup from MAC address prefixes.
- Optional NetBIOS name lookup for LAN neighbors.
- Saved Wi-Fi profile audit without revealing stored passwords.
- Visible Wi-Fi network scan with authentication, cipher, signal, channel, band, and simple risk labels.

## Download

Download `wifi-info.exe` from the latest GitHub release.

## Usage

Open `wifi-info.exe` from File Explorer, or run it from PowerShell:

```powershell
.\wifi-info.exe
```

The window waits for Enter before closing so the report can be read after double-clicking.

## Options

```text
wifi-info.exe [-Refresh] [-Profiles] [-Networks] [-NoVendor] [-NoName] [-NoPause]
wifi-info.exe --help
wifi-info.exe --man
```

| Option | Description |
| --- | --- |
| `-Refresh` | Sends short ping probes across the local `/24` subnet before reading the ARP table. |
| `-Profiles` | Audits saved Wi-Fi profiles without requesting or printing passwords. |
| `-Networks` | Lists visible Wi-Fi networks and summarizes their advertised security. |
| `-NoVendor` | Skips online MAC vendor lookup. |
| `-NoName` | Skips NetBIOS name lookup. |
| `-NoPause` | Exits immediately after reporting, useful for scripts. |
| `--help` | Shows usage. |
| `--man` | Shows usage and operational notes. |

## Examples

```powershell
.\wifi-info.exe -Refresh
.\wifi-info.exe -Profiles
.\wifi-info.exe -Networks
.\wifi-info.exe -Profiles -Networks -NoVendor -NoName
```

## Build

Build from Windows PowerShell:

```powershell
.\build-exe.ps1
```

The build script uses the Windows .NET Framework C# compiler and writes the Win32 executable to:

```text
build\wifi-info.exe
```

## Notes

- Security labels are quick posture hints, not a full wireless audit.
- Vendor names are based on MAC prefixes and may identify the chip maker rather than the product brand.
- `-Refresh` only sends ordinary ICMP ping probes to improve ARP visibility.
