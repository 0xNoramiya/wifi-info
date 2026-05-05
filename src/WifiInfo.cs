using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WifiInfo
{
    internal sealed class Options
    {
        public bool Refresh;
        public bool NoVendor;
        public bool NoName;
        public bool NoPause;
        public bool Profiles;
        public bool Networks;
        public bool Help;
        public bool Man;
    }

    internal sealed class DeviceRow
    {
        public string IP = "";
        public string MAC = "";
        public string State = "";
        public string Name = "";
        public string Vendor = "";
        public string Note = "";
    }

    internal sealed class WifiInterfaceInfo
    {
        public string Name = "";
        public string Description = "";
        public string State = "";
        public string Ssid = "";
        public string Bssid = "";
        public string Band = "";
        public string Channel = "";
        public string RadioType = "";
        public string Authentication = "";
        public string Cipher = "";
        public string ConnectionMode = "";
        public string ReceiveRate = "";
        public string TransmitRate = "";
        public string Signal = "";
        public string Rssi = "";
        public string Profile = "";
    }

    internal sealed class WifiProfileRow
    {
        public string Name = "";
        public string ConnectionMode = "";
        public string Authentication = "";
        public string Cipher = "";
        public string SecurityKey = "";
        public string MacRandomization = "";
        public string Risk = "";
    }

    internal sealed class NearbyNetworkRow
    {
        public string Ssid = "";
        public string Authentication = "";
        public string Cipher = "";
        public int BssidCount;
        public int BestSignal = -1;
        public string Channels = "";
        public string Band = "";
        public string Risk = "";
    }

    internal sealed class CommandResult
    {
        public int ExitCode;
        public string Output = "";
    }

    internal sealed class TimeoutWebClient : WebClient
    {
        public int TimeoutMilliseconds = 4000;

        protected override WebRequest GetWebRequest(Uri address)
        {
            WebRequest request = base.GetWebRequest(address);
            request.Timeout = TimeoutMilliseconds;
            return request;
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            Options options = ParseArgs(args);
            if (options.Help)
            {
                PrintHelp(options.Man);
                return 0;
            }

            try
            {
                int exitCode = Run(options);
                PauseBeforeExit(options);
                return exitCode;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                PauseBeforeExit(options);
                return 1;
            }
        }

        private static Options ParseArgs(string[] args)
        {
            Options options = new Options();
            foreach (string raw in args)
            {
                string arg = raw.Trim();
                if (EqualsSwitch(arg, "Refresh")) options.Refresh = true;
                else if (EqualsSwitch(arg, "NoVendor")) options.NoVendor = true;
                else if (EqualsSwitch(arg, "NoName")) options.NoName = true;
                else if (EqualsSwitch(arg, "NoPause")) options.NoPause = true;
                else if (EqualsSwitch(arg, "Profiles")) options.Profiles = true;
                else if (EqualsSwitch(arg, "Networks")) options.Networks = true;
                else if (EqualsSwitch(arg, "Man"))
                {
                    options.Help = true;
                    options.Man = true;
                }
                else if (arg.Equals("-h", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--help", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("/?", StringComparison.OrdinalIgnoreCase))
                {
                    options.Help = true;
                }
                else
                {
                    Console.Error.WriteLine("Unknown option: " + raw);
                    options.Help = true;
                }
            }
            return options;
        }

        private static bool EqualsSwitch(string arg, string name)
        {
            return arg.Equals("-" + name, StringComparison.OrdinalIgnoreCase) ||
                   arg.Equals("--" + name, StringComparison.OrdinalIgnoreCase) ||
                   arg.Equals("/" + name, StringComparison.OrdinalIgnoreCase);
        }

        private static void PrintHelp(bool manual)
        {
            PrintBanner();
            Console.WriteLine();
            Console.WriteLine("USAGE");
            Console.WriteLine("  wifi-info.exe [-Refresh] [-Profiles] [-Networks] [-NoVendor] [-NoName] [-NoPause]");
            Console.WriteLine("  wifi-info.exe --help");
            Console.WriteLine("  wifi-info.exe --man");
            Console.WriteLine();
            Console.WriteLine("OPTIONS");
            Console.WriteLine("  -Refresh   Probe the local /24 subnet before reading the ARP table.");
            Console.WriteLine("  -Profiles  Audit saved Wi-Fi profiles without revealing passwords.");
            Console.WriteLine("  -Networks  Scan visible Wi-Fi networks and summarize their security.");
            Console.WriteLine("  -NoVendor  Skip online MAC vendor lookups.");
            Console.WriteLine("  -NoName    Skip NetBIOS name lookups.");
            Console.WriteLine("  -NoPause   Exit immediately after reporting.");
            Console.WriteLine("  --help     Show command usage.");
            Console.WriteLine("  --man      Show command usage and operational notes.");

            if (!manual) return;

            Console.WriteLine();
            Console.WriteLine("OPERATIONAL NOTES");
            Console.WriteLine("  - This tool is read-only. It does not disconnect, block, or change router settings.");
            Console.WriteLine("  - -Refresh sends short ping probes across the local /24 to make quiet devices more likely to appear.");
            Console.WriteLine("  - -Profiles audits saved profile settings, but never requests or prints stored Wi-Fi passwords.");
            Console.WriteLine("  - -Networks lists visible SSIDs, AP count, signal, channel, and advertised security.");
            Console.WriteLine("  - Vendor names are based on MAC prefixes and may identify the chip maker rather than the product brand.");
            Console.WriteLine("  - Use -NoVendor to avoid online MAC vendor lookups.");
            Console.WriteLine("  - Use -NoName if NetBIOS name lookups are slow on the current network.");
            Console.WriteLine();
            Console.WriteLine("EXAMPLES");
            Console.WriteLine("  wifi-info.exe");
            Console.WriteLine("  wifi-info.exe -Refresh");
            Console.WriteLine("  wifi-info.exe -Profiles");
            Console.WriteLine("  wifi-info.exe -Networks");
            Console.WriteLine("  wifi-info.exe -NoVendor -NoName");
        }

        private static void PauseBeforeExit(Options options)
        {
            if (options.NoPause || Console.IsInputRedirected) return;

            Console.WriteLine();
            Console.Write("Press Enter to close...");
            Console.ReadLine();
        }

        private static int Run(Options options)
        {
            PrintBanner();
            Console.WriteLine();

            NetworkInterface wifi = GetActiveWifiAdapter();
            if (wifi == null)
            {
                Console.WriteLine("No active Wi-Fi adapter found.");
                return 1;
            }

            IPInterfaceProperties props = wifi.GetIPProperties();
            string localIPv4 = GetLocalIPv4(props);
            string gateway = GetGateway(props);
            string localMac = FormatMac(wifi.GetPhysicalAddress().ToString());
            WifiInterfaceInfo wlanInfo = GetWifiInterfaceInfo(wifi.Name);

            Console.WriteLine("[LINK]   " + wifi.Name + " - " + wifi.Description);
            Console.WriteLine("[HOST]   " + localIPv4 + " / " + localMac);
            Console.WriteLine("[GATE]   " + gateway);
            PrintCurrentSecurity(wlanInfo);
            Console.WriteLine("[MODE]   read-only reconnaissance");
            Console.WriteLine();

            if (options.Refresh && !String.IsNullOrWhiteSpace(localIPv4))
            {
                RefreshArp(localIPv4);
            }

            List<DeviceRow> rows = GetArpRows(localIPv4)
                .OrderBy(r => SortableIP(r.IP))
                .ToList();

            foreach (DeviceRow row in rows)
            {
                if (row.IP == localIPv4) row.Note = "This computer";
                else if (row.IP == gateway) row.Note = "Router/gateway";

                row.Name = options.NoName ? "" : GetNetBiosName(row.IP);
                row.Vendor = options.NoVendor ? "" : GetMacVendor(row.MAC);
            }

            Console.WriteLine("[NEIGHBORS] LAN devices visible in the ARP table");

            if (rows.Count == 0)
            {
                Console.WriteLine("No Wi-Fi neighbor devices found in the current ARP table.");
                Console.WriteLine("Try: wifi-info.exe -Refresh");
            }
            else
            {
                PrintTable(rows);
            }

            if (options.Profiles)
            {
                Console.WriteLine();
                PrintProfileAudit();
            }

            if (options.Networks)
            {
                Console.WriteLine();
                PrintNearbyNetworks();
            }

            return 0;
        }

        private static void PrintBanner()
        {
            Console.WriteLine(" __        ___ _____ ___   ____   ____ ___  _   _");
            Console.WriteLine(" \\ \\      / (_)  ___|_ _| / ___| / ___/ _ \\| \\ | |");
            Console.WriteLine("  \\ \\ /\\ / /| | |_   | |  \\___ \\| |  | | | |  \\| |");
            Console.WriteLine("   \\ V  V / | |  _|  | |   ___) | |__| |_| | |\\  |");
            Console.WriteLine("    \\_/\\_/  |_|_|   |___| |____/ \\____\\___/|_| \\_|");
            Console.WriteLine("            WiFi Info // local wireless visibility");
        }

        private static void PrintCurrentSecurity(WifiInterfaceInfo info)
        {
            if (info == null || (String.IsNullOrWhiteSpace(info.Ssid) &&
                                 String.IsNullOrWhiteSpace(info.Authentication) &&
                                 String.IsNullOrWhiteSpace(info.Signal)))
            {
                Console.WriteLine("[WIFI]   security metadata unavailable");
                return;
            }

            Console.WriteLine("[SSID]   " + DefaultValue(info.Ssid, "<hidden/unknown>") +
                              FormatSuffix("profile", info.Profile));
            Console.WriteLine("[AP]     " + DefaultValue(info.Bssid, "<unknown>"));
            Console.WriteLine("[SEC]    " + JoinNonEmpty(" / ", info.Authentication, info.Cipher) +
                              " [" + AssessSecurity(info.Authentication, info.Cipher) + "]");
            Console.WriteLine("[RF]     " + JoinNonEmpty(" | ",
                FormatLabel("band", info.Band),
                FormatLabel("channel", info.Channel),
                FormatLabel("radio", info.RadioType),
                FormatLabel("signal", info.Signal),
                FormatLabel("rssi", info.Rssi),
                FormatLabel("rx", FormatMbps(info.ReceiveRate)),
                FormatLabel("tx", FormatMbps(info.TransmitRate))));
        }

        private static WifiInterfaceInfo GetWifiInterfaceInfo(string interfaceName)
        {
            CommandResult result = RunCommand("netsh.exe", "wlan show interfaces", 8000);
            WifiInterfaceInfo current = null;
            WifiInterfaceInfo selected = null;

            foreach (string line in ReadLines(result.Output))
            {
                KeyValuePair<string, string>? pair = ParseNetshKeyValue(line);
                if (!pair.HasValue) continue;

                string key = NormalizeKey(pair.Value.Key);
                string value = pair.Value.Value.Trim();

                if (key == "name")
                {
                    if (current != null && IsSelectedInterface(current, interfaceName))
                    {
                        selected = current;
                    }

                    current = new WifiInterfaceInfo();
                    current.Name = value;
                    continue;
                }

                if (current == null) continue;

                if (key == "description") current.Description = value;
                else if (key == "state") current.State = value;
                else if (key == "ssid") current.Ssid = value;
                else if (key == "ap bssid" || key == "bssid") current.Bssid = value.ToUpperInvariant().Replace(':', '-');
                else if (key == "band") current.Band = value;
                else if (key == "channel") current.Channel = value;
                else if (key == "radio type") current.RadioType = value;
                else if (key == "authentication") current.Authentication = value;
                else if (key == "cipher" || key == "encryption") current.Cipher = value;
                else if (key == "connection mode") current.ConnectionMode = value;
                else if (key == "receive rate (mbps)") current.ReceiveRate = value;
                else if (key == "transmit rate (mbps)") current.TransmitRate = value;
                else if (key == "signal") current.Signal = value;
                else if (key == "rssi") current.Rssi = value;
                else if (key == "profile") current.Profile = value;
            }

            if (current != null && IsSelectedInterface(current, interfaceName))
            {
                selected = current;
            }

            return selected ?? current ?? new WifiInterfaceInfo();
        }

        private static bool IsSelectedInterface(WifiInterfaceInfo info, string interfaceName)
        {
            if (String.IsNullOrWhiteSpace(interfaceName)) return true;
            return info.Name.Equals(interfaceName, StringComparison.OrdinalIgnoreCase);
        }

        private static void PrintProfileAudit()
        {
            List<WifiProfileRow> profiles = GetWifiProfileRows();
            Console.WriteLine("[PROFILES] saved Wi-Fi profile audit");

            if (profiles.Count == 0)
            {
                Console.WriteLine("No saved Wi-Fi profiles were found.");
                return;
            }

            List<string[]> rows = profiles.Select(p => new[]
            {
                p.Name,
                p.ConnectionMode,
                p.Authentication,
                p.Cipher,
                p.SecurityKey,
                p.MacRandomization,
                p.Risk
            }).ToList();

            PrintGrid(new[] { "Profile", "Connect", "Auth", "Cipher", "Key", "MAC Rand", "Risk" }, rows);
        }

        private static List<WifiProfileRow> GetWifiProfileRows()
        {
            CommandResult listResult = RunCommand("netsh.exe", "wlan show profiles", 8000);
            List<string> names = new List<string>();

            foreach (string line in ReadLines(listResult.Output))
            {
                Match match = Regex.Match(line, @"^\s*All User Profile\s*:\s*(.+?)\s*$", RegexOptions.IgnoreCase);
                if (match.Success)
                {
                    AddDistinct(names, match.Groups[1].Value.Trim());
                }
            }

            List<WifiProfileRow> profiles = new List<WifiProfileRow>();
            foreach (string name in names.OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
            {
                profiles.Add(GetWifiProfileRow(name));
            }

            return profiles;
        }

        private static WifiProfileRow GetWifiProfileRow(string name)
        {
            CommandResult result = RunCommand("netsh.exe", "wlan show profile name=" + QuoteArgument(name), 8000);
            WifiProfileRow row = new WifiProfileRow();
            row.Name = name;

            List<string> auths = new List<string>();
            List<string> ciphers = new List<string>();

            foreach (string line in ReadLines(result.Output))
            {
                KeyValuePair<string, string>? pair = ParseNetshKeyValue(line);
                if (!pair.HasValue) continue;

                string key = NormalizeKey(pair.Value.Key);
                string value = pair.Value.Value.Trim().Trim('"');

                if (key == "connection mode") row.ConnectionMode = value;
                else if (key == "authentication") AddDistinct(auths, value);
                else if (key == "cipher" || key == "encryption") AddDistinct(ciphers, value);
                else if (key == "security key") row.SecurityKey = value;
                else if (key == "mac randomization") row.MacRandomization = value;
            }

            row.Authentication = CompactList(auths);
            row.Cipher = CompactList(ciphers);
            row.Risk = AssessProfileRisk(row);
            return row;
        }

        private static void PrintNearbyNetworks()
        {
            List<NearbyNetworkRow> networks = GetNearbyNetworkRows();
            Console.WriteLine("[NETWORKS] visible Wi-Fi security scan");

            if (networks.Count == 0)
            {
                Console.WriteLine("No visible Wi-Fi networks were reported by Windows.");
                return;
            }

            List<string[]> rows = networks.Select(n => new[]
            {
                n.Ssid,
                n.Authentication,
                n.Cipher,
                n.BssidCount.ToString(),
                n.BestSignal >= 0 ? n.BestSignal.ToString() + "%" : "",
                n.Channels,
                n.Band,
                n.Risk
            }).ToList();

            PrintGrid(new[] { "SSID", "Auth", "Cipher", "APs", "Signal", "Channel", "Band", "Risk" }, rows);
        }

        private static List<NearbyNetworkRow> GetNearbyNetworkRows()
        {
            CommandResult result = RunCommand("netsh.exe", "wlan show networks mode=bssid", 12000);
            List<NearbyNetworkRow> networks = new List<NearbyNetworkRow>();
            NearbyNetworkRow current = null;
            List<string> channels = new List<string>();
            List<string> bands = new List<string>();

            Action finishCurrent = delegate
            {
                if (current == null) return;
                current.Ssid = String.IsNullOrWhiteSpace(current.Ssid) ? "<hidden>" : current.Ssid;
                current.Channels = CompactList(channels);
                current.Band = CompactList(bands);
                current.Risk = AssessSecurity(current.Authentication, current.Cipher);
                networks.Add(current);
            };

            foreach (string line in ReadLines(result.Output))
            {
                Match ssid = Regex.Match(line, @"^\s*SSID\s+\d+\s*:\s*(.*?)\s*$", RegexOptions.IgnoreCase);
                if (ssid.Success)
                {
                    finishCurrent();
                    current = new NearbyNetworkRow();
                    channels = new List<string>();
                    bands = new List<string>();
                    current.Ssid = ssid.Groups[1].Value.Trim();
                    continue;
                }

                if (current == null) continue;

                KeyValuePair<string, string>? pair = ParseNetshKeyValue(line);
                if (!pair.HasValue) continue;

                string key = NormalizeKey(pair.Value.Key);
                string value = pair.Value.Value.Trim();

                if (key == "authentication") current.Authentication = value;
                else if (key == "encryption" || key == "cipher") current.Cipher = value;
                else if (key.StartsWith("bssid")) current.BssidCount++;
                else if (key == "signal") current.BestSignal = Math.Max(current.BestSignal, ParsePercent(value));
                else if (key == "channel") AddDistinct(channels, value);
                else if (key == "band") AddDistinct(bands, value);
            }

            finishCurrent();

            return networks
                .OrderByDescending(n => n.BestSignal)
                .ThenBy(n => n.Ssid, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        private static KeyValuePair<string, string>? ParseNetshKeyValue(string line)
        {
            Match match = Regex.Match(line, @"^\s*([^:]+?)\s*:\s*(.*?)\s*$");
            if (!match.Success) return null;
            return new KeyValuePair<string, string>(match.Groups[1].Value, match.Groups[2].Value);
        }

        private static string NormalizeKey(string key)
        {
            return Regex.Replace((key ?? "").Trim().ToLowerInvariant(), @"\s+", " ");
        }

        private static string DefaultValue(string value, string fallback)
        {
            return String.IsNullOrWhiteSpace(value) ? fallback : value.Trim();
        }

        private static string FormatSuffix(string label, string value)
        {
            return String.IsNullOrWhiteSpace(value) ? "" : " (" + label + ": " + value.Trim() + ")";
        }

        private static string FormatLabel(string label, string value)
        {
            return String.IsNullOrWhiteSpace(value) ? "" : label + " " + value.Trim();
        }

        private static string FormatMbps(string value)
        {
            return String.IsNullOrWhiteSpace(value) ? "" : value.Trim() + " Mbps";
        }

        private static string JoinNonEmpty(string separator, params string[] values)
        {
            return String.Join(separator, values
                .Where(v => !String.IsNullOrWhiteSpace(v))
                .Select(v => v.Trim())
                .ToArray());
        }

        private static void AddDistinct(List<string> values, string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return;
            if (!values.Any(v => v.Equals(value, StringComparison.OrdinalIgnoreCase)))
            {
                values.Add(value.Trim());
            }
        }

        private static string CompactList(List<string> values)
        {
            if (values == null || values.Count == 0) return "";
            return String.Join(",", values.ToArray());
        }

        private static int ParsePercent(string value)
        {
            Match match = Regex.Match(value ?? "", @"(\d+)");
            if (!match.Success) return -1;

            int percent;
            return Int32.TryParse(match.Groups[1].Value, out percent) ? percent : -1;
        }

        private static string AssessProfileRisk(WifiProfileRow row)
        {
            string baseRisk = AssessSecurity(row.Authentication, row.Cipher);
            if (row.MacRandomization.Equals("Disabled", StringComparison.OrdinalIgnoreCase) &&
                (baseRisk.StartsWith("OK", StringComparison.OrdinalIgnoreCase) ||
                 baseRisk.StartsWith("STRONG", StringComparison.OrdinalIgnoreCase)))
            {
                return baseRisk + "; static MAC";
            }

            return baseRisk;
        }

        private static string AssessSecurity(string authentication, string cipher)
        {
            string combined = ((authentication ?? "") + " " + (cipher ?? "")).ToUpperInvariant();

            if (String.IsNullOrWhiteSpace(combined)) return "UNKNOWN";
            if (combined.Contains("OPEN") || combined.Contains("NO AUTHENTICATION")) return "HIGH: open";
            if (combined.Contains("WEP") || combined.Contains("TKIP")) return "HIGH: legacy";
            if (combined.Contains("WPA3")) return "STRONG";
            if (combined.Contains("WPA2")) return "OK";
            if (combined.Contains("WPA")) return "REVIEW: legacy WPA";
            return "REVIEW";
        }

        private static string QuoteArgument(string value)
        {
            return "\"" + (value ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        private static NetworkInterface GetActiveWifiAdapter()
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
                            n.OperationalStatus == OperationalStatus.Up)
                .FirstOrDefault();
        }

        private static string GetLocalIPv4(IPInterfaceProperties props)
        {
            foreach (UnicastIPAddressInformation address in props.UnicastAddresses)
            {
                if (address.Address.AddressFamily == AddressFamily.InterNetwork)
                {
                    return address.Address.ToString();
                }
            }
            return "";
        }

        private static string GetGateway(IPInterfaceProperties props)
        {
            foreach (GatewayIPAddressInformation gateway in props.GatewayAddresses)
            {
                if (gateway.Address.AddressFamily == AddressFamily.InterNetwork)
                {
                    return gateway.Address.ToString();
                }
            }
            return "";
        }

        private static void RefreshArp(string localIPv4)
        {
            string[] parts = localIPv4.Split('.');
            if (parts.Length != 4) return;

            string subnet = parts[0] + "." + parts[1] + "." + parts[2];
            Console.WriteLine("Refreshing ARP table with harmless ping probes on " + subnet + ".0/24...");

            using (Semaphore gate = new Semaphore(48, 48))
            using (CountdownEvent done = new CountdownEvent(254))
            {
                for (int i = 1; i <= 254; i++)
                {
                    string target = subnet + "." + i.ToString();
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        gate.WaitOne();
                        try
                        {
                            RunCommand("ping.exe", "-n 1 -w 250 " + target, 1000);
                        }
                        finally
                        {
                            gate.Release();
                            done.Signal();
                        }
                    });
                }
                done.Wait(10000);
            }

            Console.WriteLine();
        }

        private static List<DeviceRow> GetArpRows(string localIPv4)
        {
            CommandResult result = RunCommand("arp.exe", "-a", 5000);
            List<DeviceRow> rows = new List<DeviceRow>();
            bool inMatchingInterface = String.IsNullOrWhiteSpace(localIPv4);
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string line in ReadLines(result.Output))
            {
                Match section = Regex.Match(line, @"^\s*Interface:\s+([0-9.]+)\s+---");
                if (section.Success)
                {
                    inMatchingInterface = String.IsNullOrWhiteSpace(localIPv4) || section.Groups[1].Value == localIPv4;
                    continue;
                }

                if (!inMatchingInterface) continue;

                Match entry = Regex.Match(line, @"^\s*([0-9.]+)\s+([0-9A-Fa-f:-]{17})\s+(\S+)");
                if (!entry.Success) continue;

                string ip = entry.Groups[1].Value;
                string mac = entry.Groups[2].Value.ToUpperInvariant().Replace(':', '-');
                string state = entry.Groups[3].Value;

                if (!IsUsableNeighbor(ip, mac)) continue;
                string key = ip + "|" + mac;
                if (!seen.Add(key)) continue;

                rows.Add(new DeviceRow { IP = ip, MAC = mac, State = state });
            }

            return rows;
        }

        private static bool IsUsableNeighbor(string ip, string mac)
        {
            if (mac == "FF-FF-FF-FF-FF-FF" || mac == "00-00-00-00-00-00") return false;
            if (ip == "255.255.255.255") return false;
            if (ip.StartsWith("224.") || ip.StartsWith("239.")) return false;
            return true;
        }

        private static string GetNetBiosName(string ip)
        {
            try
            {
                CommandResult result = RunCommand("nbtstat.exe", "-A " + ip, 4500);
                foreach (string line in ReadLines(result.Output))
                {
                    Match match = Regex.Match(line, @"^\s*([A-Za-z0-9_-]+)\s+<00>\s+UNIQUE\s+Registered", RegexOptions.IgnoreCase);
                    if (match.Success)
                    {
                        return match.Groups[1].Value;
                    }
                }
            }
            catch
            {
            }
            return "";
        }

        private static string GetMacVendor(string mac)
        {
            if (String.IsNullOrWhiteSpace(mac)) return "";

            string prefix = mac.Replace("-", "").Replace(":", "");
            if (prefix.Length < 6) return "";
            prefix = prefix.Substring(0, 6);

            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                using (TimeoutWebClient client = new TimeoutWebClient())
                {
                    string json = client.DownloadString("https://api.maclookup.app/v2/macs/" + prefix);
                    if (!Regex.IsMatch(json, @"""found""\s*:\s*true", RegexOptions.IgnoreCase)) return "";

                    Match company = Regex.Match(json, @"""company""\s*:\s*""((?:\\""|[^""])*)""", RegexOptions.IgnoreCase);
                    if (!company.Success) return "";
                    return company.Groups[1].Value.Replace("\\\"", "\"");
                }
            }
            catch
            {
                return "";
            }
        }

        private static CommandResult RunCommand(string fileName, string arguments, int timeoutMilliseconds)
        {
            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = fileName;
            startInfo.Arguments = arguments;
            startInfo.CreateNoWindow = true;
            startInfo.UseShellExecute = false;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;

            using (Process process = Process.Start(startInfo))
            {
                StringBuilder output = new StringBuilder();
                process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null) output.AppendLine(e.Data);
                };
                process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null) output.AppendLine(e.Data);
                };

                process.BeginOutputReadLine();
                process.BeginErrorReadLine();

                if (!process.WaitForExit(timeoutMilliseconds))
                {
                    try { process.Kill(); }
                    catch { }
                }
                else
                {
                    process.WaitForExit();
                }

                return new CommandResult
                {
                    ExitCode = process.HasExited ? process.ExitCode : -1,
                    Output = output.ToString()
                };
            }
        }

        private static IEnumerable<string> ReadLines(string text)
        {
            using (StringReader reader = new StringReader(text ?? ""))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    yield return line;
                }
            }
        }

        private static string FormatMac(string compact)
        {
            if (String.IsNullOrWhiteSpace(compact) || compact.Length != 12) return compact ?? "";
            return String.Join("-", Enumerable.Range(0, 6).Select(i => compact.Substring(i * 2, 2)).ToArray());
        }

        private static string SortableIP(string ip)
        {
            string[] parts = ip.Split('.');
            if (parts.Length != 4) return ip;
            return String.Join(".", parts.Select(p =>
            {
                int value;
                return Int32.TryParse(p, out value) ? value.ToString("D3") : p;
            }).ToArray());
        }

        private static void PrintTable(List<DeviceRow> rows)
        {
            string[] headers = { "IP", "MAC", "State", "Name", "Vendor", "Note" };
            List<string[]> values = rows.Select(row => new[]
            {
                row.IP,
                row.MAC,
                row.State,
                row.Name,
                row.Vendor,
                row.Note
            }).ToList();

            PrintGrid(headers, values);
        }

        private static void PrintGrid(string[] headers, List<string[]> rows)
        {
            int[] widths = headers.Select(h => h.Length).ToArray();

            foreach (string[] row in rows)
            {
                for (int i = 0; i < headers.Length && i < row.Length; i++)
                {
                    widths[i] = Math.Max(widths[i], (row[i] ?? "").Length);
                }
            }

            PrintRow(headers, widths);
            PrintSeparator(widths);
            foreach (string[] row in rows)
            {
                PrintRow(row, widths);
            }
        }

        private static void PrintRow(string[] values, int[] widths)
        {
            for (int i = 0; i < values.Length; i++)
            {
                if (i > 0) Console.Write("  ");
                Console.Write((values[i] ?? "").PadRight(widths[i]));
            }
            Console.WriteLine();
        }

        private static void PrintSeparator(int[] widths)
        {
            for (int i = 0; i < widths.Length; i++)
            {
                if (i > 0) Console.Write("  ");
                Console.Write(new String('-', widths[i]));
            }
            Console.WriteLine();
        }
    }
}
