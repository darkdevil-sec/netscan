#!/usr/bin/env python3
import errno
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# ANSI Hacker Colors
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
RESET = "\033[0m"
BOLD = "\033[1m"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
  return ANSI_RE.sub("", text)


def print_banner():
  banner = f"""{RED}{BOLD}
    ██████╗  █████╗ ██████╗ ██╗  ██╗██████╗ ███████╗██╗   ██╗██╗
    ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝██╔══██╗██╔════╝██║   ██║██║
    ██║  ██║███████║██████╔╝█████╔╝ ██║  ██║█████╗  ██║   ██║██║
    ██║  ██║██╔══██║██╔══██╗██╔═██╗ ██║  ██║██╔══╝  ╚██╗ ██╔╝╚═╝
    ██████╔╝██║  ██║██║  ██║██║  ██╗██████╔╝███████╗██████╔╝ ██║
    {CYAN}:: CYBERGHOST // DARKDEVIL EXPLOIT RECON v4.9 ::{RESET}
  """
  print(banner)


EMBEDDED_VENDORS = {
    "98:DA:C4": "TP-LINK TECHNOLOGIES CO.,LTD.",
    "50:EC:50": "TP-LINK TECHNOLOGIES CO.,LTD.",
    "AC:84:C6": "TP-LINK TECHNOLOGIES CO.,LTD.",
    "E8:48:B8": "TP-LINK TECHNOLOGIES CO.,LTD.",
    "14:EB:B6": "TP-LINK TECHNOLOGIES CO.,LTD.",
    "FC:1A:46": "Samsung Electronics Co.,Ltd",
    "CC:2D:B7": "Samsung Electronics Co.,Ltd",
    "50:01:BB": "Samsung Electronics Co.,Ltd",
    "BC:47:60": "Samsung Electronics Co.,Ltd",
    "84:25:19": "Samsung Electronics Co.,Ltd",
    "D0:22:BE": "Samsung Electronics Co.,Ltd",
    "DE:CE:69": "Infinix / Transsion Holdings",
    "DC:EE:69": "Infinix Mobility Limited",
    "A4:4B:D5": "Infinix Mobility Limited",
    "88:5A:06": "GUANGDONG OPPO MOBILE TELECOMMUNICATIONS",
    "2C:5B:B8": "GUANGDONG OPPO MOBILE TELECOMMUNICATIONS",
    "74:9D:79": "GUANGDONG OPPO MOBILE TELECOMMUNICATIONS",
    "64:CC:2E": "Xiaomi Communications Co., Ltd",
    "B4:21:8A": "Xiaomi Communications Co., Ltd",
    "28:EE:52": "Xiaomi Communications Co., Ltd",
    "7C:1D:D9": "Xiaomi Communications Co., Ltd",
    "3C:07:54": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "AC:BC:32": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "D8:BB:2C": "Apple, Inc.",
    "00:15:5D": "Microsoft Corporation",
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading Ltd",
    "D8:3A:DD": "Raspberry Pi Trading Ltd",
    "F4:F5:D8": "Google, Inc.",
    "30:FD:38": "Google, Inc.",
    "70:3A:CB": "Google, Inc.",
    "18:D6:C7": "TP-Link Corporation Limited",
}


def load_system_oui_map() -> dict:
  """Loads OUI/vendor entries from local system files if present."""
  oui_map = {}
  candidate_paths = [
      "/usr/share/nmap/nmap-mac-prefixes",
      "/usr/share/ieee-oui/oui.txt",
      "/usr/share/wireshark/manuf",
      "/etc/manuf",
  ]
  for path in candidate_paths:
    if not os.path.exists(path):
      continue
    try:
      with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
          line = line.strip()
          if not line or line.startswith("#"):
            continue
          # nmap-mac-prefixes format: AABBCC Vendor Name
          m_nmap = re.match(r"^([0-9A-Fa-f]{6})\s+(.+)$", line)
          if m_nmap:
            raw_hex = m_nmap.group(1).upper()
            prefix = f"{raw_hex[0:2]}:{raw_hex[2:4]}:{raw_hex[4:6]}"
            vendor_name = m_nmap.group(2).strip()
            if vendor_name and prefix not in oui_map:
              oui_map[prefix] = vendor_name
            continue

          # Standard AA:BB:CC or AA-BB-CC format
          m_std = re.match(
              r"^([0-9A-Fa-f]{2}[:\-][0-9A-Fa-f]{2}[:\-][0-9A-Fa-f]{2})\s+(.+)$",
              line,
          )
          if m_std:
            prefix = m_std.group(1).upper().replace("-", ":")
            vendor_name = m_std.group(2).split("#")[0].strip()
            if vendor_name and prefix not in oui_map:
              oui_map[prefix] = vendor_name
    except OSError:
      pass
  return oui_map


SYSTEM_OUI_MAP = load_system_oui_map()


def is_locally_administered_mac(mac: str) -> bool:
  """Checks if bit 1 (locally administered) of first octet is set."""
  try:
    second_nibble = int(mac.replace(":", "")[1], 16)
    return bool(second_nibble & 0x2)
  except (ValueError, IndexError):
    return False


def get_vendor(mac: str):
  if not mac or mac in ("00:00:00:00:00:00", "N/A"):
    return None
  prefix = mac.upper()[:8]
  if prefix in EMBEDDED_VENDORS:
    return EMBEDDED_VENDORS[prefix]
  if prefix in SYSTEM_OUI_MAP:
    return SYSTEM_OUI_MAP[prefix]
  if is_locally_administered_mac(mac):
    return f"{YELLOW}Randomized / Local MAC ({prefix}){RESET}"
  return f"{YELLOW}Unlisted OUI ({prefix}){RESET}"


def get_local_interfaces() -> dict:
  """Returns {ip_str: {"iface": str, "mac": str}} for local host interfaces."""
  local_map = {}
  try:
    out = subprocess.check_output(
        ["ip", "-o", "link", "show"],
        stderr=subprocess.DEVNULL,
        text=True,
    )
    iface_macs = {}
    for line in out.splitlines():
      m_iface = re.match(r"^\d+:\s+([^:]+):", line)
      m_mac = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", line)
      if m_iface and m_mac:
        iface_macs[m_iface.group(1)] = m_mac.group(1).lower()

    out_addr = subprocess.check_output(
        ["ip", "-o", "-4", "addr", "show"],
        stderr=subprocess.DEVNULL,
        text=True,
    )
    for line in out_addr.splitlines():
      parts = line.split()
      if len(parts) >= 4 and "inet" in parts:
        iface = parts[1]
        cidr = parts[parts.index("inet") + 1]
        ip_str = cidr.split("/")[0]
        if not ip_str.startswith("127."):
          local_map[ip_str] = {
              "iface": iface,
              "mac": iface_macs.get(iface, "N/A"),
          }
  except (OSError, subprocess.SubprocessError):
    pass

  try:
    hostname = socket.gethostname()
    for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
      ip_str = info[4][0]
      if not ip_str.startswith("127.") and ip_str not in local_map:
        local_map[ip_str] = {"iface": "local", "mac": "N/A"}
  except OSError:
    pass

  return local_map


def get_default_gateway_ip() -> str:
  try:
    out = subprocess.check_output(
        ["ip", "route", "show", "default"],
        stderr=subprocess.DEVNULL,
        text=True,
    )
    m = re.search(r"default via\s+([0-9.]+)", out)
    if m:
      return m.group(1)
  except (OSError, subprocess.SubprocessError):
    pass
  return ""


def get_auto_gateway(local_map: dict):
  gw_ip = get_default_gateway_ip()
  if gw_ip and len(gw_ip.split(".")) == 4:
    parts = gw_ip.split(".")
    return gw_ip, f"{parts[0]}.{parts[1]}.{parts[2]}"

  try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    s.connect(("8.8.8.8", 80))
    local_ip = s.getsockname()[0]
    s.close()
    parts = local_ip.split(".")
    gw = f"{parts[0]}.{parts[1]}.{parts[2]}.1"
    base_prefix = f"{parts[0]}.{parts[1]}.{parts[2]}"
    return gw, base_prefix
  except OSError:
    for ip_str in local_map:
      parts = ip_str.split(".")
      if len(parts) == 4:
        return (
            f"{parts[0]}.{parts[1]}.{parts[2]}.1",
            f"{parts[0]}.{parts[1]}.{parts[2]}",
        )
    return "192.168.0.1", "192.168.0"


def get_system_arp():
  arp_table = {}
  try:
    if os.path.exists("/proc/net/arp"):
      with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
        for line in f.readlines()[1:]:
          parts = line.split()
          if len(parts) >= 6:
            ip, mac, flags = parts[0], parts[3], parts[2]
            if mac != "00:00:00:00:00:00" and flags != "0x0":
              arp_table[ip] = mac.lower()
  except OSError:
    pass

  try:
    out = subprocess.check_output(
        ["ip", "neigh"],
        stderr=subprocess.DEVNULL,
        text=True,
    )
    for line in out.splitlines():
      parts = line.split()
      if len(parts) >= 5 and "lladdr" in parts:
        ip = parts[0]
        mac_idx = parts.index("lladdr") + 1
        state = parts[-1].upper()
        if mac_idx < len(parts) and state not in ("FAILED", "INCOMPLETE"):
          mac = parts[mac_idx].lower()
          if mac != "00:00:00:00:00:00":
            arp_table[ip] = mac
  except (OSError, subprocess.SubprocessError):
    pass
  return arp_table


def resolve_device_name(
    ip_str: str, is_local: bool, gateway_ip: str, banner: str = ""
) -> str:
  """Resolves hostname or hints from local OS, DNS, mDNS, NetBIOS, or gateway."""
  if is_local:
    try:
      return socket.gethostname() or "localhost"
    except OSError:
      return "localhost"

  # 1. Reverse DNS / local resolver
  try:
    name, _, _ = socket.gethostbyaddr(ip_str)
    if name and name != ip_str:
      return name
  except OSError:
    pass

  # 2. mDNS via avahi-resolve if available
  if shutil.which("avahi-resolve"):
    try:
      out = subprocess.check_output(
          ["avahi-resolve", "-a", ip_str],
          stderr=subprocess.DEVNULL,
          text=True,
          timeout=0.8,
      ).strip()
      if "\t" in out:
        mdns_name = out.split("\t", 1)[1].strip()
        if mdns_name and mdns_name != ip_str:
          return mdns_name
    except (OSError, subprocess.SubprocessError):
      pass

  # 3. NetBIOS lookup if nmblookup is installed
  if shutil.which("nmblookup"):
    try:
      out = subprocess.check_output(
          ["nmblookup", "-A", ip_str],
          stderr=subprocess.DEVNULL,
          text=True,
          timeout=0.8,
      )
      for line in out.splitlines():
        if "<00>" in line and "<GROUP>" not in line:
          nb_name = line.strip().split()[0]
          if nb_name:
            return nb_name
    except (OSError, subprocess.SubprocessError):
      pass

  # 4. Gateway / service hint fallback
  if gateway_ip and ip_str == gateway_ip:
    return "Default Gateway (Router)"

  if "dropbear" in banner.lower():
    return "Embedded / Router Host"

  return "Unpublished (No mDNS/DNS/NetBIOS)"


def ssh_probe(ip_str, port=22, username="darkdevil", timeout=0.6):
  result = {
      "ip": ip_str,
      "port": port,
      "username": username,
      "active": False,
      "status": "unknown",
      "response": "",
      "banner": "",
  }

  try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
      sock.settimeout(timeout)
      sock.connect((ip_str, port))

      banner = ""
      try:
        data = sock.recv(256)
        banner = data.decode("utf-8", errors="ignore").strip()
      except socket.timeout:
        banner = ""

      client_banner = f"SSH-2.0-CyberGhost_{username}\r\n".encode("utf-8")
      try:
        sock.sendall(client_banner)
      except OSError:
        pass

      result["active"] = True
      result["status"] = "SSH OPEN"
      result["banner"] = banner
      result["response"] = banner if banner else f"Port {port} open"
      return result

  except ConnectionRefusedError:
    result["active"] = True
    result["status"] = "CONN REFUSED"
    result["response"] = f"Refused :{port} (user={username})"
    return result

  except socket.timeout:
    result["active"] = False
    result["status"] = "TIMEOUT"
    result["response"] = f"Timeout :{port} (user={username})"
    return result

  except OSError as exc:
    err_no = getattr(exc, "errno", None)
    err_str = str(exc)
    if err_no == errno.EHOSTUNREACH or "No route to host" in err_str:
      result["active"] = False
      result["status"] = "NO ROUTE"
      result["response"] = err_str
    elif err_no == errno.ENETUNREACH or "Network is unreachable" in err_str:
      result["active"] = False
      result["status"] = "NET UNREACHABLE"
      result["response"] = err_str
    else:
      result["active"] = False
      result["status"] = "SOCKET ERROR"
      result["response"] = err_str
    return result


def build_hosts(target_prefix, start_idx, end_idx):
  parts = target_prefix.split(".")
  if len(parts) != 3:
    return []

  try:
    p1, p2, p3 = int(parts[0]), int(parts[1]), int(parts[2])
  except ValueError:
    return []

  start_idx = max(1, min(254, start_idx))
  end_idx = max(1, min(254, end_idx))
  if start_idx > end_idx:
    start_idx, end_idx = end_idx, start_idx

  hosts = []
  for i in range(start_idx, end_idx + 1):
    ip_str = f"{p1}.{p2}.{p3}.{i}"
    try:
      hosts.append(str(ipaddress.IPv4Address(ip_str)))
    except ipaddress.AddressValueError:
      pass
  return hosts


def get_box_width() -> int:
  cols = shutil.get_terminal_size(fallback=(80, 24)).columns
  return max(36, min(cols - 2, 72))


def format_line(content: str, width: int) -> str:
  visible = len(strip_ansi(content))
  if visible <= width:
    return f"| {content}{' ' * (width - visible)} |"
  return f"  {content}"


def print_device_blocks(rows):
  w = get_box_width()
  top_bottom = f"{RED}+{'-' * (w + 2)}+{RESET}"

  if not rows:
    print(top_bottom)
    print(format_line(f"{YELLOW}No active targets found.{RESET}", w))
    print(top_bottom)
    return

  for idx, r in enumerate(rows, start=1):
    print(top_bottom)
    title = (
        f"{BOLD}{GREEN}[#{idx}] {r['ip']}{RESET}  --> "
        f" {r['status_color']}{BOLD}{r['status']}{RESET}"
    )
    print(format_line(title, w))
    print(format_line(f"{BOLD}NAME     :{RESET} {MAGENTA}{r['name']}{RESET}", w))
    print(format_line(f"{BOLD}MAC      :{RESET} {CYAN}{r['mac']}{RESET}", w))
    print(format_line(f"{BOLD}VENDOR   :{RESET} {r['vendor']}", w))
    print(format_line(f"{BOLD}RESPONSE :{RESET} {r['response']}", w))
    print(top_bottom)


def main():
  print_banner()
  local_map = get_local_interfaces()
  gateway_ip, base_prefix = get_auto_gateway(local_map)

  try:
    target_prefix = input(
        f"{BOLD}{MAGENTA}[?] Enter network base prefix [{base_prefix}]: {RESET}"
    ).strip()
    if not target_prefix:
      target_prefix = base_prefix

    user_input = input(
        f"{BOLD}{MAGENTA}[?] Enter SSH placeholder username [darkdevil]: {RESET}"
    ).strip()
    username = user_input if user_input else "darkdevil"

    port_input = input(
        f"{BOLD}{MAGENTA}[?] Enter SSH target port [22]: {RESET}"
    ).strip()
    port = int(port_input) if port_input else 22

    start_input = input(
        f"{BOLD}{MAGENTA}[?] Enter start host index (1-254, default 1): {RESET}"
    ).strip()
    start_idx = int(start_input) if start_input else 1

    end_input = input(
        f"{BOLD}{MAGENTA}[?] Enter end host index (1-254, default 254): {RESET}"
    ).strip()
    end_idx = int(end_input) if end_input else 254
  except (KeyboardInterrupt, EOFError):
    print(f"\n{RED}[!] Aborted.{RESET}")
    sys.exit(0)
  except ValueError:
    username = "darkdevil"
    port = 22
    start_idx, end_idx = 1, 254

  hosts = build_hosts(target_prefix, start_idx, end_idx)
  if not hosts:
    print(f"{RED}[!] Invalid network prefix: {target_prefix}{RESET}")
    sys.exit(1)

  print(
      f"\n{GREEN}[*]{RESET} Sending SSH probes ({username}@<IP>:{port}) across"
      f" {len(hosts)} targets..."
  )

  start_time = time.time()
  responses = []

  with ThreadPoolExecutor(max_workers=128) as executor:
    futures = {
        executor.submit(ssh_probe, ip_str, port, username): ip_str
        for ip_str in hosts
    }
    completed = 0
    total = len(hosts)
    for future in as_completed(futures):
      completed += 1
      responses.append(future.result())
      if completed % 25 == 0 or completed == total:
        sys.stdout.write(
            f"\r{YELLOW}[*] SSH probing progress: {completed}/{total} IPs"
            f" checked...{RESET}"
        )
        sys.stdout.flush()

  print()
  time.sleep(0.2)
  arp_data = get_system_arp()

  responses.sort(key=lambda r: tuple(int(octet) for octet in r["ip"].split(".")))

  active_rows = []
  for item in responses:
    ip_str = item["ip"]
    is_local = ip_str in local_map
    local_info = local_map.get(ip_str, {})

    if is_local:
      mac = local_info.get("mac", "N/A")
      iface = local_info.get("iface", "local")
      status_label = f"THIS DEVICE ({iface})"
      status_color = YELLOW
      is_active = True
    else:
      mac = arp_data.get(ip_str, "N/A")
      is_active = item["active"] or (mac != "N/A")
      status_color = GREEN if item["active"] else CYAN
      status_label = item["status"] if item["active"] else "ARP ACTIVE"

    if is_active:
      vendor = get_vendor(mac) if mac != "N/A" else "Local Loopback/Interface"
      device_name = resolve_device_name(
          ip_str,
          is_local=is_local,
          gateway_ip=gateway_ip,
          banner=item.get("banner", ""),
      )
      active_rows.append({
          "ip": ip_str,
          "name": device_name,
          "mac": mac,
          "status": status_label,
          "status_color": status_color,
          "response": item["response"],
          "vendor": vendor if vendor else "Unknown",
      })

  print()
  print_device_blocks(active_rows)
  elapsed = time.time() - start_time
  print(
      f"\n{GREEN}[+] CyberGhost Recon complete in {elapsed:.2f}s. Active"
      f" targets found: {BOLD}{len(active_rows)}{RESET}\n"
  )


if __name__ == "__main__":
  main()
