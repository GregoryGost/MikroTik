#!/bin/bash
# Single-file download with mandatory first-boot configuration for destructive installs.
# Use the system Python in isolated mode. The installer is read in full before it starts.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LD_BIND_NOW=1
exec /usr/bin/python3 -IS - "$@" <<'PYTHON'
"""In-place CHR installation for a dedicated Linux VPS. All data on the root disk is lost."""

import argparse
import ctypes
import fcntl
import getpass
import hashlib
import ipaddress
import json
import mmap
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import warnings
import zipfile
from contextlib import ExitStack
from typing import NamedTuple

# RouterOS 7 RAW disk size and I/O chunk. Both are multiples of a page and a disk sector.
MIB = 1024 * 1024
IMAGE_SIZE = 128 * MIB
CHUNK = MIB
# Linux UAPI values for the supported 64-bit architectures, from linux/fs.h and sys/reboot.h.
FIFREEZE, FITHAW = 0xC0045877, 0xC0045878
BLKGETSIZE64, BLKSSZGET, BLKROGET = 0x80081272, 0x1268, 0x125E
MCL_CURRENT, MCL_FUTURE, RB_AUTOBOOT = 1, 2, 0x01234567
LIBC = ctypes.CDLL(None, use_errno=True)


def require(condition, message):
    """Stop on uncertain inputs, even when Python assertions are disabled."""
    if not condition:
        raise RuntimeError(message)


def command(*args):
    """Parse structured system output. Never treat a failed query as an empty result."""
    return json.loads(subprocess.check_output(args, text=True))


def network():
    """Capture all interfaces and routing tables, including on-link gateways and policy rules."""
    info = {"interfaces": command("ip", "-j", "address", "show")}
    for family in ("4", "6"):
        info["ipv" + family] = {
            "routes": command("ip", "-j", "-" + family, "route", "show", "table", "all"),
            "rules": command("ip", "-j", "-" + family, "rule", "show"),
        }
    # Keep upstream DNS when /etc/resolv.conf only points at the local resolver.
    info["dns"] = {}
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        if Path(path).is_file():
            info["dns"][path] = [line for line in Path(path).read_text().splitlines()
                                 if re.match(r"\s*(nameserver|search|domain)\s", line)]
    return info


def show_network(info):
    """Keep the original copyable SSH summary, including routes without a gateway."""
    print("=== SAVE OFF HOST (use --network-only for the complete JSON) ===")
    for link in info["interfaces"]:
        if "LOOPBACK" in link.get("flags", []):
            continue
        print(link["ifname"], link.get("address", ""), "MTU", link.get("mtu", "?"))
        for addr in link.get("addr_info", []):
            print("  ", addr["family"], f"{addr['local']}/{addr['prefixlen']}")
    for family in ("ipv4", "ipv6"):
        for route in info[family]["routes"]:
            if route.get("dst") in ("default", "0.0.0.0/0", "::/0"):
                print(family, json.dumps(route))
    print("DNS", json.dumps(info["dns"]))
    print("=== END NETWORK ===", flush=True)


class Wan(NamedTuple):
    """Only these validated, typed fields may be interpolated into RouterOS commands."""
    mac: str
    mtu: int
    address: ipaddress.IPv4Interface
    gateway: ipaddress.IPv4Address
    dns: tuple
    dhcp: bool


def ipv4(value):
    """Reject unusable endpoints, host names, unspecified addresses and IPv6."""
    address = ipaddress.IPv4Address(value)
    require(not (address.is_loopback or address.is_multicast or address.is_unspecified or
                 address.is_reserved), "Invalid IPv4 endpoint: " + str(address))
    return address


def management(value):
    """Require a single explicit source IP or a correctly aligned, non-universal CIDR."""
    subnet = ipaddress.IPv4Network(value, strict=True)
    require(subnet.prefixlen > 0, "Refusing unrestricted management access")
    ipv4(subnet.network_address)
    require(not subnet.is_link_local, "Cannot manage the WAN from a link-local address")
    return subnet


def resolvers(info, override):
    """Keep ordered upstream IPv4 resolvers. Local stubs will disappear with Ubuntu."""
    if override is not None:
        return tuple(dict.fromkeys(ipv4(item) for item in override.split(",")))
    result = []
    for lines in info["dns"].values():
        for line in lines:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    server = ipv4(fields[1])
                except (ValueError, RuntimeError):
                    continue
                if server not in result:
                    result.append(server)
    return tuple(result)


def wan_settings(info, dns=None):
    """Translate a single main-table Ethernet uplink. Never guess which IP to use for NAT."""
    defaults = [route for route in info["ipv4"]["routes"]
                if route.get("dst") in ("default", "0.0.0.0/0")]
    require(len(defaults) == 1, "Need one unambiguous default IPv4 route")
    route = defaults[0]
    require(route.get("table", "main") in ("main", 254, "254") and route.get("gateway")
            and route.get("dev") and not route.get("nexthops") and not route.get("multipath"),
            "Unsupported IPv4 routing table or gateway")
    require(all(rule.get("table") in ("main", "local", "default", 254, 255, 253, "254", "255", "253")
                for rule in info["ipv4"]["rules"]), "Custom IPv4 policy routing needs manual migration")
    links = [link for link in info["interfaces"] if "LOOPBACK" not in link.get("flags", ())]
    require(len(links) == 1 and links[0]["ifname"] == route["dev"] and
            links[0].get("link_type") == "ether" and "link_index" not in links[0],
            "Need a single Ethernet uplink without VLANs, bridges or tunnels")
    link = links[0]
    mac = link.get("address", "").upper()
    require(re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", mac) and mac != "00:00:00:00:00:00"
            and not int(mac[:2], 16) & 1, "Invalid WAN MAC")
    mtu = link.get("mtu")
    require(type(mtu) is int and 576 <= mtu <= 9000, "Unsupported WAN MTU")
    addresses = [a for a in link["addr_info"] if a["family"] == "inet" and a.get("scope") == "global"]
    require(len(addresses) == 1, "Need one primary IPv4 address on the WAN")
    entry = addresses[0]
    host = ipaddress.IPv4Interface(f"{ipv4(entry['local'])}/{entry['prefixlen']}")
    gateway = ipv4(route["gateway"])
    require(host.network.prefixlen > 0 and host.ip != gateway and
            (host.network.prefixlen == 32 or gateway in host.network),
            "Unsupported off-subnet gateway or invalid prefix")
    require(not route.get("prefsrc") or ipv4(route["prefsrc"]) == host.ip,
            "Default route source does not match the WAN address")
    dhcp = route.get("protocol") in ("dhcp", 16, "16")
    require(dhcp or not entry.get("dynamic"), "Ambiguous dynamic address without a DHCP route")
    servers = resolvers(info, dns)
    require(dhcp or servers, "No upstream IPv4 DNS found. Supply --dns IPv4[,IPv4]")
    return Wan(mac, mtu, host, gateway, servers, dhcp)


def validate_username(name):
    """Accept an unambiguous RouterOS user name distinct from the factory account."""
    require(re.fullmatch(r"(?![.-])[A-Za-z0-9_@.#-]{0,63}[A-Za-z0-9]", name)
            and name.lower() != "admin", "Invalid --username or reserved name admin")


def password_bytes(value):
    """The password is file data, never interpolated into RouterOS source."""
    require(value.isprintable() and value.strip() and 8 <= len(value.encode("utf-8")) <= 64,
            "Use 8-64 UTF-8 bytes for the password, without control characters")
    return value.encode("utf-8")


def credentials(args):
    """Prefer a non-echoing terminal. Never echo the password into a log or preview."""
    if args.password is not None:
        return password_bytes(args.password)
    if args.dry_run:
        # A rehearsal still exercises the same disk-image preparation path.
        return secrets.token_hex(16).encode()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass("New RouterOS password: ")
        require(first == getpass.getpass("Repeat password: "), "Passwords differ")
        return password_bytes(first)


# Keep the requested IPv4 rule order. Management must precede PSD and both flood lists.
FILTER = """\
add action=accept chain=forward comment="ALLOW - Established, Related, Untracked connections" connection-state=established,related,untracked
add action=accept chain=input connection-state=established,related,untracked
add action=drop chain=input comment="DROP - Invalid connections" connection-state=invalid
add action=drop chain=forward connection-state=invalid
add action=accept chain=input comment="ALLOW - ICMP" in-interface-list=WAN src-address-list=access-ip protocol=icmp
add action=accept chain=input comment="ALLOW - SSH and WinBox" in-interface-list=WAN src-address-list=access-ip protocol=tcp dst-port=22,8291 connection-state=new
{lease}add action=add-src-to-address-list address-list=psd-blacklist address-list-timeout=4w2d chain=forward comment="Port Scan Detect" in-interface-list=WAN protocol=tcp psd=21,3s,3,1
add action=add-src-to-address-list address-list=psd-blacklist address-list-timeout=4w2d chain=forward in-interface-list=WAN protocol=udp psd=21,3s,3,1
add action=add-src-to-address-list address-list=psd-blacklist address-list-timeout=4w2d chain=input in-interface-list=WAN protocol=tcp psd=21,3s,3,1
add action=add-src-to-address-list address-list=psd-blacklist address-list-timeout=4w2d chain=input in-interface-list=WAN protocol=udp psd=21,3s,3,1
add action=jump chain=forward comment="DDoS - SYN flood protection" connection-state=new in-interface-list=WAN jump-target=SYN-Protect protocol=tcp tcp-flags=syn
add action=jump chain=input connection-state=new in-interface-list=WAN jump-target=SYN-Protect protocol=tcp tcp-flags=syn
add action=return chain=SYN-Protect limit=200,5:packet
add action=add-src-to-address-list address-list=ddos-blacklist address-list-timeout=4w2d chain=SYN-Protect log=yes log-prefix="DDoS: SYN-Protect"
add action=jump chain=forward comment="DDoS - Main protection" connection-state=new in-interface-list=WAN jump-target=DDoS-Protect
add action=jump chain=input connection-state=new in-interface-list=WAN jump-target=DDoS-Protect
add action=return chain=DDoS-Protect dst-limit=15,15,src-address/10s
add action=add-src-to-address-list address-list=ddos-blacklist address-list-timeout=4w2d chain=DDoS-Protect log=yes log-prefix="DDoS: MAIN-Protect"
add action=drop chain=forward comment="DROP - Block all other connections on the WAN" in-interface-list=WAN log=yes log-prefix=DROP-FORWARD
add action=drop chain=input in-interface-list=WAN"""

RAW = """\
add action=drop chain=prerouting comment="DoS, DDoS - Drop blacklist IP" in-interface-list=WAN src-address-list=ddos-blacklist
add action=drop chain=prerouting comment="Port Scanner Detect (PSD) - Drop blacklist IP" in-interface-list=WAN src-address-list=psd-blacklist"""

MANGLE = """\
add action=change-mss chain=forward comment="Fix MSS for Open sites" in-interface-list=WAN ipsec-policy=in,none new-mss=clamp-to-pmtu protocol=tcp tcp-flags=syn tcp-mss=1300-65535
add action=change-mss chain=forward ipsec-policy=out,none new-mss=clamp-to-pmtu out-interface-list=WAN protocol=tcp tcp-flags=syn tcp-mss=1300-65535
add action=strip-ipv4-options chain=postrouting comment="DSCP (SIP=5) / Fix outgoing TTL (Linux=64) / Clear DF / Strip IPv4 Options" ipsec-policy=out,none out-interface-list=WAN
add action=change-dscp chain=postrouting ipsec-policy=out,none new-dscp=5 out-interface-list=WAN
add action=clear-df chain=postrouting ipsec-policy=out,none out-interface-list=WAN
add action=change-ttl chain=postrouting ipsec-policy=out,none new-ttl=set:64 out-interface-list=WAN passthrough=no"""


def firewall(wan, access):
    """Use a fixed source IP on static links and follow lease changes on DHCP."""
    lease = ("add action=accept chain=input in-interface-list=WAN protocol=udp "
             "src-port=67 dst-port=68\n") if wan.dhcp else ""
    nat = "action=masquerade" if wan.dhcp else f"action=src-nat to-addresses={wan.address.ip}"
    # A manually added entry without a timeout survives reboot. Store the source only here.
    return "\n".join(f"/ip firewall {table} {line}"
                     for table, rules in (
                         ("address-list", f"add list=access-ip address={access}"),
                         ("filter", FILTER.format(lease=lease)),
                         ("raw", RAW),
                         ("nat", f'add {nat} chain=srcnat comment="SRC-NAT : Internet out" '
                                 'ipsec-policy=out,none out-interface-list=WAN'),
                         ("mangle", MANGLE))
                     for line in rules.splitlines())


def security_checks(wan, username, services, helpers):
    """Recheck mutable RouterOS state while the NIC and all IP services are still down."""
    # A RouterOS command targeting an empty [find] can succeed without applying anything.
    # Count effective rules, including the one extra DHCP exception on dynamic uplinks.
    checks = [
        ("WAN disabled", '/interface ethernet', 'name="WAN-Eth1" and disabled', 1),
        ("WAN membership", '/interface list member', 'list="WAN" and interface="WAN-Eth1"', 1),
        ("factory user", '/user', 'name="admin" and disabled', 1),
        ("full user", '/user', f'name="{username}" and group="full" and !disabled', 1),
        ("IP services", '/ip service', f'{services} and !disabled', 0),
        ("service ports", '/ip firewall service-port', f'{helpers} and !disabled', 0),
        ("access-ip", '/ip firewall address-list', 'list="access-ip" and !dynamic and !disabled', 1),
    ]
    valid = "!disabled and !invalid"
    tables = (("filter", 21 if wan.dhcp else 20), ("raw", 2), ("nat", 1), ("mangle", 6))
    for table, count in tables:
        checks.append((table, f"/ip firewall {table}", valid, count))
    for chain in ("input", "forward"):
        checks.append((f"WAN {chain} drop", "/ip firewall filter",
                       f'{valid} and chain="{chain}" and action="drop" and in-interface-list="WAN"', 1))
    allow = (f'{valid} and chain="input" and action="accept" and in-interface-list="WAN" '
             'and src-address-list="access-ip"')
    checks.append(("ICMP", "/ip firewall filter", f'{allow} and protocol="icmp"', 1))
    checks.append(("SSH and WinBox", "/ip firewall filter",
                   f'{allow} and protocol="tcp" and dst-port="22,8291"', 1))
    # At boot RouterOS can report freshly installed IPsec matchers as invalid for
    # a short time. Wait with the NIC down, then enforce every check even on timeout.
    pending = " || ".join(f"([:len [/ip firewall {table} find where {valid}]] != {count})"
                          for table, count in tables)
    lines = [":local attempts 30",
             f":while (($attempts > 0) && ({pending})) do={{",
             "    :delay 1s",
             "    :set attempts ($attempts - 1)",
             "}"]
    for label, menu, query, count in checks:
        lines.append(f':if ([:len [{menu} find where {query}]] != {count}) '
                     f'do={{ :error "CHR security check failed: {label}" }}')
    return "\n".join(lines)


def first_boot(wan, username, access, version):
    """Generate an offline configuration for a pristine CHR. Bring up the WAN last."""
    validate_username(username)
    require(access != ipaddress.IPv4Network(wan.address.ip), "Specify the administrator IP, not the VPS IP")
    # Older RouterOS has no dynamic column and silently finds nothing with dynamic=no.
    minor = int(re.match(r"7\.(\d+)", version)[1])
    services = ('dynamic=no' if minor >= 20 else
                'name~"^(telnet|ftp|www|ssh|winbox|api|reverse-proxy)"')
    helpers = 'name~"^(ftp|tftp|irc|h323|sip|pptp|rtsp)"'
    servers = ",".join(map(str, wan.dns))
    if wan.dhcp:
        peer = "no" if servers else "yes"
        uplink = ("/ip dhcp-client add interface=WAN-Eth1 disabled=no add-default-route=yes "
                  f"use-peer-dns={peer} use-peer-ntp=no")
    else:
        network = f" network={wan.gateway}" if wan.address.network.prefixlen == 32 else ""
        uplink = (f"/ip address add address={wan.address}{network} interface=WAN-Eth1\n"
                  f"/ip route add dst-address=0.0.0.0/0 gateway={wan.gateway}")
    # Disable Ethernet before the setup block. An error in that block must prevent
    # the final enable command. Keep the password out of the retained script.
    return f"""\
/interface ethernet disable [find]
/ip service disable [find where {services}]
{{
:if ([:len [/interface ethernet find]] != 1) do={{ :error "Expected one Ethernet interface" }}
/ipv6 settings set disable-ipv6=yes
/ip dhcp-client remove [find]
/ip address remove [find where dynamic=no]
/ip route remove [find where dynamic=no]
{{
    :local id [/file find where name="chr-setup.dat"]
    :if ([:len $id] != 1) do={{ :error "Missing first-boot credential" }}
    :local key [/file get $id contents]
    :if ([:len $key] < 8) do={{ :error "Invalid first-boot credential" }}
    /user add name="{username}" password=$key group=full
    /file remove $id
    /user disable [find where name="admin"]
}}
:if ([:len [/interface ethernet find where mac-address={wan.mac}]] != 1) do={{ :error "WAN MAC mismatch" }}
/interface ethernet set [find where mac-address={wan.mac}] disabled=yes name=WAN-Eth1 comment=WAN disable-running-check=no mtu={wan.mtu}
/interface list add name=VPN
/interface list add name=LAN
/interface list add name=WAN
/interface list add name=Local include=LAN,VPN
/interface list member add list=WAN interface=WAN-Eth1
/ip neighbor discovery-settings set discover-interface-list=Local
/tool mac-server set allowed-interface-list=Local
/tool mac-server mac-winbox set allowed-interface-list=Local
/tool mac-server ping set enabled=no
/tool bandwidth-server set enabled=no
/ip firewall service-port disable [find where {helpers}]
{firewall(wan, access)}
/ip dns set servers="{servers}" allow-remote-requests=no
{uplink}
/system ntp client servers add address=2.europe.pool.ntp.org
/system ntp client servers add address=3.europe.pool.ntp.org
/system ntp client set enabled=yes
{security_checks(wan, username, services, helpers)}
:if (![/ipv6 settings get disable-ipv6]) do={{ :error "IPv6 enabled" }}
:if ([/ip dns get allow-remote-requests]) do={{ :error "Remote DNS enabled" }}
:if ([/tool mac-server ping get enabled] || [/tool bandwidth-server get enabled]) do={{ :error "Extra services enabled" }}
:if ([/tool mac-server get allowed-interface-list] != "Local") do={{ :error "MAC server scope" }}
:if ([/tool mac-server mac-winbox get allowed-interface-list] != "Local") do={{ :error "MAC WinBox scope" }}
:if ([/ip neighbor discovery-settings get discover-interface-list] != "Local") do={{ :error "Discovery scope" }}
/ip service enable ssh
/ip service enable winbox
:if ([:len [/ip service find where {services} and !disabled]] != 2) do={{ :error "Unexpected IP services" }}
/interface ethernet enable [find where name="WAN-Eth1"]
:log info "CHR first boot complete"
}}
""".encode("ascii")


def routeros_partition(image, machine):
    """Match both partition tables, boundaries and filesystem before editing partition 2."""
    boot, size = struct.unpack_from("<II", image, 446 + 8)
    start, sectors = struct.unpack_from("<II", image, 462 + 8)
    layouts = {"x86_64": (34, 65536, 65570, 192478),
               "aarch64": (2048, 67584, 69632, 188416)}
    # The original 7.16.1 x86 RAW uses exclusive GPT ends. Only accept that exact
    # published image as a legacy exception. Do not relax layout checks for other builds.
    legacy = (machine == "x86_64" and struct.unpack_from("<Q", image, 1064)[0] == start
              and hashlib.sha256(image).hexdigest() ==
              "d5341506ab7cdc1723651a9ec02476171acbb5a4d54f68080af6fcda3f3035de")
    require(len(image) == IMAGE_SIZE and image[512:520] == b"EFI PART"
            and layouts.get(machine) == (boot, size, start, sectors)
            and struct.unpack_from("<QQ", image, 1024 + 32) == (boot, start - 1 + legacy)
            and struct.unpack_from("<QQ", image, 1152 + 32) == (start, start + sectors - 1 + legacy)
            and image[start * 512 + 1080:start * 512 + 1082] == b"\x53\xef",
            "Unrecognized CHR partition layout. Refusing first-boot changes")
    return start * 512, (start + sectors) * 512


def prepare_routeros(image, machine, script, password):
    """Edit a RAM copy via e2fsprogs. No host mount, disk temporary file or shell parsing."""
    first, end = routeros_partition(image, machine)
    with ExitStack() as stack:
        def ram_file(label, data):
            """Hand e2fsprogs a private anonymous file instead of secrets in its arguments."""
            fd = os.memfd_create(label)
            stack.callback(os.close, fd)
            os.fchmod(fd, 0o600)
            require(os.write(fd, data) == len(data), "Short write to RAM")
            return fd

        part = ram_file("partition", memoryview(image)[first:end])
        target = f"/proc/self/fd/{part}"

        def tool(*args, fds=()):
            """Capture diagnostics privately. Never print data read back from the image."""
            result = subprocess.run([*args, target], stdin=subprocess.DEVNULL, capture_output=True,
                                    pass_fds=(part, *fds))
            require(result.returncode == 0, f"{args[0]} failed while preparing CHR")
            return result.stdout

        def read(command):
            """Read the actual result, since debugfs can exit zero on a command error."""
            return tool("debugfs", "-R", command)

        def put(path, data):
            """Write only fixed file names and require a byte-identical readback."""
            source = ram_file("first-boot", data)
            tool("debugfs", "-w", "-R", f"write /proc/self/fd/{source} {path}", fds=(source,))
            require(read("cat " + path) == data, "First-boot verification failed for " + path)

        # x86 ships a blank autorun placeholder. ARM64 ships an empty /rw directory.
        tool("e2fsck", "-fn")
        listing = read("ls -p /rw").decode().splitlines()
        entries = {row.split("/")[5] for row in listing if row}
        require({".", ".."} <= entries and entries <= {".", "..", "autorun.scr", "REBOOT"},
                "Unexpected /rw contents. Need an unconfigured CHR image")
        if "autorun.scr" in entries:
            require(not read("cat /rw/autorun.scr").strip(), "Image already has an autorun script")
            tool("debugfs", "-w", "-R", "rm /rw/autorun.scr")
        tool("debugfs", "-w", "-R", "mkdir /rw/disk")
        put("/rw/disk/chr-setup.dat", password)
        put("/rw/autorun.scr", script)
        tool("e2fsck", "-fn")
        require(os.fstat(part).st_size == end - first, "Partition size changed")
        with memoryview(image) as view:
            require(os.preadv(part, [view[first:end]], 0) == end - first,
                    "Short read of the prepared RouterOS partition")


def devno(device):
    """Convert a kernel device identifier to the MAJ:MIN used by lsblk and mountinfo."""
    return f"{os.major(device)}:{os.minor(device)}"


class Plan(NamedTuple):
    """A snapshot of the disk identity, its descendants and writable filesystems."""
    disk: str
    number: str
    size: int
    members: tuple
    mounts: tuple
    sequence: str


def paths(node, parents=()):
    """Yield every root-to-node path, retaining duplicate appearances in device graphs."""
    path = parents + (node,)
    yield path
    for child in node.get("children", []):
        yield from paths(child, path)


def resolve_disk(tree, root):
    """Accept only a unique physical ancestor of /, never an arbitrary first disk."""
    chains = [chain for top in tree for chain in paths(top)]
    roots = [chain for chain in chains if chain[-1]["maj:min"] == root]
    require(len(roots) == 1, "Missing or ambiguous root disk (multiple parents or RAID)")
    chain = roots[0]
    disk = chain[0]
    require(disk["type"] == "disk" and
            re.fullmatch(r"/dev/(?:(?:xvd|vd|sd|hd)[a-z]+|nvme\d+n\d+|mmcblk\d+)", disk["name"]) and
            all(n["type"] in ("part", "lvm", "crypt") for n in chain[1:]),
            "Unsupported root stack (loop, RAID, multipath or non-block root)")
    require(all(n["ro"] in (False, 0, "0") for n in chain), "Read-only root device")
    require(int(disk["log-sec"]) == 512, "CHR RAW requires 512-byte logical sectors")
    require(int(disk["size"]) >= IMAGE_SIZE, "Target is smaller than the CHR image")
    # Reject mappings shared with another disk or an unsupported active storage stack.
    nodes = [p[-1] for p in chains if p[0] is disk]
    members = {n["maj:min"] for n in nodes}
    require(len(members) == len(nodes) and
            all(n["type"] in ("disk", "part", "lvm", "crypt") for n in nodes) and
            not any(p[0] is not disk and p[-1]["maj:min"] in members for p in chains),
            "Shared or complex storage on the target disk")
    return disk, tuple(sorted(members))


def mount_plan(lines, members, root):
    """Collect one descriptor per writable superblock. Freeze children before root."""
    mounts = {}
    for line in lines:
        left, right = line.split(" - ", 1)
        fields = left.split()
        number, name = fields[2], fields[4]
        name = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), name)
        fs, _, options = right.split()[:3]
        if name in ("/boot", "/boot/efi", "/efi"):
            require(number in members, "Boot filesystem is on another disk")
        if number in members and "rw" in options.split(","):
            require(fs in ("ext4", "ext3", "ext2", "xfs", "vfat"), "Unsupported filesystem " + fs)
            if fs == "vfat":
                require(name in ("/boot/efi", "/efi", "/boot") and "rw" in fields[5].split(","),
                        "Unexpected writable VFAT mount " + name)
            if number not in mounts or name == "/":
                mounts[number] = (number, name, fs)
    require(root in mounts and mounts[root][1] == "/", "Cannot identify a writable block-backed root filesystem")
    return tuple(sorted(mounts.values(), key=lambda item: (item[1] == "/", -len(item[1]), item[0])))


def inspect():
    """Match the actual root st_dev to the block graph, independently of /dev aliases."""
    root = devno(os.stat("/").st_dev)
    tree = command("lsblk", "--json", "--tree", "--paths", "--bytes",
                   "--output", "NAME,TYPE,MAJ:MIN,RO,SIZE,LOG-SEC")["blockdevices"]
    disk, members = resolve_disk(tree, root)
    # lsblk can omit a device-mapper node when /dev/mapper is incomplete. Cross-check
    # the kernel graph so an unseen holder or backing device cannot be left active.
    block = Path("/sys/dev/block")
    for number in members:
        node = block / number
        require((node / "dev").read_text().strip() == number, "Stale block device")
        if number == disk["maj:min"]:
            partitions = {(child / "dev").read_text().strip() for child in node.iterdir()
                          if (child / "partition").is_file()}
            require(partitions <= set(members), "Missing partition in the block graph")
        for link in ("holders", "slaves"):
            directory = node / link
            if link == "slaves" and (node / "partition").exists():
                continue
            related = [(entry / "dev").read_text().strip() for entry in directory.iterdir()]
            require(set(related) <= set(members) and (link != "slaves" or len(related) <= 1),
                    "Incomplete or multi-disk block graph")
    seq = block / disk["maj:min"] / "diskseq"
    mounts = mount_plan(Path("/proc/self/mountinfo").read_text().splitlines(), members, root)
    return Plan(disk["name"], disk["maj:min"], int(disk["size"]), members, mounts,
                seq.read_text().strip() if seq.exists() else "")


def artifact(version, machine):
    """Select only MikroTik CHR RAW archives, including the architecture-specific suffix."""
    require(re.fullmatch(r"7\.\d{1,3}(?:\.\d{1,3})?(?:(?:rc|beta)\d{1,3})?", version, re.ASCII),
            "Expected a RouterOS 7 version, for example 7.24.8")
    suffix = {"x86_64": "", "aarch64": "-arm64"}
    require(machine in suffix, "Unsupported architecture " + machine)
    return f"chr-{version}{suffix[machine]}.img"


class VendorRedirect(urllib.request.HTTPRedirectHandler):
    """Keep downloads on MikroTik HTTPS even when redirected."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Check the destination before following a redirect."""
        target = urllib.parse.urlsplit(newurl)
        require(target.scheme == "https" and target.netloc in
                ("download.mikrotik.com", "cdn.mikrotik.com"), "Unexpected download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def checksum(text, archive):
    """Bind the checksum to the exact version, architecture and ZIP filename."""
    parts = text.split()
    require(len(text) <= 512 and len(parts) == 2 and parts[1] in (archive, "*" + archive) and
            re.fullmatch("[0-9a-fA-F]{64}", parts[0]), "Invalid MikroTik SHA-256 file")
    return parts[0].lower()


def extract(source, name, expected):
    """Verify the complete ZIP first, then inflate the exact member into anonymous RAM."""
    digest = hashlib.sha256()
    with tempfile.TemporaryFile() as temp:
        total = 0
        while True:
            data = source.read(CHUNK)
            if not data:
                break
            total += len(data)
            require(total <= IMAGE_SIZE + CHUNK, "Oversized archive")
            digest.update(data)
            temp.write(data)
        require(digest.hexdigest() == expected, "CHR archive SHA-256 mismatch")
        with zipfile.ZipFile(temp) as archive:
            require(archive.namelist() == [name], "Unexpected CHR archive contents")
            require(archive.getinfo(name).file_size == IMAGE_SIZE, "Unexpected CHR image size")
            image = mmap.mmap(-1, IMAGE_SIZE)
            with archive.open(name) as raw:
                for offset in range(0, IMAGE_SIZE, CHUNK):
                    block = raw.read(CHUNK)
                    require(len(block) == CHUNK, "Truncated CHR image")
                    image[offset:offset + CHUNK] = block
                require(not raw.read(1) and image[510:512] == b"\x55\xaa", "Invalid RAW disk")
            return image


def load_image(version, name, pin, local):
    """Use a trusted caller pin or the official .sha256 sidecar. Never skip verification."""
    url = f"https://download.mikrotik.com/routeros/{version}/{name}.zip"
    opener = urllib.request.build_opener(VendorRedirect)
    if pin is None:
        require(not local, "A local ZIP requires --sha256 from MikroTik")
        with opener.open(url + ".sha256", timeout=30) as reply:
            pin = checksum(reply.read(513).decode("ascii"), name + ".zip")
    require(re.fullmatch("[0-9a-fA-F]{64}", pin), "Invalid --sha256")
    with (open(local, "rb") if local else opener.open(url, timeout=60)) as source:
        return extract(source, name, pin.lower())


def check_firmware(machine, convert):
    """Keep x86 BIOS and native ARM images intact. Never change firmware settings."""
    efi = Path("/sys/firmware/efi")
    if not efi.is_dir():
        require(not convert and machine == "x86_64", "Expected Linux booted with UEFI")
        return
    require(machine != "x86_64" or convert,
            "UEFI detected. Review the FAT16 conversion in README, then use --uefi")
    require(machine == "x86_64" or not convert, "ARM64 already uses a native EFI image")
    secure = efi / "efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    require(secure.is_file() and secure.read_bytes()[4:] == b"\x00",
            "Secure Boot is enabled or its state cannot be verified")


def prepare_uefi(image):
    """Rebuild only the known x86 ext2 boot partition as FAT16 for standard UEFI firmware."""
    # CHR uses a hybrid MBR/GPT. Preserve the partition table, flags and RouterOS partition.
    start, sectors = struct.unpack_from("<II", image, 446 + 8)
    second, = struct.unpack_from("<I", image, 462 + 8)
    first, end = start * 512, (start + sectors) * 512
    require((start, sectors, second) == (34, 65536, 65570) and
            image[512:520] == b"EFI PART" and image[first + 1080:first + 1082] == b"\x53\xef" and
            struct.unpack_from("<QQ", image, 1024 + 32) == (start, start + sectors - 1),
            "Unrecognized CHR x86 boot layout. Refusing EFI conversion")

    with tempfile.TemporaryDirectory() as work:
        def tool(*args):
            """Operate only on temporary files, without mounting the image or using loop devices."""
            try:
                return subprocess.check_output(args, cwd=work, stdin=subprocess.DEVNULL,
                                               stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as error:
                detail = error.stderr[-512:].decode(errors="replace").strip()
                raise RuntimeError(f"EFI preparation failed in {args[0]}: {detail!r}") from error

        source, target = Path(work) / "boot.ext2", Path(work) / "boot.fat"
        source.write_bytes(image[first:end])
        for folder, expected in (("/", {"EFI", "map", "lost+found"}), ("/EFI", {"BOOT"}),
                                 ("/EFI/BOOT", {"BOOTX64.EFI"})):
            listing = tool("debugfs", "-R", "ls -p " + folder, source)
            entries = {line.split("/")[5] for line in listing.decode().splitlines() if line}
            require(entries - {".", ".."} == expected, "Unexpected boot files in " + folder)

        tool("mkfs.fat", "-F", "16", "-C", target, str((end - first) // 1024))
        tool("mmd", "-i", target, "::/EFI", "::/EFI/BOOT")
        for path in ("/EFI/BOOT/BOOTX64.EFI", "/map"):
            # debugfs may return zero for a missing file. Require an actual dump and read it back.
            file = Path(work) / Path(path).name
            tool("debugfs", "-R", f"dump {path} {file.name}", source)
            require(file.is_file() and file.stat().st_size > 0, "Missing " + path)
            tool("mcopy", "-i", target, file, "::" + path)
            require(tool("mcopy", "-i", target, "::" + path, "-") == file.read_bytes(),
                    "FAT16 readback failed for " + path)
        require(target.stat().st_size == end - first, "Unexpected FAT16 size")
        image[first:end] = target.read_bytes()
    print("UEFI: verified the original boot files on the new FAT16 partition.", flush=True)


def swaps(members):
    """Select swap partitions and swap files on this disk, leaving other disks alone."""
    active = []
    for line in Path("/proc/swaps").read_text().splitlines()[1:]:
        path, _, _, used, priority = line.split()
        path = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), path)
        entry = os.stat(path)
        device = entry.st_rdev if stat.S_ISBLK(entry.st_mode) else entry.st_dev
        if devno(device) in members:
            active.append((path, int(used) * 1024, int(priority)))
    return active


def memory_check(needed):
    """Reserve headroom for Linux, the interpreter and swapoff before touching the disk."""
    available = int(re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())[1])
    require(available * 1024 >= needed + 64 * MIB,
            "Insufficient available RAM for the image, rollback copy and swapoff")


def check_device(fd, plan):
    """Validate the opened file descriptor, not just its name, before any write."""
    entry = os.fstat(fd)
    require(stat.S_ISBLK(entry.st_mode) and devno(entry.st_rdev) == plan.number,
            "Target is not the selected block device")
    size, = struct.unpack("Q", fcntl.ioctl(fd, BLKGETSIZE64, bytes(8)))
    sector, = struct.unpack("I", fcntl.ioctl(fd, BLKSSZGET, bytes(4)))
    require(size == plan.size and sector == 512 and
            fcntl.ioctl(fd, BLKROGET, bytes(4)) == bytes(4), "Disk geometry or access changed")


def open_fd(stack, path, flags):
    """Keep descriptors open across the freeze and close them on preparation failure."""
    fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    return fd


def remount(path, mode):
    """Use the mount's existing options and change only read/write access before freezing Linux."""
    subprocess.run(["mount", "-i", "-n", "-o", "remount," + mode, "--", path], check=True)


def prepare_mounts(stack, plan):
    """VFAT lacks FIFREEZE. Protect the EFI partition before the final in-memory phase."""
    directories = []
    for number, name, fs in plan.mounts:
        directory = open_fd(stack, name, os.O_RDONLY | os.O_DIRECTORY)
        require(devno(os.fstat(directory).st_dev) == number, "Mount changed: " + name)
        if fs == "vfat":
            remount(name, "ro")
            stack.callback(remount, name, "rw")
            require(os.fstatvfs(directory).f_flag & os.ST_RDONLY, "Cannot protect " + name)
        else:
            directories.append(directory)
    return directories


def preflight(plan):
    """Test read access and reboot privileges without opening the target for writing."""
    caps = int(re.search(r"CapEff:\s+([0-9a-fA-F]+)", Path("/proc/self/status").read_text())[1], 16)
    require(caps & (1 << 22) and caps & (1 << 21), "Need CAP_SYS_BOOT and CAP_SYS_ADMIN")
    with ExitStack() as stack:
        fd = open_fd(stack, plan.disk, os.O_RDONLY | os.O_DIRECT)
        check_device(fd, plan)


def hard_reboot(trigger):
    """Try emergency restart first, then the preloaded libc syscall, without launching a process."""
    if trigger is not None:
        try:
            os.write(trigger, b"b")
        except OSError:
            pass
    LIBC.reboot(RB_AUTOBOOT)
    raise OSError(ctypes.get_errno(), "Emergency restart failed")


def copy_verify(fd, source, check):
    """Perform aligned direct I/O. Flush before verifying every byte against the RAM copy."""
    with memoryview(source) as view:
        for offset in range(0, len(source), CHUNK):
            count = os.pwrite(fd, view[offset:offset + CHUNK], offset)
            require(count == CHUNK, "Short disk write")
    os.fsync(fd)
    for offset in range(0, len(source), CHUNK):
        count = os.preadv(fd, [check], offset)
        require(count == CHUNK and check[:] == source[offset:offset + CHUNK],
                "Disk readback mismatch")


def replace(fd, filesystems, image, original, check, trigger):
    """No executable, archive, network, shell or path lookup is needed in this phase."""
    # A successful restart never returns. On failure thaw all completed mounts in reverse.
    with ExitStack() as frozen:
        for directory in filesystems:
            fcntl.ioctl(directory, FIFREEZE, 0)
            frozen.callback(fcntl.ioctl, directory, FITHAW, 0)
        # Read the old prefix after writers stop. No write can begin with a partial backup.
        require(os.preadv(fd, [original], 0) == len(image), "Cannot back up the original disk prefix")
        try:
            copy_verify(fd, image, check)
            hard_reboot(trigger)
        except Exception as error:
            # Even a failed first write may have modified sectors. Never boot an unverified image.
            try:
                copy_verify(fd, original, check)
            except Exception:
                raise RuntimeError("CRITICAL: disk restore failed. Use provider recovery!") from error
            raise RuntimeError(f"Original disk prefix restored after failure: {error}") from error


def install(plan, image, active):
    """Prepare every resource before freezing Linux. Roll back preparation on any exception."""
    with ExitStack() as stack:
        # Do not let a disconnected SSH session interrupt the final write or recovery.
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGTSTP):
            signal.signal(sig, signal.SIG_IGN)
        fd = open_fd(stack, plan.disk, os.O_RDWR | os.O_DIRECT)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_device(fd, plan)
        require(inspect() == plan, "Disk topology or mounts changed after confirmation")
        directories = prepare_mounts(stack, plan)

        # /proc/sysrq-trigger does not need the global kernel.sysrq keyboard setting.
        LIBC.reboot.argtypes = [ctypes.c_int]
        try:
            trigger = open_fd(stack, "/proc/sysrq-trigger", os.O_WRONLY)
        except OSError:
            trigger = None

        # Allocate the rollback and aligned readback buffers before losing access to swap.
        original = stack.enter_context(mmap.mmap(-1, IMAGE_SIZE))
        check = stack.enter_context(mmap.mmap(-1, CHUNK))
        memory_check(IMAGE_SIZE + sum(used for _, used, _ in active))
        for path, _, priority in active:
            subprocess.run(["swapoff", "--", path], check=True)
            args = ["--priority", str(priority)] if priority >= 0 else []
            stack.callback(subprocess.run, ["swapon", *args, "--", path], check=True)
        require(not swaps(plan.members), "Active swap remains on the target")
        # A read-only EFI superblock must have disappeared from the writable mount list.
        writable = tuple(m for m in plan.mounts if m[2] != "vfat")
        require(inspect() == plan._replace(mounts=writable), "Disk topology changed during preparation")
        os.sync()
        # Pin the complete interpreter, libraries, stack, heap and anonymous buffers.
        # All new mappings must stay resident as well. Never continue if locking fails.
        if LIBC.mlockall(MCL_CURRENT | MCL_FUTURE) != 0:
            raise OSError(ctypes.get_errno(), "Cannot lock installer and image in RAM")
        stack.callback(LIBC.munlockall)
        replace(fd, directories, image, original, check, trigger)


def confirm(plan):
    """Require the selected disk's short name on the controlling terminal."""
    require(sys.stdout.isatty(), "Use a terminal (ssh -t) to install")
    disk_name = Path(plan.disk).name
    require(disk_name, "Missing target disk name")
    print("Save the network details OFF the VPS.")
    print("Limit inbound access at the provider before first boot. Keep a console available.")
    print("The initial password is stored in the image until first boot. Rotate it afterwards.")
    print(f"ALL DATA ON {plan.disk} ({plan.size // MIB} MiB) WILL BE LOST.")
    print(f"Type {disk_name} and press Enter to install CHR and reboot, or press Enter alone to cancel: ",
          end="", flush=True)
    with open("/dev/tty", encoding="utf-8") as terminal:
        require(terminal.readline() == disk_name + "\n", "Cancelled")


def options():
    """Never include unknown arguments (which may be password fragments) in errors."""
    parser = argparse.ArgumentParser(prog="make-chr.sh", description=__doc__, allow_abbrev=False)
    parser.add_argument("version", nargs="?", help="RouterOS 7 version, for example 7.24.8")
    parser.add_argument("--network-only", action="store_true", help="print network JSON and exit")
    parser.add_argument("--dry-run", action="store_true", help="inspect and verify without writing")
    parser.add_argument("--uefi", action="store_true", help="convert x86 CHR boot partition to FAT16 for UEFI")
    parser.add_argument("--sha256", help="pinned SHA-256 of the ZIP instead of the vendor sidecar")
    parser.add_argument("--archive", help="use a local ZIP (requires --sha256)")
    parser.add_argument("--username", help="new RouterOS full administrator (not admin)")
    parser.add_argument("--password", help="initial password (visible in argv). Omit for a hidden prompt")
    parser.add_argument("--allow-from", help="static IPv4 or CIDR in access-ip for ICMP, SSH and WinBox")
    parser.add_argument("--dns", help="override IPv4 DNS servers, separated by commas")
    args, unknown = parser.parse_known_args()
    require(not unknown, "Unknown arguments. See --help")
    if args.network_only:
        require(len(sys.argv) == 2, "--network-only must be used alone")
        return args
    require(args.version, "Specify a RouterOS version or use --help")
    if not args.dry_run or any(item is not None for item in
                               (args.username, args.password, args.allow_from, args.dns)):
        require(args.username and args.allow_from, "Need both --username and --allow-from")
        validate_username(args.username)
        args.allow_from = management(args.allow_from)
    return args


def main():
    """Keep the original read-only modes. A real write always requires a configured image."""
    args = options()
    if args.network_only:
        print(json.dumps(network(), indent=2, sort_keys=True))
        return
    machine = platform.machine()
    name = artifact(args.version, machine)
    require(os.geteuid() == 0, "Run as root")
    check_firmware(machine, args.uefi)
    plan = inspect()
    preflight(plan)
    active = swaps(plan.members)
    print(f"Target {plan.disk} ({plan.number}, {plan.size // MIB} MiB), image {name}.zip")
    print("Filesystems to protect:", plan.mounts, "Swap to disable:", active)
    info = network()
    show_network(info)
    if args.username:
        wan = wan_settings(info, args.dns)
        script = first_boot(wan, args.username, args.allow_from, args.version)
        print(f"WAN-Eth1 {wan.mac} MTU {wan.mtu}: {wan.address} via {wan.gateway}",
              "(renew via DHCP)" if wan.dhcp else "(static)")
        print("IPv4 DNS:", ", ".join(map(str, wan.dns)) or "DHCP", "| IPv6 disabled")
        print(f"Full user {args.username}, admin disabled")
        print(f"WAN ICMP + SSH + WinBox: address-list access-ip = {args.allow_from} (static)")
    memory_check(2 * IMAGE_SIZE + sum(used for _, used, _ in active))
    with load_image(args.version, name, args.sha256, args.archive) as image:
        print("Verified archive SHA-256, ZIP and RAW image.", flush=True)
        if args.uefi:
            prepare_uefi(image)
        if args.username:
            prepare_routeros(image, machine, script, credentials(args))
            print("Verified the first-boot files and RouterOS filesystem.")
        elif args.dry_run:
            print("Image-only check. Add --username and --allow-from to rehearse first boot.")
        if args.dry_run:
            print("Dry run complete. No raw writes, swapoff, freeze or reboot attempted.")
            return
        require(args.username and args.allow_from, "Missing first-boot settings")
        confirm(plan)
        require(wan_settings(network(), args.dns) == wan, "WAN changed. Repeat the check")
        install(plan, image, active)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as failure:
        sys.exit(f"CHR installation stopped: {failure}")
PYTHON
