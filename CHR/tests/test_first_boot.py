"""First-boot regression tests. No network, root access or writable block devices."""

from contextlib import redirect_stdout
import io
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_installer import chr_install as installer


def snapshot():
    """Model an Ubuntu VPS with a resolved stub and static dual-stack defaults."""
    link = {"ifname": "ens3", "address": "02:00:00:01:02:03", "mtu": 1500,
            "link_type": "ether", "flags": ["UP"],
            "addr_info": [{"family": "inet6", "scope": "global", "local": "2001:db8::1", "prefixlen": 64},
                          {"family": "inet", "scope": "global", "local": "192.0.2.86", "prefixlen": 25}]}
    route = {"dst": "default", "gateway": "192.0.2.126", "protocol": "static", "dev": "ens3"}
    return {"interfaces": [{"flags": ["LOOPBACK"]}, link],
            "ipv4": {"routes": [route], "rules": [{"table": "main"}]},
            "ipv6": {"routes": [{"dst": "default", "gateway": "2001:db8::2", "dev": "ens3"}]},
            "dns": {"stub": ["nameserver 127.0.0.53", "search local.domain"],
                    "upstream": ["nameserver 192.0.2.4", "nameserver 192.0.2.4",
                                 "nameserver 2001:db8::3", "nameserver 192.0.2.5"]}}


def render(info, access="198.51.100.2", version="7.24.8"):
    """Build the exact program that would be embedded in the verified image."""
    return installer.first_boot(installer.wan_settings(info), "netops",
                                installer.management(access), version).decode()


class RouterOSTests(unittest.TestCase):
    """Check policy, input validation, RouterOS data separation and rule order."""

    def test_static(self):
        """Use the host IP for source NAT, keep the prefix and skip Linux-only DNS."""
        script = render(snapshot())
        self.assertIn("address=192.0.2.86/25 interface=WAN-Eth1", script)
        self.assertIn("gateway=192.0.2.126", script)
        self.assertIn("action=src-nat to-addresses=192.0.2.86", script)
        self.assertIn('servers="192.0.2.4,192.0.2.5" allow-remote-requests=no', script)
        self.assertIn("disable-ipv6=yes", script)
        for excluded in ("127.0.0.53", "2001:db8", "dhcp-client add", "local.domain", "X.X.X.X"):
            self.assertNotIn(excluded, script)
        self.assertIn("mac-address=02:00:00:01:02:03", script)
        self.assertIn("mtu=1500", script)
        self.assertIn("name=Local include=LAN,VPN", script)
        self.assertIn("list=WAN interface=WAN-Eth1", script)
        self.assertEqual(script.count("europe.pool.ntp.org"), 2)
        self.assertIn("/system ntp client set enabled=yes", script)

    def test_firewall(self):
        """Keep both flood chains, RAW lists, MSS/DSCP/DF/TTL and the terminal drops."""
        script = render(snapshot())
        for table, count in (("filter", 20), ("raw", 2), ("nat", 1), ("mangle", 6)):
            self.assertEqual(script.count(f"/ip firewall {table} add "), count)
        self.assertEqual(script.count("psd=21,3s,3,1"), 4)
        self.assertEqual(script.count("address-list-timeout=4w2d"), 6)
        for expected in ("limit=200,5:packet", "dst-limit=15,15,src-address/10s",
                         "src-address-list=psd-blacklist", "src-address-list=ddos-blacklist",
                         "action=drop chain=input in-interface-list=WAN", "action=drop chain=forward",
                         "action=strip-ipv4-options", "new-dscp=5", "action=clear-df",
                         "new-ttl=set:64"):
            self.assertIn(expected, script)
        self.assertEqual(script.count("new-mss=clamp-to-pmtu"), 2)

    def test_access_list(self):
        """Store the source once, without a timeout. Both WAN exceptions must use it."""
        for source, prefix in (("198.51.100.2", "198.51.100.2/32"), ("198.51.100.0/24", "198.51.100.0/24")):
            with self.subTest(source=source):
                script = render(snapshot(), source)
                self.assertEqual(script.count(source), 1)
                entries = [line for line in script.splitlines() if line.startswith("/ip firewall address-list ")]
                self.assertEqual(entries, [f"/ip firewall address-list add list=access-ip address={prefix}"])
                self.assertNotIn("src-address=", script)
                rules = [line for line in script.splitlines() if line.startswith("/ip firewall filter add ")
                         and "src-address-list=access-ip" in line]
                self.assertEqual(len(rules), 2)
                for rule in rules:
                    self.assertIn("action=accept chain=input", rule)
                    self.assertIn("in-interface-list=WAN", rule)
                self.assertIn("protocol=icmp", rules[0])
                self.assertIn("protocol=tcp dst-port=22,8291 connection-state=new", rules[1])
                self.assertLess(script.index(entries[0]), script.index(rules[0]))
                self.assertLess(script.index(rules[1]), script.index("psd="))

    def test_restricted_services(self):
        """Management must precede PSD. Enable the WAN only after all guards are ready."""
        script = render(snapshot())
        self.assertIn("ftp|tftp|irc|h323|sip|pptp|rtsp", script)
        self.assertIn("/tool bandwidth-server set enabled=no", script)
        self.assertEqual(script.count("allowed-interface-list=Local"), 2)
        ordered = ["/interface ethernet disable", "/ip service disable", "dhcp-client remove",
                   "/user add", "/file remove", "/user disable", "/interface list member add",
                   "protocol=icmp", "dst-port=22,8291", "psd=", "jump-target=SYN-Protect", "jump-target=DDoS-Protect",
                   "DROP-FORWARD", "/ip address add", "/ip service enable ssh",
                   "/ip service enable winbox", "/interface ethernet enable"]
        offsets = [script.index(token) for token in ordered]
        self.assertEqual(offsets, sorted(offsets))

    def test_service_versions(self):
        """Earlier builds silently ignore a filter on the missing dynamic property."""
        for version in ("7.16.1", "7.21.5", "7.24.8"):
            script = render(snapshot(), "198.51.100.0/24", version)
            self.assertEqual(script.count("198.51.100.0/24"), 1)
            self.assertNotIn("available-from=", script)
            self.assertEqual([line for line in script.splitlines() if line.startswith("/ip service enable ")],
                             ["/ip service enable ssh", "/ip service enable winbox"])
            if version == "7.16.1":
                self.assertIn('/ip service disable [find where name~"^(telnet|ftp|www|ssh|winbox|api', script)
            else:
                self.assertIn("/ip service disable [find where dynamic=no]", script)

    def test_wan_is_last(self):
        """A missing rule must stop the same RouterOS block that enables the interface."""
        for protocol, total in (("static", 20), ("dhcp", 21)):
            info = snapshot()
            info["ipv4"]["routes"][0]["protocol"] = protocol
            script = render(info)
            lines = script.splitlines()
            self.assertEqual(lines[0], "/interface ethernet disable [find]")
            self.assertTrue(lines[1].startswith("/ip service disable "))
            self.assertEqual(lines[2], "{")
            self.assertLess(script.index("/ip service enable winbox"), script.index("Unexpected IP services"))
            self.assertIn("disabled=yes name=WAN-Eth1", script)
            self.assertEqual(script.count("/interface ethernet enable"), 1)
            self.assertEqual(lines[-3:], ['/interface ethernet enable [find where name="WAN-Eth1"]',
                                         ':log info "CHR first boot complete"', "}"])
            start = script.index("/system ntp client set enabled=yes")
            end = script.index("/ip service enable ssh")
            checks = script[start:end]
            sequence = [":local attempts 30", ":while (($attempts > 0)", ":delay 1s",
                        ":set attempts ($attempts - 1)", "CHR security check failed: WAN disabled"]
            positions = [checks.index(token) for token in sequence]
            self.assertEqual(positions, sorted(positions))
            self.assertIn(f"/ip firewall filter find where !disabled and !invalid]] != {total}", checks)
            for label in ("WAN disabled", "WAN membership", "factory user", "full user", "IP services",
                          "service ports", "access-ip", "raw", "nat", "mangle", "WAN input drop",
                          "WAN forward drop", "ICMP", "SSH and WinBox"):
                self.assertIn(f':error "CHR security check failed: {label}"', checks)
            self.assertIn("/ipv6 settings get disable-ipv6", checks)
            self.assertIn("/ip neighbor discovery-settings get discover-interface-list", checks)

    def test_dhcp(self):
        """A renewed lease must never leave the old IP in NAT or a static route."""
        info = snapshot()
        info["ipv4"]["routes"][0]["protocol"] = "dhcp"
        info["interfaces"][1]["addr_info"][1]["dynamic"] = True
        info["dns"] = {}
        script = render(info)
        self.assertIn("use-peer-dns=yes", script)
        self.assertIn("action=masquerade", script)
        self.assertIn("src-port=67 dst-port=68", script)
        self.assertNotIn("192.0.2.86", script)
        self.assertNotIn("/ip route add", script)
        self.assertEqual(script.count("/ip dhcp-client add"), 1)
        self.assertEqual(script.count("/ip firewall filter add "), 21)
        self.assertEqual(script.count("src-address-list=access-ip"), 2)

    def test_host_route(self):
        """For /32 the peer is the network value on the RouterOS address."""
        info = snapshot()
        info["interfaces"][1]["addr_info"][1]["prefixlen"] = 32
        info["ipv4"]["routes"][0]["gateway"] = "10.0.0.1"
        self.assertIn("address=192.0.2.86/32 network=10.0.0.1", render(info))

    def test_ambiguous_network(self):
        """Do not generate a partially guessed network on a destructive install."""
        for case in range(10):
            info = snapshot()
            route = info["ipv4"]["routes"][0]
            link = info["interfaces"][1]
            changes = [lambda: info["ipv4"]["routes"].append(dict(route)),
                       lambda: info["interfaces"].append(dict(link)),
                       lambda: link["addr_info"].append(dict(link["addr_info"][1])),
                       lambda: route.update(gateway="198.51.100.1"),
                       lambda: route.update(table=100),
                       lambda: link.update(address='00:00:00:00:00:00'),
                       lambda: link.update(mtu="1400\n/system reboot"),
                       lambda: route.update(dev="ens4"),
                       lambda: info["ipv4"]["rules"].append({"table": 200}),
                       lambda: link["addr_info"][1].update(dynamic=True)]
            changes[case]()
            with self.subTest(case=case), self.assertRaises(RuntimeError):
                render(info)

    def test_override_dns(self):
        """A missing upstream server must not silently break NTP resolution."""
        info = snapshot()
        info["dns"] = {"local": ["nameserver 127.0.0.53"]}
        with self.assertRaisesRegex(RuntimeError, "--dns"):
            installer.wan_settings(info)
        wan = installer.wan_settings(info, "192.0.2.1,192.0.2.2")
        self.assertEqual(tuple(map(str, wan.dns)), ("192.0.2.1", "192.0.2.2"))

    def test_untrusted_input(self):
        """Never widen a mistyped management range or allow script injection."""
        for value in ("0.0.0.0/0", "127.0.0.1", "192.0.2.86", "198.51.100.1/24",
                      "::/0", "198.51.100.1\n/system reboot", "224.1.1.1"):
            with self.subTest(value=value), self.assertRaises((ValueError, RuntimeError)):
                render(snapshot(), value)
        for name in ("", "Admin", 'name" group=read', "$user", ".name", "a-", "a\nb"):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                installer.validate_username(name)
        for password in ("", "short", " " * 12, "invalid\npassword", "x" * 65):
            with self.subTest(length=len(password)), self.assertRaises(RuntimeError):
                installer.password_bytes(password)

    def test_secret_is_data(self):
        """A script-like password stays out of retained RouterOS source and output."""
        password = 'a " $var [test] ; \\ .'
        self.assertEqual(installer.password_bytes(password), password.encode())
        self.assertNotIn(password, render(snapshot()))
        self.assertIn("password=$key", render(snapshot()))
        args = SimpleNamespace(password=None, dry_run=False)
        with patch.object(installer.getpass, "getpass", side_effect=[password, "different"]):
            with self.assertRaisesRegex(RuntimeError, "differ"):
                installer.credentials(args)


class LaunchTests(unittest.TestCase):
    """A missing, incomplete or stale profile must never reach the live writer."""

    def test_require_configuration(self):
        """Only bare checks and standalone network export may omit the profile."""
        for args in ([], ["--username", "ops"], ["--password", "temporary"],
                     ["--allow-from", "192.0.2.12"], ["--dry-run", "--username", "ops"],
                     ["--network-only", "--password", "temporary"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["test", "7.24.8", *args]), \
                    patch.object(installer, "inspect") as inspect, self.assertRaises(RuntimeError):
                installer.main()
            inspect.assert_not_called()

    def test_preview_and_recheck(self):
        """A configured rehearsal verifies the injection. Revalidate the WAN after confirmation."""
        for rehearsal in (True, False):
            initial, changed = snapshot(), snapshot()
            changed["interfaces"][1]["mtu"] = 1400
            args = ["test", "7.24.8", "--username", "ops", "--allow-from", "198.51.100.5",
                    "--password", "temporary-for-tests"]
            if rehearsal:
                args.append("--dry-run")
            plan = SimpleNamespace(disk="/dev/vda", number="1:0", size=1 << 30, mounts=(), members=())
            out = io.StringIO()
            with patch.object(sys, "argv", args), patch.object(os, "geteuid", return_value=0), \
                    redirect_stdout(out), patch.multiple(installer, inspect=Mock(return_value=plan),
                    network=Mock(side_effect=[initial, changed]), show_network=Mock(), preflight=Mock(),
                    memory_check=Mock(), check_firmware=Mock(), swaps=Mock(return_value=[]),
                    load_image=Mock(return_value=io.BytesIO()), prepare_routeros=Mock(),
                    confirm=Mock(), install=Mock()):
                if rehearsal:
                    installer.main()
                    installer.confirm.assert_not_called()
                else:
                    with self.assertRaisesRegex(RuntimeError, "WAN changed"):
                        installer.main()
                    installer.confirm.assert_called_once()
                installer.install.assert_not_called()
                installer.prepare_routeros.assert_called_once()
                self.assertNotIn("temporary-for-tests", out.getvalue())
                self.assertIn("ICMP + SSH + WinBox: address-list access-ip = 198.51.100.5/32 (static)",
                              out.getvalue())


class ImageTests(unittest.TestCase):
    """Use only anonymous RAM and a synthetic filesystem, never a block device."""

    def test_unknown_image(self):
        """Abort on a missing or inconsistent partition table, before invoking debugfs."""
        with mmap.mmap(-1, installer.IMAGE_SIZE) as image, patch.object(subprocess, "run") as tool:
            with self.assertRaisesRegex(RuntimeError, "partition"):
                installer.prepare_routeros(image, "x86_64", b"script", b"secret")
            tool.assert_not_called()

    @unittest.skipUnless(all(shutil.which(x) for x in ("mke2fs", "debugfs", "e2fsck")),
                         "needs e2fsprogs")
    def test_partition_roundtrip(self):
        """Verify exact file contents, neighboring bytes and refusal to overwrite custom data."""
        with tempfile.TemporaryDirectory() as work, mmap.mmap(-1, installer.IMAGE_SIZE) as image:
            fs = Path(work) / "fs"
            with fs.open("wb") as file:
                file.truncate(192478 * 512)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext3", fs], check=True)
            subprocess.run(["debugfs", "-w", "-R", "mkdir /rw", fs], check=True, capture_output=True)
            image[512:520] = b"EFI PART"
            for index, (start, size) in enumerate(((34, 65536), (65570, 192478))):
                struct.pack_into("<II", image, 454 + index * 16, start, size)
                struct.pack_into("<QQ", image, 1056 + index * 128, start, start + size - 1)
            start, end = 65570 * 512, 258048 * 512
            image[start:end] = fs.read_bytes()
            image[start-1], image[end] = 123, 234
            script, password = render(snapshot()).encode(), b'quotes"$[]; and spaces'
            installer.prepare_routeros(image, "x86_64", script, password)
            self.assertEqual((image[start-1], image[end]), (123, 234))
            fs.write_bytes(memoryview(image)[start:end])
            for path, data in (("/rw/autorun.scr", script), ("/rw/disk/chr-setup.dat", password)):
                self.assertEqual(subprocess.check_output(["debugfs", "-R", "cat "+path, fs],
                                                         stderr=subprocess.PIPE), data)
            with self.assertRaisesRegex(RuntimeError, "unconfigured"):
                installer.prepare_routeros(image, "x86_64", script, password)
