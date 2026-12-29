"""Offline regression tests. No root privileges, live disks, mount operations or network."""

import contextlib
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, call, patch
import zipfile


# Load the exact single-file payload without executing its CLI or any shell commands.
script = Path(__file__).resolve().parents[1] / "make-chr.sh"
source = script.read_text().split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
chr_install = types.ModuleType("chr_install")
exec(compile(source, str(script), "exec"), chr_install.__dict__)


def node(name, number, kind="disk", *children):
    """Build the subset of lsblk JSON used to identify a physical disk."""
    return {"name": "/dev/" + name, "maj:min": number, "type": kind, "ro": False,
            "size": 1 << 30, "log-sec": 512, "children": children}


class DeviceTests(unittest.TestCase):
    """Never infer disk ownership from the spelling or order of device names."""

    def test_device_families(self):
        """Recognize common VPS controllers, including disks whose names end in digits."""
        for disk, part in (("vda", "vda1"), ("sda", "sda15"), ("xvda", "xvda2"),
                           ("nvme0n1", "nvme0n1p1"), ("mmcblk0", "mmcblk0p2")):
            with self.subTest(disk=disk):
                root = node(part, "8:1", "part")
                chosen, _ = chr_install.resolve_disk([node(disk, "8:0", "disk", root)], "8:1")
                self.assertEqual(chosen["name"], "/dev/" + disk)

    def test_lvm_with_unrelated_data_disk(self):
        """The old filter selected the unrelated SCSI disk when Ubuntu used VirtIO."""
        root = node("mapper/vg-root", "253:0", "lvm")
        crypt = node("mapper/crypt", "253:1", "crypt", root)
        disk = node("vda", "254:0", "disk", node("vda2", "254:2", "part", crypt))
        selected, members = chr_install.resolve_disk([node("sda", "8:0"), disk], "253:0")
        self.assertEqual(selected["name"], "/dev/vda")
        self.assertNotIn("8:0", members)

    def test_ambiguous_or_unusable(self):
        """Reject multiple parents, unknown roots, pseudo devices and unsupported geometry."""
        lv = node("mapper/vg-root", "253:0", "lvm")
        a = node("sda", "8:0", "disk", lv)
        b = node("vda", "254:0", "disk", lv)
        for tree in ([a, b], [], [node("sda", "8:0")], [node("loop0", "253:0", "loop")],
                     [node("md0", "253:0", "raid1")], [dict(a, ro=True)],
                     [dict(a, size=8192)], [{**a, "log-sec": 4096}], [node("zram0", "253:0")]):
            with self.subTest(tree=tree), self.assertRaises(RuntimeError):
                chr_install.resolve_disk(tree, "253:0")

    def test_mount_order(self):
        """Deduplicate bind mounts and exclude unrelated and read-only filesystems."""
        lines = ["1 1 8:2 / / rw - ext4 /dev/sda2 rw",
                 "2 1 8:2 /data /srv rw - ext4 /dev/sda2 rw",
                 "3 1 8:1 / /boot rw - ext4 /dev/sda1 rw",
                 "4 3 8:3 / /boot/efi rw - vfat /dev/sda3 rw",
                 "5 1 8:4 / /other ro - ext4 /dev/sda4 ro",
                 "6 1 9:0 / /data rw - xfs /dev/md0 rw"]
        mounts = chr_install.mount_plan(lines, ("8:1", "8:2", "8:3", "8:4"), "8:2")
        self.assertEqual(mounts, (("8:3", "/boot/efi", "vfat"), ("8:1", "/boot", "ext4"), ("8:2", "/", "ext4")))
        with self.assertRaisesRegex(RuntimeError, "Boot"):
            chr_install.mount_plan(lines, ("8:2",), "8:2")

    def test_regular_file(self):
        """An existing regular file must not pass the write descriptor check."""
        with tempfile.TemporaryFile() as temp, self.assertRaisesRegex(RuntimeError, "block device"):
            chr_install.check_device(temp.fileno(), None)

    def test_efi_remount(self):
        """Only freeze ext4. Restore EFI access even when the read-only check fails."""
        plan = Mock(mounts=(("8:1", "/boot/efi", "vfat"), ("8:2", "/", "ext4")))
        for flags in (0, os.ST_RDONLY):
            with contextlib.ExitStack() as patches:
                remount = patches.enter_context(patch.object(chr_install, "remount"))
                patches.enter_context(patch.object(chr_install, "open_fd", side_effect=[11, 12]))
                entries = [Mock(st_dev=os.makedev(8, n)) for n in (1, 2)]
                patches.enter_context(patch.object(os, "fstat", side_effect=entries))
                patches.enter_context(patch.object(os, "fstatvfs", return_value=Mock(f_flag=flags)))
                with contextlib.ExitStack() as cleanup:
                    if flags:
                        self.assertEqual(chr_install.prepare_mounts(cleanup, plan), [12])
                    else:
                        with self.assertRaises(RuntimeError):
                            chr_install.prepare_mounts(cleanup, plan)
                self.assertEqual(remount.call_args_list, [call("/boot/efi", "ro"), call("/boot/efi", "rw")])


class ImageTests(unittest.TestCase):
    """Exercise SHA-256, filename, length, ZIP and RAW validation with small payloads."""

    def setUp(self):
        """Scale only fixture sizes, keeping the production control flow."""
        sizes = patch.multiple(chr_install, IMAGE_SIZE=2048, CHUNK=1024)
        sizes.start()
        self.addCleanup(sizes.stop)
        self.name = "chr-7.24.8.img"
        self.data = bytes(510) + b"\x55\xaa" + bytes(1536)

    def archive(self, name=None, data=None, extra=False):
        """Make a ZIP in memory and optionally add an unexpected member."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(name or self.name, self.data if data is None else data)
            if extra:
                z.writestr("other.img", b"")
        return buf.getvalue()

    def test_urls(self):
        """The standard path must never request the x86 install-image distribution."""
        self.assertEqual(chr_install.artifact("7.24.8", "x86_64"), self.name)
        self.assertEqual(chr_install.artifact("7.24.8", "aarch64"), "chr-7.24.8-arm64.img")
        payload = self.archive()
        digest = hashlib.sha256(payload).hexdigest()
        url = "https://download.mikrotik.com/routeros/7.24.8/chr-7.24.8.img.zip"
        with patch.object(chr_install.urllib.request, "build_opener") as factory:
            fetch = factory.return_value.open
            fetch.side_effect = [io.BytesIO(f"{digest}  {self.name}.zip\n".encode()), io.BytesIO(payload)]
            with chr_install.load_image("7.24.8", self.name, None, None) as image:
                self.assertEqual(image[:], self.data)
            self.assertEqual(fetch.call_args_list, [call(url + ".sha256", timeout=30), call(url, timeout=60)])

    def test_version_and_architecture(self):
        """Refuse path components, unrecognized architectures and mixed-up checksums."""
        for version, cpu in (("7.24.8/..", "x86_64"), ("7.21.5", "i686"), ("", "aarch64")):
            with self.assertRaises(RuntimeError):
                chr_install.artifact(version, cpu)
        for line in ("0" * 64 + "  install-image-7.24.8.zip", "INVALID  chr-7.24.8.img.zip"):
            with self.assertRaises(RuntimeError):
                chr_install.checksum(line, self.name + ".zip")

    def test_corruption(self):
        """Reject bad hashes even for valid ZIPs and bad members even with a matching hash."""
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            chr_install.extract(io.BytesIO(self.archive()), self.name, "f" * 64)
        for payload in (self.archive("install-image.img"), self.archive(extra=True),
                        self.archive(data=bytes(2048)), self.archive(data=self.data[:-1]), b"broken"):
            with self.assertRaises((RuntimeError, zipfile.BadZipFile)):
                chr_install.extract(io.BytesIO(payload), self.name, hashlib.sha256(payload).hexdigest())

    def test_firmware_selection(self):
        """Do not silently reformat the boot partition or try an unbootable x86 image."""
        with patch.object(Path, "is_dir", return_value=False):
            chr_install.check_firmware("x86_64", False)
            with self.assertRaises(RuntimeError):
                chr_install.check_firmware("x86_64", True)
        with patch.object(Path, "is_dir", return_value=True), patch.object(Path, "is_file", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "--uefi"):
                chr_install.check_firmware("x86_64", False)
            with patch.object(Path, "read_bytes", return_value=bytes(5)):
                chr_install.check_firmware("x86_64", True)
                chr_install.check_firmware("aarch64", False)
                with self.assertRaisesRegex(RuntimeError, "ARM64"):
                    chr_install.check_firmware("aarch64", True)
            with patch.object(Path, "read_bytes", return_value=bytes(4) + b"\x01"):
                with self.assertRaisesRegex(RuntimeError, "Secure Boot"):
                    chr_install.check_firmware("x86_64", True)

    def test_changed_uefi_layout(self):
        """Unexpected partition geometry must fail before invoking conversion tools."""
        with patch.object(chr_install.subprocess, "check_output") as run:
            with self.assertRaisesRegex(RuntimeError, "layout"):
                chr_install.prepare_uefi(bytearray(self.data))
        run.assert_not_called()


class CommandTests(unittest.TestCase):
    """Keep the rehearsal, confirmation and export boundaries separate from installation."""

    def setUp(self):
        """Only use fake plans. Block real installation even if a test unexpectedly proceeds."""
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.plan = chr_install.Plan("/dev/vda", "254:0", 1 << 30, ("254:0",), (), "1")
        self.output = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.install = self.stack.enter_context(patch.object(chr_install, "install"))
        self.inspect = self.stack.enter_context(patch.object(chr_install, "inspect", return_value=self.plan))

    def test_network_only(self):
        """Export valid off-host JSON with both families and all interfaces, without disk access."""
        links = [{"ifname": "ens3"}, {"ifname": "ens4"}]
        routes = [{"dst": "default", "dev": "ens4"}, {"dst": "default", "gateway": "192.0.2.1"}]
        replies = [links, routes, [], [{"gateway": "fe80::1", "dev": "ens4"}], []]
        with patch.object(chr_install, "command", side_effect=replies), patch.object(Path, "is_file", return_value=False), \
                patch.object(sys, "argv", ["test", "--network-only"]):
            chr_install.main()
        saved = json.loads(self.output.getvalue())
        self.assertEqual(saved["interfaces"], links)
        self.assertEqual(saved["ipv4"]["routes"], routes)
        self.assertEqual(saved["ipv6"]["routes"][0]["gateway"], "fe80::1")
        self.inspect.assert_not_called()
        self.install.assert_not_called()

    def test_dry_run(self):
        """Rehearsal must verify the image without opening the installation path."""
        self.stack.enter_context(patch.object(sys, "argv", ["test", "7.24.8", "--dry-run"]))
        self.stack.enter_context(patch.object(os, "geteuid", return_value=0))
        verify = Mock(return_value=io.BytesIO())
        self.stack.enter_context(patch.multiple(chr_install, load_image=verify, preflight=Mock(),
                                 check_firmware=Mock(), swaps=Mock(return_value=[]), network=Mock(),
                                 show_network=Mock(), memory_check=Mock(), confirm=Mock()))
        chr_install.main()
        verify.assert_called_once()
        chr_install.confirm.assert_not_called()
        self.install.assert_not_called()

    def test_confirmation_requires_terminal(self):
        """Never accept redirected input as permission to overwrite the system disk."""
        with patch.object(self.output, "isatty", return_value=False), patch("builtins.open") as terminal:
            with self.assertRaisesRegex(RuntimeError, "Use a terminal"):
                chr_install.confirm(self.plan)
            terminal.assert_not_called()

    def test_confirmation_rejects_other_input(self):
        """Only a complete line with the exact disk name may confirm a write."""
        self.stack.enter_context(patch.object(self.output, "isatty", return_value=True))
        for reply in ("", "\n", "y\n", "yes\n", "sda\n", "vda1\n", "/dev/vda\n", "ERASE /dev/vda\n",
                      "VDA\n", "vda \n", "vda", "\nvda\n"):
            with self.subTest(reply=reply), patch("builtins.open", return_value=io.StringIO(reply)), \
                    self.assertRaisesRegex(RuntimeError, "Cancelled"):
                chr_install.confirm(self.plan)

    def test_confirmation_uses_short_disk_name(self):
        """Show the full target and size but request only its device name, including any digits."""
        for name in ("sda", "vda", "xvda", "nvme0n1", "mmcblk0"):
            plan = self.plan._replace(disk="/dev/" + name, size=20 << 30)
            output = io.StringIO()
            with self.subTest(name=name), contextlib.redirect_stdout(output), \
                    patch.object(output, "isatty", return_value=True), \
                    patch("builtins.open", return_value=io.StringIO(name + "\n")) as terminal:
                chr_install.confirm(plan)
                terminal.assert_called_once_with("/dev/tty", encoding="utf-8")
                self.assertIn(f"/dev/{name} (20480 MiB)", output.getvalue())
                self.assertIn(f"Type {name} and press Enter", output.getvalue())
                self.assertIn("Enter alone to cancel", output.getvalue())

    def test_only_target_swap(self):
        """Match a swap file by its backing filesystem and a block swap by its device number."""
        listing = "header\n/swap file 48 32 -2\n/dev/vda2 partition 20 8 10\n/dev/sda1 partition 20 0 -3\n"
        entries = [Mock(st_mode=stat.S_IFREG, st_dev=os.makedev(254, 1)),
                   Mock(st_mode=stat.S_IFBLK, st_rdev=os.makedev(254, 2)),
                   Mock(st_mode=stat.S_IFBLK, st_rdev=os.makedev(8, 1))]
        with patch.object(Path, "read_text", return_value=listing), patch.object(os, "stat", side_effect=entries):
            self.assertEqual(chr_install.swaps(("254:1", "254:2")),
                             [("/swap", 32768, -2), ("/dev/vda2", 8192, 10)])


class PreparationTests(unittest.TestCase):
    """Prove that a changed device or failed memory lock cannot reach the first write."""

    def setUp(self):
        """Replace device operations, signals, swap tools and syscalls with test doubles."""
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.plan = chr_install.Plan("/dev/vda", "254:0", 1 << 30, ("254:0",), (), "1")
        self.swap = [("/swapfile", 0, -2)]
        stack.enter_context(patch.multiple(chr_install, IMAGE_SIZE=8192, CHUNK=4096,
                            open_fd=Mock(return_value=20), check_device=Mock(), memory_check=Mock(),
                            inspect=Mock(return_value=self.plan), swaps=Mock(return_value=[]),
                            LIBC=Mock(), replace=Mock()))
        stack.enter_context(patch.object(chr_install.signal, "signal"))
        stack.enter_context(patch.object(chr_install.fcntl, "flock"))
        stack.enter_context(patch.object(os, "sync"))
        self.run_tool = stack.enter_context(patch.object(chr_install.subprocess, "run"))

    def test_hotplug(self):
        """A re-used device name and MAJ:MIN with a new disk sequence requires a new plan."""
        chr_install.inspect.return_value = self.plan._replace(sequence="2")
        with self.assertRaisesRegex(RuntimeError, "changed"):
            chr_install.install(self.plan, None, self.swap)
        self.run_tool.assert_not_called()
        chr_install.replace.assert_not_called()

    def test_memory_lock_refused(self):
        """Restore previously active swap if pinning the process is denied."""
        chr_install.LIBC.mlockall.return_value = -1
        with self.assertRaisesRegex(OSError, "RAM"):
            chr_install.install(self.plan, None, self.swap)
        chr_install.replace.assert_not_called()
        self.assertEqual(self.run_tool.call_args_list, [
            call(["swapoff", "--", "/swapfile"], check=True),
            call(["swapon", "--", "/swapfile"], check=True),
        ])


class TransactionTests(unittest.TestCase):
    """Use a temporary file as disk and intercept every freeze and restart request."""

    def setUp(self):
        """Run real positional I/O only on a private anonymous file."""
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.fd = stack.enter_context(tempfile.TemporaryFile()).fileno()
        self.old = b"a" * 8192
        os.pwrite(self.fd, self.old, 0)
        self.image = stack.enter_context(mmap.mmap(-1, 8192))
        self.image[:] = b"b" * 8192
        self.original = stack.enter_context(mmap.mmap(-1, 8192))
        self.check = stack.enter_context(mmap.mmap(-1, 4096))
        stack.enter_context(patch.object(chr_install, "CHUNK", 4096))
        self.ioctl = stack.enter_context(patch.object(chr_install.fcntl, "ioctl"))
        self.reboot = stack.enter_context(patch.object(chr_install, "hard_reboot", side_effect=OSError("restart denied")))

    def transaction(self):
        """Execute the same guarded write and rollback as the production entry point."""
        chr_install.replace(self.fd, [11, 12], self.image, self.original, self.check, None)

    def test_partial_freeze(self):
        """If freezing root fails, thaw the earlier boot mount and touch no sectors."""
        self.ioctl.side_effect = [0, OSError("freeze failed"), 0]
        with patch.object(os, "pwrite") as write, self.assertRaisesRegex(OSError, "freeze failed"):
            self.transaction()
        write.assert_not_called()
        self.reboot.assert_not_called()
        self.ioctl.assert_called_with(11, chr_install.FITHAW, 0)

    def test_short_write(self):
        """Simulate a partial write and require byte-for-byte recovery without a reboot."""
        write = os.pwrite
        def short(fd, data, offset):
            """Write only half the first CHR chunk, leaving recovery writes unaffected."""
            return write(fd, data[:2048] if data[0] == ord("b") else data, offset)
        with patch.object(os, "pwrite", short), self.assertRaisesRegex(RuntimeError, "restored"):
            self.transaction()
        self.reboot.assert_not_called()
        self.assertEqual(os.pread(self.fd, 8192, 0), self.old)

    def test_failed_verification(self):
        """A successful write with different readback still requires a rollback."""
        read = os.preadv
        def corrupt(fd, buffers, offset):
            """Only alter the last readback block of the replacement image."""
            count = read(fd, buffers, offset)
            if offset and buffers[0][0] == ord("b"):
                buffers[0][0] = 0
            return count
        with patch.object(os, "preadv", corrupt), self.assertRaisesRegex(RuntimeError, "readback"):
            self.transaction()
        self.reboot.assert_not_called()
        self.assertEqual(os.pread(self.fd, 8192, 0), self.old)

    def test_failed_restart(self):
        """If neither reboot method succeeds, restore, flush and thaw in reverse order."""
        with patch.object(os, "fsync", wraps=os.fsync) as sync, self.assertRaisesRegex(RuntimeError, "restart denied"):
            self.transaction()
        self.reboot.assert_called_once()
        self.assertEqual(sync.call_count, 2)
        self.assertEqual(os.pread(self.fd, 8192, 0), self.old)
        self.assertEqual(self.ioctl.call_args_list, [call(11, chr_install.FIFREEZE, 0),
                         call(12, chr_install.FIFREEZE, 0), call(12, chr_install.FITHAW, 0),
                         call(11, chr_install.FITHAW, 0)])


if __name__ == "__main__":
    unittest.main()
