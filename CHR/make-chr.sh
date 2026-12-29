#!/bin/bash
# Keep the single-file download and the original "bash make-chr.sh VERSION" interface.
# Use the system Python in isolated mode. The installer is read in full before it starts.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LD_BIND_NOW=1
exec /usr/bin/python3 -IS - "$@" <<'PYTHON'
"""In-place CHR installation for a dedicated Linux VPS. All data on the root disk is lost."""

import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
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
    """An interactive, exact device confirmation is mandatory, including over SSH."""
    require(sys.stdout.isatty(), "Use a terminal (ssh -t) to install")
    phrase = "ERASE " + plan.disk
    print("ALL DATA ON THIS DISK WILL BE LOST. Save the network details OFF the VPS.")
    print("CHR starts with DHCP on ether1 and a blank admin password. Restrict access first.")
    print("Static IPs are NOT imported. Without DHCP or a console you may lose access.")
    print(f"Type {phrase} to write, verify and immediately restart, or press Enter to cancel.",
          flush=True)
    with open("/dev/tty", encoding="utf-8") as terminal:
        require(terminal.readline() == phrase + "\n", "Cancelled")


def main():
    """Preserve the version argument and allow a read-only rehearsal and off-host export."""
    parser = argparse.ArgumentParser(prog="make-chr.sh", description=__doc__, allow_abbrev=False)
    parser.add_argument("version", nargs="?", help="RouterOS 7 version, for example 7.24.8")
    parser.add_argument("--network-only", action="store_true", help="print network JSON and exit")
    parser.add_argument("--dry-run", action="store_true", help="inspect and verify without writing")
    parser.add_argument("--uefi", action="store_true", help="convert x86 CHR boot partition to FAT16 for UEFI")
    parser.add_argument("--sha256", help="pinned SHA-256 of the ZIP instead of the vendor sidecar")
    parser.add_argument("--archive", help="use a local ZIP (requires --sha256)")
    args = parser.parse_args()
    if args.network_only:
        require(not any((args.version, args.dry_run, args.uefi, args.archive, args.sha256)),
                "--network-only must be used alone")
        print(json.dumps(network(), indent=2, sort_keys=True))
        return
    require(args.version, "Specify a RouterOS version or use --help")
    name = artifact(args.version, platform.machine())
    require(os.geteuid() == 0, "Run as root")
    check_firmware(platform.machine(), args.uefi)
    plan = inspect()
    preflight(plan)
    active = swaps(plan.members)
    print(f"Target {plan.disk} ({plan.number}, {plan.size // MIB} MiB), image {name}.zip")
    print("Filesystems to protect:", plan.mounts, "Swap to disable:", active)
    show_network(network())
    memory_check(2 * IMAGE_SIZE + sum(used for _, used, _ in active))
    with load_image(args.version, name, args.sha256, args.archive) as image:
        print("Verified archive SHA-256, ZIP and RAW image.", flush=True)
        if args.uefi:
            prepare_uefi(image)
        if args.dry_run:
            print("Dry run complete. No raw writes, swapoff, freeze or reboot attempted.")
            return
        confirm(plan)
        install(plan, image, active)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as failure:
        sys.exit(f"CHR installation stopped: {failure}")
PYTHON
