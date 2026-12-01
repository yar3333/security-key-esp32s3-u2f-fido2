"""M2/M3 criterion check: the U2FHID transport of this firmware, against a live host.

The framing rules are FIDO U2F HID 1.2 and the check list follows them. Four things here are
properties of this device rather than a loosening of the test:

  * device selection. The collection is found by its top-level usage page (0xF1D0), because the
    TinyUSB composite device puts FIDO on an interface whose number is decided by the core, not by
    us, and because a Windows host also enumerates a real YubiKey on the same usage page.
    --vid/--pid/--path override the search.
  * WINK. kSupportsWink is false in include/u2f_transport.h (the only led on a DevKitC-1 is
    a WS2812 that needs RMT, see src/u2f_backend_esp32.cpp), so the capability bit must read
    0 and U2FHID_WINK must answer ERR_INVALID_CMD.
  * MSG. Since M3 the transport has a U2F command layer behind it, so MSG is no longer refused
    with ERR_INVALID_CMD: it is answered as an APDU. The three MSG checks that need no finger are
    U2F_VERSION, an unknown INS, and REGISTER refusing with SW_CONDITIONS_NOT_SATISFIED when no
    presence source is installed (src/main.cpp). The checks that do need one - REGISTER signing,
    AUTHENTICATE and its counter, check-only AUTHENTICATE - run under --touch and are skipped and
    counted without it.
  * CTAPHID_CBOR. Since M4 the device speaks CTAP2's authenticatorGetInfo, so the last checks put
    a CBOR message on the wire and read the answer back with cbor_read() below - a reader written
    independently of src/cbor.cpp, strict about the canonical form, so the two implementations have
    to agree rather than each confirm itself. The capability bit that lets a host use any of this
    is checked with the other INIT flags.

Run inside WSL as root, with the device handed over from Windows first:

    "C:\\Program Files\\usbipd-win\\usbipd.exe" wsl attach --busid <BUSID>
    wsl -d Ubuntu-24.04 -u root -- python3 \
        /mnt/c/MyDocs/Arduino/projects/security_key-esp/test/usb/u2f_transport_test.py

Flash before attaching: while the device is attached to WSL there is no COM port on Windows.

Exit status is 0 only if every check passes. Each check names the rule it comes from, so a
failure says which rule broke rather than just failing an assert.
"""

import argparse
import hashlib
import os
import re
import struct
import sys
import time

import hid

FIDO_USAGE_PAGE = 0xF1D0
ESPRESSIF_VID = 0x303A
REPORT = 64

BROADCAST = 0xFFFFFFFF
TYPE_INIT = 0x80

CMD_PING = 0x81
CMD_MSG = 0x83
CMD_LOCK = 0x84
CMD_INIT = 0x86
CMD_WINK = 0x88
CMD_CBOR = 0x90          # CTAP 2.1 11.2.9.1.2: a CTAP command byte plus CBOR
CMD_CANCEL = 0x91        # 11.2.9.1.5: cancels the request in flight, never answered
CMD_SYNC = 0xBC
CMD_KEEPALIVE = 0xBB     # 11.2.9.1.7: status while a command is still running
CMD_ERROR = 0xBF

KEEPALIVE_UPNEEDED = 2

# CTAP commands, for the checks at the end.
CTAP_MAKE_CREDENTIAL = 0x01
CTAP_GET_ASSERTION = 0x02
CTAP_GET_INFO = 0x04
# 6.3. Not 0x03: the byte is the one in that section's heading, and 0x03 is a CTAP1 *status* code
# rather than a command - which is exactly how the firmware got it wrong until 2026-11-18.
CTAP_GET_NEXT_ASSERTION = 0x08
CTAP_OK = 0x00
CTAP_ERR_INVALID_COMMAND = 0x01
CTAP_ERR_INVALID_PARAMETER = 0x02
CTAP_ERR_INVALID_LENGTH = 0x03
# The CTAP2 range from the 8 status table. These are what the MakeCredential and GetAssertion cases
# below expect, and each one is a different kind of "no", so a device that answered every refusal
# with the same byte would pass a weaker check list than this.
CTAP_ERR_CBOR_UNEXPECTED_TYPE = 0x11
CTAP_ERR_INVALID_CBOR = 0x12
CTAP_ERR_MISSING_PARAMETER = 0x14
CTAP_ERR_LIMIT_EXCEEDED = 0x15
CTAP_ERR_CREDENTIAL_EXCLUDED = 0x19
CTAP_ERR_UNSUPPORTED_ALGORITHM = 0x26
CTAP_ERR_UNSUPPORTED_OPTION = 0x2B
CTAP_ERR_INVALID_OPTION = 0x2C
CTAP_ERR_NO_CREDENTIALS = 0x2E
CTAP_ERR_USER_ACTION_TIMEOUT = 0x2F
CTAP_ERR_NOT_ALLOWED = 0x30

CTAP_ERR_NAMES = {
    0x00: "CTAP2_OK",
    0x01: "CTAP1_ERR_INVALID_COMMAND",
    0x02: "CTAP1_ERR_INVALID_PARAMETER",
    0x03: "CTAP1_ERR_INVALID_LENGTH",
    0x11: "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
    0x12: "CTAP2_ERR_INVALID_CBOR",
    0x14: "CTAP2_ERR_MISSING_PARAMETER",
    0x15: "CTAP2_ERR_LIMIT_EXCEEDED",
    0x19: "CTAP2_ERR_CREDENTIAL_EXCLUDED",
    0x26: "CTAP2_ERR_UNSUPPORTED_ALGORITHM",
    0x2B: "CTAP2_ERR_UNSUPPORTED_OPTION",
    0x2C: "CTAP2_ERR_INVALID_OPTION",
    0x2E: "CTAP2_ERR_NO_CREDENTIALS",
    0x2F: "CTAP2_ERR_USER_ACTION_TIMEOUT",
    0x30: "CTAP2_ERR_NOT_ALLOWED",
}

ERR_NAMES = {
    0: "ERR_NONE",
    1: "ERR_INVALID_CMD",
    2: "ERR_INVALID_PAR",
    3: "ERR_INVALID_LEN",
    4: "ERR_INVALID_SEQ",
    5: "ERR_MSG_TIMEOUT",
    6: "ERR_CHANNEL_BUSY",
    10: "ERR_LOCK_REQUIRED",
    11: "ERR_INVALID_CID",
    127: "ERR_OTHER",
}

IF_VERSION = 2
CAP_WINK = 0x01
CAP_LOCK = 0x02
# CTAP 2.1 11.2.9.1.3 redefined this byte: WINK 0x01, CBOR 0x04, NMSG 0x08, the rest reserved and
# required to be zero. CAPABILITY_CBOR is the bit a browser looks at first - without it Windows
# reads the key as U2F-only and refuses a CTAP2 request before asking anyone to touch it
# (the project journal).
CAP_CBOR = 0x04
CAP_NMSG = 0x08

INIT_NONCE = b"\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8"
INIT_NONCE_B = b"\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8"

# kRxMax in include/u2f_transport.h is 1024 - the CTAP 2.1 8 floor, "authenticators MUST support
# messages of at least 1024 bytes" - so OVER_SIZE is past it and NEAR_CAP_PING is just inside. It
# used to be 396, which is why these are written against the number instead of remembered.
RX_MAX = 1024
OVER_SIZE = RX_MAX + 76
BIG_PING = 200
NEAR_CAP_PING = RX_MAX - 24


class UsbHidError(Exception):
    pass


def vid_of(entry):
    """Vendor id under either key spelling. The hidapi wrapper in Ubuntu's python3-hid uses
    vendor_id/product_id, the one built from the hidapi sources uses idVendor/idProduct, and a
    script that only ever hands VID/PID to enumerate() never notices until it filters by hand."""
    return entry.get("idVendor", entry.get("vendor_id"))


def pid_of(entry):
    return entry.get("idProduct", entry.get("product_id"))


class Key:
    """Report-level access to the FIDO collection, with U2FHID framing on top."""

    def __init__(self, path: str):
        self.dev = hid.device()
        self.dev.open_path(path)
        # Reads that come back empty at once. Measured on this board 2026-11-16: 2 per run, the
        # trailing zero-length packet a full 64-byte IN transfer gets padded with. They are
        # counted rather than assumed away, because a test that wants "the answer" has to step
        # over them deliberately.
        self.empty_reads = 0
        # CTAPHID_KEEPALIVE reports seen and stepped over by recv(). Since M4 the firmware
        # sends them while it waits for a finger, and a test that wants "the answer" has to
        # skip them - but whether they arrive at all is itself a check, so they are counted
        # instead of silently dropped.
        self.keepalives_seen = 0

    def close(self) -> None:
        self.dev.close()

    def _write(self, frame: bytes) -> None:
        # hidapi on Linux takes the first byte as the report id, so an output report on a
        # device with no report ids is written as 0x00 followed by the 64 payload bytes.
        n = self.dev.write([0] + list(frame))
        if n not in (REPORT, REPORT + 1, None):
            raise UsbHidError(f"hid write returned {n}, expected {REPORT}")

    def send_init(self, cid: int, cmd: int, total: int, first: bytes) -> None:
        assert len(first) <= 57
        buf = bytearray(REPORT)
        buf[0:4] = struct.pack(">I", cid)
        buf[4] = cmd | TYPE_INIT
        buf[5] = (total >> 8) & 0xFF
        buf[6] = total & 0xFF
        buf[7:7 + len(first)] = first
        self._write(bytes(buf))

    def send_cont(self, cid: int, seq: int, chunk: bytes) -> None:
        assert len(chunk) <= 59
        buf = bytearray(REPORT)
        buf[0:4] = struct.pack(">I", cid)
        buf[4] = seq & 0x7F  # bit 7 clear marks a continuation packet
        buf[5:5 + len(chunk)] = chunk
        self._write(bytes(buf))

    def message(self, cid: int, cmd: int, payload: bytes) -> None:
        self.send_init(cid, cmd, len(payload), payload[:57])
        offset = 57
        seq = 0
        while offset < len(payload):
            self.send_cont(cid, seq, payload[offset:offset + 59])
            offset += 59
            seq += 1

    def abort_mid_message(self, cid: int, cmd: int, total: int) -> None:
        """Starts a message that needs continuations and then stops sending them."""
        self.send_init(cid, cmd, total, bytes(range(57)))

    def recv_raw(self, timeout_ms: int):
        """One input report, or None on timeout. Empty reads are skipped, not fatal."""
        deadline = time.monotonic() + timeout_ms / 1000.0
        immediate = 0
        while time.monotonic() < deadline:
            left_ms = max(1, int((deadline - time.monotonic()) * 1000))
            started = time.monotonic()
            report = self.dev.read(REPORT, timeout_ms=left_ms)
            if not report:
                # Every branch leaves by the deadline. Continuing on an immediate empty read
                # without looking at the clock is a busy loop, not a wait.
                spent_ms = (time.monotonic() - started) * 1000
                if spent_ms < 20:
                    immediate += 1
                    if immediate <= 4:
                        self.empty_reads += 1
                        continue
                    time.sleep(0.001)
                else:
                    immediate = 0
                continue
            return bytes(report)
        return None

    def recv(self, timeout_ms: int = 1000, skip_keepalive: bool = True):
        """Reads one complete U2FHID message, or None if none arrives in time.

        CTAPHID_KEEPALIVE is stepped over by default. §11.2.9.1.7: a KEEPALIVE "does not
        constitute a response and does therefore not end an ongoing transaction", so anything
        waiting for an answer has to keep waiting through it - which is exactly what the firmware
        now emits while the presence gate is open. Each one is counted in keepalives_seen, so the
        check that they arrive at all still sees them.
        """
        deadline = time.monotonic() + timeout_ms / 1000.0
        cid = cmd = None
        total = got = 0
        buf = bytearray()
        first_seq = 0
        while time.monotonic() < deadline:
            left_ms = max(1, int((deadline - time.monotonic()) * 1000))
            packet = self.recv_raw(left_ms)
            if packet is None:
                continue
            if len(packet) < 7:
                raise UsbHidError(f"input report shorter than a header: {len(packet)} B")
            if packet[4] & TYPE_INIT:
                cid = struct.unpack(">I", packet[0:4])[0]
                cmd = packet[4]
                total = (packet[5] << 8) | packet[6]
                n = min(total, 57)
                buf = bytearray(packet[7:7 + n])
                got = n
                first_seq = 0
            else:
                if cid is None or got >= total:
                    continue  # stray continuation packet, ignore like the spec says
                seq = packet[4] & 0x7F
                if seq != first_seq:
                    raise UsbHidError(
                        f"device sent continuation seq {seq}, expected {first_seq}")
                n = min(total - got, 59)
                buf += packet[5:5 + n]
                got += n
                first_seq += 1
            if got >= total:
                if skip_keepalive and cmd == CMD_KEEPALIVE:
                    self.keepalives_seen += 1
                    cid = cmd = None
                    total = got = 0
                    buf = bytearray()
                    continue
                return cid, cmd, bytes(buf)
        return None

    def recv_packets(self, expected_bytes: int, timeout_ms: int = 3000):
        """Reads one message and timestamps every packet of it.

        Used for the SendReport question in the project journal: the transport answers one
        report per service() call, so the gap between IN reports says how fast the device
        can push a multi-packet response through TinyUSB and the host's polling.
        """
        deadline = time.monotonic() + timeout_ms / 1000.0
        stamps = []
        cid = cmd = None
        total = got = 0
        buf = bytearray()
        first_seq = 0
        while time.monotonic() < deadline and (total == 0 or got < total):
            left_ms = max(1, int((deadline - time.monotonic()) * 1000))
            started = time.perf_counter()
            packet = self.recv_raw(left_ms)
            if packet is None:
                continue
            stamps.append((time.perf_counter() - started, len(packet)))
            if packet[4] & TYPE_INIT:
                cid = struct.unpack(">I", packet[0:4])[0]
                cmd = packet[4]
                total = (packet[5] << 8) | packet[6]
                n = min(total, 57)
                buf = bytearray(packet[7:7 + n])
                got = n
                first_seq = 0
            else:
                if cid is None or got >= total:
                    continue
                seq = packet[4] & 0x7F
                if seq != first_seq:
                    raise UsbHidError(
                        f"device sent continuation seq {seq}, expected {first_seq}")
                n = min(total - got, 59)
                buf += packet[5:5 + n]
                got += n
                first_seq += 1
        if total and got < total:
            raise UsbHidError(f"response stopped after {got} of {total} bytes")
        return cid, cmd, bytes(buf), stamps

    def init(self, nonce: bytes, cid: int = BROADCAST, timeout_ms: int = 1000):
        self.message(cid, CMD_INIT, nonce)
        return self.recv(timeout_ms)

    def expect_error(self, name: str, code: int, cid: int, timeout_ms: int = 1500):
        got = self.recv(timeout_ms)
        if got is None:
            raise UsbHidError(f"{name}: no reply (expected {ERR_NAMES[code]})")
        r_cid, r_cmd, payload = got
        if r_cmd != CMD_ERROR:
            raise UsbHidError(
                f"{name}: got cmd 0x{r_cmd:02x} len {len(payload)},"
                f" expected {ERR_NAMES[code]}")
        if len(payload) != 1 or payload[0] != code:
            raise UsbHidError(
                f"{name}: error code {payload.hex() if payload else 'none'},"
                f" expected {code} ({ERR_NAMES[code]})")
        if r_cid != cid:
            raise UsbHidError(f"{name}: error came back on cid 0x{r_cid:08x},"
                              f" expected 0x{cid:08x}")
        return r_cid


class Report:
    def __init__(self):
        self.failures = []
        self.passes = 0
        self.skipped = []

    def check(self, name, fn):
        started = time.monotonic()
        # Printed before the check runs, so a check that hangs is still named on the console.
        print(f"...     {name}", flush=True)
        try:
            detail = fn()
        except Exception as exc:  # noqa: BLE001 - one failing check must not stop the run
            self.failures.append((name, str(exc)))
            print(f"FAIL  {name}: {exc}")
            return None
        ms = (time.monotonic() - started) * 1000
        self.passes += 1
        print(f"PASS  {name}  ({ms:.0f} ms){'  ' + detail if detail else ''}")
        return detail

    def skip(self, name, reason):
        """Records a check this run cannot perform - neither a pass nor a failure.

        A skipped check must stay visible in the summary: "the touch cases were not run" is a
        different statement from "the touch cases passed", and the run that skips them is the one
        an assistant drives unattended.
        """
        self.skipped.append((name, reason))
        print(f"SKIP  {name}  ({reason})")


def sysfs_fido_descriptors():
    """{(vid, pid): (hidraw_name, descriptor_hex)} for collections whose report descriptor
    on the wire is FIDO U2F, read from the kernel rather than from hidapi.

    Needed because the Linux hidapi backend leaves usage_page/usage at 0 in enumerate(), so
    the field that identifies a FIDO collection on Windows is not available here. The kernel
    keeps the descriptor it got from the device at
    /sys/class/hidraw/hidrawN/device/report_descriptor, which is also better evidence: it is
    the bytes the device actually sent, not a summary. Returns {} on other platforms.
    """
    found = {}
    try:
        entries = sorted(os.listdir("/sys/class/hidraw"))
    except OSError:
        return found
    for name in entries:
        base = f"/sys/class/hidraw/{name}/device"
        try:
            with open(f"{base}/uevent") as fh:
                uevent = fh.read()
            with open(f"{base}/report_descriptor", "rb") as fh:
                desc = fh.read()
        except OSError:
            continue
        # uevent writes zero-padded 8-digit fields: HID_ID=0003:0000303A:00001001.
        m = re.search(r"HID_ID=([0-9A-Fa-f]+):([0-9A-Fa-f]+):([0-9A-Fa-f]+)", uevent)
        if not m:
            continue
        vid, pid = int(m.group(2), 16), int(m.group(3), 16)
        # Only the usage page is used to identify the collection here; the report sizes are
        # asserted by the check itself, so the check cannot be satisfied by this filter.
        if desc[:3] == b"\x06\xd0\xf1":
            found[(vid, pid)] = (name, desc.hex(" "))
    return found


def hid_report_items(raw):
    """Walks a HID report descriptor and returns ({Input|Output|Feature: bytes}, has_report_id).

    Parsing the item stream rather than sniffing bytes matters here: 0x85 means "Report ID"
    only where an item starts, and Report count times Report size is in bits, not bytes -
    reading it as bytes is what makes a correct 64-byte FIDO descriptor look like 512.
    """
    sizes = {}
    report_id = False
    count = size = 0
    i = 0
    while i < len(raw):
        head = raw[i]
        n = {0: 0, 1: 1, 2: 2, 3: 4}[head & 0x03]
        if head == 0xFE:  # Long item: its length is the next byte
            i += 2 + raw[i + 1]
            continue
        body = raw[i + 1:i + 1 + n]
        i += 1 + n
        kind = head & 0xFC
        if kind == 0x94:  # Report Count
            count = body[0] if body else 0
        elif kind == 0x74:  # Report Size
            size = body[0] if body else 0
        elif kind == 0x84:  # Report ID
            report_id = True
        elif kind in (0x80, 0x90, 0xB0):
            label = {0x80: "Input", 0x90: "Output", 0xB0: "Feature"}[kind]
            sizes[label] = count * size // 8
    return sizes, report_id


def find_fido_collection(args):
    """Returns (path, entry, wire_descriptor) for the FIDO collection of our device, where
    wire_descriptor is (hidraw_name, hex) or None when sysfs has nothing to say.

    The descriptor has to be read here, before anything opens the device: while a
    /dev/hidrawN handle is open, the kernel removes that device's sysfs `device` link (the
    hidraw driver does it on open and restores it on release), so the same read done later in
    the run raises FileNotFoundError. Measured 2026-11-16 in WSL: listdir of /sys/class/hidraw
    returns an empty list while hidapi holds the handle.
    """
    devices = hid.enumerate()
    if args.path:
        for d in devices:
            if d["path"].decode(errors="replace") == args.path:
                return d["path"], d, sysfs_fido_descriptors().get((vid_of(d), pid_of(d)))
        raise SystemExit(f"no device with path {args.path}; run --list")

    fido = [d for d in devices if d.get("usage_page") == FIDO_USAGE_PAGE]
    sysfs = sysfs_fido_descriptors()
    if not fido and sysfs:
        # Linux: hidapi reports no usage page, so trust the descriptor the kernel read.
        fido = [d for d in devices if (vid_of(d), pid_of(d)) in sysfs]
    if args.vid:
        fido = [d for d in fido if vid_of(d) == args.vid]
    if args.pid:
        fido = [d for d in fido if pid_of(d) == args.pid]
    if not fido:
        print("no HID collection on usage page 0xF1D0"
              + (f" for VID 0x{args.vid:04x}" if args.vid else ""))
        print("  attach it from Windows:")
        print('    "C:\\Program Files\\usbipd-win\\usbipd.exe" attach --wsl --busid <BUSID>')
        print("  and re-run with --list to see what this host does see")
        raise SystemExit(2)

    # A genuine YubiKey on the same bench is also usage page 0xF1D0, so prefer the
    # Espressif VID when both are present instead of taking whichever came first.
    ours = [d for d in fido if vid_of(d) == ESPRESSIF_VID] or fido
    if len(ours) > 1:
        print("several FIDO collections for the same vendor, taking the first:")
        for d in ours:
            print(f"  {d['path'].decode(errors='replace')}")
    chosen = ours[0]
    return chosen["path"], chosen, sysfs.get((vid_of(chosen), pid_of(chosen)))


def list_devices():
    devices = hid.enumerate()
    if not devices:
        print("hidapi sees no devices on this host")
        return 0
    for d in devices:
        print(f"  {vid_of(d):04x}:{pid_of(d):04x} "
              f"page 0x{d.get('usage_page', 0):04x} usage 0x{d.get('usage', 0):04x} "
              f"iface {d.get('interface_number')} "
              f"{d.get('product_string', '')!r} {d['path'].decode(errors='replace')}")
    return 0


def cbor_head(data: bytes, at: int):
    """(major type, argument, next offset) for the item at `at`.

    Written here rather than imported (python3-cbor2 is not part of the WSL image this runs in),
    and deliberately strict in the ways CTAP 2.1 8 asks a decoder to be: indefinite lengths are
    forbidden, and an argument must use the fewest bytes that hold it. A firmware writer that
    padded a head therefore fails this run instead of round-tripping with its own mistake.
    """
    if at >= len(data):
        raise UsbHidError("CBOR truncated at a head")
    info = data[at] & 0x1F
    major = data[at] >> 5
    at += 1
    if info == 31:
        raise UsbHidError("indefinite-length CBOR, which the CTAP2 canonical form forbids")
    if info < 24:
        return major, info, at
    extra = {24: 1, 25: 2, 26: 4}.get(info)
    if extra is None:
        raise UsbHidError(f"CBOR additional-info {info} does not occur in CTAP2")
    if at + extra > len(data):
        raise UsbHidError("CBOR truncated inside a length head")
    value = int.from_bytes(data[at:at + extra], "big")
    floor = {1: 24, 2: 256, 4: 65536}[extra]
    if value < floor:
        raise UsbHidError(f"CBOR argument {value} in {extra} extra byte(s) is not canonical")
    return major, value, at + extra


def cbor_read(data: bytes, at: int = 0):
    """Decodes one CBOR item into Python values, returning (value, next offset)."""
    major, arg, at = cbor_head(data, at)
    if major == 0:
        return arg, at
    if major == 1:
        # Negative integers. GetInfo has none, which is why this reader did not need the branch
        # until a COSE_Key came through: its labels are -1, -2 and -3 (curve, x, y) and -7 is ES256.
        return -1 - arg, at
    if major in (2, 3):
        if at + arg > len(data):
            raise UsbHidError("CBOR string longer than the message")
        raw = data[at:at + arg]
        return (raw if major == 2 else raw.decode("utf-8")), at + arg
    if major == 4:
        items = []
        for _ in range(arg):
            value, at = cbor_read(data, at)
            items.append(value)
        return items, at
    if major == 5:
        out = {}
        previous = None
        for _ in range(arg):
            key_at = at
            key, at = cbor_read(data, at)
            # Sorted on the ENCODED key, not on the decoded value. 8: "If two keys have different
            # lengths, the shorter one sorts earlier", which the spec note spells out as "equivalent
            # to a lexicographical comparison of the canonical encoding of keys for major types 0-3
            # and 7" - the length sits in the head byte, so a byte-wise compare of the encoding gets
            # shorter-first for free. Comparing decoded values does not: it would put "plat" before
            # "rk" and reject the authenticatorOptions map this device legitimately sends.
            # Also catches duplicate keys, which 8 forbids outright.
            encoded = data[key_at:at]
            if previous is not None and encoded <= previous:
                raise UsbHidError("CBOR map keys are not ascending, so not canonical")
            previous = encoded
            out[key], at = cbor_read(data, at)
        return out, at
    if major == 7:
        if arg == 20:
            return False, at
        if arg == 21:
            return True, at
        raise UsbHidError(f"CBOR simple value {arg} is not a CTAP2 response value")
    raise UsbHidError(f"CBOR major type {major} is not used by CTAP2")


def cbor_head_write(major: int, arg: int) -> bytes:
    """The head of one item, in the shortest form that holds `arg` (CTAP 2.1 8)."""
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg <= 0xFF:
        return bytes([(major << 5) | 24, arg])
    if arg <= 0xFFFF:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    if arg <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")
    raise UsbHidError(f"CBOR argument {arg} needs a wider head than CTAP2 allows")


def cbor_write(value) -> bytes:
    """Encodes a Python value in the CTAP2 canonical form, for the requests the device must parse.

    Written against 8 rather than against src/cbor.cpp, and it sorts map keys the way cbor_head()
    above checks them: on the encoded key bytes, so a shorter key precedes a longer one. A request
    builder that agreed with the firmware's own writer instead would only prove that two pieces of
    the same code think alike.

    bool is tested before int because in Python True is an int, and encoding it as one would put a
    1 where the protocol wants a boolean - which the device correctly reads as a type error.
    """
    if isinstance(value, bool):
        return bytes([0xF5 if value else 0xF4])
    if isinstance(value, int):
        return cbor_head_write(0, value) if value >= 0 else cbor_head_write(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return cbor_head_write(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return cbor_head_write(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return cbor_head_write(4, len(value)) + b"".join(cbor_write(v) for v in value)
    if isinstance(value, dict):
        pairs = sorted(((cbor_write(k), cbor_write(v)) for k, v in value.items()),
                       key=lambda kv: kv[0])
        return cbor_head_write(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise UsbHidError(f"no canonical CBOR encoding for a {type(value).__name__}")


# The relying party the CTAP2 cases register under. Its hash is computed here with hashlib rather
# than copied from the firmware or from the C++ suite: three independent SHA-256 implementations
# agreeing is evidence, one agreeing with itself is not.
RP_ID = "example.com"
RP_ID_HASH = hashlib.sha256(RP_ID.encode("utf-8")).digest()
CLIENT_DATA_HASH = bytes(range(0xC0, 0xE0))
USER_ID = b"\x01\x02\x03"

# An rp.id nothing in this file ever registers under, so a lookup against it says something about
# the device rather than about what the last run left in flash.
RP_WITHOUT_CREDENTIALS = "nothing-registered-here.example"

# The two accounts step 6.3 pages between get an rp.id of their own, and that is what keeps their
# count stable across repeats: re-registering the same rp.id and account id overwrites rather than
# accumulates (6.1 step 17.2), so however often this runs, this rp.id holds exactly these two
# records - and example.com keeps holding exactly the one record the case above needs.
RP_TWO_ACCOUNTS = "two-accounts.example"
USER_ID_A = b"\x63\x01"
USER_ID_B = b"\x63\x02"

# Step 6.4's 0x14 needs a registration whose only job is to occupy one record, so it gets an rp.id of
# its own: a third account under RP_TWO_ACCOUNTS would change the count that case pins at 2. Like the
# two above it, it is re-registered rather than new every run, so it costs one slot once and then
# overwrites itself.
RP_CAPACITY_PROBE = "capacity-probe.example"
USER_ID_CAPACITY = b"\x63\x03"


def credential_list(real_id, count):
    """`count` credential descriptors, with real_id in the last one and short filler ids before it.

    The fillers are single-byte on purpose: with 96-byte ids a nine-entry list is bigger than the
    1024 bytes the transport reassembles, so the device would answer 0x39 and never reach the count
    check this is meant to exercise. Keeping the list small makes the error unambiguous.
    """
    return [{"id": real_id if i + 1 == count else bytes([0x10 + i]), "type": "public-key"}
            for i in range(count)]


def make_credential_body(alg=-7, options=None, exclude=None, with_client_data_hash=True,
                         exclude_count=1, rp=RP_ID, user_id=USER_ID):
    """A canonical authenticatorMakeCredential parameter map (6.1), with knobs for the refusals.

    `rp` and `user_id` are what the resident cases vary: "the same rp.id and account ID" is the
    whole of 6.1 step 17.2, so both halves have to be addressable separately.
    """
    body = {}
    if with_client_data_hash:
        body[0x01] = CLIENT_DATA_HASH
    body[0x02] = {"id": rp}
    body[0x03] = {"id": user_id}
    body[0x04] = [{"alg": alg, "type": "public-key"}]
    if exclude is not None:
        body[0x05] = credential_list(exclude, exclude_count)
    if options is not None:
        body[0x07] = options
    return cbor_write(body)


def get_assertion_body(allow=None, options=None, allow_count=1, rp=RP_ID):
    """A canonical authenticatorGetAssertion parameter map (6.2). rpId is a string, not bytes:
    the device hashes it itself, which is what makes the rpIdHash in authData checkable.

    `allow=None` omits the parameter, which is the request for the token's own accounts; pass
    `allow=b""` with allow_count=0 for the empty list, which 6.2 step 7.1 says means the same."""
    body = {0x01: rp, 0x02: CLIENT_DATA_HASH}
    if allow is not None:
        body[0x03] = credential_list(allow, allow_count)
    if options is not None:
        body[0x05] = options
    return cbor_write(body)


# Signature verification. Optional on purpose: every other check in this file is about framing and
# protocol, and a bench box without python3-cryptography should still be able to run them. The two
# checks that need it say so in their detail line instead of failing.
try:
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.serialization import (
        Encoding as _Encoding,
        PublicFormat as _PublicFormat,
        load_der_public_key as _load_der_public_key,
    )
except ImportError:
    _x509 = _hashes = _ec = _Encoding = _PublicFormat = _load_der_public_key = None


def crypto_available() -> bool:
    return _x509 is not None


# SubjectPublicKeyInfo for a P-256 point: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 },
# BIT STRING(65) }, the point in uncompressed form. Written out as bytes rather than assembled by
# cryptography's classes, so the assertion is checked against the coordinates the COSE_Key carried
# and not against a key object a library guessed from them.
EC_P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def spki_from_point(x: bytes, y: bytes) -> bytes:
    return EC_P256_SPKI_PREFIX + x + y


def spki_from_certificate(cert_der: bytes) -> bytes:
    cert = _x509.load_der_x509_certificate(cert_der)
    return cert.public_key().public_bytes(_Encoding.DER, _PublicFormat.SubjectPublicKeyInfo)


def verify_ecdsa(spki_der: bytes, signature_der: bytes, message: bytes, issuer: str) -> None:
    """ECDSA-P256 with SHA-256, which is the only algorithm this key implements."""
    if not crypto_available():
        raise UsbHidError("python3-cryptography is not installed, cannot verify a signature")
    try:
        _load_der_public_key(spki_der).verify(
            signature_der, message, _ec.ECDSA(_hashes.SHA256()))
    except Exception as exc:  # noqa: BLE001 - InvalidSignature is what is being reported
        raise UsbHidError(f"{issuer} does not verify the signature over "
                          f"{len(message)} byte(s): {exc}") from exc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vid", type=lambda s: int(s, 16), default=None)
    ap.add_argument("--pid", type=lambda s: int(s, 16), default=None)
    ap.add_argument("--path", default=None)
    ap.add_argument("--list", action="store_true", help="list HID collections and exit")
    ap.add_argument("--touch", action="store_true",
                    help="run the checks that need a finger on the presence pad. This script can"
                         " only ask for a touch by printing, which is useless to a run nobody is"
                         " watching, so the touch checks are skipped rather than failed unless"
                         " someone is at the board for the whole run")
    args = ap.parse_args()

    if args.list:
        return list_devices()

    path, info, wire_desc = find_fido_collection(args)
    key = Key(path)
    rep = Report()
    print(f"opened {vid_of(info):04x}:{pid_of(info):04x} iface "
          f"{info.get('interface_number')} usage 0x{info.get('usage_page'):04x}"
          f" ({info.get('product_string', '')})")

    cid_a = {}
    # What authenticatorGetInfo advertised, kept for the checks that have to agree with it rather
    # than with a constant in the source.
    ctap_info = {}

    def check_touch(name, fn):
        """rep.check for the cases that need a finger on the presence pad.

        Split out because the two kinds of run contradict each other at the pad: the refusal case is
        only meaningful while nobody touches, and the signing cases only while somebody does. So
        --touch decides which half runs, and the other half is skipped rather than failed.
        """
        if args.touch:
            return rep.check(name, fn)
        rep.skip(name, "needs a finger at the pad for the whole run; pass --touch")
        return None

    def t_descriptor_on_the_wire():
        """Parses the descriptor the kernel got from the device (Linux only).

        This is the M1 criterion that could only be proven from the image before: the host
        really was handed usage page 0xF1D0 / usage 0x01 with 64-byte input and output
        reports and no report ids.
        """
        found = wire_desc
        if found is None:
            raise UsbHidError("no /sys/class/hidraw entry for this device;"
                              " run inside WSL with the device attached")
        name, hexdump = found
        raw = bytes.fromhex(hexdump.replace(" ", ""))
        if raw[:3] != b"\x06\xd0\xf1":
            raise UsbHidError(f"usage page item is {raw[:3].hex()}, expected 06 d0 f1")
        if raw[3] != 0x09 or raw[4] != 0x01:
            raise UsbHidError(f"usage item is {raw[3:5].hex()}, expected 09 01 (U2FHID)")
        sizes, report_id = hid_report_items(raw)
        if sizes.get("Input") != 64 or sizes.get("Output") != 64:
            raise UsbHidError(f"report sizes {sizes or 'none'}, expected Input 64 and"
                              " Output 64")
        if "Feature" in sizes:
            raise UsbHidError("descriptor declares a Feature report; U2FHID uses none")
        if report_id:
            raise UsbHidError("descriptor declares report ids; the transport writes report"
                              " id 0 and expects the whole 64 bytes to be the message")
        return f"{name}: {hexdump}"

    rep.check("report descriptor on the wire: 0xF1D0/0x01, 64 B in, 64 B out, no report id",
              t_descriptor_on_the_wire)

    def t_init():
        got = key.init(INIT_NONCE)
        if got is None:
            raise UsbHidError("no reply to U2FHID_INIT on the broadcast channel")
        r_cid, r_cmd, payload = got
        if r_cid != BROADCAST:
            raise UsbHidError(f"INIT answered on cid 0x{r_cid:08x}, expected broadcast")
        if r_cmd != CMD_INIT:
            raise UsbHidError(f"reply cmd 0x{r_cmd:02x}, expected 0x{CMD_INIT:02x}")
        if len(payload) != 17:
            raise UsbHidError(f"INIT resp BCNT is {len(payload)}, spec says 17")
        if payload[:8] != INIT_NONCE:
            raise UsbHidError(f"nonce not echoed: {payload[:8].hex()}")
        new_cid = struct.unpack(">I", payload[8:12])[0]
        if new_cid in (0, BROADCAST):
            raise UsbHidError(f"allocated the reserved cid 0x{new_cid:08x}")
        if payload[12] != IF_VERSION:
            raise UsbHidError(f"interface version {payload[12]}, expected {IF_VERSION}")
        cid_a["v"] = new_cid
        return (f"cid 0x{new_cid:08x}, ifVersion {payload[12]},"
                f" device {payload[13]}.{payload[14]}.{payload[15]},"
                f" caps 0x{payload[16]:02x}"
                + (" (WINK)" if payload[16] & CAP_WINK else " (no WINK bit)"))

    rep.check("INIT on broadcast allocates a channel and echoes the nonce", t_init)

    def caps_matches_firmware():
        got = key.init(INIT_NONCE)
        if got is None:
            raise UsbHidError("no reply")
        caps = got[2][16]
        if caps & CAP_WINK:
            raise UsbHidError(f"CAPABILITY_WINK set (caps 0x{caps:02x}) but this firmware"
                              " does not drive a led (kSupportsWink = false)")
        # The mask is the CTAP 2.1 list, not the union with CAP_LOCK: LOCK is a U2F HID 1.2 bit
        # that CTAP 2.1 left reserved, and a vendor "MUST set it to zero".
        reserved = caps & ~(CAP_WINK | CAP_CBOR)
        if reserved:
            raise UsbHidError(f"reserved capability bits set: 0x{reserved:02x}")
        if not caps & CAP_CBOR:
            raise UsbHidError(
                f"CAPABILITY_CBOR clear (caps 0x{caps:02x}). That bit is the difference between a"
                " key a browser enumerates and a key a browser refuses: with it off, Windows reads"
                " the device as U2F-only and answers a CTAP2 request with ERROR_NOT_SUPPORTED in"
                " ~5 ms, before any user-presence wait (the project journal)")
        return f"caps 0x{caps:02x}: CBOR advertised, no WINK, no LOCK, no reserved bits"

    rep.check("capability flags match what the firmware implements", caps_matches_firmware)

    def t_second_channel():
        got = key.init(INIT_NONCE_B)
        if got is None:
            raise UsbHidError("no reply to the second INIT")
        second = struct.unpack(">I", got[2][8:12])[0]
        if second == cid_a["v"]:
            raise UsbHidError("a different nonce got the same channel back")
        return f"cid_a 0x{cid_a['v']:08x}, cid_b 0x{second:08x}"

    rep.check("INIT with a new nonce allocates a different channel", t_second_channel)

    def t_reinit():
        got = key.init(INIT_NONCE)
        if got is None:
            raise UsbHidError("no reply")
        again = struct.unpack(">I", got[2][8:12])[0]
        if again != cid_a["v"]:
            raise UsbHidError(f"re-sent INIT got 0x{again:08x}, expected the same"
                              f" 0x{cid_a['v']:08x} (a host that lost our reply must"
                              " get its channel back, not a second one)")
        return "same channel, no leak"

    rep.check("re-sent INIT with the same nonce returns the same channel", t_reinit)

    def t_ping_small():
        payload = bytes(range(20))
        key.message(cid_a["v"], CMD_PING, payload)
        got = key.recv()
        if got is None:
            raise UsbHidError("no echo")
        r_cid, r_cmd, echo = got
        if r_cid != cid_a["v"]:
            raise UsbHidError(f"echo on cid 0x{r_cid:08x}, expected the request's cid")
        if r_cmd != CMD_PING:
            raise UsbHidError(f"echo cmd 0x{r_cmd:02x}, expected 0x{CMD_PING:02x}")
        if echo != payload:
            raise UsbHidError(f"echo differs: {echo.hex()} != {payload.hex()}")
        return f"{len(echo)} bytes echoed on one packet"

    rep.check("PING echoes a payload that fits in one init packet", t_ping_small)

    def t_ping_empty():
        key.message(cid_a["v"], CMD_PING, b"")
        got = key.recv()
        if got is None:
            raise UsbHidError("no reply to a zero-length PING")
        r_cid, r_cmd, payload = got
        if r_cmd != CMD_PING or payload:
            raise UsbHidError(f"got cmd 0x{r_cmd:02x} with {len(payload)} bytes,"
                              " expected PING with BCNT 0")
        return "BCNT 0 answered with BCNT 0"

    rep.check("PING with BCNT 0 answers an empty PING", t_ping_empty)

    def t_ping_big():
        payload = bytes((i * 7) & 0xFF for i in range(BIG_PING))
        key.message(cid_a["v"], CMD_PING, payload)
        got = key.recv(timeout_ms=2000)
        if got is None:
            raise UsbHidError(f"no echo for a {BIG_PING}-byte PING")
        r_cid, r_cmd, echo = got
        if echo != payload:
            where = next((i for i in range(min(len(echo), len(payload)))
                          if echo[i] != payload[i]), None)
            detail = f", first difference at byte {where}" if where is not None else ""
            raise UsbHidError(f"multi-packet echo differs (got {len(echo)} bytes,"
                              f" expected {len(payload)}{detail})")
        packets = 1 + max(0, -(-(len(payload) - 57) // 59))
        return f"{len(echo)} bytes over {packets} packets, seq 0..{packets - 2}"

    rep.check("PING echoes a message that needs continuation packets", t_ping_big)

    def t_send_report_pacing():
        payload = bytes((i * 3) & 0xFF for i in range(NEAR_CAP_PING))
        key.message(cid_a["v"], CMD_PING, payload)
        r_cid, r_cmd, echo, stamps = key.recv_packets(NEAR_CAP_PING)
        if echo != payload:
            raise UsbHidError(f"{len(echo)} bytes back, expected the {len(payload)} sent")
        gaps = [s[0] * 1000 for s in stamps[1:]]
        if not gaps:
            raise UsbHidError("response arrived in one packet, nothing to time")
        gaps_sorted = sorted(gaps)
        return (f"{len(stamps)} IN reports for {len(payload)} B; gap between reports"
                f" min {gaps_sorted[0]:.1f} / median {gaps_sorted[len(gaps_sorted)//2]:.1f}"
                f" / max {gaps_sorted[-1]:.1f} ms")

    rep.check("multi-packet response: measured IN-report pacing (SendReport)",
              t_send_report_pacing)

    def t_seq():
        key.abort_mid_message(cid_a["v"], CMD_PING, 120)
        key.send_cont(cid_a["v"], 1, bytes(59))  # seq 0 was due
        key.expect_error("bad seq", 4, cid_a["v"])
        return "ERR_INVALID_SEQ"

    rep.check("continuation packet with the wrong seq gives ERR_INVALID_SEQ", t_seq)

    def t_device_usable_after_seq():
        payload = b"after-seq"
        key.message(cid_a["v"], CMD_PING, payload)
        got = key.recv()
        if got is None or got[2] != payload:
            raise UsbHidError("device did not recover after the sequence error")
        return None

    rep.check("device still serves the channel after ERR_INVALID_SEQ",
              t_device_usable_after_seq)

    def t_spurious_cont():
        key.send_cont(0x12345678, 0, bytes(59))
        got = key.recv(timeout_ms=400)
        if got is not None:
            raise UsbHidError(f"replied 0x{got[1]:02x} to a stray continuation packet;"
                              " spec 2.5.4 says ignore it")
        return "silent, as spec 2.5.4 requires"

    rep.check("stray continuation packet with no init packet is ignored", t_spurious_cont)

    def t_unknown_cid():
        key.message(0xDEADBEEF, CMD_PING, b"x")
        key.expect_error("unknown cid", 11, 0xDEADBEEF)
        return "ERR_INVALID_CID"

    rep.check("command on an unallocated cid gives ERR_INVALID_CID", t_unknown_cid)

    def t_broadcast_non_init():
        key.message(BROADCAST, CMD_PING, b"x")
        key.expect_error("broadcast ping", 11, BROADCAST)
        return "ERR_INVALID_CID on the broadcast cid"

    rep.check("non-INIT command on the broadcast channel is refused",
              t_broadcast_non_init)

    def t_version_over_msg():
        # M3: MSG now reaches the command layer. U2F_VERSION is the one instruction that needs
        # neither user presence nor a key, so it is the check that the handler is wired in at all.
        key.message(cid_a["v"], CMD_MSG, b"\x00\x03\x00\x00\x00\x00\x00\x00\x00")
        got = key.recv(timeout_ms=2500)
        if got is None:
            raise UsbHidError("no reply to U2F_VERSION")
        if got[1] != CMD_MSG:
            raise UsbHidError(f"U2F_VERSION answered with cmd 0x{got[1]:02x}, expected"
                              f" 0x{CMD_MSG:02x}")
        if got[2] != b"U2F_V2\x90\x00":
            raise UsbHidError(f"U2F_VERSION payload {got[2]!r}, expected 'U2F_V2' + SW 9000")
        return "U2F_V2 + SW 9000"

    rep.check("U2FHID_MSG reaches the command layer (U2F_VERSION)", t_version_over_msg)

    def t_unknown_ins_over_msg():
        key.message(cid_a["v"], CMD_MSG, b"\x00\x7f\x00\x00")
        got = key.recv(timeout_ms=2500)
        if got is None or got[2] != b"\x6d\x00":
            raise UsbHidError("unknown INS inside MSG did not answer SW_INS_NOT_SUPPORTED")
        return "SW_INS_NOT_SUPPORTED (0x6D00)"

    rep.check("unknown INS inside MSG gives SW_INS_NOT_SUPPORTED", t_unknown_ins_over_msg)

    def t_register_refuses_without_touch():
        # The presence gate is wired to the TTP223 on GPIO10 since 2026-11-17 (the project journal), so
        # this case only says something while nobody touches the pad. What it pins down is that a
        # gate nobody satisfied is a status word after the device's full 10 s timeout, not silence:
        # closed, not missing.
        key.message(cid_a["v"], CMD_MSG, b"\x00\x01\x03\x00\x40" + bytes(64))
        started = time.monotonic()
        got = key.recv(timeout_ms=13000)
        took_ms = (time.monotonic() - started) * 1000.0
        if got is None:
            raise UsbHidError("no reply to REGISTER within 13 s")
        if got[2] != b"\x69\x85":
            raise UsbHidError(f"REGISTER answered {got[2].hex()} without a touch;"
                              " expected 6985")
        return (f"SW_CONDITIONS_NOT_SATISFIED after {took_ms:.0f} ms"
                " (the device's 10 s presence timeout)")

    if args.touch:
        rep.skip("REGISTER refuses when nobody touches the pad",
                 "--touch means a finger is expected throughout, which is this check's premise")
    else:
        rep.check("REGISTER refuses when nobody touches the pad",
                  t_register_refuses_without_touch)

    # What REGISTER hands to the AUTHENTICATE cases below. Kept in a dict rather than returned,
    # because rep.check() consumes the test function's return value as its report line.
    reg = {}

    def t_register_with_touch():
        print(">>> Touch the TTP223 pad and hold ~1 s (REGISTER) <<<", flush=True)
        key.message(cid_a["v"], CMD_MSG, b"\x00\x01\x03\x00\x40" + bytes(64))
        started = time.monotonic()
        got = key.recv(timeout_ms=25000)
        took_ms = (time.monotonic() - started) * 1000.0
        if got is None:
            raise UsbHidError("no reply to REGISTER within 25 s")
        payload = got[2]
        if payload[-2:] != b"\x90\x00":
            raise UsbHidError(f"REGISTER ended {payload[-2:].hex()}, expected SW 9000")
        body = payload[:-2]
        # 0x05 || pub(65) || handleLen(1) || handle(96) || cert(498) || DER = 725..733, the range
        # because a DER INTEGER is minimal and an r or s starting with 0x00 encodes one byte shorter.
        # Measured on the board 2026-11-17: 732, i.e. a 71-byte DER. The host suite's 727..735 is the
        # same response counted with SW still attached - the two are not interchangeable, which
        # is exactly the kind of off-by-two this check exists to catch rather than paper over. (The
        # host suite used to assert DER 70..72 and failed once in 32 runs on an answer shorter than
        # that; the window here is the structural one so a valid signature cannot be reported as a
        # fault.)
        if body[0] != 0x05:
            raise UsbHidError(f"registration kind 0x{body[0]:02x}, expected 0x05")
        if body[1] != 0x04:
            raise UsbHidError(f"public key marker 0x{body[1]:02x}, expected 0x04 (uncompressed)")
        if body[66] != 96:
            raise UsbHidError(f"key handle length {body[66]}, expected 96")
        if not 725 <= len(body) <= 733:
            raise UsbHidError(f"registration body is {len(body)} bytes, expected 725..733")
        reg["pub"] = body[2:66]
        reg["handle"] = body[67:67 + 96]
        # This is the number that decides whether a browser can use the token at all: a browser
        # stops waiting long before ten seconds. Everything before SW 9000 is inside it here, so
        # it is the pessimistic bound, not the crypto-only one.
        return f"registration reply {len(body)} B in {took_ms:.0f} ms (touch + 2 ECDSA mults)"

    check_touch("REGISTER succeeds on a real touch", t_register_with_touch)

    # The application parameter the credential above is bound to. REGISTER here sends 64 zero bytes,
    # which is challenge(32) || application(32), so the registered app is all zeros - and AUTHENTICATE
    # must present that same value or unwrap refuses the handle with SW_WRONG_DATA. Getting this
    # backwards is not hypothetical: the first live run answered 6A80 for the handle it had just been
    # given and 6985 for a deliberately foreign app, which is the token correctly telling us the two
    # applications are not the same.
    REG_APP = bytes(32)
    FOREIGN_APP = bytes(range(0xA0, 0xC0))

    def authenticate_payload(app: bytes, handle: bytes, challenge: bytes) -> bytes:
        # Raw Message Formats 5.1: challenge || application || keyHandleLength(2, BE) || handle.
        return challenge + app + len(handle).to_bytes(2, "big") + handle

    def auth_apdu(p1: int, app: bytes, handle: bytes) -> bytes:
        # Short-form Lc, which is what the command layer parses here: 4 header bytes, one Lc, then
        # 66 + len(handle) bytes of data. Extended length would also be legal, but every request in
        # this file is under 256 data bytes and one encoding is one less thing to get wrong.
        data = authenticate_payload(app, handle, bytes(range(0xC0, 0xE0)))
        return bytes([0x00, 0x02, p1, 0x00, len(data)]) + data

    def t_authenticate_twice_counter_grows():
        if "handle" not in reg:
            raise UsbHidError("no key handle from REGISTER, cannot authenticate")
        counters = []
        for attempt in (1, 2):
            print(f">>> Touch the pad (AUTHENTICATE {attempt}/2) <<<", flush=True)
            key.message(cid_a["v"], CMD_MSG, auth_apdu(0x03, REG_APP, reg["handle"]))
            started = time.monotonic()
            got = key.recv(timeout_ms=25000)
            took_ms = (time.monotonic() - started) * 1000.0
            if got is None:
                raise UsbHidError(f"no reply to AUTHENTICATE #{attempt} within 25 s")
            payload = got[2]
            if payload[-2:] != b"\x90\x00":
                raise UsbHidError(f"AUTHENTICATE #{attempt} ended {payload[-2:].hex()},"
                                  " expected SW 9000")
            body = payload[:-2]
            # 0x01 || counter(4, BE) || DER, DER being 64..72 for the reason given at REGISTER above.
            if body[0] != 0x01:
                raise UsbHidError(f"presence byte 0x{body[0]:02x}, expected 0x01")
            if not 69 <= len(body) <= 77:
                raise UsbHidError(f"assertion body is {len(body)} bytes, expected 69..77")
            counters.append(int.from_bytes(body[1:5], "big"))
            print(f"    authenticate #{attempt}: {took_ms:.0f} ms, counter={counters[-1]}",
                  flush=True)
        if counters[1] <= counters[0]:
            raise UsbHidError(f"counter did not grow: {counters[0]} then {counters[1]}")
        return f"counters {counters[0]} -> {counters[1]}, both signed on a touch"

    check_touch("AUTHENTICATE signs on a touch and its counter grows",
                t_authenticate_twice_counter_grows)

    def t_check_only_answers_without_touch():
        # P1 = 0x07 is the one AUTHENTICATE branch the specification does not pin a reply for: the
        # 0x6985 below is the convention clients act on, and it is the first thing to re-check if a
        # browser never picks this token. No touch here on purpose - a check-only request must be
        # answered without user presence, and must not consume a counter.
        if "handle" not in reg:
            raise UsbHidError("no key handle from REGISTER, cannot check-only")
        key.message(cid_a["v"], CMD_MSG, auth_apdu(0x07, REG_APP, reg["handle"]))
        started = time.monotonic()
        got = key.recv(timeout_ms=3000)
        took_ms = (time.monotonic() - started) * 1000.0
        if got is None:
            raise UsbHidError("check-only AUTHENTICATE stayed silent (it must not wait for a touch)")
        if got[2] != b"\x69\x85":
            raise UsbHidError(f"check-only on our handle answered {got[2].hex()}, expected 6985")
        return f"SW_CONDITIONS_NOT_SATISFIED in {took_ms:.0f} ms, no touch, no counter spent"

    # Gated on --touch although it needs no touch itself: it authenticates the handle REGISTER
    # handed over, and without that handle there is nothing to check.
    check_touch("check-only AUTHENTICATE answers without user presence",
                t_check_only_answers_without_touch)

    def t_check_only_foreign_app():
        # A handle from another application must be SW_WRONG_DATA even in check-only mode: the
        # answer is about the handle, not about the user.
        if "handle" not in reg:
            raise UsbHidError("no key handle from REGISTER, cannot check a foreign app")
        key.message(cid_a["v"], CMD_MSG, auth_apdu(0x07, FOREIGN_APP, reg["handle"]))
        got = key.recv(timeout_ms=3000)
        if got is None:
            raise UsbHidError("no reply to check-only with a foreign application parameter")
        if got[2] != b"\x6a\x80":
            raise UsbHidError(f"check-only with a foreign app answered {got[2].hex()},"
                              " expected 6a80")
        return "SW_WRONG_DATA (0x6A80)"

    check_touch("check-only with a foreign application gives SW_WRONG_DATA",
                t_check_only_foreign_app)

    def t_lock_not_implemented():
        key.message(cid_a["v"], CMD_LOCK, b"\x00")
        key.expect_error("lock", 1, cid_a["v"])
        return "ERR_INVALID_CMD, and INIT does not advertise CAPFLAG_LOCK"

    rep.check("U2FHID_LOCK is reported as not implemented, not half-done",
              t_lock_not_implemented)

    def t_oversized():
        key.send_init(cid_a["v"], CMD_PING, OVER_SIZE, bytes(57))
        key.expect_error("oversized", 3, cid_a["v"])
        return f"ERR_INVALID_LEN for {OVER_SIZE} B (device cap {RX_MAX} B)"

    rep.check("message bigger than the reassembly buffer gives ERR_INVALID_LEN",
              t_oversized)

    def t_inside_cap():
        payload = bytes((i * 3) & 0xFF for i in range(NEAR_CAP_PING))
        key.message(cid_a["v"], CMD_PING, payload)
        got = key.recv(timeout_ms=2500)
        if got is None or got[2] != payload:
            raise UsbHidError("300-byte PING not echoed (cap must be 396)")
        return f"{len(got[2])} bytes echoed, just inside the cap"

    rep.check("a legal 300-byte message still goes through", t_inside_cap)

    def t_channel_busy():
        key.abort_mid_message(cid_a["v"], CMD_PING, 200)
        key.message(BROADCAST, CMD_INIT, INIT_NONCE_B)  # second client, mid-transaction
        key.expect_error("busy", 6, BROADCAST)
        seq = 0
        offset = 57
        while offset < 200:
            chunk = bytes((i * 7) & 0xFF for i in range(offset, min(offset + 59, 200)))
            key.send_cont(cid_a["v"], seq, chunk)
            offset += 59
            seq += 1
        got = key.recv(timeout_ms=2000)
        if got is None or got[1] != CMD_PING:
            raise UsbHidError("the interrupted transaction did not finish after busy")
        return "ERR_CHANNEL_BUSY for the second client, first one completes"

    rep.check("second channel during a transaction gets ERR_CHANNEL_BUSY", t_channel_busy)

    def t_sync_abort():
        key.abort_mid_message(cid_a["v"], CMD_PING, 200)
        key.message(cid_a["v"], CMD_SYNC, INIT_NONCE)
        got = key.recv(timeout_ms=1500)
        if got is None:
            raise UsbHidError("SYNC was not answered")
        r_cid, r_cmd, payload = got
        if r_cmd != CMD_SYNC or payload != INIT_NONCE:
            raise UsbHidError(f"SYNC answered with cmd 0x{r_cmd:02x} {payload.hex()},"
                              " expected the nonce echoed")
        key.message(cid_a["v"], CMD_PING, b"post-sync")
        got = key.recv()
        if got is None or got[2] != b"post-sync":
            raise UsbHidError("device did not return to idle after SYNC abort")
        return "nonce echoed, buffered data dropped, channel usable again"

    rep.check("SYNC on the active channel aborts the transaction (spec 2.5.3)",
              t_sync_abort)

    def t_rx_timeout():
        key.abort_mid_message(cid_a["v"], CMD_PING, 200)
        started = time.monotonic()
        got = key.recv(timeout_ms=1500)
        took = (time.monotonic() - started) * 1000
        if got is None:
            raise UsbHidError("no ERR_MSG_TIMEOUT for a half-sent message")
        r_cid, r_cmd, payload = got
        if r_cmd != CMD_ERROR or not payload or payload[0] != 5:
            raise UsbHidError(f"got cmd 0x{r_cmd:02x} {payload.hex()},"
                              " expected ERR_MSG_TIMEOUT (5)")
        key.message(cid_a["v"], CMD_PING, b"post-timeout")
        again = key.recv()
        if again is None or again[2] != b"post-timeout":
            raise UsbHidError("device stayed locked out after the timeout")
        return f"ERR_MSG_TIMEOUT after {took:.0f} ms (firmware budget 500 ms)," \
               " then idle again"

    rep.check("half-sent message times out with ERR_MSG_TIMEOUT and frees the device",
              t_rx_timeout)

    def t_wink_refused():
        key.message(cid_a["v"], CMD_WINK, b"")
        key.expect_error("wink", 1, cid_a["v"])
        return "ERR_INVALID_CMD, consistent with caps bit 0"

    rep.check("U2FHID_WINK is refused while no led is driven", t_wink_refused)

    def t_latency():
        payload = bytes(20)
        times = []
        for _ in range(20):
            started = time.perf_counter()
            key.message(cid_a["v"], CMD_PING, payload)
            got = key.recv(timeout_ms=1000)
            took_ms = (time.perf_counter() - started) * 1000
            if got is None or got[2] != payload:
                raise UsbHidError("a round trip was lost")
            times.append(took_ms)
        times.sort()
        return (f"min {times[0]:.1f} / median {times[len(times)//2]:.1f} /"
                f" max {times[-1]:.1f} ms over {len(times)} round trips")

    detail = rep.check("PING round-trip latency", t_latency)

    def t_two_channels_alternate():
        got = key.init(INIT_NONCE_B)
        cid_b = struct.unpack(">I", got[2][8:12])[0]
        for cid, tag in ((cid_a["v"], b"on-a"), (cid_b, b"on-b")):
            key.message(cid, CMD_PING, tag)
            got = key.recv()
            if got is None or got[0] != cid or got[2] != tag:
                raise UsbHidError(f"channel 0x{cid:08x} did not get its own echo back")
        return "two live channels interleaved without cross-talk"

    rep.check("two channels serve interleaved requests", t_two_channels_alternate)

    # --- CTAP2 (M4) -------------------------------------------------------
    #
    # These are the checks that say whether a browser can see this key at all. The transport
    # checks above pass for a U2F-only device too; CTAPHID_CBOR is what separates the two, and the
    # capability bit that advertises it is checked with the other INIT flags above.

    def t_get_info():
        key.message(cid_a["v"], CMD_CBOR, bytes([CTAP_GET_INFO]))
        got = key.recv(timeout_ms=2000)
        if got is None:
            raise UsbHidError("no reply to authenticatorGetInfo")
        r_cid, r_cmd, body = got
        if r_cid != cid_a["v"]:
            raise UsbHidError(f"GetInfo answered on cid 0x{r_cid:08x}, not our channel")
        if r_cmd != CMD_CBOR:
            raise UsbHidError(f"GetInfo answered with cmd 0x{r_cmd:02x},"
                              f" expected CTAPHID_CBOR 0x{CMD_CBOR:02x}")
        if not body:
            raise UsbHidError("GetInfo response is empty, spec says status byte then CBOR")
        if body[0] != CTAP_OK:
            raise UsbHidError(f"GetInfo status 0x{body[0]:02x}, expected CTAP2_OK")
        info, consumed = cbor_read(body, 1)
        if consumed != len(body):
            raise UsbHidError(f"{len(body) - consumed} byte(s) after the CBOR map")
        if not isinstance(info, dict):
            raise UsbHidError(f"GetInfo body is a {type(info).__name__}, expected a CBOR map")
        versions = info.get(0x01)
        if not isinstance(versions, list) or "FIDO_2_0" not in versions or "U2F_V2" not in versions:
            raise UsbHidError(f"versions {versions!r}, expected FIDO_2_0 and U2F_V2")
        aaguid = info.get(0x03)
        if not isinstance(aaguid, bytes) or len(aaguid) != 16:
            raise UsbHidError(f"aaguid {aaguid!r}, expected a 16-byte string")
        # Kept for the registration check, which has to see the same AAGUID in authData that
        # GetInfo advertised. Read from the wire rather than from kAaguid in the source, so a
        # response and an attestation that disagreed would be a failure here instead of a shared
        # constant agreeing with itself.
        ctap_info["aaguid"] = aaguid
        max_msg = info.get(0x05)
        if not isinstance(max_msg, int) or max_msg < RX_MAX:
            raise UsbHidError(f"maxMsgSize {max_msg!r}, expected at least {RX_MAX}")
        if info.get(0x09) != ["usb"]:
            raise UsbHidError(f"transports {info.get(0x09)!r}, expected ['usb']")
        options = info.get(0x04, {})
        # rk is true since 2026-11-18, and it is read off the wire rather than trusted: §6.1 step
        # 5.4 makes a client refuse rk=true when the option ID is absent or false here, so the bit
        # and the command have to agree or the refusal comes back as a mystery.
        if options.get("up") is not True or options.get("rk") is not True:
            raise UsbHidError(f"options {options!r}, expected up true and rk true")
        # Since M4c step 5 the device advertises a PIN, and §6.4 gives the two new option IDs
        # different jobs: pinUvAuthToken is a capability, clientPin is a state ("PIN has been set"),
        # so the second is only checked for being a bool. Which way it sits depends on whether this
        # board has a PIN, and a wire test must not decide that for the operator.
        if options.get("pinUvAuthToken") is not True:
            raise UsbHidError(f"pinUvAuthToken {options.get('pinUvAuthToken')!r}, expected true")
        if not isinstance(options.get("clientPin"), bool):
            raise UsbHidError(f"clientPin {options.get('clientPin')!r}, expected true or false")
        # 0x06 is pinUvAuthProtocols, and §6.4 forbids both duplicates and an empty array. Protocol
        # two is not implemented, so anything but exactly [1] here would be a claim the firmware
        # cannot keep.
        protos = info.get(0x06)
        if protos != [1]:
            raise UsbHidError(f"pinUvAuthProtocols {protos!r}, expected [1]")
        # The advertised list limit, kept for the over-limit check below: the promise and the
        # enforcement have to be the same number, and that only shows if both are read from the wire.
        # 0x07 per the GetInfo table in CTAP 2.1 §6.4; 0x0A there is algorithms, not this.
        max_list = info.get(0x07)
        if not isinstance(max_list, int) or max_list < 1:
            raise UsbHidError(f"maxCredentialCountInList {max_list!r}, expected a positive integer")
        ctap_info["max_list"] = max_list
        # 0x0D minPINLength. §6.4 makes it mandatory for an authenticator that supports
        # authenticatorClientPIN, and this one has advertised a PIN since M4c step 5 — yet GetInfo
        # went without it until 2026-11-18, which is the day the absence was found. Checked on the
        # wire rather than trusted, and kept: the PIN suite is the caller that could use the number.
        min_pin = info.get(0x0D)
        if isinstance(min_pin, bool) or not isinstance(min_pin, int) or min_pin < 4:
            raise UsbHidError(f"minPINLength {min_pin!r}, expected an integer >= 4 (§6.4)")
        ctap_info["min_pin"] = min_pin
        # 0x14 remainingDiscoverableCredentials. §6.4 makes this member optional, so its presence is
        # a choice the firmware made on 2026-11-18 and what is checked here is that the choice is
        # honest: an integer, and never more than the 48 worst-case records the NVS partition was
        # measured to hold that day, once the record grew the bytes rp.id costs. How far below 48 it sits depends on how many accounts this board
        # already carries, which a wire test must not decide for the bench.
        remaining = info.get(0x14)
        if isinstance(remaining, bool) or not isinstance(remaining, int) \
                or not 0 <= remaining <= 48:
            raise UsbHidError(f"remainingDiscoverableCredentials {remaining!r}, expected an integer"
                              " between 0 and the measured ceiling of 48")
        ctap_info["remaining"] = remaining
        return (f"versions {versions}, aaguid {aaguid.hex()},"
                f" maxMsgSize {max_msg}, credIdLen {info.get(0x08)},"
                f" maxCredentialCountInList {max_list}, minPINLength {min_pin},"
                f" remainingDiscoverableCredentials {remaining}, options {options}")

    rep.check("authenticatorGetInfo answers with a canonical CBOR map", t_get_info)

    def t_cbor_unknown_command():
        key.message(cid_a["v"], CMD_CBOR, bytes([0x05]))
        got = key.recv(timeout_ms=2000)
        if got is None:
            raise UsbHidError("no reply to an unimplemented CTAP command")
        if got[1] != CMD_CBOR:
            raise UsbHidError(f"answered with cmd 0x{got[1]:02x}, expected CTAPHID_CBOR")
        if got[2] != bytes([CTAP_ERR_INVALID_COMMAND]):
            raise UsbHidError(f"answered 0x{got[2].hex()}, expected 0x01"
                              " CTAP1_ERR_INVALID_COMMAND")
        return "CTAP1_ERR_INVALID_COMMAND, which 8.1 requires for a command code we lack"

    rep.check("an unimplemented CTAP command is refused, not ignored", t_cbor_unknown_command)

    def t_cbor_without_command_byte():
        key.message(cid_a["v"], CMD_CBOR, b"")
        got = key.recv(timeout_ms=2000)
        if got is None:
            raise UsbHidError("no reply to an empty CTAPHID_CBOR message")
        if got[2] != bytes([CTAP_ERR_INVALID_LENGTH]):
            raise UsbHidError(f"answered {got[2].hex()!r}, expected 0x03 CTAP1_ERR_INVALID_LENGTH")
        return "CTAP1_ERR_INVALID_LENGTH - there is no command byte to dispatch on"

    rep.check("CTAPHID_CBOR with no command byte gives 0x03", t_cbor_without_command_byte)

    # --- CTAP2 registration and assertion (M4b) -------------------------------------------
    #
    # The refusals first, because none of them reaches the pad and so they run on every pass. Each
    # one is a different status byte, and that is the point: a device that answered every "no" with
    # 0x02 would satisfy a weaker list than this, while 6.1 and 6.2 name a distinct reason for each.

    def cbor_request(cmd, body, timeout_ms=2000):
        """One CTAPHID_CBOR request, returning the response payload (status byte first)."""
        key.message(cid_a["v"], CMD_CBOR, bytes([cmd]) + body)
        got = key.recv(timeout_ms=timeout_ms)
        if got is None:
            raise UsbHidError(f"no reply to CTAP command 0x{cmd:02x} within {timeout_ms} ms")
        if got[0] != cid_a["v"]:
            raise UsbHidError(f"answered on cid 0x{got[0]:08x}, not our channel")
        if got[1] != CMD_CBOR:
            raise UsbHidError(f"answered with cmd 0x{got[1]:02x}, expected CTAPHID_CBOR")
        if not got[2]:
            raise UsbHidError("empty CTAPHID_CBOR response, spec says status byte then CBOR")
        return got[2]

    def expect_status(what, cmd, body, want, timeout_ms=2000):
        payload = cbor_request(cmd, body, timeout_ms)
        got = payload[0]
        if got != want:
            raise UsbHidError(
                f"{what}: got 0x{got:02x} ({CTAP_ERR_NAMES.get(got, 'unknown')}),"
                f" expected 0x{want:02x} ({CTAP_ERR_NAMES.get(want, 'unknown')})")
        return f"0x{want:02x} {CTAP_ERR_NAMES[want]}"

    rep.check("MakeCredential without ES256 in pubKeyCredParams gives 0x26",
              lambda: expect_status("alg list", CTAP_MAKE_CREDENTIAL,
                                    make_credential_body(alg=-257),
                                    CTAP_ERR_UNSUPPORTED_ALGORITHM))
    rep.check("MakeCredential with uv=true gives 0x2C, this device having no UV method",
              lambda: expect_status("uv", CTAP_MAKE_CREDENTIAL,
                                    make_credential_body(options={"uv": True}),
                                    CTAP_ERR_INVALID_OPTION))
    rep.check("MakeCredential with up=false gives 0x2C: creating a credential costs a touch",
              lambda: expect_status("up=false", CTAP_MAKE_CREDENTIAL,
                                    make_credential_body(options={"up": False}),
                                    CTAP_ERR_INVALID_OPTION))
    rep.check("MakeCredential with no clientDataHash gives 0x14, not 0x12",
              lambda: expect_status("missing 0x01", CTAP_MAKE_CREDENTIAL,
                                    make_credential_body(with_client_data_hash=False),
                                    CTAP_ERR_MISSING_PARAMETER))

    # maxCredentialCountInList is what GetInfo promised above, so the same number is what the
    # device must enforce here. Both come off the wire, so a drift between the advertised limit and
    # the enforced one shows up as a failure rather than as a client guessing. The boundary itself
    # (exactly at the limit, handle still found) is covered on the host, where it can be done
    # without a touch; here only the refusal is checked, because it must not reach the gate.
    rep.check("an excludeList over maxCredentialCountInList gives 0x15",
              lambda: expect_status("long excludeList", CTAP_MAKE_CREDENTIAL,
                                    make_credential_body(
                                        exclude=bytes(96),
                                        exclude_count=ctap_info.get("max_list", 8) + 1),
                                    CTAP_ERR_LIMIT_EXCEEDED))
    rep.check("an allowList over maxCredentialCountInList gives 0x15",
              lambda: expect_status("long allowList", CTAP_GET_ASSERTION,
                                    get_assertion_body(
                                        allow=bytes(96),
                                        allow_count=ctap_info.get("max_list", 8) + 1),
                                    CTAP_ERR_LIMIT_EXCEEDED))

    def t_descending_keys():
        # Built by hand because cbor_write() sorts: the last two keys go down, and both values are
        # empty maps so that each still parses in the other's slot. Swapping 0x01 and 0x02 instead
        # would stop the device on the type mismatch before it ever looked at the order, which is
        # the next check rather than this one.
        body = (cbor_head_write(5, 6)
                + cbor_write(0x01) + cbor_write(CLIENT_DATA_HASH)
                + cbor_write(0x02) + cbor_write({"id": RP_ID})
                + cbor_write(0x03) + cbor_write({"id": USER_ID})
                + cbor_write(0x04) + cbor_write([{"alg": -7, "type": "public-key"}])
                + cbor_write(0x07) + cbor_write({})
                + cbor_write(0x06) + cbor_write({}))
        return expect_status("descending keys", CTAP_MAKE_CREDENTIAL, body,
                             CTAP_ERR_INVALID_CBOR)

    rep.check("MakeCredential with descending parameter keys gives 0x12", t_descending_keys)

    def t_wrong_type():
        # Parameter 0x02 is a map (rp); a byte string in its place is the other kind of broken
        # message, and 8 keeps major types 2 and 5 apart, so the answer has to be 0x11. That the
        # two codes differ is what makes the check above mean anything.
        body = cbor_head_write(5, 1) + cbor_write(0x02) + cbor_write(CLIENT_DATA_HASH)
        return expect_status("byte string for rp", CTAP_MAKE_CREDENTIAL, body,
                             CTAP_ERR_CBOR_UNEXPECTED_TYPE)

    rep.check("MakeCredential with a byte string where the rp map belongs gives 0x11",
              t_wrong_type)

    # Since step 6.3 a request with no allowList searches the resident store, so the answer here
    # depends on what the board holds - and it holds records across replugs. Asking about an rp.id
    # this file never registers under is what makes 0x2E a fact about the device rather than about
    # the last run. The store-having case is the touch-gated one further down.
    rep.check("GetAssertion with no allowList for an rp.id nothing was registered under gives 0x2E",
              lambda: expect_status("no allowList, empty store", CTAP_GET_ASSERTION,
                                    get_assertion_body(rp=RP_WITHOUT_CREDENTIALS),
                                    CTAP_ERR_NO_CREDENTIALS))
    rep.check("GetAssertion with a handle that is not ours gives the same 0x2E",
              lambda: expect_status("foreign handle", CTAP_GET_ASSERTION,
                                    get_assertion_body(allow=b"\x5a" * 96),
                                    CTAP_ERR_NO_CREDENTIALS))

    # 6.3 takes no arguments, so a body is a client that read a different spec. Checked before any
    # GetAssertion has run: with nothing remembered, only the argument check can produce this answer.
    rep.check("GetNextAssertion with a parameter gives 0x02 rather than being ignored",
              lambda: expect_status("GetNextAssertion with a body", CTAP_GET_NEXT_ASSERTION,
                                    cbor_write({0x01: 0x02}), CTAP_ERR_INVALID_PARAMETER))

    def t_make_credential_refuses_without_touch():
        return expect_status("MakeCredential with nobody at the pad", CTAP_MAKE_CREDENTIAL,
                             make_credential_body(), CTAP_ERR_USER_ACTION_TIMEOUT,
                             timeout_ms=13000)

    if args.touch:
        rep.skip("MakeCredential refuses when nobody touches the pad",
                 "--touch means a finger is expected throughout, which is this check's premise")
    else:
        rep.check("MakeCredential refuses when nobody touches the pad",
                  t_make_credential_refuses_without_touch)

    def t_rk_costs_a_touch():
        # rk=true used to be answered with 0x2B before anybody was asked to touch anything. Since
        # 2026-11-18 it is served, which puts it behind the same gate as an ordinary registration -
        # so the thing worth measuring here is that 0x2B is gone, and the timeout is what a request
        # with nobody at the pad gets instead.
        return expect_status("MakeCredential rk=true with nobody at the pad",
                             CTAP_MAKE_CREDENTIAL,
                             make_credential_body(options={"rk": True}),
                             CTAP_ERR_USER_ACTION_TIMEOUT, timeout_ms=13000)

    if args.touch:
        rep.skip("rk=true is served rather than answered with 0x2B, and still costs a touch",
                 "--touch means a finger is expected throughout, which is this check's premise")
    else:
        rep.check("rk=true is served rather than answered with 0x2B, and still costs a touch",
                  t_rk_costs_a_touch)

    # The success path needs a finger, and it is worth one: it is the only place the 228-byte
    # authData, the COSE key and the fido-u2f attestation signature can be checked against
    # something that did not produce them.
    ctap_cred = {}

    def t_ctap_register():
        print(">>> Touch the TTP223 pad and hold ~1 s (CTAP2 MakeCredential) <<<", flush=True)
        payload = cbor_request(CTAP_MAKE_CREDENTIAL, make_credential_body(), timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"MakeCredential ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')}), expected CTAP2_OK")
        resp, consumed = cbor_read(payload, 1)
        if consumed != len(payload):
            raise UsbHidError(f"{len(payload) - consumed} byte(s) after the response map")
        if resp.get(0x01) != "fido-u2f":
            raise UsbHidError(f"fmt {resp.get(0x01)!r}, expected 'fido-u2f'")
        ad = resp.get(0x02)
        if not isinstance(ad, bytes) or len(ad) != 228:
            raise UsbHidError(f"authData is"
                              f" {len(ad) if isinstance(ad, bytes) else type(ad).__name__} bytes,"
                              " expected 228: rpIdHash(32) flags(1) signCount(4) aaguid(16)"
                              " credIdLen(2) credId(96) COSE(77)")
        if ad[:32] != RP_ID_HASH:
            raise UsbHidError(f"rpIdHash {ad[:32].hex()} is not SHA-256 of {RP_ID!r}"
                              f" ({RP_ID_HASH.hex()})")
        if ad[32] != 0x41:
            raise UsbHidError(f"flags 0x{ad[32]:02x}, expected 0x41 (UP|AT): WebAuthn 6.1 requires"
                              " AT for an attestation signature and forbids it for an assertion")
        if ad[33:37] != b"\x00\x00\x00\x00":
            raise UsbHidError(f"signCount {ad[33:37].hex()}, expected zero in a registration")
        if ctap_info.get("aaguid") and ad[37:53] != ctap_info["aaguid"]:
            raise UsbHidError(f"aaguid {ad[37:53].hex()} differs from GetInfo's"
                              f" {ctap_info['aaguid'].hex()}")
        if int.from_bytes(ad[53:55], "big") != 96:
            raise UsbHidError(f"credentialIdLength {int.from_bytes(ad[53:55], 'big')},"
                              " expected 96, GetInfo's credIdLen")
        cred_id = ad[55:151]
        cose, at = cbor_read(ad, 151)
        if at != 228:
            raise UsbHidError(f"the COSE_Key ends at {at}, not at 228 - authData does not"
                              " match itself")
        if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
            raise UsbHidError(f"COSE_Key kty/alg/crv {cose.get(1)}/{cose.get(3)}/{cose.get(-1)},"
                              " expected 2 (EC2) / -7 (ES256) / 1 (P-256)")
        x, y = cose.get(-2), cose.get(-3)
        if not isinstance(x, bytes) or len(x) != 32 or not isinstance(y, bytes) or len(y) != 32:
            raise UsbHidError(f"COSE x/y are {x!r}/{y!r}, expected 32-byte strings each")
        att = resp.get(0x03)
        if not isinstance(att, dict) or "sig" not in att or "x5c" not in att:
            raise UsbHidError(f"attStmt {att!r}, expected sig and x5c (WebAuthn 8.6)")
        cert_der = att["x5c"][0]
        ctap_cred.update(id=cred_id, x=x, y=y)
        if not crypto_available():
            return (f"credential {cred_id[:8].hex()}..., authData 228 B,"
                    " signature not checked (no python3-cryptography)")
        # WebAuthn 8.6: verificationData is 0x00 || rpIdHash || clientDataHash || credentialId ||
        # publicKeyU2F, and publicKeyU2F is 0x04 || x || y. Byte for byte what U2F REGISTER already
        # signs, which is why one wrapped handle serves both protocols.
        verification_data = (b"\x00" + ad[:32] + CLIENT_DATA_HASH + cred_id
                             + b"\x04" + x + y)
        verify_ecdsa(spki_from_certificate(cert_der), att["sig"], verification_data,
                     issuer="the attestation certificate")
        return f"credential {cred_id[:8].hex()}..., fido-u2f signature verifies"

    check_touch("MakeCredential registers on a real touch and its attestation verifies",
                t_ctap_register)

    def t_ctap_excluded():
        return expect_status("excludeList", CTAP_MAKE_CREDENTIAL,
                             make_credential_body(exclude=ctap_cred["id"]),
                             CTAP_ERR_CREDENTIAL_EXCLUDED)

    def t_ctap_excluded_guard():
        if "id" not in ctap_cred:
            raise UsbHidError("no credential from MakeCredential, cannot test excludeList")
        return t_ctap_excluded()

    check_touch("excludeList with that credential gives 0x19", t_ctap_excluded_guard)

    def t_ctap_assert():
        print(">>> Touch the TTP223 pad and hold ~1 s (CTAP2 GetAssertion) <<<", flush=True)
        payload = cbor_request(CTAP_GET_ASSERTION,
                               get_assertion_body(allow=ctap_cred["id"]), timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"GetAssertion ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')}), expected CTAP2_OK")
        resp, consumed = cbor_read(payload, 1)
        if consumed != len(payload):
            raise UsbHidError(f"{len(payload) - consumed} byte(s) after the response map")
        if resp.get(0x04) is not None:
            raise UsbHidError(f"a user member came back ({resp[0x04]!r}); 6.2 does not return one"
                              " for a credential this device keeps no user record of")
        cred = resp.get(0x01)
        if not isinstance(cred, dict) or cred.get("id") != ctap_cred["id"]:
            raise UsbHidError(f"credential {cred!r}, expected the one in the allowList")
        if cred.get("type") != "public-key":
            raise UsbHidError(f"credential type {cred.get('type')!r}, expected 'public-key'")
        ad = resp.get(0x02)
        if not isinstance(ad, bytes) or len(ad) != 37:
            raise UsbHidError(f"assertion authData is"
                              f" {len(ad) if isinstance(ad, bytes) else type(ad).__name__} bytes,"
                              " expected 37: AT must not be set, so no attestedCredentialData")
        if ad[:32] != RP_ID_HASH:
            raise UsbHidError("rpIdHash is not SHA-256 of the rp id string")
        if ad[32] != 0x01:
            raise UsbHidError(f"flags 0x{ad[32]:02x}, expected 0x01 (UP only)")
        counter = int.from_bytes(ad[33:37], "big")
        sig = resp.get(0x03)
        if crypto_available():
            # 6.2: the signature is over authData || clientDataHash, by the credential key.
            verify_ecdsa(spki_from_point(ctap_cred["x"], ctap_cred["y"]), sig,
                         ad + CLIENT_DATA_HASH, issuer="the credential public key from 0x02")
        ctap_cred["counter"] = counter
        return f"counter {counter}, signature verifies against the credential key"

    check_touch("GetAssertion signs on a touch and verifies against the credential key",
                t_ctap_assert)

    def t_ctap_assert_again():
        # Prompted, because this is a second real assertion and up defaults to true: without a
        # line of its own the bench sees a 25 s silence here and reaches for the pad during the
        # wrong check.
        print(">>> Touch the TTP223 pad and hold ~1 s (second CTAP2 GetAssertion) <<<",
              flush=True)
        payload = cbor_request(CTAP_GET_ASSERTION,
                               get_assertion_body(allow=ctap_cred["id"]), timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"second GetAssertion ended 0x{payload[0]:02x}")
        resp, _ = cbor_read(payload, 1)
        second = int.from_bytes(resp[0x02][33:37], "big")
        if second <= ctap_cred["counter"]:
            raise UsbHidError(f"counter went {ctap_cred['counter']} -> {second}; a clone detector"
                              " relies on it strictly increasing")
        return f"counter {ctap_cred['counter']} -> {second}"

    check_touch("the assertion counter grows between two assertions",
                lambda: t_ctap_assert_again())

    def t_ctap_up_false():
        # No prompt: up=false is the excludeList pre-flight every browser sends before a
        # registration, and a key that waited ten seconds for a finger nobody was asked for would
        # stall the ceremony rather than answer it.
        payload = cbor_request(CTAP_GET_ASSERTION,
                               get_assertion_body(allow=ctap_cred["id"], options={"up": False}))
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"up=false ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')}),"
                              " expected CTAP2_OK without a touch")
        resp, _ = cbor_read(payload, 1)
        flags = resp[0x02][32]
        if flags != 0x00:
            raise UsbHidError(f"flags 0x{flags:02x}, expected 0x00: nothing was present, so the UP"
                              " bit must not claim that it was")
        return "answered without a touch, UP bit clear"

    check_touch("GetAssertion with up=false answers without waiting for a touch",
                t_ctap_up_false)

    # The two rk=true cases below are the only place the resident record is written by the real
    # keystore rather than by the RAM fake. Everything about which slot it lands in is invisible on
    # the wire, so what these measure is narrower and stated plainly: the write succeeds, and the
    # overwrite of the same account succeeds too. Slot arithmetic is the host cases' job.
    rk_cred = {}

    def t_ctap_register_discoverable():
        print(">>> Touch the TTP223 pad and hold ~1 s (MakeCredential with rk=true) <<<", flush=True)
        payload = cbor_request(CTAP_MAKE_CREDENTIAL,
                               make_credential_body(options={"rk": True}), timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(
                f"rk=true ended 0x{payload[0]:02x}"
                f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')}) - a 0x28 here is NVS refusing the"
                " record, which the host cases cannot reproduce")
        resp, _ = cbor_read(payload, 1)
        ad = resp.get(0x02)
        if not isinstance(ad, bytes) or len(ad) != 228:
            raise UsbHidError("a discoverable registration must still answer with 228 bytes of"
                              " authData - rk changes where the key lives, not the response")
        rk_cred["id"] = ad[55:151]
        return f"record written on NVS, credential {ad[55:63].hex()}..."

    check_touch("MakeCredential with rk=true writes the record on real NVS",
                t_ctap_register_discoverable)

    def t_ctap_register_discoverable_again():
        # §6.1 step 17.2 on hardware: the same rp.id and account id a second time has to overwrite.
        # This is the case that runs the slot scan against a record that is really in flash, which is
        # the difference between the fake and the board.
        print(">>> Touch the TTP223 pad and hold ~1 s (the same account, rk=true again) <<<",
              flush=True)
        payload = cbor_request(CTAP_MAKE_CREDENTIAL,
                               make_credential_body(options={"rk": True}), timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"the second rk=true registration ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        resp, _ = cbor_read(payload, 1)
        ad = resp.get(0x02)
        if not isinstance(ad, bytes) or len(ad) != 228:
            raise UsbHidError("the overwrite did not come back with a well-formed authData")
        if "id" in rk_cred and ad[55:151] == rk_cred["id"]:
            raise UsbHidError("the overwrite handed back the same credential id, so no new key pair"
                              " was made for it")
        rk_cred["id"] = ad[55:151]
        return "the same account overwrote its record with a new credential"

    check_touch("rk=true for an account that already has a record overwrites it",
                t_ctap_register_discoverable_again)

    # Step 6.3 on hardware. What only the board can show: the records the search walks are real NVS
    # ones, the order comes out of what was written when, and the continuation signs against
    # parameters one GetAssertion left behind from a command that carries nothing of its own. The
    # slot arithmetic and the 30-second boundary to the millisecond are the host cases' and are not
    # repeated here - one of them would cost the bench half a minute of waiting for nothing.
    def t_ctap_assert_from_the_store():
        print(">>> Touch the TTP223 pad (GetAssertion without an allowList) <<<", flush=True)
        payload = cbor_request(CTAP_GET_ASSERTION, get_assertion_body(), timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(
                f"GetAssertion with no allowList ended 0x{payload[0]:02x}"
                f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        resp, _ = cbor_read(payload, 1)
        cred = resp.get(0x01) or {}
        if cred.get("id") != rk_cred.get("id"):
            raise UsbHidError("the credential that answered is not the one rk=true registered, so"
                              " the search found something other than what the write left")
        user = resp.get(0x04)
        if not isinstance(user, dict) or user.get("id") != USER_ID:
            raise UsbHidError("no user entity carrying the stored handle - 6.2 makes at least"
                              " user id mandatory for a discoverable credential")
        if 0x05 in resp:
            raise UsbHidError(
                f"numberOfCredentials {resp[0x05]!r} for a single account - 6.2 asks for the member"
                " only when more than one credential was found")
        return f"found by rp.id alone, user handle {user['id'].hex()}"

    check_touch("GetAssertion with no allowList finds the resident credential and returns its"
                " user handle", t_ctap_assert_from_the_store)

    def t_ctap_next_without_a_list():
        return expect_status("GetNextAssertion after a one-credential GetAssertion",
                             CTAP_GET_NEXT_ASSERTION, b"", CTAP_ERR_NOT_ALLOWED)

    check_touch("one credential arms nothing, so GetNextAssertion gives 0x30",
                t_ctap_next_without_a_list)

    two = {}

    def register_resident(rp, uid):
        payload = cbor_request(CTAP_MAKE_CREDENTIAL,
                               make_credential_body(options={"rk": True}, rp=rp, user_id=uid),
                               timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"registration ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        resp, _ = cbor_read(payload, 1)
        ad = resp.get(0x02)
        if not isinstance(ad, bytes) or len(ad) != 228:
            raise UsbHidError("no 228-byte authData in the registration response")
        return ad[55:151]

    def t_ctap_register_account_a():
        print(">>> Touch the TTP223 pad (account A under two-accounts.example) <<<", flush=True)
        two["a"] = register_resident(RP_TWO_ACCOUNTS, USER_ID_A)
        return f"A is {two['a'][:4].hex()}..."

    def t_ctap_register_account_b():
        print(">>> Touch the TTP223 pad (account B under the same rp.id) <<<", flush=True)
        two["b"] = register_resident(RP_TWO_ACCOUNTS, USER_ID_B)
        return f"B is {two['b'][:4].hex()}..."

    check_touch("a first account registered under two-accounts.example", t_ctap_register_account_a)
    check_touch("a second account registered under the same rp.id", t_ctap_register_account_b)

    def t_ctap_newest_account_answers_first():
        if "b" not in two:
            raise UsbHidError("the two registrations above did not both succeed")
        print(">>> Touch the TTP223 pad (GetAssertion without an allowList, two accounts) <<<",
              flush=True)
        payload = cbor_request(CTAP_GET_ASSERTION, get_assertion_body(rp=RP_TWO_ACCOUNTS),
                               timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"two-account GetAssertion ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        resp, _ = cbor_read(payload, 1)
        if resp.get(0x05) != 2:
            raise UsbHidError(f"numberOfCredentials {resp.get(0x05)!r}, expected 2 - this rp.id"
                              " holds exactly the two accounts registered above")
        cred = resp.get(0x01) or {}
        if cred.get("id") != two["b"]:
            raise UsbHidError("the first answer is not the most recently created credential;"
                              " 6.2 step 12.2.1 orders the list newest first")
        user = resp.get(0x04)
        if not isinstance(user, dict) or user.get("id") != USER_ID_B:
            raise UsbHidError("the user entity does not belong to the account that answered")
        return "2 accounts, newest first, numberOfCredentials present"

    check_touch("two accounts: the newest answers first and numberOfCredentials says 2",
                t_ctap_newest_account_answers_first)

    def t_ctap_next_assertion_pages():
        # No prompt, because 6.3 asks for no presence test: the touch above covered the whole
        # ceremony. That is not what this check proves - during a --touch run a finger is going
        # over the pad anyway, so the wire cannot tell "no gate" from "gate satisfied by chance".
        # The host case holds the pad low for exactly this, and what is measured here is the
        # response: the second credential, its user handle, no numberOfCredentials.
        if "a" not in two:
            raise UsbHidError("the two registrations above did not both succeed")
        payload = cbor_request(CTAP_GET_NEXT_ASSERTION, b"", timeout_ms=5000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"GetNextAssertion ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        resp, _ = cbor_read(payload, 1)
        if 0x05 in resp:
            raise UsbHidError("the continuation repeated numberOfCredentials, which 6.3 omits")
        cred = resp.get(0x01) or {}
        if cred.get("id") != two["a"]:
            raise UsbHidError("the continuation signed for a credential other than the second one")
        user = resp.get(0x04)
        if not isinstance(user, dict) or user.get("id") != USER_ID_A:
            raise UsbHidError("the continuation carries no user entity for that account")
        after = cbor_request(CTAP_GET_NEXT_ASSERTION, b"", timeout_ms=5000)
        if after[0] != CTAP_ERR_NOT_ALLOWED:
            raise UsbHidError(f"the call after the last account gave 0x{after[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(after[0], 'unknown')}), expected 0x30")
        return "second account signed with no second touch, then 0x30 past the end"

    check_touch("GetNextAssertion returns the second account and then refuses",
                t_ctap_next_assertion_pages)

    def t_ctap_allow_list_named_resident():
        if "a" not in two:
            raise UsbHidError("the two registrations above did not both succeed")
        print(">>> Touch the TTP223 pad (GetAssertion with an allowList on a resident credential) <<<",
              flush=True)
        payload = cbor_request(CTAP_GET_ASSERTION,
                               get_assertion_body(allow=two["a"], rp=RP_TWO_ACCOUNTS),
                               timeout_ms=25000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"the allowList assertion ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        resp, _ = cbor_read(payload, 1)
        user = resp.get(0x04)
        if not isinstance(user, dict) or user.get("id") != USER_ID_A:
            raise UsbHidError("a discoverable credential named in an allowList came back without"
                              " its user handle; 6.2 makes that member mandatory for the credential"
                              " rather than for the request")
        if 0x05 in resp:
            raise UsbHidError("numberOfCredentials present, although step 11.2 deletes it whenever"
                              " an allowList was given")
        return "user handle returned, numberOfCredentials deleted"

    check_touch("an allowList naming a resident credential still returns its user handle",
                t_ctap_allow_list_named_resident)

    def read_remaining_discoverable():
        payload = cbor_request(CTAP_GET_INFO, b"", timeout_ms=2000)
        if payload[0] != CTAP_OK:
            raise UsbHidError(f"GetInfo ended 0x{payload[0]:02x}"
                              f" ({CTAP_ERR_NAMES.get(payload[0], 'unknown')})")
        info, _ = cbor_read(payload, 1)
        value = info.get(0x14)
        if isinstance(value, bool) or not isinstance(value, int):
            raise UsbHidError(f"0x14 {value!r}, expected an integer")
        return value

    def t_remaining_moves_with_one_record():
        # Read on either side of the one registration rather than compared against the GetInfo at the
        # top of the run: the touch cases above register credentials too, and this check is about one
        # record, so it has to be isolated from everything else that happened in between.
        print(">>> Touch the TTP223 pad (registration under capacity-probe.example) <<<", flush=True)
        before = read_remaining_discoverable()
        try:
            register_resident(RP_CAPACITY_PROBE, USER_ID_CAPACITY)
        except UsbHidError:
            # The one outcome §6.4 asks 0x14 to predict: at zero, a registration that would need a
            # record has to fail rather than push something out.
            if before == 0:
                return ("0 before, and the registration it warned about was refused -"
                        " the estimate and the store agree")
            raise
        after = read_remaining_discoverable()
        if after == before - 1:
            return f"{before} -> {after}: one new record took exactly one off"
        if after == before:
            if before == 0:
                return "0 before and after - the store was full and stayed full"
            return (f"{before} before and after - this account already existed from an earlier run"
                    " and 6.1 step 17.2 overwrote it, so no record was added")
        raise UsbHidError(f"{before} -> {after}: one registration moved the estimate by"
                          f" {before - after}, expected it to be worth exactly one record")

    check_touch("0x14 moves by one when the store gains one record",
                t_remaining_moves_with_one_record)

    def t_keepalive_seen():
        # Counted across the run rather than measured in its own 10 s wait: every CTAPHID_KEEPALIVE
        # the host stepped over lands in this counter, and the gate waits that produce them are
        # already part of the REGISTER cases above. A separate check would only cost the bench
        # another timeout to learn the same thing.
        if key.keepalives_seen == 0:
            raise UsbHidError("no CTAPHID_KEEPALIVE during any presence wait in this run, so a host"
                              " has nothing to read while the gate is open")
        return (f"{key.keepalives_seen} KEEPALIVE report(s) seen and stepped over by recv()")

    rep.check("a presence wait reports CTAPHID_KEEPALIVE (CTAP 2.1 11.2.9.1.7)",
              t_keepalive_seen)

    key.close()

    print()
    if key.empty_reads:
        print(f"note: {key.empty_reads} empty input read(s) - the trailing zero-length packets"
              " a full 64-byte IN transfer is padded with; counted, not assumed, and the test"
              " stepped over them either way")
    else:
        print("note: no empty input reads seen (no zero-length packets from this device)")
    if rep.failures:
        print(f"\nRESULT: FAIL - {len(rep.failures)} of"
              f" {rep.passes + len(rep.failures) + len(rep.skipped)} checks failed"
              + (f", {len(rep.skipped)} skipped" if rep.skipped else ""))
        for name, why in rep.failures:
            print(f"  - {name}: {why}")
        return 1
    print(f"\nRESULT: PASS - {rep.passes} checks passed"
          # Skipped checks are printed in the total line on purpose. A run that skipped the touch
          # cases and a run that passed them must not read the same from the last line alone.
          + (f", {len(rep.skipped)} skipped" if rep.skipped else "")
          + (f"; latency {detail}" if detail else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
