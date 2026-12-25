"""Convert a pcapng capture to classic pcap (microsecond timestamps).

Usage: python 02_pcapng_to_pcap.py in.pcapng out.pcap
"""
import struct
import sys


def tick_rate(options, e):
    """Timestamp ticks per second from the if_tsresol option (default 10**6)."""
    i = 0
    while i + 4 <= len(options):
        code, length = struct.unpack(e + "HH", options[i:i + 4])
        if code == 0:
            break
        if code == 9:
            v = options[i + 4]
            return 2 ** (v & 0x7F) if v & 0x80 else 10 ** v
        i += 4 + (length + 3) // 4 * 4
    return 10 ** 6


def conv(src, dst):
    with open(src, "rb") as f:
        b = f.read()
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    i, e, n, rates = 0, "<", 0, []
    while i < len(b):
        if b[i:i + 4] == b"\x0a\x0d\x0d\x0a":  # section header: byte order, new interface list
            e = "<" if b[i + 8:i + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            rates = []
        bt, bl = struct.unpack(e + "II", b[i:i + 8])
        if bt == 1:  # interface description
            assert struct.unpack(e + "H", b[i + 8:i + 10])[0] == 1, "Ethernet captures only"
            rates.append(tick_rate(b[i + 16:i + bl - 4], e))
        elif bt == 6:  # enhanced packet
            iid, th, tl, cap, orig = struct.unpack(e + "IIIII", b[i + 8:i + 28])
            sec, frac = divmod((th << 32) | tl, rates[iid])
            out.append(struct.pack("<IIII", sec, frac * 10 ** 6 // rates[iid], cap, orig) + b[i + 28:i + 28 + cap])
            n += 1
        i += bl
    with open(dst, "wb") as f:
        f.write(b"".join(out))
    return n


if __name__ == "__main__":
    print(conv(sys.argv[1], sys.argv[2]), "packets")
