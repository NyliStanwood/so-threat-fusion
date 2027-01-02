"""Writes tiny PCAP files for tests, so no capture has to be stored in the repository.

A classic PCAP is a 24-byte file header, then for each packet a 16-byte header and
the packet's bytes. struct.pack turns numbers into bytes: "<" puts the smallest byte
first (little-endian), ">" the biggest; "I" is a 4-byte number, "i" one that may be negative, and "H" 2 bytes.
"""
import struct

MAGIC_MICROSECONDS = 0xA1B2C3D4  # the file's first number says which time unit it uses
MAGIC_NANOSECONDS = 0xA1B23C4D
ETHERNET = 1  # link type

# Two packets: (seconds since 1970, fraction of a second, bytes). The bytes are filler.
# A tuple (round brackets) can't be changed, so no test can alter it for the others.
SAMPLE_PACKETS = (
    (1499342400, 0, bytes(60)),
    (1499342401, 500, bytes(range(60))),
)


def pcap_bytes(packets=SAMPLE_PACKETS, byte_order="<", nanoseconds=False):
    """Return a whole PCAP file as bytes. byte_order is "<" or ">".

    The fraction of each packet is in microseconds, or nanoseconds if nanoseconds=True.
    """
    magic = MAGIC_NANOSECONDS if nanoseconds else MAGIC_MICROSECONDS
    # magic, version 2.4, time zone 0, accuracy 0, longest packet, link type
    parts = [struct.pack(byte_order + "IHHiIII", magic, 2, 4, 0, 0, 65535, ETHERNET)]
    for seconds, fraction, data in packets:
        # the length appears twice: bytes saved, and bytes on the wire
        parts.append(struct.pack(byte_order + "IIII", seconds, fraction, len(data), len(data)))
        parts.append(data)
    return b"".join(parts)


def write_pcap(path, **options):
    """Write a PCAP file to path (a Path). The options are those of pcap_bytes."""
    path.write_bytes(pcap_bytes(**options))
    return path
