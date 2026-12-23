"""Offline, deterministic fixtures; no capture device or network is used."""

from io import BytesIO

import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, Raw, PcapNgWriter, PcapWriter

from main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def tcp_packet():
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20", ttl=42)
        / TCP(sport=12345, dport=8080, flags="PA", seq=123, ack=456)
        / Raw(b"GET /demo HTTP/1.1\r\nHost: example.test\r\n\r\n")
    )
    packet.time = 1700000000
    return packet


@pytest.fixture
def make_pcap():
    def encode(packets):
        buffer = BytesIO()
        with PcapWriter(buffer, linktype=1, sync=True) as writer:
            for index, packet in enumerate(packets):
                stable_packet = packet.copy()
                stable_packet.time = 1700000000 + index
                writer.write(stable_packet)
            return buffer.getvalue()

    return encode


@pytest.fixture
def tcp_pcap(tcp_packet, make_pcap):
    return make_pcap([tcp_packet])


@pytest.fixture
def tcp_pcapng(tcp_packet, tmp_path):
    # Scapy's PCAPNG writer accepts a path rather than a BytesIO stream.
    path = tmp_path / "sample.pcapng"
    with PcapNgWriter(str(path)) as writer:
        writer.write(tcp_packet)
    return path.read_bytes()
