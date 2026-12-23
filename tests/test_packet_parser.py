"""Validate protocol fields using synthetic packets and in-memory captures."""

import pytest
from scapy.all import Ether, IP, TCP, UDP, Raw

from packet_parser import parse_pcap


def layer_by_protocol(packet, protocol):
    return next(layer for layer in packet["layers"] if layer["protocol"] == protocol)


def test_ethernet_fields(tcp_pcap):
    packet = parse_pcap(tcp_pcap)[0]

    ethernet = layer_by_protocol(packet, "Ethernet")
    assert ethernet["name"] == "Link"
    assert ethernet["pdu"] == "Frame"
    assert ethernet["fields"] == {
        "Source MAC": "02:00:00:00:00:01",
        "Destination MAC": "02:00:00:00:00:02",
        "EtherType": "0x800",
    }


def test_ipv4_fields(tcp_pcap):
    ipv4 = layer_by_protocol(parse_pcap(tcp_pcap)[0], "IPv4")

    assert ipv4["name"] == "Internet"
    assert ipv4["pdu"] == "Packet"
    assert ipv4["fields"] == {
        "Source IP": "192.0.2.10",
        "Destination IP": "198.51.100.20",
        "TTL": 42,
        "Protocol Number": 6,
    }


def test_tcp_fields(tcp_pcap):
    tcp = layer_by_protocol(parse_pcap(tcp_pcap)[0], "TCP")

    assert tcp["name"] == "Transport"
    assert tcp["pdu"] == "Segment"
    assert tcp["fields"] == {
        "Source Port": 12345,
        "Destination Port": 8080,
        "Flags": "PA",
        "Sequence": 123,
        "Acknowledgment": 456,
    }


def test_udp_fields(make_pcap):
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / UDP(sport=12000, dport=12001)
        / Raw(b"sample datagram")
    )
    result = parse_pcap(make_pcap([packet]))[0]

    udp = layer_by_protocol(result, "UDP")
    assert udp["name"] == "Transport"
    assert udp["pdu"] == "Datagram"
    assert udp["fields"] == {"Source Port": 12000, "Destination Port": 12001}
    assert layer_by_protocol(result, "IPv4")["fields"]["Protocol Number"] == 17
    assert "TCP" not in [layer["protocol"] for layer in result["layers"]]


@pytest.mark.parametrize(
    "first_line",
    [
        b"GET /demo HTTP/1.1",
        b"POST /demo HTTP/1.1",
        b"PUT /demo HTTP/1.1",
        b"DELETE /demo HTTP/1.1",
        b"HEAD /demo HTTP/1.1",
        b"OPTIONS /demo HTTP/1.1",
        b"PATCH /demo HTTP/1.1",
        b"HTTP/1.1 200 OK",
    ],
)
def test_plaintext_http_first_line_is_recognized(make_pcap, first_line):
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=12345, dport=8080)
        / Raw(first_line + b"\r\nHeader: omitted\r\n\r\nbody")
    )

    http = layer_by_protocol(parse_pcap(make_pcap([packet]))[0], "HTTP")
    assert http["name"] == "Application"
    assert http["pdu"] == "Message (partial)"
    assert http["fields"] == {"Start Line": first_line.decode("ascii")}


@pytest.mark.parametrize("payload", [b"SSH-2.0-example\r\n", b"prefix GET / HTTP/1.1"])
def test_non_http_payload_is_not_misidentified(make_pcap, payload):
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=12345, dport=8080)
        / Raw(payload)
    )

    result = parse_pcap(make_pcap([packet]))[0]
    assert "HTTP" not in [layer["protocol"] for layer in result["layers"]]


def test_http_like_udp_payload_is_not_http(make_pcap):
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / UDP(sport=12000, dport=12001)
        / Raw(b"GET /demo HTTP/1.1\r\n\r\n")
    )

    result = parse_pcap(make_pcap([packet]))[0]
    assert "HTTP" not in [layer["protocol"] for layer in result["layers"]]


def test_at_most_first_100_packets_are_returned(tcp_packet, make_pcap):
    packets = []
    for index in range(105):
        packet = tcp_packet.copy()
        packet[TCP].seq = index
        packets.append(packet)

    result = parse_pcap(make_pcap(packets))

    assert len(result) == 100
    assert [packet["number"] for packet in result] == list(range(1, 101))
    assert [layer_by_protocol(packet, "TCP")["fields"]["Sequence"] for packet in result] == list(
        range(100)
    )
