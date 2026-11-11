
from io import BytesIO

from scapy.all import Ether, IP, TCP, UDP, Raw, PcapReader


def parse_pcap(data: bytes):
    packets = []

    with PcapReader(BytesIO(data)) as reader:
        for number, packet in enumerate(reader, start=1):
            if number > 100:
                break

            layers = []

            # Link Layer
            if packet.haslayer(Ether):
                eth = packet[Ether]
                layers.append({
                    "name": "Link",
                    "protocol": "Ethernet",
                    "pdu": "Frame",
                    "fields": {
                        "Source MAC": eth.src,
                        "Destination MAC": eth.dst,
                        "EtherType": hex(eth.type),
                    },
                })

            # Internet Layer
            if packet.haslayer(IP):
                ip = packet[IP]
                layers.append({
                    "name": "Internet",
                    "protocol": "IPv4",
                    "pdu": "Packet",
                    "fields": {
                        "Source IP": ip.src,
                        "Destination IP": ip.dst,
                        "TTL": ip.ttl,
                        "Protocol Number": ip.proto,
                    },
                })

            # Transport Layer
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                layers.append({
                    "name": "Transport",
                    "protocol": "TCP",
                    "pdu": "Segment",
                    "fields": {
                        "Source Port": tcp.sport,
                        "Destination Port": tcp.dport,
                        "Flags": str(tcp.flags),
                        "Sequence": tcp.seq,
                        "Acknowledgment": tcp.ack,
                    },
                })

            elif packet.haslayer(UDP):
                udp = packet[UDP]
                layers.append({
                    "name": "Transport",
                    "protocol": "UDP",
                    "pdu": "Datagram",
                    "fields": {
                        "Source Port": udp.sport,
                        "Destination Port": udp.dport,
                    },
                })

            # Application Layer
            # 단일 TCP 패킷에서 확인되는 평문 HTTP만 표시
            if packet.haslayer(TCP) and packet.haslayer(Raw):
                payload = bytes(packet[Raw].load)
                first_line = payload.split(b"\r\n", 1)[0]

                methods = (
                    b"GET ", b"POST ", b"PUT ", b"DELETE ",
                    b"HEAD ", b"OPTIONS ", b"PATCH ",
                )

                if first_line.startswith(methods) or first_line.startswith(b"HTTP/1."):
                    layers.append({
                        "name": "Application",
                        "protocol": "HTTP",
                        "pdu": "Message (partial)",
                        "fields": {
                            "Start Line": first_line.decode(
                                "utf-8", errors="replace"
                            ),
                        },
                    })

            packets.append({
                "number": number,
                "summary": packet.summary(),
                "layers": layers,
            })

    return packets
