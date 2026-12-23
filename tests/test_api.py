"""Exercise the public API and upload boundaries without a running server."""

import pytest

import main


def test_home_page(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "<title>LayerScope</title>" in response.text
    assert 'id="uploadForm"' in response.text


@pytest.mark.parametrize("path", ["/static/app.js", "/static/style.css"])
def test_static_assets_remain_available(client, path):
    response = client.get(path)

    assert response.status_code == 200
    assert response.content


@pytest.mark.parametrize("filename", ["capture.pcap", "CAPTURE.PCAP"])
def test_valid_pcap_upload(client, tcp_pcap, filename):
    response = client.post(
        "/api/analyze", files={"file": (filename, tcp_pcap, "application/octet-stream")}
    )

    assert response.status_code == 200
    result = response.json()
    assert result["filename"] == filename
    assert result["count"] == len(result["packets"]) == 1
    assert result["packets"][0]["number"] == 1
    assert [layer["protocol"] for layer in result["packets"][0]["layers"]] == [
        "Ethernet", "IPv4", "TCP", "HTTP"
    ]


def test_valid_pcapng_upload(client, tcp_pcapng):
    assert tcp_pcapng[:4] == b"\x0a\x0d\x0d\x0a"
    response = client.post(
        "/api/analyze", files={"file": ("capture.pcapng", tcp_pcapng)}
    )

    assert response.status_code == 200
    assert response.json()["count"] == 1


@pytest.mark.parametrize("filename", ["capture.txt", "capture.pcap.exe"])
def test_non_pcap_extension_is_rejected(client, tcp_pcap, filename):
    response = client.post("/api/analyze", files={"file": (filename, tcp_pcap)})

    assert response.status_code == 400
    assert response.json()["detail"] == "PCAP 파일만 업로드할 수 있습니다."


def test_zero_byte_upload_is_rejected(client):
    response = client.post("/api/analyze", files={"file": ("empty.pcap", b"")})

    assert response.status_code == 400
    assert response.json()["detail"] == "파일이 비어 있습니다."


def test_upload_over_five_mib_is_rejected_before_parsing(client, monkeypatch):
    def unexpected_parse(_content):
        pytest.fail("oversized uploads must not reach the packet parser")

    monkeypatch.setattr(main, "parse_pcap", unexpected_parse)
    response = client.post(
        "/api/analyze", files={"file": ("large.pcap", b"x" * (main.MAX_FILE_SIZE + 1))}
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "파일은 최대 5MB까지 허용됩니다."


def test_exact_five_mib_reaches_parser(client, monkeypatch):
    observed_lengths = []

    def record_parse(content):
        observed_lengths.append(len(content))
        return []

    # Isolate size validation from whether padded bytes are a valid PCAP file.
    monkeypatch.setattr(main, "parse_pcap", record_parse)
    response = client.post(
        "/api/analyze", files={"file": ("boundary.pcap", b"x" * main.MAX_FILE_SIZE)}
    )

    assert response.status_code == 200
    assert observed_lengths == [main.MAX_FILE_SIZE]


def test_corrupt_pcap_is_rejected(client):
    response = client.post(
        "/api/analyze", files={"file": ("broken.pcap", b"this is not a PCAP file")}
    )

    assert response.status_code == 400
    assert response.json() == {"detail": "PCAP 파일을 읽을 수 없습니다."}


def test_truncated_pcap_header_is_rejected(client, tcp_pcap):
    response = client.post(
        "/api/analyze", files={"file": ("truncated.pcap", tcp_pcap[:10])}
    )

    assert response.status_code == 400
    assert response.json() == {"detail": "PCAP 파일을 읽을 수 없습니다."}


def test_parser_exception_does_not_leak_internal_details(client, monkeypatch):
    def failing_parse(_content):
        raise ValueError("private parser diagnostic")

    monkeypatch.setattr(main, "parse_pcap", failing_parse)
    response = client.post("/api/analyze", files={"file": ("capture.pcap", b"pcap")})

    assert response.status_code == 400
    assert response.json() == {"detail": "PCAP 파일을 읽을 수 없습니다."}
    assert "private parser diagnostic" not in response.text
