"""User-visible upload, packet selection and error flows in real Chromium."""

import pytest


pytestmark = pytest.mark.e2e


def upload(page, filename, content, expected_status=200):
    page.locator("#pcapFile").set_input_files({
        "name": filename, "mimeType": "application/octet-stream", "buffer": content,
    })
    with page.expect_response(
        lambda response: response.url.endswith("/api/analyze")
        and response.request.method == "POST"
    ) as completed:
        page.get_by_role("button", name="Analyze", exact=True).click()
    assert completed.value.status == expected_status


def field_value(page, label):
    return page.locator("#layerView .field").filter(
        has=page.get_by_text(label, exact=True),
    ).locator("strong")


def test_home_page_renders_upload_and_initial_instructions(page, expect):
    expect(page).to_have_title("LayerScope")
    expect(page.get_by_role("heading", name="LayerScope", exact=True)).to_be_visible()
    expect(page.locator("#pcapFile")).to_have_attribute("accept", ".pcap,.pcapng")
    expect(page.get_by_role("button", name="Analyze", exact=True)).to_be_visible()
    expect(page.locator("#status")).to_have_text("PCAP 파일을 선택해주세요.")
    expect(page.locator("#layerView")).to_have_text("분석할 패킷을 선택해주세요.")
    expect(page.locator("#packetList .packet")).to_have_count(0)


def test_pcap_upload_and_packet_selection_update_visible_layers(
    page, expect, browser_pcap, e2e_artifact_dir,
):
    upload(page, "synthetic.pcap", browser_pcap)

    expect(page.locator("#status")).to_have_text("synthetic.pcap — 2 packets")
    packets = page.locator("#packetList .packet")
    expect(packets).to_have_count(2)
    expect(packets.nth(0)).to_contain_text("TCP")
    expect(packets.nth(1)).to_contain_text("UDP")
    expect(page.locator("#layerView .layer h3")).to_have_text([
        "Application — HTTP", "Transport — TCP", "Internet — IPv4", "Link — Ethernet",
    ])
    expect(field_value(page, "Start Line")).to_have_text("GET /demo HTTP/1.1")
    expect(field_value(page, "Source IP")).to_have_text("192.0.2.10")
    expect(field_value(page, "Source Port")).to_have_text("12345")
    expect(field_value(page, "Destination Port")).to_have_text("8080")
    page.screenshot(path=str(e2e_artifact_dir / "http-packet.png"), full_page=True)

    packets.nth(1).click()

    expect(page.locator("#layerView .layer h3")).to_have_text([
        "Transport — UDP", "Internet — IPv4", "Link — Ethernet",
    ])
    expect(field_value(page, "Source IP")).to_have_text("192.0.2.30")
    expect(field_value(page, "Source Port")).to_have_text("12000")
    expect(field_value(page, "Destination Port")).to_have_text("12001")
    expect(field_value(page, "TTL")).to_have_text("37")
    expect(page.locator("#layerView")).not_to_contain_text("GET /demo HTTP/1.1")
    page.screenshot(path=str(e2e_artifact_dir / "upload-and-selection.png"), full_page=True)


def test_pcapng_upload_displays_the_analyzed_packet(page, expect, tcp_pcapng):
    upload(page, "synthetic.pcapng", tcp_pcapng)

    expect(page.locator("#status")).to_have_text("synthetic.pcapng — 1 packets")
    expect(page.locator("#packetList .packet")).to_have_count(1)
    expect(field_value(page, "Start Line")).to_have_text("GET /demo HTTP/1.1")


@pytest.mark.parametrize(
    ("case", "filename", "status", "message"),
    [
        ("empty", "empty.pcap", 400, "파일이 비어 있습니다."),
        ("corrupt", "corrupt.pcap", 400, "PCAP 파일을 읽을 수 없습니다."),
        ("extension", "invalid.txt", 400, "PCAP 파일만 업로드할 수 있습니다."),
        ("oversize", "large.pcap", 413, "파일은 최대 5MB까지 허용됩니다."),
    ],
    ids=["empty", "corrupt", "invalid-extension", "over-5-MiB"],
)
def test_rejected_upload_shows_error_and_clears_previous_results(
    page, expect, browser_pcap, case, filename, status, message,
):
    upload(page, "previous.pcap", browser_pcap)
    expect(page.locator("#status")).to_have_text("previous.pcap — 2 packets")
    expect(page.locator("#packetList .packet")).to_have_count(2)

    if case == "empty":
        content = b""
    elif case == "oversize":
        content = b"x" * (5 * 1024 * 1024 + 1)
    else:
        content = b"not a valid PCAP file"
    upload(page, filename, content, expected_status=status)

    expect(page.locator("#status")).to_have_text(message)
    expect(page.locator("#packetList .packet")).to_have_count(0)
    expect(page.locator("#layerView")).to_have_text("분석 결과가 없습니다.")
