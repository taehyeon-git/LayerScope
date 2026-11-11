
const form = document.getElementById("uploadForm");
const fileInput = document.getElementById("pcapFile");
const status = document.getElementById("status");
const packetList = document.getElementById("packetList");
const layerView = document.getElementById("layerView");

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const file = fileInput.files[0];
  if (!file) return;

  const formData = new FormData();
  formData.append("file", file);

  status.textContent = "Analyzing...";
  packetList.replaceChildren();
  layerView.textContent = "분석 중입니다.";

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      body: formData,
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "분석 실패");
    }

    status.textContent = `${data.filename} — ${data.count} packets`;
    showPackets(data.packets);

  } catch (error) {
    status.textContent = error.message;
    layerView.textContent = "분석 결과가 없습니다.";
  }
});

function showPackets(packets) {
  packetList.replaceChildren();

  packets.forEach((packet) => {
    const button = document.createElement("button");
    button.className = "packet";
    button.textContent = `#${packet.number}  ${packet.summary}`;

    button.addEventListener("click", () => {
      showLayers(packet.layers);
    });

    packetList.appendChild(button);
  });

  if (packets.length > 0) {
    showLayers(packets[0].layers);
  }
}

function showLayers(layers) {
  layerView.replaceChildren();

  if (layers.length === 0) {
    layerView.textContent = "지원하는 프로토콜 정보가 없습니다.";
    return;
  }

  [...layers].reverse().forEach((layer) => {
    const card = document.createElement("div");
    card.className = "layer";

    const title = document.createElement("h3");
    title.textContent = `${layer.name} — ${layer.protocol}`;

    const pdu = document.createElement("p");
    pdu.textContent = `PDU: ${layer.pdu}`;

    card.append(title, pdu);

    Object.entries(layer.fields).forEach(([key, value]) => {
      const row = document.createElement("div");
      row.className = "field";

      const label = document.createElement("span");
      label.textContent = key;

      const content = document.createElement("strong");
      content.textContent = value;

      row.append(label, content);
      card.appendChild(row);
    });

    layerView.appendChild(card);
  });
}
