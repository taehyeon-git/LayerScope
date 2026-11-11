
from pathlib import Path

from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from packet_parser import parse_pcap


app = FastAPI(title="LayerScope")

BASE_DIR = Path(__file__).resolve().parent
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static",
)


@app.get("/")
def home():
    return FileResponse(BASE_DIR / "templates" / "index.html")


@app.post("/api/analyze")
async def analyze(file: UploadFile = File(...)):
    filename = file.filename or ""

    if not filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(400, "PCAP 파일만 업로드할 수 있습니다.")

    content = await file.read(MAX_FILE_SIZE + 1)
    await file.close()

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(413, "파일은 최대 5MB까지 허용됩니다.")

    if not content:
        raise HTTPException(400, "파일이 비어 있습니다.")

    try:
        packets = parse_pcap(content)
    except Exception:
        raise HTTPException(400, "PCAP 파일을 읽을 수 없습니다.")

    return {
        "filename": filename,
        "count": len(packets),
        "packets": packets,
    }
