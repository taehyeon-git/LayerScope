
# LayerScope

A lightweight web application for visualizing network
packet structures and TCP/IP protocol layers.

## Overview

LayerScope analyzes PCAP files and displays packet
information organized by network protocol layers.

## Features

- PCAP file upload
- Ethernet frame analysis
- IPv4 packet analysis
- TCP/UDP header inspection
- Basic HTTP identification
- Interactive packet visualization

## Tech Stack

- Python
- FastAPI
- Scapy
- HTML / CSS / JavaScript

## Installation

```bash
pip install -r requirements.txt
```

## Run

```bash
python -m uvicorn main:app --reload
```

Open http://127.0.0.1:8000 in your browser.

## Usage

Upload a PCAP file and select a packet to inspect
its protocol layers and header fields.
