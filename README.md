# D-OSINT

D-OSINT is an AI-powered dark web surveillance and threat intelligence platform built with Python and Streamlit.

## Kali Linux Quick Start

### 1) System dependencies

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip tor curl
```

### 2) Clone or open project

```bash
cd /path/to/D-OSINT
```

### 3) Create virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 4) Configure environment

```bash
cp .env.example .env
# Edit .env and set DEMO_MODE=true for offline demo, or keep false for live mode
```

### 5) Start Tor

```bash
sudo systemctl enable tor
sudo systemctl start tor
sudo systemctl status tor --no-pager
```

### 6) Seed demo data (optional)

```bash
python demo_setup.py
```

### 7) Run app

```bash
streamlit run ui.py --server.address 0.0.0.0 --server.port 8501
```

Open http://127.0.0.1:8501

## Docker Run (Kali)

```bash
docker build -t d-osint .
docker run --rm -p 8501:8501 --name d-osint d-osint
```

## Demo Mode

Set in `.env`:

```env
DEMO_MODE=true
```

This enables deterministic sample data for offline demo scenarios.
