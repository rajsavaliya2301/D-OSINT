#!/bin/bash
echo "[D-OSINT] Starting Tor..."
service tor start
sleep 3
echo "[D-OSINT] Tor started. Checking connectivity..."
echo "[D-OSINT] Starting Streamlit on port 8501..."
streamlit run ui.py --server.port 8501 --server.address 0.0.0.0
