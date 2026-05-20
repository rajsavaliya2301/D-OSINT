"""Watchlist manager page for keyword operations."""

from __future__ import annotations

import streamlit as st

from modules.watchlist import add_keyword, load_watchlist, remove_keyword, save_watchlist

TERMINAL_CSS = """
<style>
html, body, .stApp { background: #0a0a0a; color: #cfcfcf; font-family: 'Courier New', monospace; }
</style>
"""


def render() -> None:
    """Render watchlist manager interface."""
    st.set_page_config(page_title="D-OSINT | Watchlist Manager", layout="wide")
    st.markdown(TERMINAL_CSS, unsafe_allow_html=True)
    st.markdown("<h3 style='color:#00ff41'>[ KEYWORD WATCHLIST MANAGER ]</h3>", unsafe_allow_html=True)

    wl = load_watchlist()
    st.write(f"Name: {wl.get('name', 'N/A')} | Created: {wl.get('created', 'N/A')}")

    tags = "".join([
        f"<span style='border:1px solid #00ff41;padding:4px;margin:4px;display:inline-block'>{kw}</span>"
        for kw in wl.get("keywords", [])
    ])
    st.markdown(tags, unsafe_allow_html=True)
    st.write(f"Pattern count: {len(wl.get('patterns', []))}")

    st.subheader("ADD KEYWORD")
    new_kw = st.text_input("Add keyword")
    if st.button("[ADD]"):
        value = new_kw.strip()
        if not value or len(value) < 3 or len(value) > 50:
            st.error("[ERR] Keyword length must be 3-50 chars")
        elif value in wl.get("keywords", []):
            st.warning("[WARN] Duplicate keyword")
        else:
            wl = add_keyword(wl, value)
            save_watchlist(wl)
            st.success("[OK] Keyword added")
            st.rerun()

    st.subheader("REMOVE KEYWORD")
    options = wl.get("keywords", [])
    if options:
        to_remove = st.selectbox("Select keyword to remove", options)
        if st.button("[REMOVE]"):
            st.warning(f"Confirm remove: {to_remove}")
            wl = remove_keyword(wl, to_remove)
            save_watchlist(wl)
            st.rerun()

    st.subheader("BULK IMPORT")
    bulk_text = st.text_area("Paste keywords (one per line)")
    if st.button("[IMPORT BULK]"):
        added = 0
        for line in bulk_text.splitlines():
            kw = line.strip()
            if 3 <= len(kw) <= 50 and kw not in wl.get("keywords", []):
                wl = add_keyword(wl, kw)
                added += 1
        save_watchlist(wl)
        st.success(f"[OK] Added {added} keyword(s)")
        st.rerun()

    with st.expander("[CFG] PRESET WATCHLISTS"):
        c1, c2, c3 = st.columns(3)
        if c1.button("[FINANCIAL CRIME]"):
            for kw in ["credit card dump", "cvv", "fullz", "carding", "wire fraud", "crypto mixer", "money mule", "hawala"]:
                wl = add_keyword(wl, kw)
            save_watchlist(wl)
            st.rerun()
        if c2.button("[TERROR/EXTREMISM]"):
            for kw in ["bomb making", "terror attack", "isis", "explosive", "jihad", "recruitment", "propaganda", "sleeper cell"]:
                wl = add_keyword(wl, kw)
            save_watchlist(wl)
            st.rerun()
        if c3.button("[INDIA SPECIFIC]"):
            for kw in ["aadhaar leak", "pan card", "upi fraud", "paytm hack", "indian bank", "election data", "voter id", "police record"]:
                wl = add_keyword(wl, kw)
            save_watchlist(wl)
            st.rerun()


render()
