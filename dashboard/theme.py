"""Vintage hacking console theme (Black + Dark Bottle Green) for Operation DarkLeaf."""

from __future__ import annotations

DARK_CSS = """
<style>
    /* Base CRT Black & Monospace */
    .stApp {
        background-color: #030604;
        color: #D8F3DC;
        font-family: 'Consolas', 'Courier New', monospace;
    }

    /* Subtle CRT scanline effect (non-blocking) */
    .stApp::before {
        content: "";
        position: fixed;
        top: 0; left: 0; width: 100vw; height: 100vh;
        background: repeating-linear-gradient(
            0deg,
            rgba(0, 255, 102, 0.025) 0px,
            rgba(0, 255, 102, 0.025) 1px,
            transparent 1px,
            transparent 3px
        );
        pointer-events: none;
        z-index: 9999;
    }

    /* Sidebar in Dark Bottle Green */
    [data-testid="stSidebar"] {
        background-color: #06140C;
        border-right: 1px solid #1B4332;
    }

    /* Headings with subtle phosphor glow */
    h1, h2, h3, h4 {
        color: #33FF66 !important;
        font-family: 'Consolas', 'Courier New', monospace !important;
        text-shadow: 0 0 8px rgba(51, 255, 102, 0.25);
        letter-spacing: 0.5px;
    }

    /* Terminal Console Banner */
    .console-banner {
        background-color: #081C11;
        border: 1px solid #2D6A4F;
        border-left: 4px solid #33FF66;
        border-radius: 4px;
        padding: 10px 16px;
        margin-bottom: 16px;
        font-family: 'Consolas', 'Courier New', monospace;
        color: #95D5B2;
        font-size: 0.9rem;
    }
    .console-prompt {
        color: #33FF66;
        font-weight: 700;
    }

    /* Metric KPI Cards */
    [data-testid="stMetric"] {
        background-color: #081C11;
        border: 1px solid #1B4332;
        border-left: 3px solid #2DC653;
        border-radius: 4px;
        padding: 12px 14px;
    }
    [data-testid="stMetricLabel"] {
        color: #74C69D !important;
        font-size: 0.82rem !important;
        text-transform: uppercase;
    }
    [data-testid="stMetricValue"] {
        color: #33FF66 !important;
        font-size: 1.35rem !important;
        font-family: 'Consolas', 'Courier New', monospace !important;
    }

    /* Buttons & Expanders */
    .stButton > button, .stDownloadButton > button {
        background-color: #0B2918 !important;
        color: #33FF66 !important;
        border: 1px solid #2D6A4F !important;
        font-family: 'Consolas', 'Courier New', monospace !important;
    }
    .stButton > button:hover, .stDownloadButton > button:hover {
        background-color: #1B4332 !important;
        border-color: #33FF66 !important;
    }
    [data-testid="stExpander"] {
        background-color: #06140C;
        border: 1px solid #1B4332;
        border-radius: 4px;
    }
</style>
"""

PLOTLY_LAYOUT = dict(
    paper_bgcolor="#030604",
    plot_bgcolor="#081C11",
    font=dict(color="#D8F3DC", family="Consolas, Courier New, monospace"),
    margin=dict(l=30, r=20, t=48, b=30),
    xaxis=dict(gridcolor="#1B4332", zerolinecolor="#2D6A4F"),
    yaxis=dict(gridcolor="#1B4332", zerolinecolor="#2D6A4F"),
)
