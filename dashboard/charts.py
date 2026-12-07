"""Plotly interactive chart builders (Black + Dark Bottle Green CRT theme)."""

from __future__ import annotations

from typing import Any, Dict

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from dashboard.theme import PLOTLY_LAYOUT


def make_port_scan_chart(network_data: Dict[str, Any]) -> go.Figure:
    """Create an interactive Plotly bar chart of probed ports and their SYN-ACK/RST status."""
    scanners = network_data.get("port_scan", {}).get("scanners", [])
    if not scanners:
        fig = go.Figure()
        fig.update_layout(title="No Port Scan Data Available", **PLOTLY_LAYOUT)
        return fig

    probes = scanners[0].get("probes", [])
    df = pd.DataFrame(probes)
    df["port_label"] = df["dst_port"].astype(str) + " (" + df["service"] + ")"
    color_map = {"OPEN": "#33FF66", "CLOSED": "#FF4D6D", "FILTERED": "#FFB703"}

    fig = px.bar(
        df,
        x="syn_packet",
        y="port_label",
        color="status",
        orientation="h",
        color_discrete_map=color_map,
        hover_data=["src_port", "response_packet", "timestamp_utc"],
        title=f"TCP SYN Port Scan ({scanners[0]['attacker_ip']} -> {scanners[0]['target_ip']})",
    )
    fig.update_yaxes(autorange="reversed", title="Target Port / Service")
    fig.update_xaxes(title="SYN Probe Packet #")
    fig.update_layout(**PLOTLY_LAYOUT)
    return fig


def make_network_graph(network_data: Dict[str, Any]) -> go.Figure:
    """Create an interactive network communication topology graph."""
    ind = network_data.get("summary_indicators", {})
    nodes = [
        (ind.get("attacker_ip", "10.10.0.50"), 0.0, 1.0, "#FF4D6D", "Internal Scanner"),
        (ind.get("target_server", "10.10.0.20"), 1.0, 1.0, "#33FF66", "Internal Target Server"),
        (ind.get("c2_internal_host", "10.10.0.12"), 1.0, 0.0, "#FFB703", "Internal Host (FTP/Beacon)"),
        (ind.get("c2_ip", "45.77.201.9"), 2.0, 0.0, "#FF4D6D", f"External C2 ({ind.get('c2_hidden_domain', '')})"),
    ]
    edges = [
        (0, 1, "SYN Scan (12 ports)"),
        (2, 1, "FTP Login (port 21)"),
        (2, 3, "15 HTTP Beacons (~20s)"),
    ]

    fig = go.Figure()
    for src_i, dst_i, label in edges:
        x0, y0 = nodes[src_i][1], nodes[src_i][2]
        x1, y1 = nodes[dst_i][1], nodes[dst_i][2]
        fig.add_trace(
            go.Scatter(
                x=[x0, x1], y=[y0, y1], mode="lines",
                line=dict(width=2.5, color="#2D6A4F"),
                hoverinfo="text", text=label, showlegend=False,
            )
        )
        fig.add_annotation(
            x=(x0 + x1) / 2, y=(y0 + y1) / 2 + 0.08,
            text=label, showarrow=False, font=dict(color="#95D5B2", size=11),
        )

    fig.add_trace(
        go.Scatter(
            x=[n[1] for n in nodes],
            y=[n[2] for n in nodes],
            mode="markers+text",
            text=[f"{n[0]}<br>({n[4]})" for n in nodes],
            textposition="bottom center",
            marker=dict(size=24, color=[n[3] for n in nodes], line=dict(width=2, color="#D8F3DC")),
            showlegend=False,
        )
    )
    fig.update_layout(title="Observed Network Communication Graph (PCAP)", **PLOTLY_LAYOUT)
    fig.update_xaxes(visible=False, range=[-0.4, 2.4])
    fig.update_yaxes(visible=False, range=[-0.4, 1.4])
    return fig


def make_c2_beacon_chart(network_data: Dict[str, Any]) -> go.Figure:
    """Create a Plotly line chart of C2 beacon intervals."""
    beacons = network_data.get("c2_beacons", [])
    if not beacons:
        fig = go.Figure()
        fig.update_layout(title="No C2 Beacon Data Available", **PLOTLY_LAYOUT)
        return fig

    b = beacons[0]
    deltas = b["interval_stats"]["intervals_seconds"]
    mean_v = b["interval_stats"]["mean_interval_seconds"]
    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=list(range(1, len(deltas) + 1)),
            y=deltas,
            mode="lines+markers",
            name="Beacon Interval (s)",
            line=dict(color="#33FF66", width=2.5),
        )
    )
    fig.add_hline(y=mean_v, line_dash="dash", line_color="#FFB703", annotation_text=f"Mean: {mean_v:.3f}s")
    fig.update_layout(
        title=f"C2 HTTP Beacon Intervals ({b['internal_host']} -> {b['c2_ip']}:{b['c2_port']})",
        **PLOTLY_LAYOUT,
    )
    fig.update_xaxes(title="Interval Index")
    fig.update_yaxes(title="Seconds", range=[18.0, 22.0])
    return fig


def make_auth_charts(ssh_data: Dict[str, Any], spray_df: pd.DataFrame) -> tuple[go.Figure, go.Figure]:
    """Create password-spray and auth success/failure charts."""
    if not spray_df.empty:
        fig_spray = px.bar(
            spray_df,
            x="username",
            y="line_number",
            color="event_type",
            color_discrete_map={
                "ssh_failed_password": "#FF4D6D",
                "ssh_accepted_password": "#33FF66",
            },
            title="SSH Password Spray Sequence by Targeted Username",
        )
        fig_spray.update_layout(**PLOTLY_LAYOUT)
    else:
        fig_spray = go.Figure()
        fig_spray.update_layout(title="No Spray Events", **PLOTLY_LAYOUT)

    sprays = ssh_data.get("password_spray", [])
    failed_cnt = sprays[0]["total_failed_attempts"] if sprays else 0
    comp_cnt = len(ssh_data.get("compromised_accounts", []))
    benign_cnt = ssh_data.get("benign_publickey_logins_count", 0)

    fig_summary = px.bar(
        x=["Failed Password (Spray)", "Accepted Password (Compromised)", "Accepted Publickey (Benign)"],
        y=[failed_cnt, comp_cnt, benign_cnt],
        color=["Failed", "Compromised", "Benign"],
        color_discrete_map={"Failed": "#FF4D6D", "Compromised": "#FFB703", "Benign": "#33FF66"},
        title="SSH Authentication Outcome Breakdown",
    )
    fig_summary.update_layout(**PLOTLY_LAYOUT)
    fig_summary.update_xaxes(title="Authentication Category")
    fig_summary.update_yaxes(title="Event Count")
    return fig_spray, fig_summary


def make_mitre_chart(mitre_df: pd.DataFrame) -> go.Figure:
    """Visualize MITRE ATT&CK techniques by tactic and confidence."""
    if mitre_df.empty:
        fig = go.Figure()
        fig.update_layout(title="No MITRE Mapping Data", **PLOTLY_LAYOUT)
        return fig

    fig = px.bar(
        mitre_df,
        x="tactic",
        y=[1] * len(mitre_df),
        color="confidence",
        text="technique_id",
        hover_data=["technique_name", "evidence_reference"],
        color_discrete_map={"confirmed": "#33FF66", "strongly_supported": "#FFB703"},
        title="MITRE ATT&CK Tactics & Mapped Techniques",
    )
    fig.update_layout(**PLOTLY_LAYOUT)
    fig.update_yaxes(visible=False)
    return fig


def make_risk_chart(risk_df: pd.DataFrame) -> go.Figure:
    """Create a Plotly horizontal bar chart of risk scores."""
    fig = px.bar(
        risk_df.sort_values("risk_score", ascending=True),
        x="risk_score",
        y="risk_id",
        color="priority",
        orientation="h",
        hover_data=["finding", "likelihood", "impact"],
        color_discrete_map={"Critical": "#FF4D6D", "High": "#FFB703", "Medium": "#33FF66"},
        title="Prioritized Risk Register (Likelihood × Impact)",
    )
    fig.update_layout(**PLOTLY_LAYOUT)
    fig.update_xaxes(title="Risk Score (Max 25)", range=[0, 28])
    fig.update_yaxes(title="Risk ID")
    return fig
