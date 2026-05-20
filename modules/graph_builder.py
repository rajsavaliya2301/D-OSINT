"""Network graph builders for actor, URL, and keyword relationship visualization."""

from __future__ import annotations

from collections import Counter
from itertools import combinations


def build_actor_url_graph(profiles: list[dict], scored_results: list[dict]) -> dict:
    """Build actor-URL-keyword graph representation."""
    try:
        import networkx as nx
    except Exception:
        return {"nodes": [], "edges": [], "node_count": 0, "edge_count": 0}

    graph = nx.DiGraph()
    url_to_keywords: dict[str, list[str]] = {}
    for result in scored_results:
        url = result.get("link", "")
        keywords = result.get("threat_score", {}).get("matched_keywords", [])
        if url:
            url_to_keywords[url] = keywords

    for profile in profiles:
        alias = (profile.get("aliases") or [""])[0]
        if alias:
            graph.add_node(alias, type="actor", color="#ff003c", size=24)
        for url in profile.get("associated_urls", []):
            graph.add_node(url, type="url", color="#00b4d8", size=18)
            if alias:
                graph.add_edge(alias, url, weight=1.0)
            for keyword in url_to_keywords.get(url, []):
                graph.add_node(keyword, type="keyword", color="#ffd60a", size=14)
                graph.add_edge(url, keyword, weight=1.0)

    nodes = [
        {
            "id": str(node),
            "label": str(node),
            "type": attrs.get("type", "unknown"),
            "color": attrs.get("color", "#888888"),
            "size": int(attrs.get("size", 12)),
        }
        for node, attrs in graph.nodes(data=True)
    ]
    edges = [
        {"source": str(src), "target": str(dst), "weight": float(attrs.get("weight", 1.0))}
        for src, dst, attrs in graph.edges(data=True)
    ]
    return {"nodes": nodes, "edges": edges, "node_count": len(nodes), "edge_count": len(edges)}


def build_keyword_cooccurrence_graph(scored_results: list[dict]) -> dict:
    """Build keyword co-occurrence graph from scored results."""
    try:
        import networkx as nx
    except Exception:
        return {"nodes": [], "edges": [], "node_count": 0, "edge_count": 0}

    keyword_counter: Counter[str] = Counter()
    for result in scored_results:
        kws = result.get("threat_score", {}).get("matched_keywords", [])
        keyword_counter.update(kws)

    top_keywords = {kw for kw, _ in keyword_counter.most_common(20)}

    graph = nx.Graph()
    pair_counter: Counter[tuple[str, str]] = Counter()
    for result in scored_results:
        kws = [kw for kw in result.get("threat_score", {}).get("matched_keywords", []) if kw in top_keywords]
        unique = sorted(set(kws))
        for kw in unique:
            graph.add_node(kw, type="keyword", color="#ffd60a", size=10 + min(20, keyword_counter[kw]))
        for a, b in combinations(unique, 2):
            pair_counter[(a, b)] += 1

    for (a, b), count in pair_counter.items():
        graph.add_edge(a, b, weight=float(count))

    nodes = [
        {
            "id": str(node),
            "label": str(node),
            "type": attrs.get("type", "keyword"),
            "color": attrs.get("color", "#ffd60a"),
            "size": int(attrs.get("size", 12)),
        }
        for node, attrs in graph.nodes(data=True)
    ]
    edges = [
        {"source": str(src), "target": str(dst), "weight": float(attrs.get("weight", 1.0))}
        for src, dst, attrs in graph.edges(data=True)
    ]
    return {"nodes": nodes, "edges": edges, "node_count": len(nodes), "edge_count": len(edges)}


def render_plotly_graph(graph_data: dict, title: str = "Threat Network") -> object:
    """Render graph data as a dark-themed interactive Plotly figure."""
    try:
        import networkx as nx
        import plotly.graph_objects as go
    except Exception:
        return None

    graph = nx.Graph()
    for node in graph_data.get("nodes", []):
        graph.add_node(node["id"], **node)
    for edge in graph_data.get("edges", []):
        graph.add_edge(edge["source"], edge["target"], weight=edge.get("weight", 1.0))

    positions = nx.spring_layout(graph, seed=42)

    edge_x: list[float] = []
    edge_y: list[float] = []
    for src, dst in graph.edges():
        x0, y0 = positions[src]
        x1, y1 = positions[dst]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line={"width": 1, "color": "#666666"},
        hoverinfo="none",
        mode="lines",
    )

    node_x: list[float] = []
    node_y: list[float] = []
    node_text: list[str] = []
    node_color: list[str] = []
    node_size: list[float] = []

    for node_id, attrs in graph.nodes(data=True):
        x, y = positions[node_id]
        node_x.append(x)
        node_y.append(y)
        node_text.append(f"{attrs.get('label', node_id)} ({attrs.get('type', 'node')})")
        node_color.append(attrs.get("color", "#00b4d8"))
        node_size.append(float(attrs.get("size", 14)))

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers",
        hoverinfo="text",
        text=node_text,
        marker={"color": node_color, "size": node_size, "line": {"width": 1, "color": "#111111"}},
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        title={"text": title, "font": {"color": "#00ff41", "size": 18}},
        paper_bgcolor="#0a0a0a",
        plot_bgcolor="#0a0a0a",
        showlegend=False,
        xaxis={"showgrid": False, "zeroline": False, "visible": False},
        yaxis={"showgrid": False, "zeroline": False, "visible": False},
        margin={"l": 10, "r": 10, "t": 40, "b": 10},
    )
    return fig


def demo_mode() -> dict:
    """Return pre-built graph data for demos with 8 nodes and 10 edges."""
    nodes = [
        {"id": "DarkPrince_99", "label": "DarkPrince_99", "type": "actor", "color": "#ff003c", "size": 24},
        {"id": "sh4dow_sell3r", "label": "sh4dow_sell3r", "type": "actor", "color": "#ff003c", "size": 22},
        {"id": "http://ransomhub.onion", "label": "ransomhub.onion", "type": "url", "color": "#00b4d8", "size": 18},
        {"id": "http://cardlot.onion", "label": "cardlot.onion", "type": "url", "color": "#00b4d8", "size": 18},
        {"id": "ransomware", "label": "ransomware", "type": "keyword", "color": "#ffd60a", "size": 16},
        {"id": "aadhaar", "label": "aadhaar", "type": "keyword", "color": "#ffd60a", "size": 16},
        {"id": "fullz", "label": "fullz", "type": "keyword", "color": "#ffd60a", "size": 15},
        {"id": "police database", "label": "police database", "type": "keyword", "color": "#ffd60a", "size": 17},
    ]
    edges = [
        {"source": "DarkPrince_99", "target": "http://ransomhub.onion", "weight": 1.0},
        {"source": "sh4dow_sell3r", "target": "http://cardlot.onion", "weight": 1.0},
        {"source": "http://ransomhub.onion", "target": "ransomware", "weight": 2.0},
        {"source": "http://ransomhub.onion", "target": "police database", "weight": 1.0},
        {"source": "http://cardlot.onion", "target": "fullz", "weight": 2.0},
        {"source": "http://cardlot.onion", "target": "aadhaar", "weight": 1.0},
        {"source": "ransomware", "target": "police database", "weight": 1.0},
        {"source": "fullz", "target": "aadhaar", "weight": 1.0},
        {"source": "DarkPrince_99", "target": "police database", "weight": 1.0},
        {"source": "sh4dow_sell3r", "target": "fullz", "weight": 1.0},
    ]
    return {"nodes": nodes, "edges": edges, "node_count": len(nodes), "edge_count": len(edges)}
