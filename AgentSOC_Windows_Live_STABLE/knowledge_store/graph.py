"""
knowledge_store/graph.py

The internal knowledge store's network topology and authorization graph.
This module parses the network_edges and group_memberships from curated_entities.json
and constructs a networkx.DiGraph representing the curated network.

Design rationale:
- Curated hosts are represented as nodes.
- Zone-to-zone reachability is materialized as host-to-host edges in the graph.
- Uncurated hosts are excluded from the graph to prevent faked reachability decisions
  for unknown nodes ("insufficient structural support").
- The graph is cached at the module level to avoid costly rebuilds on every query.
"""

from __future__ import annotations

import json
import os
import networkx as nx

CURATED_PATH = os.path.join(
    os.path.dirname(__file__), "..", "data", "knowledge_store", "curated_entities.json"
)

_curated_data: dict | None = None
_graph_cache: nx.DiGraph | None = None


def _load_curated() -> dict:
    """Load curated entities from disk or return cached raw dict."""
    global _curated_data
    if _curated_data is None:
        if os.path.exists(CURATED_PATH):
            with open(CURATED_PATH, "r", encoding="utf-8") as f:
                _curated_data = json.load(f)
        else:
            _curated_data = {"users": {}, "hosts": {}, "network_edges": [], "group_memberships": {}}
    return _curated_data


def build_graph() -> nx.DiGraph:
    """
    Constructs the directed reachability graph once from curated_entities.json.
    Curated hosts are nodes (attributes: asset_type, criticality, network_zone).
    Zone-to-zone reachability is materialized as host-to-host edges.
    Uncurated hosts are excluded from the graph.
    """
    global _graph_cache
    if _graph_cache is not None:
        return _graph_cache

    data = _load_curated()
    hosts = data.get("hosts", {})
    network_edges = data.get("network_edges", [])

    g = nx.DiGraph()

    # 1. Add host nodes with attributes
    for host_id, info in hosts.items():
        g.add_node(
            host_id,
            asset_type=info.get("asset_type", "workstation"),
            criticality=info.get("criticality", 3),
            network_zone=info.get("network_zone", "unknown")
        )

    # 2. Materialize zone-to-zone network edges as host-to-host directed edges
    for edge in network_edges:
        from_zone = edge.get("from_zone")
        to_zone = edge.get("to_zone")
        allowed_protocols = edge.get("allowed_protocols", [])

        # Find hosts belonging to source and target zones
        from_hosts = [h_id for h_id, info in hosts.items() if info.get("network_zone") == from_zone]
        to_hosts = [h_id for h_id, info in hosts.items() if info.get("network_zone") == to_zone]

        for fh in from_hosts:
            for th in to_hosts:
                # Store allowed protocols as lowercase for robust check
                g.add_edge(
                    fh,
                    th,
                    allowed_protocols=[p.lower() for p in allowed_protocols]
                )

    _graph_cache = g
    return _graph_cache


def path_exists(
    graph: nx.DiGraph,
    source_host: str,
    target_host: str,
    protocol: str | None = None
) -> bool:
    """
    Checks if a network path exists from source_host to target_host.
    If a protocol is specified, the path must allow this protocol on all hops.
    If either host is absent from the curated graph, returns False.
    If both hosts are in the same network zone, they are considered reachable for any protocol.
    """
    if source_host not in graph or target_host not in graph:
        return False

    if source_host == target_host:
        return True

    s_zone = graph.nodes[source_host].get("network_zone")
    t_zone = graph.nodes[target_host].get("network_zone")

    # Within the same zone, hosts are reachable
    if s_zone and t_zone and s_zone == t_zone and s_zone != "unknown":
        return True

    if protocol is not None:
        p_lower = protocol.lower()

        def edge_supports_protocol(u: str, v: str) -> bool:
            allowed = graph.edges[u, v].get("allowed_protocols", [])
            return p_lower in allowed or "*" in allowed

        try:
            # Create a view of the graph filtered by edges that support the protocol
            sub_g = nx.subgraph_view(graph, filter_edge=edge_supports_protocol)
            return nx.has_path(sub_g, source_host, target_host)
        except Exception:
            return False
    else:
        return nx.has_path(graph, source_host, target_host)


def group_permits(user_id: str, required_group_capability: str) -> bool:
    """
    Checks if the user belongs to a group that grants the specified capability.
    Uncurated users return False.
    """
    data = _load_curated()
    memberships = data.get("group_memberships", {})
    user_groups = memberships.get(user_id, [])
    req_lower = required_group_capability.lower()
    return any(g.lower() == req_lower for g in user_groups)


def zone_of(host_id: str) -> str | None:
    """
    Returns the network zone of the given host if curated, else None.
    """
    data = _load_curated()
    hosts = data.get("hosts", {})
    if host_id in hosts:
        return hosts[host_id].get("network_zone")
    return None


if __name__ == "__main__":
    # Quick sanity check/smoke test
    g = build_graph()
    print("Graph nodes:", list(g.nodes))
    print("Graph edges:", list(g.edges(data=True)))
    
    # Path checks
    print("Path ws-fin-27 -> srv-fin-03 (Kerberos):", path_exists(g, "ws-fin-27", "srv-fin-03", "kerberos"))
    print("Path ws-fin-27 -> srv-fin-03 (HTTP):", path_exists(g, "ws-fin-27", "srv-fin-03", "http"))
    
    # Group capability checks
    print("user123 has finance-app-access:", group_permits("user123", "finance-app-access"))
    print("user123 has domain-admins:", group_permits("user123", "domain-admins"))
