import networkx as nx
from dataclasses import dataclass, field
from typing import List, Dict, Set, Optional
from enum import Enum


# security levels from low to high
SECURITY_LATTICE = {
    "public": 0,
    "location": 1,
    "sensor": 2,
    "private": 3
}


@dataclass
class FlowPath:
    nodes: List[str]
    taint_levels: List[str]
    has_sensitive: bool
    has_sink: bool
    has_third_party: bool
    is_implicit: bool = False

    @property
    def length(self) -> int:
        return len(self.nodes)


class FlowTracker:
    def __init__(self):
        self.max_path_length = 20

    def can_flow(self, source_level: str, target_level: str) -> bool:
        src = SECURITY_LATTICE.get(source_level.lower(), 0)
        tgt = SECURITY_LATTICE.get(target_level.lower(), 0)
        return src <= tgt

    def detect_direct_flows(self, graph: nx.DiGraph) -> List[FlowPath]:
        flows = []
        sources = [n for n in graph.nodes() if
                  graph.nodes[n].get("node_type") == "trigger" and
                  graph.nodes[n].get("is_sensitive", False)]
        sinks = [n for n in graph.nodes() if graph.nodes[n].get("is_sink", False)]

        for src in sources:
            for sink in sinks:
                try:
                    path = nx.shortest_path(graph, src, sink)
                    if len(path) <= self.max_path_length:
                        taints = [graph.nodes[n].get("taint_level", "public") for n in path]
                        flows.append(FlowPath(
                            nodes=path,
                            taint_levels=taints,
                            has_sensitive=any(t != "public" for t in taints),
                            has_sink=True,
                            has_third_party=any(graph.nodes[n].get("is_external") for n in path)
                        ))
                except nx.NetworkXNoPath:
                    pass
        return flows

    def detect_flows(self, graph: nx.DiGraph) -> List[FlowPath]:
        direct = self.detect_direct_flows(graph)
        implicit = self.detect_implicit_flows(graph)
        return direct + implicit

    def detect_implicit_flows(self, graph: nx.DiGraph) -> List[FlowPath]:
        flows = []
        sensitive_triggers = [n for n in graph.nodes() if
                             graph.nodes[n].get("node_type") == "trigger" and
                             graph.nodes[n].get("is_sensitive", False)]

        for trig in sensitive_triggers:
            successors = list(nx.descendants(graph, trig))
            for succ in successors:
                node_data = graph.nodes[succ]
                if node_data.get("node_type") == "condition":
                    continue
                is_leak = (node_data.get("is_sink") or node_data.get("is_external") or
                          node_data.get("node_type") == "action")
                if is_leak:
                    try:
                        path = nx.shortest_path(graph, trig, succ)
                        flows.append(FlowPath(
                            nodes=path,
                            taint_levels=["sensitive"] * len(path),
                            has_sensitive=True,
                            has_sink=node_data.get("is_sink", False),
                            has_third_party=node_data.get("is_external", False),
                            is_implicit=True
                        ))
                    except nx.NetworkXNoPath:
                        pass

        conditions = [n for n in graph.nodes() if graph.nodes[n].get("node_type") == "condition"]
        for cond in conditions:
            if graph.nodes[cond].get("is_sensitive"):
                successors = list(nx.descendants(graph, cond))
                for succ in successors:
                    node_data = graph.nodes[succ]
                    is_leak = (node_data.get("is_sink") or node_data.get("is_external") or
                              node_data.get("node_type") == "action")
                    if is_leak:
                        try:
                            path = nx.shortest_path(graph, cond, succ)
                            flows.append(FlowPath(
                                nodes=path,
                                taint_levels=["sensitive"] * len(path),
                                has_sensitive=True,
                                has_sink=node_data.get("is_sink", False),
                                has_third_party=node_data.get("is_external", False),
                                is_implicit=True
                            ))
                        except nx.NetworkXNoPath:
                            pass
        return flows

    def propagate_taint(self, graph: nx.DiGraph) -> Dict:
        taint_state = {}
        for node in graph.nodes():
            nd = graph.nodes[node]
            taint_state[node] = {
                "is_tainted": nd.get("is_sensitive", False),
                "taint_level": nd.get("taint_level", "public")
            }

        changed = True
        iterations = 0
        while changed and iterations < len(graph.nodes()) + 1:
            changed = False
            iterations += 1
            for node in graph.nodes():
                for pred in graph.predecessors(node):
                    if taint_state[pred]["is_tainted"]:
                        if not taint_state[node]["is_tainted"]:
                            taint_state[node]["is_tainted"] = True
                            changed = True
                        pred_lvl = SECURITY_LATTICE.get(taint_state[pred]["taint_level"], 0)
                        node_lvl = SECURITY_LATTICE.get(taint_state[node]["taint_level"], 0)
                        if pred_lvl > node_lvl:
                            taint_state[node]["taint_level"] = taint_state[pred]["taint_level"]

        return {"is_tainted": any(s["is_tainted"] for s in taint_state.values()),
                "taint_state": taint_state, "iterations": iterations}

    def find_causality_paths(self, graph: nx.DiGraph) -> List[Dict]:
        paths = []
        triggers = [n for n in graph.nodes() if graph.nodes[n].get("node_type") == "trigger"]
        actions = [n for n in graph.nodes() if graph.nodes[n].get("node_type") == "action"]

        for trig in triggers:
            for act in actions:
                try:
                    path = nx.shortest_path(graph, trig, act)
                    paths.append({
                        "source": graph.nodes[trig].get("device", trig),
                        "sink": graph.nodes[act].get("device", act),
                        "path": path,
                        "path_length": len(path)
                    })
                except nx.NetworkXNoPath:
                    pass
        return paths

    def classify_flows_by_security(self, graph: nx.DiGraph) -> List[Dict]:
        flows = self.detect_direct_flows(graph)
        result = []
        for flow in flows:
            max_taint = max(SECURITY_LATTICE.get(t, 0) for t in flow.taint_levels)
            level = "low"
            if max_taint >= 3:
                level = "critical"
            elif max_taint >= 2:
                level = "critical" if (flow.has_third_party or flow.has_sink) else "high"
            elif max_taint >= 1:
                level = "high" if flow.has_third_party else "medium"
            result.append({"flow": flow, "security_level": level, "max_taint_level": max_taint})
        return result

    def find_conditions_on_sensitive_data(self, graph: nx.DiGraph) -> List[str]:
        # basic detection of sensitive conditions
        conditions = [n for n in graph.nodes() if graph.nodes[n].get("node_type") == "condition"]
        return [c for c in conditions if graph.nodes[c].get("is_sensitive", False)]

    def detect_composite_condition_leaks(self, graph: nx.DiGraph) -> List[Dict]:
        conditions = [n for n in graph.nodes() if graph.nodes[n].get("node_type") == "condition"]
        sensitive_conditions = [c for c in conditions if graph.nodes[c].get("is_sensitive", False)]
        leaks = []
        if len(sensitive_conditions) >= 2:
            for cond in sensitive_conditions:
                successors = list(nx.descendants(graph, cond))
                for succ in successors:
                    if graph.nodes[succ].get("is_sink") or graph.nodes[succ].get("is_external"):
                        leaks.append({
                            "source": cond,
                            "target": succ,
                            "path": nx.shortest_path(graph, cond, succ),
                            "conditions_count": len(sensitive_conditions)
                        })
        return leaks

    def detect_third_party_state_sharing(self, graph: nx.DiGraph) -> List[Dict]:
        external_nodes = [n for n in graph.nodes() if graph.nodes[n].get("is_external")]
        sharing = []
        for ext in external_nodes:
            preds = list(graph.predecessors(ext))
            if len(preds) >= 1:
                sharing.append({
                    "external_service": graph.nodes[ext].get("service", ext),
                    "sources": preds,
                    "endpoint": graph.nodes[ext].get("endpoint")
                })
        return sharing

    def analyze_composite_conditions(self, graph: nx.DiGraph) -> Dict:
        # TODO: composite condition analysis not implemented
        conditions = [n for n in graph.nodes() if graph.nodes[n].get("node_type") == "condition"]
        sensitive_count = sum(1 for c in conditions if graph.nodes[c].get("is_sensitive", False))
        return {"is_sensitive": sensitive_count >= 2, "conditions": conditions}

    def detect_cumulative_leaks(self, graph: nx.DiGraph) -> List[Dict]:
        external_sinks = [n for n in graph.nodes() if
                         graph.nodes[n].get("is_external") or
                         "external" in n.lower() or "cloud" in n.lower()]
        leaks = []
        for src in graph.nodes():
            for sink in external_sinks:
                if src != sink:
                    try:
                        path = nx.shortest_path(graph, src, sink)
                        if len(path) > 1:
                            leaks.append({
                                "source": src,
                                "sink": sink,
                                "path": path,
                                "path_length": len(path)
                            })
                    except nx.NetworkXNoPath:
                        pass
        return leaks

    def get_high_risk_flows(self, graph: nx.DiGraph) -> List[Dict]:
        all_flows = self.classify_flows_by_security(graph)
        return [f for f in all_flows if f["security_level"] in ["high", "critical"]]

    def generate_report(self, graph: nx.DiGraph) -> Dict:
        direct = self.detect_direct_flows(graph)
        implicit = self.detect_implicit_flows(graph)
        taint = self.propagate_taint(graph)
        classified = self.classify_flows_by_security(graph)
        high_risk = [f for f in classified if f["security_level"] in ["high", "critical"]]

        dist = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for f in classified:
            lvl = f["security_level"]
            if lvl in dist:
                dist[lvl] += 1

        return {
            "total_flows": len(direct),
            "direct_flows": len(direct),
            "implicit_flows": len(implicit),
            "high_risk_flows": len(high_risk),
            "has_taint": taint["is_tainted"],
            "sensitive_nodes": len([n for n in graph.nodes() if graph.nodes[n].get("is_sensitive")]),
            "external_sinks": len([n for n in graph.nodes() if graph.nodes[n].get("is_external")]),
            "risk_distribution": dist
        }