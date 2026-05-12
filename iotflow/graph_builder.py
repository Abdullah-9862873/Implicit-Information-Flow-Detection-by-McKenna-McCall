import networkx as nx
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set
from enum import Enum

from iotflow.rule_parser import ParsedRule, Trigger, Condition, Action


class NodeType(Enum):
    TRIGGER = "trigger"
    CONDITION = "condition"
    ACTION = "action"
    DATA_SOURCE = "data_source"
    SINK = "sink"


class TaintLevel(Enum):
    PUBLIC = "public"
    LOCATION = "location"
    SENSOR = "sensor"
    PRIVATE = "private"


@dataclass
class FlowNode:
    node_id: str
    node_type: NodeType
    label: str
    device: Optional[str] = None
    service: Optional[str] = None
    endpoint: Optional[str] = None
    taint_level: TaintLevel = TaintLevel.PUBLIC
    is_sink: bool = False
    is_external: bool = False
    is_sensitive: bool = False
    branch_type: Optional[str] = None
    has_delay: bool = False
    delay_seconds: int = 0
    condition_type: Optional[str] = None
    has_declassification: bool = False

    def __hash__(self):
        return hash(self.node_id)

    def __eq__(self, other):
        if not isinstance(other, FlowNode):
            return False
        return self.node_id == other.node_id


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


class GraphBuilder:
    def __init__(self):
        self.node_counter = 0
        self.graph = None

    def _new_id(self, prefix: str, device: Optional[str] = None) -> str:
        self.node_counter += 1
        suffix = device.replace("_", "")[:12] if device else ""
        return f"{prefix}_{suffix}_{self.node_counter}" if suffix else f"{prefix}_{self.node_counter}"

    def create_trigger_node(self, trigger: Trigger) -> FlowNode:
        node_id = self._new_id("trigger", trigger.device)
        taint = self._get_taint_level(trigger.device, trigger.capability)
        return FlowNode(
            node_id=node_id,
            node_type=NodeType.TRIGGER,
            label=f"Trigger: {trigger.device or trigger.type}",
            device=trigger.device,
            taint_level=taint,
            is_sensitive=taint != TaintLevel.PUBLIC
        )

    def create_action_node(self, action: Action) -> FlowNode:
        node_id = self._new_id("action", action.device or action.service)
        label = f"Action: {action.device or action.service or action.type}"
        is_sink = action.is_sink or action.type == "external"
        return FlowNode(
            node_id=node_id,
            node_type=NodeType.ACTION,
            label=label,
            device=action.device,
            service=action.service,
            endpoint=action.endpoint,
            is_sink=is_sink,
            is_external=action.type == "external",
            has_delay=action.has_delay,
            delay_seconds=action.delay,
            has_declassification=action.declassify is not None
        )

    def create_condition_node(self, condition: Condition) -> FlowNode:
        node_id = self._new_id("condition", condition.device)
        return FlowNode(
            node_id=node_id,
            node_type=NodeType.CONDITION,
            label=f"Condition: {condition.device or condition.type}",
            device=condition.device,
            condition_type=condition.type,
            is_sensitive=condition.is_sensitive()
        )

    def create_control_flow(self, rule: ParsedRule) -> List[FlowNode]:
        nodes = []
        for action in rule.then_actions:
            node = self.create_action_node(action)
            node.branch_type = "then"
            nodes.append(node)
        for action in rule.else_actions:
            node = self.create_action_node(action)
            node.branch_type = "else"
            nodes.append(node)
        return nodes

    def build_rule_graph(self, rule: ParsedRule) -> nx.DiGraph:
        self.graph = nx.DiGraph()
        self.node_counter = 0
        trigger_nodes = {}
        condition_nodes = {}
        action_nodes = {}

        for i, trigger in enumerate(rule.triggers):
            node = self.create_trigger_node(trigger)
            trigger_nodes[i] = node
            self.graph.add_node(node.node_id, **self._node_dict(node))

        for i, condition in enumerate(rule.conditions):
            node = self.create_condition_node(condition)
            condition_nodes[i] = node
            self.graph.add_node(node.node_id, **self._node_dict(node))

        for i, action in enumerate(rule.actions):
            node = self.create_action_node(action)
            action_nodes[i] = node
            self.graph.add_node(node.node_id, **self._node_dict(node))

        for action in rule.then_actions:
            node = self.create_action_node(action)
            node.branch_type = "then"
            self.graph.add_node(node.node_id, **self._node_dict(node))
            action_nodes[f"then_{len(action_nodes)}"] = node

        for action in rule.else_actions:
            node = self.create_action_node(action)
            node.branch_type = "else"
            self.graph.add_node(node.node_id, **self._node_dict(node))
            action_nodes[f"else_{len(action_nodes)}"] = node

        for ti, trig in trigger_nodes.items():
            for ci, cond in condition_nodes.items():
                self._add_edge(trig.node_id, cond.node_id, "trigger_event")

        for ci, cond in condition_nodes.items():
            for ai, act in action_nodes.items():
                if not isinstance(ai, str):
                    self._add_edge(cond.node_id, act.node_id, "condition_result")

        if not condition_nodes:
            for ti, trig in trigger_nodes.items():
                for ai, act in action_nodes.items():
                    if not isinstance(ai, str):
                        self._add_edge(trig.node_id, act.node_id, "direct_flow")

        then_else = [n for _, n in action_nodes.items() if isinstance(_, str)]
        for ci, cond in condition_nodes.items():
            for node in then_else:
                self._add_edge(cond.node_id, node.node_id, "branch_selection")

        return self.graph

    def build_cross_rule_graph(self, rules: List[ParsedRule]) -> nx.DiGraph:
        self.graph = nx.DiGraph()
        self.node_counter = 0
        rule_nodes = {}

        for rule in rules:
            node_id = f"rule_{rule.name.replace(' ', '_')}"
            rule_node = FlowNode(node_id=node_id, node_type=NodeType.DATA_SOURCE,
                               label=f"Rule: {rule.name}")
            rule_nodes[rule.name] = rule_node
            self.graph.add_node(node_id, **self._node_dict(rule_node))

        for i, rule_a in enumerate(rules):
            for j, rule_b in enumerate(rules):
                if i >= j:
                    continue
                if self._rules_chained(rule_a, rule_b):
                    self._add_edge(rule_nodes[rule_a.name].node_id,
                                 rule_nodes[rule_b.name].node_id, "trigger_chain")

        return self.graph

    def detect_shared_devices(self, rules: List[ParsedRule]) -> Set[str]:
        device_map = {}
        for rule in rules:
            devices = set()
            for a in rule.actions:
                if a.device:
                    devices.add(a.device)
            for t in rule.triggers:
                if t.device:
                    devices.add(t.device)
            for d in devices:
                if d not in device_map:
                    device_map[d] = []
                device_map[d].append(rule.name)
        return {d for d, r in device_map.items() if len(r) > 1}

    def detect_trigger_action_chains(self, rules: List[ParsedRule]) -> List[Dict]:
        chains = []
        for i, rule_a in enumerate(rules):
            action_devs = {a.device for a in rule_a.actions if a.device}
            for j, rule_b in enumerate(rules):
                if i >= j:
                    continue
                trigger_devs = {t.device for t in rule_b.triggers if t.device}
                common = action_devs & trigger_devs
                if common:
                    chains.append({
                        "source_rule": rule_a.name,
                        "target_rule": rule_b.name,
                        "shared_devices": list(common)
                    })
        return chains

    def detect_implicit_state_sharing(self, rules: List[ParsedRule]) -> List[Dict]:
        dev_graph = nx.DiGraph()
        for rule in rules:
            action_devs = {a.device for a in rule.actions if a.device}
            trigger_devs = {t.device for t in rule.triggers if t.device}
            for ad in action_devs:
                for td in trigger_devs:
                    if ad != td:
                        dev_graph.add_edge(ad, td, rule=rule.name)

        indirect_paths = []
        for src in dev_graph.nodes():
            for tgt in dev_graph.nodes():
                if src != tgt:
                    try:
                        path = nx.shortest_path(dev_graph, src, tgt)
                        if len(path) > 1:
                            indirect_paths.append({"source": src, "target": tgt,
                                                 "path": path, "is_indirect": True})
                    except nx.NetworkXNoPath:
                        pass
        return indirect_paths

    def group_dependent_rules(self, rules: List[ParsedRule]) -> List[List[ParsedRule]]:
        parent = {r.name: r.name for r in rules}

        def find(x):
            if parent[x] != x:
                parent[x] = find(parent[x])
            return parent[x]

        def union(x, y):
            px, py = find(x), find(y)
            if px != py:
                parent[px] = py

        for i, rule_a in enumerate(rules):
            for j, rule_b in enumerate(rules):
                if i >= j:
                    continue
                a_devs = {a.device for a in rule_a.actions if a.device}
                t_devs = {t.device for t in rule_b.triggers if t.device}
                if a_devs & t_devs:
                    union(rule_a.name, rule_b.name)

        groups = {}
        for rule in rules:
            p = find(rule.name)
            if p not in groups:
                groups[p] = []
            groups[p].append(rule)
        return list(groups.values())

    def _add_edge(self, src: str, tgt: str, data_type: str = "any"):
        self.graph.add_edge(src, tgt, data_type=data_type, is_implicit=False)

    def _get_taint_level(self, device: Optional[str], capability: Optional[str]) -> TaintLevel:
        if not device and not capability:
            return TaintLevel.PUBLIC
        sensitive_private = ["biometric", "fingerprint", "face"]
        sensitive_location = ["location", "gps", "presence", "geofence", "away", "sleeping"]
        sensitive_sensor = ["camera", "microphone", "motion", "lock", "alarm",
                          "smoke", "co", "thermostat", "keypad", "sensor", "door", "garage", "mode"]
        text = f"{device or ''} {capability or ''}".lower()
        for s in sensitive_private:
            if s in text:
                return TaintLevel.PRIVATE
        for s in sensitive_location:
            if s in text:
                return TaintLevel.LOCATION
        for s in sensitive_sensor:
            if s in text:
                return TaintLevel.SENSOR
        return TaintLevel.PUBLIC

    def _node_dict(self, node: FlowNode) -> Dict:
        return {
            "node_id": node.node_id,
            "node_type": node.node_type.value,
            "label": node.label,
            "device": node.device,
            "service": node.service,
            "taint_level": node.taint_level.value,
            "is_sink": node.is_sink,
            "is_external": node.is_external,
            "is_sensitive": node.is_sensitive,
            "has_delay": node.has_delay,
            "branch_type": node.branch_type,
            "has_declassification": node.has_declassification
        }

    def _rules_chained(self, rule_a: ParsedRule, rule_b: ParsedRule) -> bool:
        a_devs = {a.device for a in rule_a.actions if a.device}
        b_devs = {t.device for t in rule_b.triggers if t.device}
        return bool(a_devs & b_devs)