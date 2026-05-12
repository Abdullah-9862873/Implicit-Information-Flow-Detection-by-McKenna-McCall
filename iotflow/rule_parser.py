import json
import yaml
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional


@dataclass
class Trigger:
    type: str
    device: Optional[str] = None
    capability: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)
    time: Optional[str] = None

    def get_taint_level(self) -> str:
        sensitive_devices = ["camera", "microphone", "location", "gps", "presence",
                            "motion_sensor", "lock", "alarm", "keypad", "thermostat"]
        if self.device:
            for s in sensitive_devices:
                if s in self.device.lower():
                    return "sensor"
        sensitive_caps = ["location", "locationMode", "presence", "motion", "smoke", "co", "lock", "security"]
        if self.capability and self.capability.lower() in sensitive_caps:
            return "sensor"
        return "public"


@dataclass
class Condition:
    type: str
    device: Optional[str] = None
    attribute: Optional[str] = None
    operator: Optional[str] = None
    value: Any = None
    after: Optional[str] = None
    sensitivity: str = "public"

    def is_sensitive(self) -> bool:
        sensitive_attrs = ["location", "mode", "alarm", "presence", "lock",
                          "temperature", "motion", "camera", "away"]
        if self.attribute:
            return any(s in self.attribute.lower() for s in sensitive_attrs)
        if self.device:
            return any(s in self.device.lower() for s in sensitive_attrs)
        return self.sensitivity != "public"


@dataclass
class Action:
    type: str
    device: Optional[str] = None
    command: Optional[str] = None
    message: Optional[str] = None
    service: Optional[str] = None
    endpoint: Optional[str] = None
    delay: int = 0
    has_delay: bool = False
    is_sink: bool = False
    is_external: bool = False
    declassify: Optional[List[str]] = None
    branch_type: Optional[str] = None

    def __post_init__(self):
        if self.delay > 0:
            self.has_delay = True
        if self.type == "external":
            self.is_sink = True
            self.is_external = True


@dataclass
class ParsedRule:
    name: str
    description: Optional[str] = None
    triggers: List[Trigger] = field(default_factory=list)
    conditions: List[Condition] = field(default_factory=list)
    actions: List[Action] = field(default_factory=list)
    then_actions: List[Action] = field(default_factory=list)
    else_actions: List[Action] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class RuleParser:
    def __init__(self):
        self.supported_formats = [".json", ".yaml", ".yml"]

    def load_file(self, file_path: str) -> Dict[str, Any]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Rule file not found: {file_path}")
        content = path.read_text()
        if path.suffix in [".yaml", ".yml"]:
            return yaml.safe_load(content)
        return json.loads(content)

    def load_directory(self, dir_path: str) -> List[ParsedRule]:
        rules = []
        path = Path(dir_path)
        for file_path in path.rglob("*"):
            if file_path.is_file() and file_path.suffix in self.supported_formats:
                try:
                    data = self.load_file(str(file_path))
                    rules.append(self.parse(data))
                except Exception as e:
                    print(f"Warning: Failed to parse {file_path}: {e}")
        return rules

    def parse(self, rule_data: Dict[str, Any]) -> ParsedRule:
        parsed = ParsedRule(
            name=rule_data.get("name", "Unnamed Rule"),
            description=rule_data.get("description"),
            metadata={
                "rule_type": rule_data.get("rule_type"),
                "difficulty": rule_data.get("difficulty"),
                "expected_violations": rule_data.get("expected_violations", [])
            }
        )

        for t in rule_data.get("triggers", []):
            if isinstance(t, dict):
                parsed.triggers.append(self._parse_trigger(t))

        for c in rule_data.get("conditions", []):
            if isinstance(c, dict):
                parsed.conditions.append(self._parse_condition(c))

        for a in rule_data.get("actions", []):
            if isinstance(a, dict):
                action = self._parse_action(a)
                if action:
                    parsed.actions.append(action)

        for a in rule_data.get("then_actions", []):
            if isinstance(a, dict):
                action = self._parse_action(a)
                if action:
                    action.branch_type = "then"
                    parsed.then_actions.append(action)

        for a in rule_data.get("else_actions", []):
            if isinstance(a, dict):
                action = self._parse_action(a)
                if action:
                    action.branch_type = "else"
                    parsed.else_actions.append(action)

        return parsed

    def _parse_trigger(self, data: Dict) -> Optional[Trigger]:
        if not isinstance(data, dict):
            return None
        return Trigger(
            type=data.get("type", "device"),
            device=data.get("device"),
            capability=data.get("capability"),
            attributes=data.get("attributes", {}),
            time=data.get("time")
        )

    def _parse_condition(self, data: Dict) -> Optional[Condition]:
        if not isinstance(data, dict):
            return None
        if data.get("type") in ["and", "or"]:
            return Condition(type="composite", sensitivity=data.get("sensitivity", "public"))
        return Condition(
            type=data.get("type", "device"),
            device=data.get("device"),
            attribute=data.get("attribute"),
            operator=data.get("operator"),
            value=data.get("value"),
            after=data.get("after"),
            sensitivity=data.get("sensitivity", "public")
        )

    def _parse_action(self, data: Dict) -> Optional[Action]:
        if not isinstance(data, dict):
            return None
        action = Action(
            type=data.get("type", "device"),
            device=data.get("device"),
            command=data.get("command"),
            message=data.get("message"),
            service=data.get("service"),
            endpoint=data.get("endpoint"),
            delay=data.get("delay", 0),
            declassify=data.get("declassify")
        )
        action.has_delay = action.delay > 0
        if action.type == "external":
            action.is_sink = True
            action.is_external = True
        return action