"""Knowledge node models for the Wi-Fi technique library."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CommandTemplate:
    tool: str
    template: str
    args: list[str] = field(default_factory=list)
    description: str = ""
    platform: str = "linux"
    requires_root: bool = False
    requires_monitor_mode: bool = False


@dataclass
class KnowledgeNode:
    node_id: str
    title: str
    category: str
    description: str
    objective: str = ""
    prerequisites: list[str] = field(default_factory=list)
    required_tools: list[str] = field(default_factory=list)
    command_templates: list[CommandTemplate] = field(default_factory=list)
    terminal_requirements: str = ""
    expected_output: str = ""
    success_conditions: list[str] = field(default_factory=list)
    failure_conditions: list[str] = field(default_factory=list)
    evidence_requirements: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    related_nodes: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    risk_level: str = "passive"  # passive | low | medium | high | critical
    authorization_requirements: str = ""
    tags: list[str] = field(default_factory=list)
    source_file: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
