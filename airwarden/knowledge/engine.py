"""Knowledge engine: indexing, retrieval, and search over Wi-Fi techniques."""

from __future__ import annotations

import logging
from typing import Any

from airwarden.knowledge.models import KnowledgeNode
from airwarden.knowledge.wifi_kb import build_knowledge_base

log = logging.getLogger(__name__)


class KnowledgeEngine:
    """Index and retrieve Wi-Fi security knowledge."""

    def __init__(self) -> None:
        self._nodes: dict[str, KnowledgeNode] = {}
        self._loaded = False

    def load(self) -> None:
        if self._loaded:
            return
        for node in build_knowledge_base():
            self._nodes[node.node_id] = node
        self._loaded = True
        log.info("Knowledge engine loaded %d nodes", len(self._nodes))

    @property
    def nodes(self) -> dict[str, KnowledgeNode]:
        self.load()
        return dict(self._nodes)

    def get(self, node_id: str) -> KnowledgeNode | None:
        self.load()
        return self._nodes.get(node_id)

    def search(
        self,
        query: str = "",
        category: str = "",
        tags: list[str] | None = None,
        risk_level: str = "",
        required_tool: str = "",
        max_results: int = 20,
    ) -> list[KnowledgeNode]:
        self.load()
        results: list[tuple[float, KnowledgeNode]] = []
        q_lower = query.lower()
        tags_set = {t.lower() for t in (tags or [])}

        for node in self._nodes.values():
            score = 0.0
            if category and node.category.lower() != category.lower():
                continue
            if risk_level and node.risk_level != risk_level:
                continue
            if required_tool and required_tool.lower() not in [
                t.lower() for t in node.required_tools
            ]:
                continue
            if tags_set and not tags_set.intersection(t.lower() for t in node.tags):
                continue

            if q_lower:
                if q_lower in node.title.lower():
                    score += 10
                if q_lower in node.description.lower():
                    score += 5
                if q_lower in node.category.lower():
                    score += 3
                if any(q_lower in t.lower() for t in node.tags):
                    score += 4
                if any(q_lower in t.lower() for t in node.required_tools):
                    score += 2
                if score == 0:
                    continue
            else:
                score = 1.0

            results.append((score, node))

        results.sort(key=lambda x: x[0], reverse=True)
        return [node for _, node in results[:max_results]]

    def get_by_category(self, category: str) -> list[KnowledgeNode]:
        self.load()
        return [n for n in self._nodes.values() if n.category.lower() == category.lower()]

    def get_related(self, node_id: str) -> list[KnowledgeNode]:
        self.load()
        node = self._nodes.get(node_id)
        if not node:
            return []
        return [self._nodes[rid] for rid in node.related_nodes if rid in self._nodes]

    def categories(self) -> list[str]:
        self.load()
        return sorted({n.category for n in self._nodes.values()})

    def for_encryption(self, encryption: str) -> list[KnowledgeNode]:
        enc_map = {
            "open": ["open_network", "traffic_capture"],
            "wep": ["wep_cracking", "iv_collection"],
            "wpa": ["wpa_handshake", "pmkid_capture", "psk_cracking"],
            "wpa2": ["wpa_handshake", "pmkid_capture", "psk_cracking"],
            "wpa3": ["wpa3_assessment", "sae_analysis", "downgrade_attack"],
            "enterprise": ["enterprise_assessment", "eap_analysis", "rogue_ap"],
        }
        node_ids = enc_map.get(encryption.lower(), [])
        return [self._nodes[nid] for nid in node_ids if nid in self._nodes]

    def for_finding(self, finding_code: str) -> list[KnowledgeNode]:
        code_map = {
            "OPEN_NETWORK": ["open_network", "traffic_capture"],
            "WEAK_CRYPTO": ["wep_cracking"],
            "WPS_ENABLED": ["wps_attack"],
            "NO_PMF": ["pmf_analysis", "deauth_attack"],
            "HANDSHAKE_CAPTURED": ["psk_cracking"],
            "PMKID_CAPTURED": ["pmkid_cracking"],
            "WPA3_DOWNGRADE_POSSIBLE": ["downgrade_attack"],
            "ENTERPRISE_EAP": ["enterprise_assessment", "eap_analysis"],
            "WEAK_EAP": ["eap_cracking"],
            "EAP_IDENTITY_LEAK": ["identity_harvesting"],
            "HTTP_CREDENTIAL": ["traffic_capture"],
            "HTTP_COOKIE": ["traffic_capture"],
        }
        node_ids = code_map.get(finding_code, [])
        return [self._nodes[nid] for nid in node_ids if nid in self._nodes]

    def to_context_string(self, nodes: list[KnowledgeNode], max_chars: int = 5000) -> str:
        parts: list[str] = []
        total = 0
        for node in nodes:
            block = (
                f"### {node.title} [{node.node_id}]\n"
                f"Category: {node.category} | Risk: {node.risk_level}\n"
                f"{node.description}\n"
            )
            if node.required_tools:
                block += f"Tools: {', '.join(node.required_tools)}\n"
            if node.command_templates:
                block += "Commands:\n"
                for cmd in node.command_templates[:3]:
                    block += f"  - {cmd.tool}: {cmd.template}\n"
            if node.success_conditions:
                block += f"Success: {'; '.join(node.success_conditions[:3])}\n"
            if total + len(block) > max_chars:
                break
            parts.append(block)
            total += len(block)
        return "\n".join(parts)
