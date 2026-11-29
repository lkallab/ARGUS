from collections import Counter

from pydantic import BaseModel

from .actions import AttackAction
from .graph import SecurityGraph
from .attack_path import AttackPath

class ActionFrequency(BaseModel):
    action_id: str
    action_name: str

    path_count: int
    total_paths: int

    coverage: float


class NodeFrequency(BaseModel):
    node_id: str
    node_type: str

    path_count: int
    total_paths: int

    coverage: float

    actionable: bool
    reason: str

class ChokePointScore(BaseModel):
    node_id: str
    node_type: str

    path_count: int
    total_paths: int

    path_coverage: float
    risk_coverage: float

    actionable: bool
    reason: str

    choke_point_score: float

class AttackChokePointAnalysis(BaseModel):
    total_paths: int

    action_frequencies: list[ActionFrequency]
    node_frequencies: list[NodeFrequency]

    choke_points: list[ChokePointScore]

def classify_node_actionability(
    node_type: str,
) -> tuple[bool, str]:

    if node_type == "external":
        return (
            False,
            "External origin is not a practical remediation target.",
        )

    if node_type == "data_asset":
        return (
            False,
            "Protected target asset should not be treated as a remediation point.",
        )

    if node_type == "service":
        return (
            True,
            "Service can be patched, isolated, filtered, or reconfigured.",
        )

    if node_type == "identity":
        return (
            True,
            "Identity permissions or trust relationships can be changed.",
        )

    if node_type == "database":
        return (
            True,
            "Database access controls or network exposure can be changed.",
        )

    if node_type == "vulnerability":
        return (
            True,
            "Vulnerability can potentially be patched or mitigated.",
        )

    if node_type == "credential":
        return (
            True,
            "Credential can potentially be rotated or revoked.",
        )

    if node_type == "secret":
        return (
            True,
            "Secret can potentially be rotated, revoked, or isolated.",
        )

    return (
        True,
        "Node may represent a defensive intervention point.",
    )


def analyze_action_frequency(
    paths: list[list[AttackAction]],
) -> list[ActionFrequency]:

    total_paths = len(paths)

    if total_paths == 0:
        return []

    counts = Counter()

    action_lookup: dict[str, AttackAction] = {}

    for path in paths:

        action_ids_in_path = set()

        for action in path:

            action_lookup[action.id] = action
            action_ids_in_path.add(action.id)

        for action_id in action_ids_in_path:
            counts[action_id] += 1

    results = []

    for action_id, path_count in counts.items():

        action = action_lookup[action_id]

        results.append(
            ActionFrequency(
                action_id=action_id,
                action_name=action.name,
                path_count=path_count,
                total_paths=total_paths,
                coverage=(
                    path_count / total_paths
                ),
            )
        )

    results.sort(
        key=lambda result: (
            -result.coverage,
            result.action_name,
        )
    )

    return results


def analyze_node_frequency(
    paths: list[list[AttackAction]],
    graph: SecurityGraph,
) -> list[NodeFrequency]:

    total_paths = len(paths)

    if total_paths == 0:
        return []

    counts = Counter()

    for path in paths:

        nodes_in_path = set()

        for action in path:

            if action.source is not None:
                nodes_in_path.add(
                    action.source
                )

            nodes_in_path.add(
                action.target
            )

        for node_id in nodes_in_path:
            counts[node_id] += 1

    results = []

    for node_id, path_count in counts.items():

        node_data = graph.graph.nodes[
            node_id
        ]

        node_type = node_data.get(
            "type",
            "unknown",
        )

        if hasattr(node_type, "value"):
            node_type = node_type.value

        actionable, reason = (
            classify_node_actionability(
                node_type
            )
        )

        results.append(
            NodeFrequency(
                node_id=node_id,
                node_type=node_type,
                path_count=path_count,
                total_paths=total_paths,
                coverage=(
                    path_count / total_paths
                ),
                actionable=actionable,
                reason=reason,
            )
        )

    results.sort(
        key=lambda result: (
            not result.actionable,
            -result.coverage,
            result.node_id,
        )
    )

    return results

def score_choke_points(
    paths: list[list[AttackAction]],
    graph: SecurityGraph,
) -> list[ChokePointScore]:

    if not paths:
        return []

    scored_paths = [
        AttackPath(actions=path)
        for path in paths
    ]

    total_attack_score = sum(
        path.attack_score
        for path in scored_paths
    )

    node_path_counts = Counter()
    node_risk_scores = Counter()

    for raw_path, scored_path in zip(
        paths,
        scored_paths,
    ):

        nodes_in_path = set()

        for action in raw_path:

            if action.source is not None:
                nodes_in_path.add(
                    action.source
                )

            nodes_in_path.add(
                action.target
            )

        for node_id in nodes_in_path:

            node_path_counts[node_id] += 1

            node_risk_scores[node_id] += (
                scored_path.attack_score
            )

    results = []

    total_paths = len(paths)

    for node_id, path_count in node_path_counts.items():

        node_data = graph.graph.nodes[
            node_id
        ]

        node_type = node_data.get(
            "type",
            "unknown",
        )

        if hasattr(node_type, "value"):
            node_type = node_type.value

        actionable, reason = (
            classify_node_actionability(
                node_type
            )
        )

        path_coverage = (
            path_count
            / total_paths
        )

        if total_attack_score > 0:
            risk_coverage = (
                node_risk_scores[node_id]
                / total_attack_score
            )
        else:
            risk_coverage = 0.0

        if actionable:
            choke_point_score = (
                risk_coverage
            )
        else:
            choke_point_score = 0.0

        results.append(
            ChokePointScore(
                node_id=node_id,
                node_type=node_type,

                path_count=path_count,
                total_paths=total_paths,

                path_coverage=path_coverage,
                risk_coverage=risk_coverage,

                actionable=actionable,
                reason=reason,

                choke_point_score=(
                    choke_point_score
                ),
            )
        )

    results.sort(
        key=lambda result: (
            -result.choke_point_score,
            -result.risk_coverage,
            result.node_id,
        )
    )

    return results

def analyze_attack_choke_points(
    paths: list[list[AttackAction]],
    graph: SecurityGraph,
) -> AttackChokePointAnalysis:

    return AttackChokePointAnalysis(
        total_paths=len(paths),

        action_frequencies=(
            analyze_action_frequency(
                paths
            )
        ),

        node_frequencies=(
            analyze_node_frequency(
                paths,
                graph,
            )
        ),

        choke_points=(
            score_choke_points(
                paths,
                graph,
            )
        ),
    )