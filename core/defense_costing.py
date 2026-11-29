from .defense import DefenseAction
from .enums import DefenseType
from .graph import SecurityGraph
from .operational import OperationalRequirement


def _get_node_criticality(
    graph: SecurityGraph,
    node_id: str,
) -> float:

    node_data = graph.graph.nodes[
        node_id
    ]

    return float(
        node_data.get(
            "criticality",
            0.0,
        )
    )


def _defense_breaks_requirement(
    defense: DefenseAction,
    requirement: OperationalRequirement,
) -> bool:

    if defense.type == DefenseType.REMOVE_PERMISSION:

        return (
            requirement.relation == "has_permission"
            and requirement.source == defense.source
            and requirement.target == defense.target
            and requirement.action == defense.action
        )

    if defense.type == DefenseType.BLOCK_RELATIONSHIP:

        return (
            requirement.relation == defense.relation
            and requirement.source == defense.source
            and requirement.target == defense.target
        )

    return False

def estimate_defense_cost(
    defense: DefenseAction,
    graph: SecurityGraph,
) -> float:

    if defense.type == DefenseType.PATCH_VULNERABILITY:

        source_criticality = _get_node_criticality(
            graph,
            defense.source,
        )

        return (
            1.0
            + source_criticality
        )

    if defense.type == DefenseType.REMOVE_PERMISSION:

        target_criticality = _get_node_criticality(
            graph,
            defense.target,
        )

        return (
            0.5
            + 0.5 * target_criticality
        )
    

    return 1.0

def estimate_operational_impact(
    defense: DefenseAction,
    graph: SecurityGraph,
    operational_requirements: list[OperationalRequirement] | None = None,
) -> float:

    if operational_requirements is None:
        operational_requirements = []

    broken_requirement_criticality = 0.0

    for requirement in operational_requirements:

        if _defense_breaks_requirement(
            defense,
            requirement,
        ):
            broken_requirement_criticality += (
                requirement.criticality
            )

    if defense.type == DefenseType.REMOVE_PERMISSION:

        target_criticality = _get_node_criticality(
            graph,
            defense.target,
        )

        return min(
            1.0,
            (
                0.25 * target_criticality
                +
                0.75 * broken_requirement_criticality
            ),
        )

    if defense.type == DefenseType.PATCH_VULNERABILITY:

        source_criticality = _get_node_criticality(
            graph,
            defense.source,
        )

        return min(
            1.0,
            0.10 * source_criticality,
        )

    if defense.type == DefenseType.BLOCK_RELATIONSHIP:

        target_criticality = _get_node_criticality(
            graph,
            defense.target,
        )

        return min(
            1.0,
            (
                0.20 * target_criticality
                +
                0.80 * broken_requirement_criticality
            ),
        )

    return 0.0

def enrich_defense_costing(
    defenses: list[DefenseAction],
    graph: SecurityGraph,
    operational_requirements: list[OperationalRequirement] | None = None,
) -> list[DefenseAction]:

    enriched = []

    for defense in defenses:

        defense_copy = defense.model_copy(
            deep=True
        )

        defense_copy.cost = (
            estimate_defense_cost(
                defense=defense_copy,
                graph=graph,
            )
        )

        defense_copy.operational_impact = (
            estimate_operational_impact(
                defense=defense_copy,
                graph=graph,
                operational_requirements=operational_requirements,
            )
        )

        enriched.append(
            defense_copy
        )

    return enriched