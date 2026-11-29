from pydantic import BaseModel

from .attack_path import AttackPath
from .attack_search import find_attack_paths
from .actions import AttackAction
from .defense import DefenseAction
from .graph import SecurityGraph
from .state import AttackerState

from .operational import (
    OperationalRequirement,
    requirement_is_satisfied,
) 

class DefenseEvaluation(BaseModel):
    defense: DefenseAction

    baseline_path_count: int
    remaining_path_count: int
    paths_eliminated: int

    baseline_attack_score: float
    remaining_attack_score: float
    risk_reduction: float

    defense_efficiency: float

    applied: bool

    broken_requirements: list[str]
    broken_requirement_count: int
    operationally_viable: bool


def evaluate_defense(
    defense: DefenseAction,
    graph: SecurityGraph,
    initial_state: AttackerState,
    actions: list[AttackAction],
    target_asset: str,
    operational_requirements: list[OperationalRequirement] | None = None,
    operational_weight: float = 1.0,
) -> DefenseEvaluation:
    if operational_requirements is None:
        operational_requirements = []

    # ------------------------------------
    # Analyze original environment
    # ------------------------------------

    baseline_raw_paths = find_attack_paths(
        initial_state=initial_state,
        actions=actions,
        graph=graph,
        target_asset=target_asset,
    )

    baseline_paths = [
        AttackPath(actions=path)
        for path in baseline_raw_paths
    ]

    baseline_attack_score = sum(
        path.attack_score
        for path in baseline_paths
    )

    # ------------------------------------
    # Create counterfactual environment
    # ------------------------------------

    defended_graph = graph.clone()

    applied = defense.apply(
        defended_graph
    )
    broken_requirements = []

    for requirement in operational_requirements:

        if not requirement_is_satisfied(
            requirement=requirement,
            graph=defended_graph,
        ):
            broken_requirements.append(
                requirement.id
            )

    broken_requirement_count = len(
        broken_requirements
    )

    operationally_viable = (
        broken_requirement_count == 0
    )
    
    # ------------------------------------
    # Analyze defended environment
    # ------------------------------------

    remaining_raw_paths = find_attack_paths(
        initial_state=initial_state,
        actions=actions,
        graph=defended_graph,
        target_asset=target_asset,
    )

    remaining_paths = [
        AttackPath(actions=path)
        for path in remaining_raw_paths
    ]

    remaining_attack_score = sum(
        path.attack_score
        for path in remaining_paths
    )

    # ------------------------------------
    # Calculate defense impact
    # ------------------------------------

    baseline_count = len(baseline_paths)
    remaining_count = len(remaining_paths)

    paths_eliminated = (
        baseline_count
        - remaining_count
    )

    risk_reduction = max(
        0.0,
        baseline_attack_score
        - remaining_attack_score,
    )

    defense_cost = (
        defense.cost
        +
        operational_weight
        * defense.operational_impact
    )

    if defense_cost > 0:
        defense_efficiency = (
            risk_reduction
            / defense_cost
        )
    else:
        defense_efficiency = risk_reduction

    return DefenseEvaluation(
        defense=defense,

        baseline_path_count=baseline_count,
        remaining_path_count=remaining_count,
        paths_eliminated=paths_eliminated,

        baseline_attack_score=baseline_attack_score,
        remaining_attack_score=remaining_attack_score,
        risk_reduction=risk_reduction,

        defense_efficiency=defense_efficiency,

        applied=applied,

        broken_requirements=broken_requirements,
        broken_requirement_count=broken_requirement_count,
        operationally_viable=operationally_viable,
    )