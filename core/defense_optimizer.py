from itertools import combinations

from pydantic import BaseModel

from .actions import AttackAction
from .attack_path import AttackPath
from .attack_search import find_attack_paths
from .defense import DefenseAction
from .graph import SecurityGraph
from .state import AttackerState
from .operational import (
    OperationalRequirement,
    requirement_is_satisfied,
)

class DefenseSetEvaluation(BaseModel):
    defenses: list[DefenseAction]

    baseline_path_count: int
    remaining_path_count: int
    paths_eliminated: int

    baseline_attack_score: float
    remaining_attack_score: float
    risk_reduction: float

    total_cost: float
    total_operational_impact: float

    defense_efficiency: float

    all_paths_eliminated: bool

    broken_requirements: list[str]
    broken_requirement_count: int

    operationally_viable: bool


def evaluate_defense_set(
    defenses: list[DefenseAction],
    graph: SecurityGraph,
    initial_state: AttackerState,
    actions: list[AttackAction],
    target_asset: str,
    operational_requirements: list[OperationalRequirement] | None = None,
    operational_weight: float = 1.0,
) -> DefenseSetEvaluation:

    if operational_requirements is None:
        operational_requirements = []

    # ----------------------------------
    # Baseline environment
    # ----------------------------------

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

    # ----------------------------------
    # Clone environment
    # ----------------------------------

    defended_graph = graph.clone()

    # Apply every defense in the set
    for defense in defenses:
        defense.apply(defended_graph)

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

    # ----------------------------------
    # Analyze defended environment
    # ----------------------------------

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

    # ----------------------------------
    # Metrics
    # ----------------------------------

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

    total_cost = sum(
        defense.cost
        for defense in defenses
    )

    total_operational_impact = sum(
        defense.operational_impact
        for defense in defenses
    )

    weighted_defense_cost = (
        total_cost
        +
        operational_weight
        * total_operational_impact
    )

    if weighted_defense_cost > 0:
        defense_efficiency = (
            risk_reduction
            / weighted_defense_cost
        )
    else:
        defense_efficiency = risk_reduction

    return DefenseSetEvaluation(
        defenses=defenses,

        baseline_path_count=baseline_count,
        remaining_path_count=remaining_count,
        paths_eliminated=paths_eliminated,

        baseline_attack_score=baseline_attack_score,
        remaining_attack_score=remaining_attack_score,
        risk_reduction=risk_reduction,

        total_cost=total_cost,
        total_operational_impact=total_operational_impact,

        defense_efficiency=defense_efficiency,

        all_paths_eliminated=(
            remaining_count == 0
        ),

        broken_requirements=broken_requirements,
        broken_requirement_count=broken_requirement_count,

        operationally_viable=operationally_viable,
    )

def find_best_defense_sets(
    candidate_defenses: list[DefenseAction],
    graph: SecurityGraph,
    initial_state: AttackerState,
    actions: list[AttackAction],
    target_asset: str,
    operational_requirements: list[OperationalRequirement] | None = None,
    max_set_size: int | None = None,
    operational_weight: float = 1.0,
) -> list[DefenseSetEvaluation]:
    """
    Evaluate combinations of defenses.

    Results are sorted so that complete protection is
    preferred first, followed by lower weighted cost.
    """

    if max_set_size is None:
        max_set_size = len(candidate_defenses)

    evaluations: list[DefenseSetEvaluation] = []

    for set_size in range(
        1,
        max_set_size + 1,
    ):

        for defense_tuple in combinations(
            candidate_defenses,
            set_size,
        ):

            defense_set = list(defense_tuple)

            evaluation = evaluate_defense_set(
                defenses=defense_set,
                graph=graph,
                initial_state=initial_state,
                actions=actions,
                target_asset=target_asset,
                operational_requirements=operational_requirements,
                operational_weight=operational_weight,
            )

            evaluations.append(evaluation)

    evaluations.sort(
        key=lambda evaluation: (
            not evaluation.operationally_viable,
            not evaluation.all_paths_eliminated,
            (
                evaluation.total_cost
                +
                operational_weight
                * evaluation.total_operational_impact
            ),
            -evaluation.risk_reduction,
        )
    )

    return evaluations

def find_minimal_complete_defense_sets(
    evaluations: list[DefenseSetEvaluation],
    operational_weight: float = 1.0,
) -> list[DefenseSetEvaluation]:
    """
    Return complete-protection defense sets that contain
    no unnecessary defenses.

    A defense set is non-minimal if a proper subset of it
    also eliminates all attack paths.
    """

    complete_sets = [
        evaluation
        for evaluation in evaluations
        if evaluation.all_paths_eliminated
    ]

    minimal_sets = []

    for candidate in complete_sets:

        candidate_ids = {
            defense.id
            for defense in candidate.defenses
        }

        is_minimal = True

        for other in complete_sets:

            if other is candidate:
                continue

            other_ids = {
                defense.id
                for defense in other.defenses
            }

            # Proper subset that already provides
            # complete protection.
            if (
                other_ids < candidate_ids
            ):
                is_minimal = False
                break

        if is_minimal:
            minimal_sets.append(candidate)

    minimal_sets.sort(
        key=lambda evaluation: (
            evaluation.total_cost
            +
            operational_weight
            * evaluation.total_operational_impact
        )
    )

    return minimal_sets

class DefenseOptimizationResult(BaseModel):
    best_complete_solution: DefenseSetEvaluation | None

    feasible_complete_solutions: list[DefenseSetEvaluation]
    feasible_partial_solutions: list[DefenseSetEvaluation]
    infeasible_solutions: list[DefenseSetEvaluation]

def organize_defense_results(
    evaluations: list[DefenseSetEvaluation],
    operational_weight: float = 1.0,
) -> DefenseOptimizationResult:

    feasible_complete_solutions = []
    feasible_partial_solutions = []
    infeasible_solutions = []

    for evaluation in evaluations:

        if not evaluation.operationally_viable:
            infeasible_solutions.append(
                evaluation
            )

        elif evaluation.all_paths_eliminated:
            feasible_complete_solutions.append(
                evaluation
            )

        else:
            feasible_partial_solutions.append(
                evaluation
            )

    feasible_complete_solutions.sort(
        key=lambda evaluation: (
            evaluation.total_cost
            +
            operational_weight
            * evaluation.total_operational_impact
        )
    )

    feasible_partial_solutions.sort(
        key=lambda evaluation: (
            -evaluation.risk_reduction,
            (
                evaluation.total_cost
                +
                operational_weight
                * evaluation.total_operational_impact
            ),
        )
    )

    infeasible_solutions.sort(
        key=lambda evaluation: (
            evaluation.broken_requirement_count,
            (
                evaluation.total_cost
                +
                operational_weight
                * evaluation.total_operational_impact
            ),
        )
    )

    if feasible_complete_solutions:
        best_complete_solution = (
            feasible_complete_solutions[0]
        )
    else:
        best_complete_solution = None

    return DefenseOptimizationResult(
        best_complete_solution=best_complete_solution,
        feasible_complete_solutions=(
            feasible_complete_solutions
        ),
        feasible_partial_solutions=(
            feasible_partial_solutions
        ),
        infeasible_solutions=(
            infeasible_solutions
        ),
    )
class BudgetOptimizationResult(BaseModel):
    max_budget: float

    best_affordable_solution: DefenseSetEvaluation | None

    affordable_complete_solutions: list[DefenseSetEvaluation]
    affordable_partial_solutions: list[DefenseSetEvaluation]

    over_budget_solutions: list[DefenseSetEvaluation]
    infeasible_solutions: list[DefenseSetEvaluation]

def organize_budget_results(
    evaluations: list[DefenseSetEvaluation],
    max_budget: float,
    operational_weight: float = 1.0,
) -> BudgetOptimizationResult:

    affordable_complete_solutions = []
    affordable_partial_solutions = []

    over_budget_solutions = []
    infeasible_solutions = []

    for evaluation in evaluations:

        if not evaluation.operationally_viable:
            infeasible_solutions.append(
                evaluation
            )
            continue

        if evaluation.total_cost > max_budget:
            over_budget_solutions.append(
                evaluation
            )
            continue

        if evaluation.all_paths_eliminated:
            affordable_complete_solutions.append(
                evaluation
            )

        else:
            affordable_partial_solutions.append(
                evaluation
            )

    affordable_complete_solutions.sort(
        key=lambda evaluation: (
            evaluation.total_cost
            +
            operational_weight
            * evaluation.total_operational_impact
        )
    )

    affordable_partial_solutions.sort(
        key=lambda evaluation: (
            -evaluation.risk_reduction,
            (
                evaluation.total_cost
                +
                operational_weight
                * evaluation.total_operational_impact
            ),
        )
    )

    over_budget_solutions.sort(
        key=lambda evaluation:
            evaluation.total_cost
    )

    infeasible_solutions.sort(
        key=lambda evaluation: (
            evaluation.broken_requirement_count,
            evaluation.total_cost,
        )
    )

    if affordable_complete_solutions:

        best_affordable_solution = (
            affordable_complete_solutions[0]
        )

    elif affordable_partial_solutions:

        best_affordable_solution = (
            affordable_partial_solutions[0]
        )

    else:

        best_affordable_solution = None

    return BudgetOptimizationResult(
        max_budget=max_budget,

        best_affordable_solution=(
            best_affordable_solution
        ),

        affordable_complete_solutions=(
            affordable_complete_solutions
        ),

        affordable_partial_solutions=(
            affordable_partial_solutions
        ),

        over_budget_solutions=(
            over_budget_solutions
        ),

        infeasible_solutions=(
            infeasible_solutions
        ),
    )