from pydantic import BaseModel

from .attack_analysis import ChokePointScore
from .defense import DefenseAction
from .defense_evaluator import DefenseEvaluation

from .actions import AttackAction
from .defense_evaluator import evaluate_defense
from .graph import SecurityGraph
from .operational import OperationalRequirement
from .state import AttackerState

class DefenseRecommendation(BaseModel):
    defense: DefenseAction

    affected_choke_points: list[str]

    highest_choke_point_score: float

    risk_reduction: float
    paths_eliminated: int

    cost: float
    operational_impact: float

    defense_efficiency: float

    operationally_viable: bool
    broken_requirements: list[str]
class ChokePointDefenseOption(BaseModel):
    choke_point: ChokePointScore
    defense: DefenseAction

    risk_reduction: float
    paths_eliminated: int

    cost: float
    operational_impact: float

    defense_efficiency: float

    operationally_viable: bool
    broken_requirements: list[str]

def defense_targets_choke_point(
    defense: DefenseAction,
    choke_point: ChokePointScore,
) -> bool:

    node_id = choke_point.node_id

    return (
        defense.source == node_id
        or defense.target == node_id
    )
def organize_defense_recommendations(
    options: list[ChokePointDefenseOption],
) -> list[DefenseRecommendation]:

    grouped: dict[str, list[ChokePointDefenseOption]] = {}

    for option in options:

        defense_id = option.defense.id

        if defense_id not in grouped:
            grouped[defense_id] = []

        grouped[defense_id].append(
            option
        )

    recommendations = []

    for defense_options in grouped.values():

        first = defense_options[0]

        affected_choke_points = sorted(
            {
                option.choke_point.node_id
                for option in defense_options
            }
        )

        highest_choke_point_score = max(
            option.choke_point.choke_point_score
            for option in defense_options
        )

        recommendations.append(
            DefenseRecommendation(
                defense=first.defense,

                affected_choke_points=(
                    affected_choke_points
                ),

                highest_choke_point_score=(
                    highest_choke_point_score
                ),

                risk_reduction=(
                    first.risk_reduction
                ),

                paths_eliminated=(
                    first.paths_eliminated
                ),

                cost=first.cost,

                operational_impact=(
                    first.operational_impact
                ),

                defense_efficiency=(
                    first.defense_efficiency
                ),

                operationally_viable=(
                    first.operationally_viable
                ),

                broken_requirements=(
                    first.broken_requirements
                ),
            )
        )

    recommendations.sort(
        key=lambda recommendation: (
            not recommendation.operationally_viable,
            -recommendation.risk_reduction,
            -recommendation.highest_choke_point_score,
            -recommendation.defense_efficiency,
            recommendation.cost,
        )
    )

    return recommendations

def analyze_choke_point_defenses(
    choke_points: list[ChokePointScore],
    candidate_defenses: list[DefenseAction],
    graph: SecurityGraph,
    initial_state: AttackerState,
    actions: list[AttackAction],
    target_asset: str,
    operational_requirements: list[OperationalRequirement] | None = None,
) -> list[ChokePointDefenseOption]:

    results = []

    for choke_point in choke_points:

        if not choke_point.actionable:
            continue

        for defense in candidate_defenses:

            if not defense_targets_choke_point(
                defense=defense,
                choke_point=choke_point,
            ):
                continue

            evaluation = evaluate_defense(
                defense=defense,
                graph=graph,
                initial_state=initial_state,
                actions=actions,
                target_asset=target_asset,
                operational_requirements=operational_requirements,
            )

            results.append(
                ChokePointDefenseOption(
                    choke_point=choke_point,
                    defense=defense,

                    risk_reduction=(
                        evaluation.risk_reduction
                    ),

                    paths_eliminated=(
                        evaluation.paths_eliminated
                    ),

                    cost=defense.cost,

                    operational_impact=(
                        defense.operational_impact
                    ),

                    defense_efficiency=(
                        evaluation.defense_efficiency
                    ),

                    operationally_viable=(
                        evaluation.operationally_viable
                    ),

                    broken_requirements=(
                        evaluation.broken_requirements
                    ),
                )
            )

    results.sort(
        key=lambda result: (
            not result.operationally_viable,
            -result.risk_reduction,
            -result.choke_point.choke_point_score,
            result.cost,
        )
    )

    return results

