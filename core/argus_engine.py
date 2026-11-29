from pydantic import BaseModel, Field

from core.attack_analysis import (
    AttackChokePointAnalysis,
    analyze_attack_choke_points,
)
from core.attack_path import AttackPath
from core.attack_search import find_attack_paths
from core.choke_point_defense import (
    DefenseRecommendation,
    analyze_choke_point_defenses,
    organize_defense_recommendations,
)
from core.defense_costing import enrich_defense_costing
from core.defense_generation import generate_defense_candidates
from core.scenario import Scenario
from core.defense_optimizer import (
    DefenseOptimizationResult,
    BudgetOptimizationResult,
    find_best_defense_sets,
    organize_defense_results,
    organize_budget_results,
)

class ArgusAnalysisResult(BaseModel):
    attack_paths: list[AttackPath] = Field(
        default_factory=list
    )

    choke_point_analysis: AttackChokePointAnalysis

    defense_recommendations: list[
        DefenseRecommendation
    ] = Field(
        default_factory=list
    )

    defense_optimization: (
        DefenseOptimizationResult | None
    ) = None

    budget_optimization: (
        BudgetOptimizationResult | None
    ) = None

def analyze_scenario(
    scenario: Scenario,
    target_asset: str,
    max_budget:float | None = None,
) -> ArgusAnalysisResult:

    raw_paths = find_attack_paths(
        initial_state=scenario.initial_state,
        actions=scenario.actions,
        graph=scenario.graph,
        target_asset=target_asset,
    )

    attack_paths = [
        AttackPath(actions=path)
        for path in raw_paths
    ]

    choke_point_analysis = (
        analyze_attack_choke_points(
            paths=raw_paths,
            graph=scenario.graph,
        )
    )

    generated_defenses = (
        generate_defense_candidates(
            scenario.graph
        )
    )

    defenses = enrich_defense_costing(
        defenses=generated_defenses,
        graph=scenario.graph,
        operational_requirements=(
            scenario.operational_requirements
        ),
    )

    defense_options = (
        analyze_choke_point_defenses(
            choke_points=(
                choke_point_analysis.choke_points
            ),
            candidate_defenses=defenses,
            graph=scenario.graph,
            initial_state=(
                scenario.initial_state
            ),
            actions=scenario.actions,
            target_asset=target_asset,
            operational_requirements=(
                scenario.operational_requirements
            ),
        )
    )

    defense_recommendations = (
        organize_defense_recommendations(
            defense_options
        )
    )

    defense_set_evaluations = (
        find_best_defense_sets(
            candidate_defenses=defenses,
            graph=scenario.graph,
            initial_state=scenario.initial_state,
            actions=scenario.actions,
            target_asset=target_asset,
            operational_requirements=(
                scenario.operational_requirements
            ),
        )
    )

    defense_optimization = (
        organize_defense_results(
            defense_set_evaluations
        )
    )

    budget_optimization = None

    if max_budget is not None:

        budget_optimization = (
            organize_budget_results(
                evaluations=(
                     defense_set_evaluations
                ),
                max_budget=max_budget,
        )
    )

    return ArgusAnalysisResult(
        attack_paths=attack_paths,
        choke_point_analysis=(
            choke_point_analysis
        ),
        defense_recommendations=(
            defense_recommendations
        ),
        defense_optimization=(
        defense_optimization
        ),
        budget_optimization=(
            budget_optimization
        ),
    )