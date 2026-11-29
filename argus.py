import argparse

from core.argus_engine import (
    analyze_scenario,
)
from core.scenario_loader import (
    load_scenario,
)


def print_attack_paths(
    result,
) -> None:

    print(
        "\n=== ATTACK PATHS ==="
    )

    if not result.attack_paths:
        print(
            "No feasible attack paths found."
        )
        return

    for number, path in enumerate(
        result.attack_paths,
        start=1,
    ):

        print(
            f"\nAP-{number:03}"
        )

        for step_number, action in enumerate(
            path.actions,
            start=1,
        ):

            print(
                f"{step_number}. "
                f"{action.name}"
            )

        print(
            "Success probability:",
            f"{path.success_probability:.4f}",
        )

        print(
            "Detection probability:",
            f"{path.detection_probability:.4f}",
        )

        print(
            "Total cost:",
            f"{path.total_cost:.2f}",
        )

        print(
            "Attack score:",
            f"{path.attack_score:.4f}",
        )


def print_choke_points(
    result,
) -> None:

    print(
        "\n=== ACTIONABLE CHOKE POINTS ==="
    )

    actionable = [
        choke_point
        for choke_point
        in (
            result
            .choke_point_analysis
            .choke_points
        )
        if choke_point.actionable
    ]

    if not actionable:
        print(
            "No actionable choke points found."
        )
        return

    for number, choke_point in enumerate(
        actionable,
        start=1,
    ):

        print(
            f"\n{number}. "
            f"{choke_point.node_id}"
        )

        print(
            "Type:",
            choke_point.node_type,
        )

        print(
            "Path coverage:",
            f"{choke_point.path_coverage:.1%}",
        )

        print(
            "Risk coverage:",
            f"{choke_point.risk_coverage:.1%}",
        )

        print(
            "Choke-point score:",
            f"{choke_point.choke_point_score:.4f}",
        )


def print_defense_recommendations(
    result,
) -> None:

    print(
        "\n=== DEFENSE RECOMMENDATIONS ==="
    )

    if not result.defense_recommendations:
        print(
            "No defense recommendations found."
        )
        return

    for number, recommendation in enumerate(
        result.defense_recommendations,
        start=1,
    ):

        print(
            f"\nRECOMMENDATION-{number:03}"
        )

        print(
            "Defense:",
            recommendation.defense.name,
        )

        print(
            "Risk reduction:",
            f"{recommendation.risk_reduction:.4f}",
        )

        print(
            "Paths eliminated:",
            recommendation.paths_eliminated,
        )

        print(
            "Cost:",
            f"{recommendation.cost:.2f}",
        )

        print(
            "Operational impact:",
            f"{recommendation.operational_impact:.2f}",
        )

        print(
            "Defense efficiency:",
            f"{recommendation.defense_efficiency:.4f}",
        )

        print(
            "Operationally viable:",
            recommendation.operationally_viable,
        )

        if recommendation.broken_requirements:

            print(
                "Broken requirements:"
            )

            for requirement in (
                recommendation
                .broken_requirements
            ):

                print(
                    f"  - {requirement}"
                )

def print_defense_optimization(
    result,
) -> None:

    print(
        "\n=== DEFENSE SET OPTIMIZATION ==="
    )

    optimization = (
        result.defense_optimization
    )

    if optimization is None:

        print(
            "No defense optimization "
            "results available."
        )
        return

    best = (
        optimization
        .best_complete_solution
    )

    if best is None:

        print(
            "No operationally viable "
            "complete defense set found."
        )

        if (
            optimization
            .feasible_partial_solutions
        ):

            best_partial = (
                optimization
                .feasible_partial_solutions[0]
            )

            print(
                "\nBest partial solution:"
            )

            for defense in (
                best_partial.defenses
            ):
                print(
                    f"  - {defense.name}"
                )

            print(
                "Risk reduction:",
                f"{best_partial.risk_reduction:.4f}",
            )

            print(
                "Total cost:",
                f"{best_partial.total_cost:.2f}",
            )

        return

    print(
        "Best complete solution:"
    )

    for defense in best.defenses:
        print(
            f"  - {defense.name}"
        )

    print(
        "Paths eliminated:",
        best.paths_eliminated,
    )

    print(
        "Risk reduction:",
        f"{best.risk_reduction:.4f}",
    )

    print(
        "Total cost:",
        f"{best.total_cost:.2f}",
    )

    print(
        "Operational impact:",
        f"{best.total_operational_impact:.2f}",
    )

    print(
        "Defense efficiency:",
        f"{best.defense_efficiency:.4f}",
    )

def print_budget_optimization(
    result,
) -> None:

    budget_result = (
        result.budget_optimization
    )

    if budget_result is None:
        return

    print(
        "\n=== BUDGET OPTIMIZATION ==="
    )

    print(
        "Maximum budget:",
        f"{budget_result.max_budget:.2f}",
    )

    best = (
        budget_result
        .best_affordable_solution
    )

    if best is None:

        print(
            "No operationally viable "
            "defense set fits the budget."
        )
        return

    print(
        "\nBest affordable solution:"
    )

    for defense in best.defenses:
        print(
            f"  - {defense.name}"
        )

    print(
        "Complete protection:",
        best.all_paths_eliminated,
    )

    print(
        "Paths eliminated:",
        best.paths_eliminated,
    )

    print(
        "Risk reduction:",
        f"{best.risk_reduction:.4f}",
    )

    print(
        "Total cost:",
        f"{best.total_cost:.2f}",
    )

    print(
        "Operational impact:",
        f"{best.total_operational_impact:.2f}",
    )

    print(
        "Defense efficiency:",
        f"{best.defense_efficiency:.4f}",
    )

def main() -> None:

    parser = argparse.ArgumentParser(
        description=(
            "ARGUS security graph "
            "analysis engine"
        )
    )

    parser.add_argument(
        "scenario",
        help=(
            "Path to an ARGUS "
            "scenario YAML file"
        ),
    )

    parser.add_argument(
        "--budget",
        type=float,
        default=None,
        help=(
            "Maximum defense budget "
            "for budget-constrained analysis"
        ),
    )

    args = parser.parse_args()

    scenario = load_scenario(
        args.scenario
    )

    if not scenario.target_assets:

        raise ValueError(
            "Scenario contains no "
            "target assets."
        )

    target_asset = (
        scenario.target_assets[0]
    )

    print(
        "ARGUS"
    )

    print(
        "Scenario:",
        args.scenario,
    )

    print(
        "Target asset:",
        target_asset,
    )

    result = analyze_scenario(
        scenario=scenario,
        target_asset=target_asset,
        max_budget=args.budget,
    )

    print_attack_paths(
        result
    )

    print_choke_points(
        result
    )

    print_defense_recommendations(
        result
    )

    print_defense_optimization(
    result
    )

    print_budget_optimization(
        result
    )


if __name__ == "__main__":
    main()