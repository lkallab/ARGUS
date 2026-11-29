import pytest

from core.argus_engine import analyze_scenario
from core.scenario_loader import load_scenario


@pytest.fixture
def enterprise_scenario():

    return load_scenario(
        "examples/tiny_enterprise_scenario.yaml"
    )


def test_nonexistent_target_has_no_attack_path(
    enterprise_scenario,
):

    result = analyze_scenario(
        scenario=enterprise_scenario,
        target_asset="asset:does-not-exist",
    )

    assert result.attack_paths == []


def test_budget_just_below_required_cost(
    enterprise_scenario,
):

    result = analyze_scenario(
        scenario=enterprise_scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
        max_budget=0.99,
    )

    budget = result.budget_optimization

    assert budget is not None

    assert (
        budget.best_affordable_solution
        is None
    )


def test_budget_exactly_matches_required_cost(
    enterprise_scenario,
):

    result = analyze_scenario(
        scenario=enterprise_scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
        max_budget=1.00,
    )

    budget = result.budget_optimization

    assert budget is not None

    best = (
        budget.best_affordable_solution
    )

    assert best is not None

    assert best.total_cost == pytest.approx(
        1.00
    )

    assert best.all_paths_eliminated is True


def test_no_budget_skips_budget_analysis(
    enterprise_scenario,
):

    result = analyze_scenario(
        scenario=enterprise_scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    assert (
        result.budget_optimization
        is None
    )