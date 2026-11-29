import pytest

from core.argus_engine import analyze_scenario
from core.scenario_loader import load_scenario


@pytest.fixture
def enterprise_scenario():

    return load_scenario(
        "examples/tiny_enterprise_scenario.yaml"
    )


def test_enterprise_scenario_loads(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    assert len(scenario.actions) == 7

    assert (
        len(
            scenario.operational_requirements
        )
        == 5
    )

    assert scenario.target_assets == [
        "asset:sensitive-documents"
    ]


def test_enterprise_attack_path_is_found(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    assert len(result.attack_paths) == 1

    path = result.attack_paths[0]

    assert path.step_count == 7

    assert [
        action.name
        for action in path.actions
    ] == [
        "Exploit VPN Gateway",
        "Move to Employee Workstation",
        "Acquire Employee Credential",
        "Authenticate to Internal Server",
        (
            "Escalate Privileges "
            "on Internal Server"
        ),
        (
            "Access File Server "
            "as Domain Admin"
        ),
        (
            "Access Sensitive "
            "Corporate Documents"
        ),
    ]


def test_enterprise_attack_score(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    path = result.attack_paths[0]

    assert path.success_probability == pytest.approx(
        0.3437,
        abs=0.0001,
    )

    assert path.detection_probability == pytest.approx(
        0.7074,
        abs=0.0001,
    )

    assert path.total_cost == pytest.approx(
        4.50
    )

    assert path.attack_score == pytest.approx(
        0.0183,
        abs=0.0001,
    )

def test_enterprise_choke_points(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    actionable = [
        choke_point
        for choke_point
        in result.choke_point_analysis.choke_points
        if choke_point.actionable
    ]

    node_ids = {
        choke_point.node_id
        for choke_point in actionable
    }

    expected_nodes = {
        "credential:employee",
        "host:employee-workstation",
        "host:file-server",
        "host:internal-server",
        "identity:domain-admin",
        "service:vpn-gateway",
    }

    assert node_ids == expected_nodes

    for choke_point in actionable:

        assert (
            choke_point.path_coverage
            == pytest.approx(1.0)
        )

        assert (
            choke_point.risk_coverage
            == pytest.approx(1.0)
        )

        assert (
            choke_point.choke_point_score
            == pytest.approx(1.0)
        )

def test_enterprise_defense_recommendations(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    recommendations = (
        result.defense_recommendations
    )

    assert len(recommendations) == 7

    best = recommendations[0]

    assert best.defense.name == (
        "Patch VPN Gateway Remote Code "
        "Execution on VPN Gateway"
    )

    assert best.operationally_viable is True

    assert best.paths_eliminated == 1

    assert best.risk_reduction == pytest.approx(
        0.0183,
        abs=0.0001,
    )

    assert best.cost == pytest.approx(
        1.00
    )

    assert best.operational_impact == pytest.approx(
        0.00
    )

def test_disruptive_defenses_are_rejected(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    infeasible = [
        recommendation
        for recommendation
        in result.defense_recommendations
        if not recommendation.operationally_viable
    ]

    assert len(infeasible) == 5

    for recommendation in infeasible:

        assert (
            recommendation.broken_requirements
        )

def test_best_complete_defense_set(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    optimization = (
        result.defense_optimization
    )

    assert optimization is not None

    best = (
        optimization.best_complete_solution
    )

    assert best is not None

    assert len(best.defenses) == 1

    assert best.defenses[0].name == (
        "Patch VPN Gateway Remote Code "
        "Execution on VPN Gateway"
    )

    assert best.all_paths_eliminated is True

    assert best.total_cost == pytest.approx(
        1.00
    )

def test_budget_one_finds_complete_solution(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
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

    assert best.all_paths_eliminated is True

    assert best.total_cost == pytest.approx(
        1.00
    )

    assert best.defenses[0].name == (
        "Patch VPN Gateway Remote Code "
        "Execution on VPN Gateway"
    )

def test_budget_half_has_no_solution(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
        max_budget=0.50,
    )

    budget = result.budget_optimization

    assert budget is not None

    assert (
        budget.best_affordable_solution
        is None
    )

def test_enterprise_choke_points(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    actionable = [
        choke_point
        for choke_point
        in result.choke_point_analysis.choke_points
        if choke_point.actionable
    ]

    node_ids = {
        choke_point.node_id
        for choke_point in actionable
    }

    expected_nodes = {
        "credential:employee",
        "host:employee-workstation",
        "host:file-server",
        "host:internal-server",
        "identity:domain-admin",
        "service:vpn-gateway",
    }

    assert node_ids == expected_nodes

    for choke_point in actionable:
        assert (
            choke_point.path_coverage
            == pytest.approx(1.0)
        )

        assert (
            choke_point.risk_coverage
            == pytest.approx(1.0)
        )

        assert (
            choke_point.choke_point_score
            == pytest.approx(1.0)
        )


def test_enterprise_defense_recommendations(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    recommendations = (
        result.defense_recommendations
    )

    assert len(recommendations) == 7

    best = recommendations[0]

    assert best.defense.name == (
        "Patch VPN Gateway Remote Code "
        "Execution on VPN Gateway"
    )

    assert best.operationally_viable is True
    assert best.paths_eliminated == 1

    assert best.risk_reduction == pytest.approx(
        0.0183,
        abs=0.0001,
    )

    assert best.cost == pytest.approx(
        1.00
    )

    assert best.operational_impact == pytest.approx(
        0.00
    )


def test_disruptive_defenses_are_rejected(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    infeasible = [
        recommendation
        for recommendation
        in result.defense_recommendations
        if not recommendation.operationally_viable
    ]

    assert len(infeasible) == 5

    for recommendation in infeasible:
        assert recommendation.broken_requirements


def test_best_complete_defense_set(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
    )

    optimization = (
        result.defense_optimization
    )

    assert optimization is not None

    best = (
        optimization.best_complete_solution
    )

    assert best is not None
    assert len(best.defenses) == 1

    assert best.defenses[0].name == (
        "Patch VPN Gateway Remote Code "
        "Execution on VPN Gateway"
    )

    assert best.all_paths_eliminated is True

    assert best.total_cost == pytest.approx(
        1.00
    )


def test_budget_one_finds_complete_solution(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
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
    assert best.all_paths_eliminated is True

    assert best.total_cost == pytest.approx(
        1.00
    )

    assert best.defenses[0].name == (
        "Patch VPN Gateway Remote Code "
        "Execution on VPN Gateway"
    )


def test_budget_half_has_no_solution(
    enterprise_scenario,
):

    scenario = enterprise_scenario

    result = analyze_scenario(
        scenario=scenario,
        target_asset=(
            "asset:sensitive-documents"
        ),
        max_budget=0.50,
    )

    budget = result.budget_optimization

    assert budget is not None

    assert (
        budget.best_affordable_solution
        is None
    )