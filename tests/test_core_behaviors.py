import pytest

from core.scenario_loader import load_scenario
from core.defense_generation import (
    generate_defense_candidates,
)


@pytest.fixture
def enterprise_scenario():

    return load_scenario(
        "examples/tiny_enterprise_scenario.yaml"
    )


def test_graph_clone_is_independent(
    enterprise_scenario,
):

    graph = enterprise_scenario.graph

    cloned_graph = graph.clone()

    removed = cloned_graph.remove_relationship(
        source="external:internet",
        target="service:vpn-gateway",
        relation="can_reach",
    )

    assert removed is True

    assert cloned_graph.has_relationship(
        source="external:internet",
        target="service:vpn-gateway",
        relation="can_reach",
    ) is False

    assert graph.has_relationship(
        source="external:internet",
        target="service:vpn-gateway",
        relation="can_reach",
    ) is True


def test_vpn_patch_removes_vulnerability(
    enterprise_scenario,
):

    graph = enterprise_scenario.graph.clone()

    defenses = generate_defense_candidates(
        graph
    )

    vpn_patch = next(
        defense
        for defense in defenses
        if (
            defense.source
            == "service:vpn-gateway"
            and defense.target
            == "vuln:vpn-rce"
            and defense.type.value
            == "patch_vulnerability"
        )
    )

    applied = vpn_patch.apply(
        graph
    )

    assert applied is True

    assert graph.has_relationship(
        source="service:vpn-gateway",
        target="vuln:vpn-rce",
        relation="has_vulnerability",
    ) is False


def test_permission_defense_removes_permission(
    enterprise_scenario,
):

    graph = enterprise_scenario.graph.clone()

    defenses = generate_defense_candidates(
        graph
    )

    permission_defense = next(
        defense
        for defense in defenses
        if (
            defense.source
            == "identity:domain-admin"
            and defense.target
            == "host:file-server"
            and defense.action
            == "file.read"
        )
    )

    assert graph.has_permission(
        identity="identity:domain-admin",
        resource="host:file-server",
        action="file.read",
    ) is True

    applied = permission_defense.apply(
        graph
    )

    assert applied is True

    assert graph.has_permission(
        identity="identity:domain-admin",
        resource="host:file-server",
        action="file.read",
    ) is False


def test_network_defense_generation_count(
    enterprise_scenario,
):

    defenses = generate_defense_candidates(
        enterprise_scenario.graph
    )

    assert len(defenses) == 7


def test_generated_defense_types(
    enterprise_scenario,
):

    defenses = generate_defense_candidates(
        enterprise_scenario.graph
    )

    defense_types = {
        defense.type.value
        for defense in defenses
    }

    assert defense_types == {
        "patch_vulnerability",
        "remove_permission",
        "block_relationship",
    }