import yaml

from core.actions import AttackAction
from core.effects import Effect
from core.edges import SecurityEdge
from core.graph import SecurityGraph
from core.nodes import SecurityNode
from core.operational import OperationalRequirement
from core.preconditions import Precondition
from core.scenario import Scenario
from core.state import AttackerState


def load_scenario(
    file_path: str,
) -> Scenario:

    with open(
        file_path,
        "r",
        encoding="utf-8",
    ) as file:

        data = yaml.safe_load(file)

    graph = SecurityGraph()

    for node_data in data.get(
        "nodes",
        [],
    ):
        graph.add_node(
            SecurityNode(**node_data)
        )

    for edge_data in data.get(
        "edges",
        [],
    ):
        graph.add_edge(
            SecurityEdge(**edge_data)
        )

    actions = []

    for action_data in data.get(
        "actions",
        [],
    ):

        action_data = action_data.copy()

        preconditions = [
            Precondition(**precondition)
            for precondition
            in action_data.pop(
                "preconditions",
                [],
            )
        ]

        effects = [
            Effect(**effect)
            for effect
            in action_data.pop(
                "effects",
                [],
            )
        ]

        actions.append(
            AttackAction(
                **action_data,
                preconditions=preconditions,
                effects=effects,
            )
        )

    initial_state_data = data.get(
        "initial_state",
        {},
    )

    initial_state = AttackerState(
        **initial_state_data
    )

    operational_requirements = [
        OperationalRequirement(
            **requirement_data
        )
        for requirement_data
        in data.get(
            "operational_requirements",
            [],
        )
    ]

    target_assets = data.get(
        "target_assets",
        [],
    )

    return Scenario(
        graph=graph,
        actions=actions,
        initial_state=initial_state,
        operational_requirements=(
            operational_requirements
        ),
        target_assets=target_assets,
    )