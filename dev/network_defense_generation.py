import yaml

from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph
from core.defense_generation import (
    generate_defense_candidates,
)


def load_graph(
    file_path: str,
) -> SecurityGraph:

    with open(
        file_path,
        "r",
        encoding="utf-8",
    ) as file:

        data = yaml.safe_load(file)

    graph = SecurityGraph()

    for node_data in data["nodes"]:

        graph.add_node(
            SecurityNode(
                **node_data
            )
        )

    for edge_data in data["edges"]:

        graph.add_edge(
            SecurityEdge(
                **edge_data
            )
        )

    return graph

graph = load_graph(
    "examples/tiny_enterprise_network.yaml"
)

defenses = generate_defense_candidates(
    graph
)

print(
    "ARGUS NETWORK DEFENSE GENERATION"
)

print(
    "\nCandidates generated:",
    len(defenses),
)

for number, defense in enumerate(
    defenses,
    start=1,
):

    print(
        f"\nDEFENSE-{number:03}"
    )

    print(
        f"Name: "
        f"{defense.name}"
    )

    print(
        f"Type: "
        f"{defense.type.value}"
    )

    print(
        f"Source: "
        f"{defense.source}"
    )

    print(
        f"Target: "
        f"{defense.target}"
    )

    if defense.action is not None:
        print(
            f"Action: "
            f"{defense.action}"
        )

    if defense.relation is not None:
        print(
            f"Relation: "
            f"{defense.relation}"
        )

