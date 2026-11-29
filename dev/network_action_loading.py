import yaml

from core.state import AttackerState
from core.attack_search import find_attack_paths
from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph
from core.action_io import load_actions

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
            SecurityNode(**node_data)
        )

    for edge_data in data["edges"]:
        graph.add_edge(
            SecurityEdge(**edge_data)
        )

    return graph

graph = load_graph(
    "examples/tiny_enterprise_network.yaml"
)

actions = load_actions(
    "examples/tiny_enterprise_actions.yaml"
)

initial_state = AttackerState()

paths = find_attack_paths(
    initial_state=initial_state,
    actions=actions,
    graph=graph,
    target_asset=(
        "asset:sensitive-documents"
    ),
)

print(
    "ARGUS STRUCTURED ACTION LOADING TEST"
)

print(
    "\nActions loaded:",
    len(actions),
)

print(
    "Attack paths found:",
    len(paths),
)

for number, path in enumerate(
    paths,
    start=1,
):

    print(
        f"\nAP-{number:03}"
    )

    for step_number, action in enumerate(
        path,
        start=1,
    ):

        print(
            f"{step_number}. "
            f"{action.name}"
        )