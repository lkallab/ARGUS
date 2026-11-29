import yaml

from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph
from core.defense_generation import (
    generate_defense_candidates,
)

from core.defense_costing import (
    enrich_defense_costing,
)

from core.operational import (
    OperationalRequirement,
)

def load_graph(file_path: str) -> SecurityGraph:
    with open(file_path, "r", encoding="utf-8") as file:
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
    "examples/tiny_network.yaml"
)
operational_requirements = [
    OperationalRequirement(
        id="requirement:web-db-read",
        name="Web Role Requires Customer DB Read",
        source="identity:web-role",
        target="database:customer-db",
        relation="has_permission",
        action="db.read",
        criticality=1.0,
    ),

    OperationalRequirement(
        id="requirement:admin-db-read",
        name="Admin Role Requires Customer DB Read",
        source="identity:admin-role",
        target="database:customer-db",
        relation="has_permission",
        action="db.read",
        criticality=1.0,
    ),
    
    OperationalRequirement(
    id="requirement:public-web-reachable",
    name="Public Web Service Must Remain Internet Reachable",
    source="external:internet",
    target="service:web",
    relation="can_reach",
    criticality=1.0,
    ),
]

generated_defenses = (
    generate_defense_candidates(
        graph
    )
)

enriched_defenses = (
    enrich_defense_costing(
        defenses=generated_defenses,
        graph=graph,
        operational_requirements=(
            operational_requirements
        ),
    )
)

print(
    "ARGUS AUTOMATIC DEFENSE COSTING"
)

for number, defense in enumerate(
    enriched_defenses,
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
        f"Cost: "
        f"{defense.cost:.2f}"
    )

    print(
        f"Operational impact: "
        f"{defense.operational_impact:.2f}"
    )