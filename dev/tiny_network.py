import yaml

from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph


def load_security_graph(file_path: str) -> SecurityGraph:
    with open(file_path, "r", encoding="utf-8") as file:
        data = yaml.safe_load(file)

    graph = SecurityGraph()

    for node_data in data["nodes"]:
        node = SecurityNode(**node_data)
        graph.add_node(node)

    for edge_data in data["edges"]:
        edge = SecurityEdge(**edge_data)
        graph.add_edge(edge)

    return graph


graph = load_security_graph("examples/tiny_network.yaml")

paths = graph.find_structural_paths(
    source="external:internet",
    target="asset:customer-pii",
)

print(f"Found {len(paths)} structural path(s):")

for i, path in enumerate(paths, start=1):
    print(f"\nPath {i}")

    for node_id in path:
        print(f"  {node_id}")