import networkx as nx
import copy
from .nodes import SecurityNode
from .edges import SecurityEdge


class SecurityGraph:

    def __init__(self) -> None:
        self.graph = nx.MultiDiGraph()

    def add_node(self, node: SecurityNode) -> None:
        self.graph.add_node(
            node.id,
            **node.model_dump(),
        )

    def add_edge(self, edge: SecurityEdge) -> None:
        if edge.source not in self.graph:
            raise ValueError(
                f"Unknown source node: {edge.source}"
            )

        if edge.target not in self.graph:
            raise ValueError(
                f"Unknown target node: {edge.target}"
            )

        self.graph.add_edge(
            edge.source,
            edge.target,
            relation=edge.type.value,
            **edge.attributes,
        )

    def has_node(self, node_id: str) -> bool:
        return self.graph.has_node(node_id)

    def successors(self, node_id: str) -> list[str]:
        return list(self.graph.successors(node_id))

    def find_structural_paths(
        self,
        source: str,
        target: str,
        cutoff: int = 8,
    ) -> list[list[str]]:

        return list(
            nx.all_simple_paths(
                self.graph,
                source=source,
                target=target,
                cutoff=cutoff,
            )
        )

    def has_relationship(
            self,
    source: str,
    target: str,
    relation: str,
    ) -> bool:
        if not self.graph.has_edge(source, target):
            return False

        edges = self.graph.get_edge_data(source, target)

        for edge_data in edges.values():
            if edge_data.get("relation") == relation:
                return True

        return False

    def has_permission(
        self,
    identity: str,
    resource: str,
    action: str | None = None,
    ) -> bool:
        if not self.graph.has_edge(identity, resource):
            return False
        
        edges = self.graph.get_edge_data(identity, resource)

        for edge_data in edges.values():
            if edge_data.get("relation") != "has_permission":
                continue

        if action is None:
            return True

        if edge_data.get("action") == action:
            return True
        
        return False
    def clone(self) -> "SecurityGraph":
        """
        Create an independent copy of the security graph.

        Counterfactual defenses should modify the copy,
        never the original environment.
        """

        cloned_graph = SecurityGraph()

        cloned_graph.graph = copy.deepcopy(
            self.graph
        )

        return cloned_graph

    def remove_relationship(
        self,
        source: str,
        target: str,
        relation: str,
    ) -> bool:
        """
            Remove matching relationships between two nodes.

            Returns True if at least one relationship
            was removed.
        """

        if not self.graph.has_edge(
            source,
            target,
        ):
            return False

        edges = self.graph.get_edge_data(
            source,
            target,
        )

        keys_to_remove = []

        for key, edge_data in edges.items():

            if (
                edge_data.get("relation")
                == relation
            ):
                keys_to_remove.append(key)

        for key in keys_to_remove:
            self.graph.remove_edge(
                source,
                target,
                key=key,
            )

        return len(keys_to_remove) > 0

    def remove_permission(
    self,
    identity: str,
    resource: str,
    action: str | None = None,
    ) -> bool:
        """
        Remove matching HAS_PERMISSION relationships.

        If action is provided, only that specific permission
        is removed.
        """

        if not self.graph.has_edge(identity, resource):
            return False

        edges = self.graph.get_edge_data(
            identity,
            resource,
        )

        keys_to_remove = []

        for key, edge_data in edges.items():

            if edge_data.get("relation") != "has_permission":
                continue

            if (
                action is not None
                and edge_data.get("action") != action
            ):
                continue

            keys_to_remove.append(key)

        for key in keys_to_remove:
            self.graph.remove_edge(
                identity,
                resource,
                key=key,
            )

        return len(keys_to_remove) > 0