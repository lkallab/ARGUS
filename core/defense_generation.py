from .defense import DefenseAction
from .enums import DefenseType
from .graph import SecurityGraph

def get_node_name(
    graph: SecurityGraph,
    node_id: str,
) -> str:

    node_data = graph.graph.nodes[
        node_id
    ]

    return node_data.get(
        "name",
        node_id,
    )
def generate_defense_candidates(
    graph: SecurityGraph,
) -> list[DefenseAction]:

    candidates = []

    # ----------------------------------
    # Inspect every graph relationship
    # ----------------------------------

    for source, target, key, edge_data in (
        graph.graph.edges(
            keys=True,
            data=True,
        )
    ):

        relation = edge_data.get(
            "relation"
        )

        source_name = get_node_name(
        graph,
        source,
        )

        target_name = get_node_name(
        graph,
        target,
        )

        # ----------------------------------
        # PATCH VULNERABILITY
        # ----------------------------------

        if relation == "has_vulnerability":

            candidates.append(
                DefenseAction(
                    id=(
                        f"defense:patch:"
                        f"{source}:"
                        f"{target}"
                    ),

                    name=(
                        f"Patch {target_name} "
                        f"on {source_name}"
                    ),

                    type=(
                        DefenseType.PATCH_VULNERABILITY
                    ),

                    source=source,
                    target=target,

                    cost=1.0,
                    operational_impact=0.0,
                )
            )

        # ----------------------------------
        # REMOVE PERMISSION
        # ----------------------------------

        elif relation == "has_permission":

            action = edge_data.get(
                "action"
            )

            candidates.append(
                DefenseAction(
                    id=(
                        f"defense:remove-permission:"
                        f"{source}:"
                        f"{target}:"
                        f"{action}"
                    ),

                    name=(
                        f"Remove {action} Permission "
                        f"from {source_name} " 
                        f"to {target_name}"
                    ),

                    type=(
                        DefenseType.REMOVE_PERMISSION
                    ),

                    source=source,
                    target=target,
                    action=action,

                    cost=1.0,
                    operational_impact=0.0,
                )
            )
        
        elif relation == "can_reach":

            candidates.append(
                DefenseAction(
                    id=(
                        f"defense:block:"
                        f"{source}:"
                        f"{target}:"
                        f"{relation}"
                    ),

                    name=(
                        f"Block connectivity from "
                        f"{source_name} "
                        f"to {target_name}"
                    ),

                    type=(
                        DefenseType.BLOCK_RELATIONSHIP
                    ),

                    source=source,
                    target=target,
                    relation=relation,

                    cost=1.0,
                    operational_impact=0.0,
                )
            )
    return candidates