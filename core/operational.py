from pydantic import BaseModel

from .graph import SecurityGraph


class OperationalRequirement(BaseModel):
    id: str
    name: str

    source: str
    target: str

    relation: str
    action: str | None = None

    criticality: float = 1.0


def requirement_is_satisfied(
    requirement: OperationalRequirement,
    graph: SecurityGraph,
) -> bool:

    if requirement.relation == "has_permission":

        return graph.has_permission(
            identity=requirement.source,
            resource=requirement.target,
            action=requirement.action,
        )

    return graph.has_relationship(
        source=requirement.source,
        target=requirement.target,
        relation=requirement.relation,
    )