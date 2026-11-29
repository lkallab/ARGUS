from pydantic import BaseModel

from .enums import DefenseType
from .graph import SecurityGraph


class DefenseAction(BaseModel):
    id: str
    name: str

    type: DefenseType

    source: str
    target: str

    action: str | None = None
    relation: str | None = None

    cost: float = 1.0
    operational_impact: float = 0.0

    def apply(
        self,
        graph: SecurityGraph,
    ) -> bool:
        """
        Apply this defensive change to the supplied graph.

        The caller should normally provide a cloned graph.
        """

        match self.type:

            case DefenseType.PATCH_VULNERABILITY:

                return graph.remove_relationship(
                    source=self.source,
                    target=self.target,
                    relation="has_vulnerability",
                )

            case DefenseType.REMOVE_PERMISSION:
                return graph.remove_permission(
                    identity=self.source,
                    resource=self.target,
                    action=self.action,
                )

            case DefenseType.BLOCK_RELATIONSHIP:

                if self.relation is None:
                    raise ValueError(
                        "BLOCK_RELATIONSHIP requires a relation."
                    )

                return graph.remove_relationship(
                    source=self.source,
                    target=self.target,
                    relation=self.relation,
                )

            case _:
                raise NotImplementedError(
                    f"Defense type {self.type} "
                    "has not been implemented yet."
                )  