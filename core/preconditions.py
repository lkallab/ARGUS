from pydantic import BaseModel

from .enums import PreconditionType
from .state import AttackerState
from .graph import SecurityGraph


class Precondition(BaseModel):
    type: PreconditionType
    target: str
    source: str | None = None
    value: str | None = None

    def is_satisfied(
        self,
        state: AttackerState,
        graph: SecurityGraph,
    ) -> bool:

        match self.type:

            case PreconditionType.NODE_CONTROLLED:
                return self.target in state.controlled_nodes

            case PreconditionType.HAS_CREDENTIAL:
                return self.target in state.credentials

            case PreconditionType.HAS_IDENTITY:
                return self.target in state.identities

            case PreconditionType.RESOURCE_REACHABLE:
                if self.source is None:
                    raise ValueError(
                        "RESOURCE_REACHABLE requires a source."
                    )

                return graph.has_relationship(
                    source=self.source,
                    target=self.target,
                    relation="can_reach",
                )

            case PreconditionType.VULNERABILITY_PRESENT:
                return graph.has_relationship(
                    source=self.target,
                    target=self.value,
                    relation="has_vulnerability",
                )

            case PreconditionType.HAS_PERMISSION:
                if self.source is None:
                    raise ValueError(
                        "HAS_PERMISSION requires a source identity."
                    )

                return graph.has_permission(
                    identity=self.source,
                    resource=self.target,
                    action=self.value,
                )

            case PreconditionType.RESOURCE_ACCESSED:
                return self.target in state.accessed_resources

            case PreconditionType.RESOURCE_CONTAINS:
                if self.source is None:
                    raise ValueError(
                        "RESOURCE_CONTAINS requires a source resource."
                    )

                return graph.has_relationship(
                    source=self.source,
                    target=self.target,
                    relation="contains",
                )

            case _:
                raise NotImplementedError(
                    f"Precondition type {self.type} "
                    "has not been implemented."
                )