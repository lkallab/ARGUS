from pydantic import BaseModel, Field
from .graph import SecurityGraph
from .enums import ActionType
from .preconditions import Precondition
from .effects import Effect
from .state import AttackerState


class AttackAction(BaseModel):
    id: str
    name: str

    type: ActionType

    source: str | None = None
    target: str

    success_probability: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
    )

    detection_probability: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
    )

    cost: float = Field(
        default=1.0,
        ge=0.0,
    )

    preconditions: list[Precondition] = Field(
        default_factory=list
    )

    effects: list[Effect] = Field(
        default_factory=list
    )

    metadata: dict[str, object] = Field(
        default_factory=dict
    )

    def can_execute(
            self, 
            state: AttackerState,
            graph: SecurityGraph,
        ) -> bool:
      
        return all(
            precondition.is_satisfied(state=state, graph=graph,)
            for precondition in self.preconditions
        )

    def execute(
            self, 
            state: AttackerState,
            graph: SecurityGraph,
        ) -> None:
        
        if not self.can_execute(state, graph):
            raise ValueError(
                f"Attack action '{self.name}' "
                "cannot execute because its "
                "preconditions are not satisfied."
            )

        for effect in self.effects:
            effect.apply(state)