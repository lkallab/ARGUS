from pydantic import BaseModel, Field

from core.actions import AttackAction
from core.graph import SecurityGraph
from core.operational import OperationalRequirement
from core.state import AttackerState


class Scenario(BaseModel):
    graph: SecurityGraph
    actions: list[AttackAction]

    initial_state: AttackerState = Field(
        default_factory=AttackerState
    )

    operational_requirements: list[
        OperationalRequirement
    ] = Field(
        default_factory=list
    )

    target_assets: list[str] = Field(
        default_factory=list
    )

    model_config = {
        "arbitrary_types_allowed": True
    }