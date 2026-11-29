from pydantic import BaseModel, Field
from .enums import NodeType


class SecurityNode(BaseModel):
    id: str
    name: str
    type: NodeType

    criticality: float = Field(default=0.0, ge=0.0, le=1.0)
    exposure: float = Field(default=0.0, ge=0.0, le=1.0)

    metadata: dict[str, object] = Field(default_factory=dict)