from pydantic import BaseModel, Field
from .enums import EdgeType


class SecurityEdge(BaseModel):
    source: str
    target: str
    type: EdgeType

    attributes: dict[str, object] = Field(default_factory=dict)