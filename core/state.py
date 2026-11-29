from pydantic import BaseModel, Field


class AttackerState(BaseModel):
    controlled_nodes: set[str] = Field(default_factory=set)
    known_nodes: set[str] = Field(default_factory=set)

    credentials: set[str] = Field(default_factory=set)
    identities: set[str] = Field(default_factory=set)

    accessed_resources: set[str] = Field(default_factory=set)
    accessed_assets: set[str] = Field(default_factory=set)