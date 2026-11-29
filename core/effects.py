from pydantic import BaseModel

from .enums import EffectType
from .state import AttackerState


class Effect(BaseModel):
    type: EffectType
    target: str

    def apply(self, state: AttackerState) -> None:
        """
        Apply this effect to the attacker's state.
        """

        match self.type:

            case EffectType.COMPROMISE_NODE:
                state.controlled_nodes.add(self.target)
                state.known_nodes.add(self.target)

            case EffectType.ACQUIRE_CREDENTIAL:
                state.credentials.add(self.target)

            case EffectType.ACQUIRE_IDENTITY:
                state.identities.add(self.target)

            case EffectType.ACCESS_RESOURCE:
                state.accessed_resources.add(self.target)

            case EffectType.ACCESS_ASSET:
                state.accessed_assets.add(self.target)

            case EffectType.DISCOVER_NODE:
                state.known_nodes.add(self.target)

            case _:
                raise NotImplementedError(
                    f"Effect type {self.type} "
                    "has not been implemented yet."
                )