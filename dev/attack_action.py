from core.actions import AttackAction
from core.effects import Effect
from core.enums import (
    ActionType,
    EffectType,
    PreconditionType,
)
from core.preconditions import Precondition
from core.state import AttackerState


state = AttackerState()

print("INITIAL STATE")
print(state)


acquire_web_role = AttackAction(
    id="action:acquire-web-role",
    name="Acquire Web Role",
    type=ActionType.ASSUME_IDENTITY,
    source="service:web",
    target="identity:web-role",

    preconditions=[
        Precondition(
            type=PreconditionType.NODE_CONTROLLED,
            target="service:web",
        )
    ],

    effects=[
        Effect(
            type=EffectType.ACQUIRE_IDENTITY,
            target="identity:web-role",
        )
    ],
)


print("\nCAN EXECUTE BEFORE COMPROMISE?")
print(acquire_web_role.can_execute(state))


state.controlled_nodes.add("service:web")


print("\nWEB SERVICE COMPROMISED")
print(state)


print("\nCAN EXECUTE NOW?")
print(acquire_web_role.can_execute(state))


acquire_web_role.execute(state)


print("\nSTATE AFTER ACTION")
print(state)