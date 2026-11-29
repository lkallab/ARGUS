import yaml

from core.actions import AttackAction
from core.preconditions import Precondition
from core.effects import Effect


def save_actions(
    actions: list[AttackAction],
    file_path: str,
) -> None:

    data = {
        "actions": [
            action.model_dump(mode="json")
            for action in actions
        ]
    }

    with open(
        file_path,
        "w",
        encoding="utf-8",
    ) as file:

        yaml.safe_dump(
            data,
            file,
            sort_keys=False,
            allow_unicode=True,
        )


def load_actions(
    file_path: str,
) -> list[AttackAction]:

    with open(
        file_path,
        "r",
        encoding="utf-8",
    ) as file:

        data = yaml.safe_load(file)

    actions = []

    for action_data in data["actions"]:

        action_data = action_data.copy()

        preconditions = [
            Precondition(**precondition)
            for precondition
            in action_data.pop(
                "preconditions",
                [],
            )
        ]

        effects = [
            Effect(**effect)
            for effect
            in action_data.pop(
                "effects",
                [],
            )
        ]

        action = AttackAction(
            **action_data,
            preconditions=preconditions,
            effects=effects,
        )

        actions.append(action)

    return actions