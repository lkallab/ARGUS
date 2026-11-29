from core.scenario_loader import (
    load_scenario,
)

from core.attack_search import (
    find_attack_paths,
)


scenario = load_scenario(
    "examples/tiny_enterprise_scenario.yaml"
)


print(
    "ARGUS SCENARIO LOADER TEST"
)

print(
    "\nActions loaded:",
    len(scenario.actions),
)

print(
    "Operational requirements loaded:",
    len(
        scenario.operational_requirements
    ),
)

print(
    "Target assets loaded:",
    len(scenario.target_assets),
)


target_asset = (
    scenario.target_assets[0]
)

paths = find_attack_paths(
    initial_state=scenario.initial_state,
    actions=scenario.actions,
    graph=scenario.graph,
    target_asset=target_asset,
)


print(
    "\nAttack paths found:",
    len(paths),
)


for number, path in enumerate(
    paths,
    start=1,
):

    print(
        f"\nAP-{number:03}"
    )

    for step_number, action in enumerate(
        path,
        start=1,
    ):

        print(
            f"{step_number}. "
            f"{action.name}"
        )