import yaml

from core.actions import AttackAction
from core.attack_search import find_attack_paths
from core.defense import DefenseAction
from core.effects import Effect
from core.enums import (
    ActionType,
    DefenseType,
    EffectType,
    PreconditionType,
)
from core.preconditions import Precondition
from core.state import AttackerState
from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph
from core.defense_optimizer import (
    find_best_defense_sets,
    organize_defense_results,
)
from core.operational import OperationalRequirement

def load_graph(file_path: str) -> SecurityGraph:
    with open(file_path, "r", encoding="utf-8") as file:
        data = yaml.safe_load(file)

    graph = SecurityGraph()

    for node_data in data["nodes"]:
        graph.add_node(
            SecurityNode(**node_data)
        )

    for edge_data in data["edges"]:
        graph.add_edge(
            SecurityEdge(**edge_data)
        )

    return graph


graph = load_graph(
    "examples/tiny_network.yaml"
)

initial_state = AttackerState()



exploit_web = AttackAction(
    id="action:exploit-web",
    name="Exploit Public Web Service",
    type=ActionType.EXPLOIT,
    source="external:internet",
    target="service:web",

    success_probability=0.85,
    detection_probability=0.20,
    cost=1.0,

    preconditions=[
        Precondition(
            type=PreconditionType.RESOURCE_REACHABLE,
            source="external:internet",
            target="service:web",
        ),

        Precondition(
            type=PreconditionType.VULNERABILITY_PRESENT,
            target="service:web",
            value="vuln:web-rce",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.COMPROMISE_NODE,
            target="service:web",
        )
    ],
)

acquire_web_role = AttackAction(
    id="action:acquire-web-role",
    name="Acquire Web Role",
    type=ActionType.ASSUME_IDENTITY,
    source="service:web",
    target="identity:web-role",

    success_probability=0.95,
    detection_probability=0.05,
    cost=0.5,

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

access_database = AttackAction(
    id="action:access-customer-db",
    name="Access Customer Database",
    type=ActionType.ACCESS_RESOURCE,
    source="identity:web-role",
    target="database:customer-db",

    success_probability=0.95,
    detection_probability=0.10,
    cost=0.8,

    preconditions=[
        Precondition(
            type=PreconditionType.HAS_IDENTITY,
            target="identity:web-role",
        ),

        Precondition(
            type=PreconditionType.HAS_PERMISSION,
            source="identity:web-role",
            target="database:customer-db",
            value="db.read",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.ACCESS_RESOURCE,
            target="database:customer-db",
        )
    ],
)

access_customer_pii = AttackAction(
    id="action:access-customer-pii",
    name="Access Customer PII",
    type=ActionType.ACCESS_RESOURCE,
    source="database:customer-db",
    target="asset:customer-pii",

    success_probability=0.99,
    detection_probability=0.15,
    cost=0.3,

    preconditions=[
        Precondition(
            type=PreconditionType.RESOURCE_ACCESSED,
            target="database:customer-db",
        ),

        Precondition(
            type=PreconditionType.RESOURCE_CONTAINS,
            source="database:customer-db",
            target="asset:customer-pii",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.ACCESS_ASSET,
            target="asset:customer-pii",
        )
    ],
)

exploit_admin = AttackAction(
    id="action:exploit-admin",
    name="Exploit Admin API",
    type=ActionType.EXPLOIT,
    source="external:internet",
    target="service:admin-api",

    success_probability=0.60,
    detection_probability=0.45,
    cost=1.5,

    preconditions=[
        Precondition(
            type=PreconditionType.RESOURCE_REACHABLE,
            source="external:internet",
            target="service:admin-api",
        ),

        Precondition(
            type=PreconditionType.VULNERABILITY_PRESENT,
            target="service:admin-api",
            value="vuln:admin-rce",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.COMPROMISE_NODE,
            target="service:admin-api",
        )
    ],
)

acquire_admin_role = AttackAction(
    id="action:acquire-admin-role",
    name="Acquire Admin Role",
    type=ActionType.ASSUME_IDENTITY,
    source="service:admin-api",
    target="identity:admin-role",

    success_probability=0.90,
    detection_probability=0.10,
    cost=0.7,

    preconditions=[
        Precondition(
            type=PreconditionType.NODE_CONTROLLED,
            target="service:admin-api",
        )
    ],

    effects=[
        Effect(
            type=EffectType.ACQUIRE_IDENTITY,
            target="identity:admin-role",
        )
    ],
)

access_database_as_admin = AttackAction(
    id="action:access-customer-db-admin",
    name="Access Customer Database as Admin",
    type=ActionType.ACCESS_RESOURCE,
    source="identity:admin-role",
    target="database:customer-db",

    success_probability=0.98,
    detection_probability=0.20,
    cost=0.8,

    preconditions=[
        Precondition(
            type=PreconditionType.HAS_IDENTITY,
            target="identity:admin-role",
        ),

        Precondition(
            type=PreconditionType.HAS_PERMISSION,
            source="identity:admin-role",
            target="database:customer-db",
            value="db.read",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.ACCESS_RESOURCE,
            target="database:customer-db",
        )
    ],
)

actions = [
    access_customer_pii,
    access_database,
    access_database_as_admin,
    acquire_web_role,
    acquire_admin_role,
    exploit_web,
    exploit_admin,
]

before_paths = find_attack_paths(
    initial_state=initial_state,
    actions=actions,
    graph=graph,
    target_asset="asset:customer-pii",
)


print("BEFORE DEFENSE")
print(
    f"Attack paths: {len(before_paths)}"
)


patch_web_rce = DefenseAction(
    id="defense:patch-web-rce",
    name="Patch Public Web RCE",
    type=DefenseType.PATCH_VULNERABILITY,

    source="service:web",
    target="vuln:web-rce",

    cost=2.0,
    operational_impact=0.1,
)
patch_admin = DefenseAction(
    id="defense:patch-admin-rce",
    name="Patch Admin API RCE",
    type=DefenseType.PATCH_VULNERABILITY,

    source="service:admin-api",
    target="vuln:admin-rce",

    cost=1.5,
    operational_impact=0.08,
)
remove_web_db_permission = DefenseAction(
    id="defense:remove-web-db-read",
    name="Remove Web Role Database Read",

    type=DefenseType.REMOVE_PERMISSION,

    source="identity:web-role",
    target="database:customer-db",
    action="db.read",

    cost=0.8,
    operational_impact=0.30,
)
remove_admin_db_permission = DefenseAction(
    id="defense:remove-admin-db-read",
    name="Remove Admin Role Database Read",

    type=DefenseType.REMOVE_PERMISSION,

    source="identity:admin-role",
    target="database:customer-db",
    action="db.read",

    cost=0.6,
    operational_impact=0.15,
)

defenses = [
    patch_web_rce,
    patch_admin,
    remove_web_db_permission,
    remove_admin_db_permission,
]

operational_requirements = [
    OperationalRequirement(
        id="requirement:web-db-read",
        name="Web Role Requires Customer DB Read",
        source="identity:web-role",
        target="database:customer-db",
        relation="has_permission",
        action="db.read",
        criticality=1.0,
    ),

    OperationalRequirement(
        id="requirement:admin-db-read",
        name="Admin Role Requires Customer DB Read",
        source="identity:admin-role",
        target="database:customer-db",
        relation="has_permission",
        action="db.read",
        criticality=1.0,
    ),
]

evaluations = find_best_defense_sets(
    candidate_defenses=defenses,
    graph=graph,
    initial_state=initial_state,
    actions=actions,
    target_asset="asset:customer-pii",
    operational_requirements=operational_requirements,
)
result = organize_defense_results(
    evaluations
)

print("\nARGUS DEFENSE OPTIMIZATION RESULT")

if result.best_complete_solution is not None:

    best = result.best_complete_solution

    print("\nRECOMMENDED STRATEGY")

    for defense in best.defenses:
        print(
            f"  - {defense.name}"
        )

    print(
        "Attack paths:",
        f"{best.baseline_path_count}"
        " -> "
        f"{best.remaining_path_count}",
    )

    print(
        "Security objective:",
        "PASS"
        if best.all_paths_eliminated
        else "FAIL",
    )

    print(
        "Operational objective:",
        "PASS"
        if best.operationally_viable
        else "FAIL",
    )

    print(
        "Risk reduction:",
        f"{best.risk_reduction:.4f}",
    )

    print(
        "Total cost:",
        f"{best.total_cost:.2f}",
    )

    print(
        "Operational impact:",
        f"{best.total_operational_impact:.2f}",
    )

else:

    print(
        "\nNo operationally viable strategy "
        "eliminates all attack paths."
    )

if result.feasible_partial_solutions:

    fallback = (
        result.feasible_partial_solutions[0]
    )

    print("\nBEST PARTIAL STRATEGY")

    for defense in fallback.defenses:
        print(
            f"  - {defense.name}"
        )

    print(
        "Attack paths:",
        f"{fallback.baseline_path_count}"
        " -> "
        f"{fallback.remaining_path_count}",
    )

    print(
        "Risk reduction:",
        f"{fallback.risk_reduction:.4f}",
    )

    print(
        "Total cost:",
        f"{fallback.total_cost:.2f}",
    )

print("\nSOLUTION SUMMARY")

print(
    "Feasible complete solutions:",
    len(result.feasible_complete_solutions),
)

print(
    "Feasible partial solutions:",
    len(result.feasible_partial_solutions),
)

print(
    "Infeasible solutions:",
    len(result.infeasible_solutions),
)