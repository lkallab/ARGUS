import yaml

from core.actions import AttackAction
from core.attack_search import find_attack_paths
from core.effects import Effect
from core.enums import (
    ActionType,
    EffectType,
    PreconditionType,
)
from core.preconditions import Precondition
from core.state import AttackerState
from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph

from core.attack_analysis import (
    analyze_attack_choke_points,
)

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

paths = find_attack_paths(
    initial_state=initial_state,
    actions=actions,
    graph=graph,
    target_asset="asset:customer-pii",
)

analysis = analyze_attack_choke_points(
    paths=paths,
    graph=graph,
)

print(
    "ARGUS ATTACK CHOKE-POINT ANALYSIS"
)

print(
    "\nTotal attack paths:",
    analysis.total_paths,
)

print(
    "\nACTION FREQUENCY"
)

for result in analysis.action_frequencies:

    print(
        f"{result.action_name}"
    )

    print(
        f"  Paths: "
        f"{result.path_count}"
        f"/{result.total_paths}"
    )

    print(
        f"  Coverage: "
        f"{result.coverage:.1%}"
    )

print(
    "\nNODE FREQUENCY"
)

for result in analysis.node_frequencies:

    print(
        result.node_id
    )

    print(
        f"  Type: "
        f"{result.node_type}"
    )

    print(
        f"  Paths: "
        f"{result.path_count}"
        f"/{result.total_paths}"
    )

    print(
        f"  Coverage: "
        f"{result.coverage:.1%}"
    )

    print(
        f"  Actionable: "
        f"{result.actionable}"
    )

    print(
        f"  Reason: "
        f"{result.reason}"
    )

print(
    "\nTOP ACTIONABLE CHOKE POINTS"
)

actionable_choke_points = [
    result
    for result in analysis.choke_points
    if result.actionable
]

for number, result in enumerate(
    actionable_choke_points,
    start=1,
):

    if not result.actionable:
        continue

    print(
        f"\n{number}. {result.node_id}"
    )

    print(
        f"  Type: "
        f"{result.node_type}"
    )

    print(
        f"  Path coverage: "
        f"{result.path_coverage:.1%}"
    )

    print(
        f"  Risk coverage: "
        f"{result.risk_coverage:.1%}"
    )

    print(
        f"  Choke-point score: "
        f"{result.choke_point_score:.4f}"
    )

