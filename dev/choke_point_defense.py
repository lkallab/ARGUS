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

from core.operational import OperationalRequirement
from core.choke_point_defense import (
    analyze_choke_point_defenses,
    organize_defense_recommendations,
)
from core.defense_generation import (
    generate_defense_candidates,
)
from core.defense_costing import (
    enrich_defense_costing,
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
generated_defenses = generate_defense_candidates(
    graph
)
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

    OperationalRequirement(
    id="requirement:public-web-reachable",
    name="Public Web Service Must Remain Internet Reachable",
    source="external:internet",
    target="service:web",
    relation="can_reach",
    criticality=1.0,
    ),

    
]
defenses = enrich_defense_costing(
    defenses=generated_defenses,
    graph=graph,
    operational_requirements=operational_requirements,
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
options = analyze_choke_point_defenses(
    choke_points=analysis.choke_points,
    candidate_defenses=defenses,
    graph=graph,
    initial_state=initial_state,
    actions=actions,
    target_asset="asset:customer-pii",
    operational_requirements=operational_requirements,
)
recommendations = (
    organize_defense_recommendations(
        options
    )
)
print(
    "ARGUS DEFENSE RECOMMENDATIONS"
)

for number, recommendation in enumerate(
    recommendations,
    start=1,
):

    print(
        f"\nRECOMMENDATION-{number:03}"
    )

    print(
        f"Defense: "
        f"{recommendation.defense.name}"
    )

    print(
        "Affected choke points:"
    )

    for choke_point in (
        recommendation.affected_choke_points
    ):
        print(
            f"  - {choke_point}"
        )

    print(
        f"Highest choke-point score: "
        f"{recommendation.highest_choke_point_score:.4f}"
    )

    print(
        f"Risk reduction: "
        f"{recommendation.risk_reduction:.4f}"
    )

    print(
        f"Paths eliminated: "
        f"{recommendation.paths_eliminated}"
    )

    print(
        f"Cost: "
        f"{recommendation.cost:.2f}"
    )

    print(
        f"Operational impact: "
        f"{recommendation.operational_impact:.2f}"
    )

    print(
        f"Defense efficiency: "
        f"{recommendation.defense_efficiency:.4f}"
    )

    print(
        f"Operationally viable: "
        f"{recommendation.operationally_viable}"
    )

    if recommendation.broken_requirements:

        print(
            "Broken requirements:"
        )

        for requirement in (
            recommendation.broken_requirements
        ):
            print(
                f"  - {requirement}"
            )