import yaml
from core.state import AttackerState
from core.attack_search import find_attack_paths
from core.nodes import SecurityNode
from core.edges import SecurityEdge
from core.graph import SecurityGraph
from core.actions import AttackAction
from core.effects import Effect
from core.enums import (
    ActionType,
    EffectType,
    PreconditionType,
)
from core.preconditions import Precondition

from core.attack_analysis import (
    analyze_attack_choke_points,
)

from core.defense_generation import (
    generate_defense_candidates,
)

from core.defense_costing import (
    enrich_defense_costing,
)

from core.operational import (
    OperationalRequirement,
)

from core.choke_point_defense import (
    analyze_choke_point_defenses,
    organize_defense_recommendations,
)

def load_graph(file_path: str) -> SecurityGraph:
    with open(file_path, "r", encoding="utf-8") as file:
        data = yaml.safe_load(file)

    graph = SecurityGraph()

    for node_data in data["nodes"]:
        graph.add_node(SecurityNode(**node_data))

    for edge_data in data["edges"]:
        graph.add_edge(SecurityEdge(**edge_data))

    return graph

graph = load_graph(
    "examples/tiny_enterprise_network.yaml"
)

initial_state = AttackerState()

operational_requirements = [
    OperationalRequirement(
        id="requirement:vpn-internet-reachable",
        name="VPN Gateway Must Remain Internet Reachable",
        source="external:internet",
        target="service:vpn-gateway",
        relation="can_reach",
        criticality=1.0,
    ),

    OperationalRequirement(
        id="requirement:vpn-workstation-reachable",
        name="VPN Gateway Must Reach Employee Workstation",
        source="service:vpn-gateway",
        target="host:employee-workstation",
        relation="can_reach",
        criticality=0.8,
    ),

    OperationalRequirement(
        id="requirement:workstation-internal-reachable",
        name="Employee Workstation Must Reach Internal Server",
        source="host:employee-workstation",
        target="host:internal-server",
        relation="can_reach",
        criticality=0.8,
    ),

    OperationalRequirement(
        id="requirement:internal-file-reachable",
        name="Internal Server Must Reach File Server",
        source="host:internal-server",
        target="host:file-server",
        relation="can_reach",
        criticality=0.9,
    ),

    OperationalRequirement(
        id="requirement:domain-admin-file-read",
        name="Domain Administrator Requires File Server Read Access",
        source="identity:domain-admin",
        target="host:file-server",
        relation="has_permission",
        action="file.read",
        criticality=1.0,
    ),
]
exploit_vpn = AttackAction(
    id="action:exploit-vpn",
    name="Exploit VPN Gateway",
    type=ActionType.EXPLOIT,

    source="external:internet",
    target="service:vpn-gateway",

    success_probability=0.75,
    detection_probability=0.25,
    cost=1.2,

    preconditions=[
        Precondition(
            type=PreconditionType.RESOURCE_REACHABLE,
            source="external:internet",
            target="service:vpn-gateway",
        ),

        Precondition(
            type=PreconditionType.VULNERABILITY_PRESENT,
            target="service:vpn-gateway",
            value="vuln:vpn-rce",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.COMPROMISE_NODE,
            target="service:vpn-gateway",
        )
    ],
)

move_to_workstation = AttackAction(
    id="action:move-to-workstation",
    name="Move to Employee Workstation",
    type=ActionType.LATERAL_MOVE,

    source="service:vpn-gateway",
    target="host:employee-workstation",

    success_probability=0.85,
    detection_probability=0.15,
    cost=0.8,

    preconditions=[
        Precondition(
            type=PreconditionType.NODE_CONTROLLED,
            target="service:vpn-gateway",
        ),

        Precondition(
            type=PreconditionType.RESOURCE_REACHABLE,
            source="service:vpn-gateway",
            target="host:employee-workstation",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.COMPROMISE_NODE,
            target="host:employee-workstation",
        )
    ],
)

acquire_employee_credential = AttackAction(
    id="action:acquire-employee-credential",
    name="Acquire Employee Credential",
    type=ActionType.ACQUIRE_CREDENTIAL,

    source="host:employee-workstation",
    target="credential:employee",

    success_probability=0.90,
    detection_probability=0.10,
    cost=0.4,

    preconditions=[
        Precondition(
            type=PreconditionType.NODE_CONTROLLED,
            target="host:employee-workstation",
        )
    ],

    effects=[
        Effect(
            type=EffectType.ACQUIRE_CREDENTIAL,
            target="credential:employee",
        )
    ],
)

authenticate_internal = AttackAction(
    id="action:authenticate-internal",
    name="Authenticate to Internal Server",
    type=ActionType.AUTHENTICATE,

    source="credential:employee",
    target="host:internal-server",

    success_probability=0.95,
    detection_probability=0.08,
    cost=0.3,

    preconditions=[
        Precondition(
            type=PreconditionType.HAS_CREDENTIAL,
            target="credential:employee",
        ),

        Precondition(
            type=PreconditionType.RESOURCE_REACHABLE,
            source="host:employee-workstation",
            target="host:internal-server",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.COMPROMISE_NODE,
            target="host:internal-server",
        )
    ],
)

privilege_escalation = AttackAction(
    id="action:internal-privesc",
    name="Escalate Privileges on Internal Server",
    type=ActionType.PRIVILEGE_ESCALATION,

    source="host:internal-server",
    target="identity:domain-admin",

    success_probability=0.65,
    detection_probability=0.30,
    cost=1.1,

    preconditions=[
        Precondition(
            type=PreconditionType.NODE_CONTROLLED,
            target="host:internal-server",
        ),

        Precondition(
            type=PreconditionType.VULNERABILITY_PRESENT,
            target="host:internal-server",
            value="vuln:internal-privesc",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.ACQUIRE_IDENTITY,
            target="identity:domain-admin",
        )
    ],
)

access_file_server = AttackAction(
    id="action:access-file-server",
    name="Access File Server as Domain Admin",
    type=ActionType.ACCESS_RESOURCE,

    source="identity:domain-admin",
    target="host:file-server",

    success_probability=0.98,
    detection_probability=0.12,
    cost=0.5,

    preconditions=[
        Precondition(
            type=PreconditionType.HAS_IDENTITY,
            target="identity:domain-admin",
        ),

        Precondition(
            type=PreconditionType.HAS_PERMISSION,
            source="identity:domain-admin",
            target="host:file-server",
            value="file.read",
        ),

        Precondition(
            type=PreconditionType.RESOURCE_REACHABLE,
            source="host:internal-server",
            target="host:file-server",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.ACCESS_RESOURCE,
            target="host:file-server",
        )
    ],
)

access_sensitive_documents = AttackAction(
    id="action:access-sensitive-documents",
    name="Access Sensitive Corporate Documents",
    type=ActionType.ACCESS_RESOURCE,

    source="host:file-server",
    target="asset:sensitive-documents",

    success_probability=0.99,
    detection_probability=0.10,
    cost=0.2,

    preconditions=[
        Precondition(
            type=PreconditionType.RESOURCE_ACCESSED,
            target="host:file-server",
        ),

        Precondition(
            type=PreconditionType.RESOURCE_CONTAINS,
            source="host:file-server",
            target="asset:sensitive-documents",
        ),
    ],

    effects=[
        Effect(
            type=EffectType.ACCESS_ASSET,
            target="asset:sensitive-documents",
        )
    ],
)
actions = [
    access_sensitive_documents,
    access_file_server,
    privilege_escalation,
    authenticate_internal,
    acquire_employee_credential,
    move_to_workstation,
    exploit_vpn,
]

paths = find_attack_paths(
    initial_state=initial_state,
    actions=actions,
    graph=graph,
    target_asset="asset:sensitive-documents",
)
analysis = analyze_attack_choke_points(
    paths=paths,
    graph=graph,
)
generated_defenses = (
    generate_defense_candidates(
        graph
    )
)
defenses = enrich_defense_costing(
    defenses=generated_defenses,
    graph=graph,
    operational_requirements=(
        operational_requirements
    ),
)

options = analyze_choke_point_defenses(
    choke_points=analysis.choke_points,
    candidate_defenses=defenses,
    graph=graph,
    initial_state=initial_state,
    actions=actions,
    target_asset="asset:sensitive-documents",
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