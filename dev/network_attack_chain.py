import yaml
from core.state import AttackerState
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

network_attack_chain = [
    exploit_vpn,
    move_to_workstation,
    acquire_employee_credential,
    authenticate_internal,
    privilege_escalation,
    access_file_server,
    access_sensitive_documents,
]

state = AttackerState()

print(
    "ARGUS NETWORK ATTACK CHAIN"
)

for number, action in enumerate(
    network_attack_chain,
    start=1,
):

    print(
        f"\nSTEP-{number:03}"
    )

    print(
        action.name
    )

    print(
        "Can execute:",
        action.can_execute(
            state=state,
            graph=graph,
        ),
    )

    action.execute(
        state=state,
        graph=graph,
    )


print(
    "\nFINAL ATTACKER STATE"
)

print(
    "Controlled nodes:",
    state.controlled_nodes,
)

print(
    "Credentials:",
    state.credentials,
)

print(
    "Identities:",
    state.identities,
)

print(
    "Accessed resources:",
    state.accessed_resources,
)

print(
    "Accessed assets:",
    state.accessed_assets,
)