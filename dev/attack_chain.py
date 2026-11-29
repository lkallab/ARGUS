import yaml

from core.actions import AttackAction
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


def load_graph(file_path: str) -> SecurityGraph:
    with open(file_path, "r", encoding="utf-8") as file:
        data = yaml.safe_load(file)

    graph = SecurityGraph()

    for node_data in data["nodes"]:
        graph.add_node(SecurityNode(**node_data))

    for edge_data in data["edges"]:
        graph.add_edge(SecurityEdge(**edge_data))

    return graph


graph = load_graph("examples/tiny_network.yaml")
state = AttackerState()


# -----------------------------------------
# ACTION 1: Exploit the web service
# -----------------------------------------

exploit_web = AttackAction(
    id="action:exploit-web",
    name="Exploit Public Web Service",
    type=ActionType.EXPLOIT,
    source="external:internet",
    target="service:web",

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


# -----------------------------------------
# ACTION 2: Acquire the web role
# -----------------------------------------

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

# -----------------------------------------
# ACTION 3: Access Database
# -----------------------------------------
access_database = AttackAction(
    id="action:access-customer-db",
    name="Access Customer Database",
    type=ActionType.ACCESS_RESOURCE,
    source="identity:web-role",
    target="database:customer-db",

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

print("INITIAL STATE")
print(state)


print("\nCAN ACQUIRE WEB ROLE BEFORE EXPLOIT?")
print(acquire_web_role.can_execute(state, graph))


print("\nCAN EXPLOIT WEB?")
print(exploit_web.can_execute(state, graph))


print("\nEXECUTING WEB EXPLOIT...")
exploit_web.execute(state, graph)

print("\nSTATE AFTER EXPLOIT")
print(state)


print("\nCAN ACQUIRE WEB ROLE NOW?")
print(acquire_web_role.can_execute(state, graph))


print("\nACQUIRING WEB ROLE...")
acquire_web_role.execute(state, graph)

print("\nFINAL STATE")
print(state)

print("\nCAN ACCESS DATABASE NOW?")
print(access_database.can_execute(state, graph))

print("\nACCESSING DATABASE...")
access_database.execute(state, graph)

print("\nSTATE AFTER DATABASE ACCESS")
print(state)

print("\nCAN ACCESS CUSTOMER PII?")
print(access_customer_pii.can_execute(state, graph))

print("\nACCESSING CUSTOMER PII...")
access_customer_pii.execute(state, graph)

print("\nFINAL ATTACKER STATE")
print(state)