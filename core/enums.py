from enum import Enum


class NodeType(str, Enum):
    EXTERNAL = "external"
    SERVICE = "service"
    HOST = "host"
    CONTAINER = "container"
    API_ENDPOINT = "api_endpoint"
    DATABASE = "database"
    STORAGE = "storage"
    IDENTITY = "identity"
    CREDENTIAL = "credential"
    SECRET = "secret"
    VULNERABILITY = "vulnerability"
    DATA_ASSET = "data_asset"


class EdgeType(str, Enum):
    CAN_REACH = "can_reach"
    HOSTS = "hosts"
    EXPOSES = "exposes"
    RUNS_AS = "runs_as"
    HAS_PERMISSION = "has_permission"
    CAN_ASSUME = "can_assume"
    HAS_CREDENTIAL = "has_credential"
    AUTHENTICATES_TO = "authenticates_to"
    HAS_VULNERABILITY = "has_vulnerability"
    CONTAINS = "contains"
    DEPENDS_ON = "depends_on"
    TRUSTS = "trusts"


class ActionType(str, Enum):
    EXPLOIT = "exploit"
    AUTHENTICATE = "authenticate"
    ASSUME_IDENTITY = "assume_identity"
    ACCESS_RESOURCE = "access_resource"
    ACQUIRE_CREDENTIAL = "acquire_credential"
    READ_SECRET = "read_secret"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVE = "lateral_move"


class PreconditionType(str, Enum):
    NODE_CONTROLLED = "node_controlled"
    HAS_CREDENTIAL = "has_credential"
    HAS_IDENTITY = "has_identity"
    RESOURCE_REACHABLE = "resource_reachable"
    VULNERABILITY_PRESENT = "vulnerability_present"
    HAS_PERMISSION = "has_permission"
    RESOURCE_ACCESSED = "resource_accessed"
    RESOURCE_CONTAINS = "resource_contains"


class EffectType(str, Enum):
    COMPROMISE_NODE = "compromise_node"
    ACQUIRE_CREDENTIAL = "acquire_credential"
    ACQUIRE_IDENTITY = "acquire_identity"
    ACCESS_RESOURCE = "access_resource"
    ACCESS_ASSET = "access_asset"
    DISCOVER_NODE = "discover_node"

class DefenseType(str, Enum):
    PATCH_VULNERABILITY = "patch_vulnerability"
    REMOVE_PERMISSION = "remove_permission"
    BLOCK_RELATIONSHIP = "block_relationship"