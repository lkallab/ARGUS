from collections import deque

from .actions import AttackAction
from .graph import SecurityGraph
from .state import AttackerState


def state_key(state: AttackerState) -> tuple:
    """
    Convert an AttackerState into a hashable representation.

    This lets us remember which attacker states ARGUS has
    already explored.
    """

    return (
        frozenset(state.controlled_nodes),
        frozenset(state.known_nodes),
        frozenset(state.credentials),
        frozenset(state.identities),
        frozenset(state.accessed_resources),
        frozenset(state.accessed_assets),
    )


def find_attack_path(
    initial_state: AttackerState,
    actions: list[AttackAction],
    graph: SecurityGraph,
    target_asset: str,
    max_depth: int = 10,
) -> list[AttackAction] | None:
    """
    Use breadth-first search to find a feasible sequence
    of attack actions that reaches target_asset.

    Returns the shortest discovered action sequence,
    or None if no feasible path is found.
    """

    # Each queue entry contains:
    #
    # current attacker state
    # actions taken to reach that state

    queue = deque([
        (initial_state.model_copy(deep=True), [])
    ])

    visited = {
        state_key(initial_state)
    }

    while queue:
        current_state, current_path = queue.popleft()

        # Have we already reached the crown jewel?
        if target_asset in current_state.accessed_assets:
            return current_path

        # Prevent searches from becoming arbitrarily deep.
        if len(current_path) >= max_depth:
            continue

        # Try every known attack action.
        for action in actions:

            if not action.can_execute(
                current_state,
                graph,
            ):
                continue

            # Never mutate the current search state.
            # Create a separate branch.
            next_state = current_state.model_copy(deep=True)

            action.execute(
                next_state,
                graph,
            )

            current_key = state_key(current_state)
            next_key = state_key(next_state)

            # Ignore actions that changed nothing.
            if next_key == current_key:
                continue

            # Ignore attacker states we've already explored.
            if next_key in visited:
                continue

            visited.add(next_key)

            next_path = current_path + [action]

            queue.append(
                (next_state, next_path)
            )

    return None

def find_attack_paths(
    initial_state: AttackerState,
    actions: list[AttackAction],
    graph: SecurityGraph,
    target_asset: str,
    max_depth: int = 10,
) -> list[list[AttackAction]]:
    """
    Find all shortest feasible attack paths to target_asset.

    Different attack histories are allowed to reach the same
    attacker state, provided they reach it at the same minimum depth.
    """

    queue = deque([
        (
            initial_state.model_copy(deep=True),
            []
        )
    ])

    # Remember the shallowest depth at which we have
    # reached each attacker state.
    best_depth = {
        state_key(initial_state): 0
    }

    successful_paths: list[list[AttackAction]] = []

    shortest_goal_depth: int | None = None

    while queue:
        current_state, current_path = queue.popleft()

        current_depth = len(current_path)

        # Once we've found a shortest successful path,
        # we don't need to explore anything deeper.
        if (
            shortest_goal_depth is not None
            and current_depth > shortest_goal_depth
        ):
            break

        # Did this path reach the crown jewel?
        if target_asset in current_state.accessed_assets:

            if shortest_goal_depth is None:
                shortest_goal_depth = current_depth

            successful_paths.append(current_path)

            # Don't continue attacking after reaching the goal.
            continue

        if current_depth >= max_depth:
            continue

        for action in actions:

            if not action.can_execute(
                current_state,
                graph,
            ):
                continue

            next_state = current_state.model_copy(
                deep=True
            )

            action.execute(
                next_state,
                graph,
            )

            current_key = state_key(current_state)
            next_key = state_key(next_state)

            # Ignore actions that don't actually change state.
            if next_key == current_key:
                continue

            next_depth = current_depth + 1

            previous_best = best_depth.get(next_key)

            # If this state was already reached through
            # a shorter route, this path isn't interesting.
            if (
                previous_best is not None
                and previous_best < next_depth
            ):
                continue

            # Equal-depth arrivals are allowed.
            # That's important because two distinct attack
            # histories may produce the same state.
            if (
                previous_best is None
                or next_depth < previous_best
            ):
                best_depth[next_key] = next_depth

            next_path = current_path + [action]

            queue.append(
                (next_state, next_path)
            )

    # Remove any exact duplicate action sequences.
    unique_paths = []
    seen_paths = set()

    for path in successful_paths:

        path_key = tuple(
            action.id
            for action in path
        )

        if path_key in seen_paths:
            continue

        seen_paths.add(path_key)
        unique_paths.append(path)

    return unique_paths