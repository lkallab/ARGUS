from pydantic import BaseModel

from .actions import AttackAction


class AttackPath(BaseModel):
    actions: list[AttackAction]

    @property
    def step_count(self) -> int:
        return len(self.actions)

    @property
    def success_probability(self) -> float:
        """
        Approximate probability that every action in the path succeeds.

        Assumes action success probabilities are independent.
        """
        probability = 1.0

        for action in self.actions:
            probability *= action.success_probability

        return probability

    @property
    def detection_probability(self) -> float:
        """
        Approximate probability that at least one action
        in the path is detected.

        P(detected at least once)
        = 1 - P(not detected at every step)
        """
        not_detected_probability = 1.0

        for action in self.actions:
            not_detected_probability *= (
                1.0 - action.detection_probability
            )

        return 1.0 - not_detected_probability

    @property
    def total_cost(self) -> float:
        return sum(
            action.cost
            for action in self.actions
        )

    @property
    def attack_score(self) -> float:
        """
        Initial heuristic score.

        Higher is better for the attacker.

        Rewards:
        - higher success probability

        Penalizes:
        - detection probability
        - total cost

        This is intentionally simple for V0.
        """

        return (
            self.success_probability
            * (1.0 - self.detection_probability)
        ) / (1.0 + self.total_cost)