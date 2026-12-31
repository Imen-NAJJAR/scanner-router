"""Choose the action with the lowest expected cost."""

# Cost if a vulnerability reaches all users (our assumptions)
BREACH = {"Low": 20, "Medium": 50, "High": 100}


def expected_costs(risk, criticality):
    """Return the expected cost of each action.

    risk:        how likely the code is to be vulnerable, from 0 to 1
    criticality: how important the app is: "Low", "Medium" or "High"
    """
    if not 0 <= risk <= 1:
        raise ValueError(f"risk must be between 0 and 1, not {risk}")
    breach = BREACH[criticality]
    return {
        "approve": risk * breach,
        "canary": 3 + risk * (0.5 * 0.05 * breach + 0.5 * breach),
        "review": 10 + risk * 0.2 * breach,
        "block": risk * 5 + (1 - risk) * 30,
    }


def decide(risk, criticality):
    """Return the cheapest action."""
    costs = expected_costs(risk, criticality)
    return min(costs, key=costs.get)