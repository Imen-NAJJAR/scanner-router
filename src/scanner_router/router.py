"""Choose which scanners fit in a time budget."""


def route(budget, plan, menu, secrets, deps):
    """Return the list of scanners to run.

    budget:  the time we have, in seconds
    plan:    the planned time of each scanner, for example {"bandit": 4.5}
    menu:    groups of code scanners, from the simplest to the best
    secrets: the secret scanners
    deps:    the dependency scanners
    """
    if budget < 0:
        raise ValueError("budget must be >= 0")
    left = budget                                      # the time that is still free
    chosen = []

    def time_of(tools):
        return sum(plan[t] for t in tools)

    # 1. Secret scanners first, if they fit
    if time_of(secrets) <= left:
        chosen += secrets
        left -= time_of(secrets)

    # 2. The best group of code scanners that still fits
    best = []
    for group in menu:
        if time_of(group) <= left:
            best = group
    chosen += best
    left -= time_of(best)

    # 3. Dependency scanners, one by one
    for tool in deps:
        if plan[tool] <= left:
            chosen.append(tool)
            left -= plan[tool]
    return chosen