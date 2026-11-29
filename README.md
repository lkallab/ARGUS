# ARGUS — Autonomous Risk Graph & Unified Security

**Status:** V0 complete · Independent research and engineering project · Active development

ARGUS is a graph-based cybersecurity reasoning and defensive optimization prototype. It models security-relevant resources, relationships and attacker capabilities to evaluate feasible attack paths and compare defensive changes in synthetic or explicitly authorized environments.

## Research objective

Given a modeled security environment, which feasible attack paths lead to protected assets, and which operationally feasible defensive changes reduce modeled risk within a resource budget?

## V0 capabilities

- Directed heterogeneous multigraph using NetworkX.
- Explicit attacker state, separate from environmental facts.
- State-transition search using action preconditions and effects.
- Heuristic path scoring and choke-point analysis.
- Candidate defense generation and counterfactual evaluation on cloned graphs.
- Operational requirement checks and defense-set optimization, including a supplied budget.
- Structured YAML scenarios and a unified command-line interface.

## Architecture

```mermaid
flowchart TD
    A[Scenario YAML] --> B[Scenario loader]
    B --> C[Security graph and simulation state]
    C --> D[State-based search]
    D --> E[Path scoring and choke-point analysis]
    E --> F[Candidate defensive controls]
    F --> G[Counterfactual evaluation]
    G --> H[Operational feasibility and budget optimization]
    H --> I[CLI analysis report]
```

ARGUS distinguishes environmental relationships from simulated capabilities. Connectivity alone does not imply compromise. Defensive evaluation changes a copy of the model, not a live environment.

## Getting started

Python 3.13.1 was used for the documented local V0 validation.

```bash
python -m venv .venv
```

Activate the environment on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux or macOS:

```bash
source .venv/bin/activate
```

Install runtime dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

```bash
python argus.py --help
python argus.py examples/tiny_enterprise_scenario.yaml
python argus.py examples/tiny_enterprise_scenario.yaml --budget 1
```

The budget is a scenario-defined cost constraint, not necessarily a monetary amount.

## Repository layout

| Path | Purpose |
| --- | --- |
| `core/` | Domain models, graph, reasoning, defense evaluation and engine orchestration |
| `examples/` | YAML scenarios and associated configuration |
| `dev/` | Exploratory development scripts (not the formal test suite) |
| `tests/` | Automated verification |
| `docs/` | Original design, V0 documentation and post-V0 design baseline |
| `argus.py` | Command-line entry point |

## Verification

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

The supplied local V0 test run reported **18/18 passing tests** on Windows with Python 3.13.1. Coverage includes core graph and defense behavior (5 tests), edge cases (4), and the scenario pipeline (9). This is a test-suite result, not a guarantee of correctness or a real-world security benchmark.

## Current limitations and roadmap

V0 uses manually defined scenarios and deterministic heuristics. Its scores are not calibrated probabilities of real-world compromise, and its search does not enumerate all feasible paths of arbitrary length. It does not automatically discover production infrastructure or apply changes to live systems.

Future research includes evidence ingestion and automated graph construction, richer search and risk estimation, and comparisons with learned methods where justified. Graph neural networks and reinforcement learning are research directions, not implemented V0 capabilities.

## Documentation

- [Initial vision](docs/initial-design/Vision.docx)
- [Initial graph and domain model](docs/initial-design/Graph-and-Domain-Model.docx)
- [V0 technical documentation](docs/v0/Technical-Documentation.docx)
- [Post-V0 vision](docs/post-v0/Vision.docx)
- [Post-V0 graph and domain model](docs/post-v0/Graph-and-Domain-Model.docx)

The initial and post-V0 documents are design baselines; the V0 documentation describes the completed milestone. Review all documents before public release.

## Responsible use and licensing

ARGUS is a research prototype intended for defensive analysis in synthetic or explicitly authorized environments. No open-source license has been selected at this stage.
