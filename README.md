# Local NetDevOps CI/CD Pipeline Wrapper

This NetDevOps automation pipeline renders, parses, and validates Cisco-style router configuration files and Access Control Lists (ACLs) using Python.

## File Layout

The pipeline components are organized as follows:

```text
src/netdevops_pipeline/
├── templates/
│   └── router_base.j2           # Jinja2 Cisco configuration template
├── build/
│   └── router_config.cfg        # Output rendered configuration file
├── validate_configs.py          # Python testing engine (checks syntax, VTY, ACL logic)
├── run_netdevops_pipeline.py    # Master pipeline orchestrator & runner
└── README.md                    # This file (user documentation)
```

---

## Pipeline Execution Stages

The pipeline executes three sequential validation stages:

### Stage 1: Rendering Network Configurations
Renders the Jinja2 template [`router_base.j2`](templates/router_base.j2) using variables for host interfaces, admin credentials, VTY modes, and ACL security policies.

### Stage 2: Static Syntax & VTY Security Check
Checks for VTY configuration safety (ensures SSH only, rejects insecure Telnet protocol) and scans all interface IP definitions to verify no duplicate IP allocations exist on different ports.

### Stage 3: Policy Verification & ACL Logic Testing
Validates the extended access list rules to ensure port 80 (HTTP) traffic is explicitly blocked and SSH (Port 22) is permitted. Crucially, it validates the rule order to verify that no wildcard block rules (like `deny ip any any`) precede the SSH permission rule, preventing lockouts.

---

## Running the Pipeline

Ensure python and jinja2 are installed. Run the master pipeline runner directly:

```bash
python3 run_netdevops_pipeline.py
```

### Failure Simulation Modes

To test pipeline robustness and see the pipeline fail and exit with non-zero status codes (`sys.exit(1)`), you can run it with the following simulation arguments:

1.  **Duplicate IP Address Failure**:
    ```bash
    python3 run_netdevops_pipeline.py --test-fail-duplicate-ip
    ```
2.  **Insecure VTY Protocol (Telnet) Failure**:
    ```bash
    python3 run_netdevops_pipeline.py --test-fail-telnet
    ```
3.  **Blocked Administrative SSH Access Failure**:
    ```bash
    python3 run_netdevops_pipeline.py --test-fail-blocked-ssh
    ```
4.  **Missing HTTP Block policy Failure**:
    ```bash
    python3 run_netdevops_pipeline.py --test-fail-no-http-block
    ```
