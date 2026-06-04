#!/usr/bin/env python3
import sys
import os
import subprocess
import argparse

# ANSI color codes
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
BOLD = "\033[1m"
RESET = "\033[0m"

# Auto-install Jinja2 if not present
try:
    import jinja2
except ImportError:
    print(f"{YELLOW}[*] Jinja2 package not found. Installing via pip...{RESET}")
    try:
        subprocess.run([sys.executable, "-m", "pip", "install", "jinja2"], check=True)
        import jinja2
    except Exception as e:
        print(f"{RED}[- ] Failed to install Jinja2 automatically: {e}. Please install it manually.{RESET}", file=sys.stderr)
        sys.exit(1)

def render_template(template_path, output_path, variables):
    """Renders the Jinja2 template with the given variables."""
    template_dir = os.path.dirname(template_path)
    template_file = os.path.basename(template_path)
    
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(template_dir))
    template = env.get_template(template_file)
    
    rendered_content = template.render(variables)
    
    # Ensure build directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    with open(output_path, 'w') as f:
        f.write(rendered_content)

def run_validation(validator_path, config_path):
    """Runs the validate_configs.py script against the rendered config."""
    cmd = [sys.executable, validator_path, config_path]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return result.returncode == 0, result.stdout, result.stderr

def print_stage_result(stage_num, stage_name, success, detail=""):
    """Formats and prints the pipeline stage status."""
    status_str = f"{GREEN}PASSED{RESET}" if success else f"{RED}FAILED{RESET}"
    print(f"[{BOLD}STAGE {stage_num}/3{RESET}]: {stage_name:<50} -> {status_str}")
    if detail:
        # Indent detail messages
        for line in detail.strip().splitlines():
            print(f"    {line}")

def main():
    parser = argparse.ArgumentParser(description="Local NetDevOps CI/CD Router Config Pipeline")
    parser.add_argument("--test-fail-telnet", action="store_true", help="Inject Telnet enablement VTY security failure")
    parser.add_argument("--test-fail-duplicate-ip", action="store_true", help="Inject duplicate interface IP syntax failure")
    parser.add_argument("--test-fail-blocked-ssh", action="store_true", help="Inject blocked administrative SSH ACL logic failure")
    parser.add_argument("--test-fail-no-http-block", action="store_true", help="Inject missing HTTP block policy failure")
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    template_path = os.path.join(script_dir, "templates", "router_base.j2")
    output_config = os.path.join(script_dir, "build", "router_config.cfg")
    validator_script = os.path.join(script_dir, "validate_configs.py")

    # Define standard passing configuration variables
    variables = {
        "hostname": "core-router-01",
        "wan_ipv4": "192.0.2.1",
        "wan_mask": "255.255.255.252",
        "wan_ipv6": "2001:db8:1000::1/64",
        "lan_ipv4": "192.168.1.1",
        "lan_mask": "255.255.255.0",
        "lan_ipv6": "2001:db8:2000::1/64",
        "admin_secret": "SuperSecureP@ssw0rd!",
        "vty_transport": "ssh",
        "acl_rules": [
            "permit tcp any any eq 22",
            "deny tcp any any eq 80",
            "permit tcp any any eq 443",
            "deny ip any any"
        ]
    }

    # Inject failures based on CLI arguments
    mode_desc = "Standard Production"
    if args.test_fail_telnet:
        variables["vty_transport"] = "telnet ssh"
        mode_desc = "Failure Simulation (Insecure VTY Telnet)"
    elif args.test_fail_duplicate_ip:
        variables["lan_ipv4"] = "192.0.2.1"  # Duplicate of wan_ipv4
        mode_desc = "Failure Simulation (Duplicate Interface IP)"
    elif args.test_fail_blocked_ssh:
        variables["acl_rules"] = [
            "deny tcp any any eq 80",
            "deny ip any any",  # Wildcard deny blocks everything before permit eq 22
            "permit tcp any any eq 22"
        ]
        mode_desc = "Failure Simulation (Blocked Admin SSH Access)"
    elif args.test_fail_no_http_block:
        variables["acl_rules"] = [
            "permit tcp any any eq 22",
            "deny ip any any"
        ]
        mode_desc = "Failure Simulation (Missing HTTP Block)"

    print("=" * 70)
    print(f" {BOLD}{BLUE}STARTING NETDEVOPS CI/CD PIPELINE WRAPPER{RESET} ")
    print(f" Mode: {BOLD}{YELLOW}{mode_desc}{RESET}")
    print("=" * 70)

    # -------------------------------------------------------------
    # STAGE 1: Rendering Network Configurations
    # -------------------------------------------------------------
    try:
        render_template(template_path, output_config, variables)
        print_stage_result(1, "Rendering Network Configurations", True, f"Config rendered to: {output_config}")
    except Exception as e:
        print_stage_result(1, "Rendering Network Configurations", False, f"Error: {e}")
        print(f"\n{RED}{BOLD}PIPELINE EXECUTION ABORTED AT STAGE 1.{RESET}")
        sys.exit(1)

    # -------------------------------------------------------------
    # Run the validation script on the rendered config
    # We will invoke the subtests and display them as Stage 2 and Stage 3.
    # -------------------------------------------------------------
    # To represent the stages cleanly, let's run individual checks from our validation engine
    # or run the validation script and report stage successes/failures.
    # 
    # Let's import the validation functions directly to check them per stage!
    # This gives us a highly detailed and native Python pipeline report.
    # -------------------------------------------------------------
    sys.path.append(script_dir)
    try:
        import validate_configs
        lines = validate_configs.parse_config_file(output_config)
        
        # STAGE 2: Static Syntax & VTY Security Check
        try:
            validate_configs.check_duplicate_ips(lines)
            validate_configs.check_vty_security(lines)
            print_stage_result(2, "Static Syntax & VTY Security Check", True, "No duplicate IPs. Secure SSH-only transport configured.")
            stage_2_passed = True
        except ValueError as e:
            print_stage_result(2, "Static Syntax & VTY Security Check", False, f"Validation Error: {e}")
            stage_2_passed = False
            
        # STAGE 3: Policy Verification & ACL Logic Testing
        # Only evaluate Stage 3 if Stage 2 succeeded, or show results.
        if stage_2_passed:
            try:
                validate_configs.check_acl_logic(lines)
                print_stage_result(3, "Policy Verification & ACL Logic Testing", True, "ACL denies Port 80. Admin SSH (Port 22) is permitted and reachable.")
                stage_3_passed = True
            except ValueError as e:
                print_stage_result(3, "Policy Verification & ACL Logic Testing", False, f"ACL Validation Error: {e}")
                stage_3_passed = False
        else:
            print_stage_result(3, "Policy Verification & ACL Logic Testing", False, "Skipped due to Stage 2 failures.")
            stage_3_passed = False

        print("=" * 70)
        if stage_2_passed and stage_3_passed:
            print(f"{GREEN}{BOLD}PIPELINE STATUS: PASSED (SUCCESS){RESET}")
            sys.exit(0)
        else:
            print(f"{RED}{BOLD}PIPELINE STATUS: FAILED (BUILD BROKEN){RESET}")
            sys.exit(1)
            
    except Exception as e:
        print(f"{RED}[- ] Pipeline execution failed: {e}{RESET}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
