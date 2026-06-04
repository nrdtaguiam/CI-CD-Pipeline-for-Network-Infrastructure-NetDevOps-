#!/usr/bin/env python3
import sys
import os
import re

def parse_config_file(filepath):
    """Reads file and returns list of lines."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Configuration file {filepath} not found.")
    with open(filepath, 'r') as f:
        return f.read().splitlines()

def check_duplicate_ips(lines):
    """Checks for duplicate IP addresses across all interfaces."""
    ipv4_seen = {}
    ipv6_seen = {}
    
    current_interface = "Global"
    
    for line in lines:
        line = line.strip()
        # Track current interface
        if line.startswith("interface "):
            current_interface = line.split()[1]
            
        # Parse IPv4
        ipv4_match = re.match(r"^ip address\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
        if ipv4_match:
            ip = ipv4_match.group(1)
            if ip in ipv4_seen:
                raise ValueError(
                    f"Duplicate IPv4 assignment found: {ip} is configured on "
                    f"both interface {ipv4_seen[ip]} and interface {current_interface}."
                )
            ipv4_seen[ip] = current_interface
            
        # Parse IPv6
        ipv6_match = re.match(r"^ipv6 address\s+([a-fA-F0-9:]+)(?:/\d+)?", line)
        if ipv6_match:
            ip = ipv6_match.group(1).lower()
            # Normalize trailing double colon if present or format differences
            ip = re.sub(r'/.*', '', ip)
            if ip in ipv6_seen:
                raise ValueError(
                    f"Duplicate IPv6 assignment found: {ip} is configured on "
                    f"both interface {ipv6_seen[ip]} and interface {current_interface}."
                )
            ipv6_seen[ip] = current_interface

def check_vty_security(lines):
    """Ensures VTY transport inputs are secure (only SSH, no Telnet)."""
    in_vty_block = False
    transport_found = False
    
    for line in lines:
        line = line.strip()
        
        # Enter VTY line configuration block
        if line.startswith("line vty "):
            in_vty_block = True
            continue
            
        # Exit VTY block on exit keywords or other configurations
        if in_vty_block and (line.startswith("line ") or line.startswith("interface ") or line.startswith("!") or line == "end"):
            in_vty_block = False
            continue
            
        if in_vty_block and line.startswith("transport input "):
            transport_found = True
            protocols = line.replace("transport input ", "").split()
            
            # Check for Telnet enablement
            if "telnet" in protocols:
                raise ValueError("Security violation: VTY configuration permits insecure 'telnet' protocol.")
            
            # Ensure SSH is permitted
            if "ssh" not in protocols:
                raise ValueError("Security violation: VTY configuration does not permit 'ssh' connections.")
                
    if not transport_found:
        raise ValueError("Configuration error: VTY line configuration is missing explicit 'transport input' rules.")

def check_acl_logic(lines):
    """Validates extended ACL policies (blocking port 80, permitting port 22 securely)."""
    in_acl_block = False
    acl_rules = []
    
    # Extract ACL lines
    for line in lines:
        line = line.strip()
        if line.startswith("ip access-list extended WAN_INBOUND"):
            in_acl_block = True
            continue
        if in_acl_block and (line.startswith("!") or line.startswith("interface ") or line.startswith("line ") or line == "end"):
            in_acl_block = False
            continue
        if in_acl_block and line:
            acl_rules.append(line)
            
    if not acl_rules:
        raise ValueError("Configuration error: WAN_INBOUND extended ACL contains no rules.")
        
    ssh_allowed = False
    http_blocked = False
    general_deny_active = False
    
    for index, rule in enumerate(acl_rules, start=1):
        # Normalize rule spaces
        rule_norm = " ".join(rule.split())
        
        # Check for HTTP block (Port 80)
        # Deny tcp any any eq 80 / eq http
        if re.search(r"^deny\s+tcp\s+\S+\s+\S+\s+eq\s+(80|http)", rule_norm):
            http_blocked = True
            
        # Check for explicit SSH deny
        if re.search(r"^deny\s+tcp\s+\S+\s+\S+\s+eq\s+(22|ssh)", rule_norm):
            raise ValueError(f"ACL Logic violation (Rule #{index}): Explicit deny for SSH access found: '{rule}'.")
            
        # Check for SSH permission (Port 22)
        if re.search(r"^permit\s+tcp\s+\S+\s+\S+\s+eq\s+(22|ssh)", rule_norm):
            if general_deny_active:
                raise ValueError(
                    f"ACL Logic violation (Rule #{index}): SSH access is permitted by rule '{rule}', "
                    f"but it is blocked by a preceding wildcard deny rule."
                )
            ssh_allowed = True
            
        # Check for general deny rule
        if re.search(r"^deny\s+(ip|tcp)\s+any\s+any", rule_norm):
            if not ssh_allowed:
                general_deny_active = True
                
    if not http_blocked:
        raise ValueError("Policy violation: WAN_INBOUND ACL lacks an explicit deny rule for HTTP (Port 80).")
        
    if not ssh_allowed:
        raise ValueError("Policy violation: WAN_INBOUND ACL does not permit secure SSH access (Port 22).")

def main():
    if len(sys.argv) < 2:
        print("Usage: python validate_configs.py <config_file>")
        sys.exit(1)
        
    config_file = sys.argv[1]
    
    try:
        lines = parse_config_file(config_file)
        
        # Run validators
        check_duplicate_ips(lines)
        check_vty_security(lines)
        check_acl_logic(lines)
        
        print("[+] Configuration validation passed successfully.")
        sys.exit(0)
        
    except ValueError as e:
        print(f"[-] Validation Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[-] System Error during validation: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
