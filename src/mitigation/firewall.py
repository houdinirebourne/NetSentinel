"""
NetSentinel — Firewall Abstraction Layer
==========================================
Platform-independent firewall interface for autonomous IP blocking.

Supports:
    - macOS:  pfctl (Packet Filter)
    - Linux:  iptables (Netfilter)

SAFETY: Dry-run mode is enabled by default — commands are logged but not executed.
"""

import abc
import logging
import subprocess
import sys
from typing import Optional

import yaml

logger = logging.getLogger("netsentinel.mitigation.firewall")


class Firewall(abc.ABC):
    """Abstract base class for OS firewall interactions."""

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self._blocked_ips: set[str] = set()

    @abc.abstractmethod
    def block_ip(self, ip: str) -> bool:
        """Block an IP address. Returns True if successful."""
        ...

    @abc.abstractmethod
    def unblock_ip(self, ip: str) -> bool:
        """Unblock an IP address. Returns True if successful."""
        ...

    @abc.abstractmethod
    def list_blocked(self) -> list[str]:
        """Return list of currently blocked IPs."""
        ...

    @abc.abstractmethod
    def setup(self) -> bool:
        """Initialize firewall rules/tables. Returns True if successful."""
        ...

    def is_blocked(self, ip: str) -> bool:
        """Check if an IP is currently blocked."""
        return ip in self._blocked_ips

    def _run_command(self, cmd: list[str]) -> tuple[bool, str]:
        """
        Execute a system command (or log it in dry-run mode).

        Args:
            cmd: Command as a list of arguments.

        Returns:
            Tuple of (success, output).
        """
        cmd_str = " ".join(cmd)

        if self.dry_run:
            logger.info(f"[DRY-RUN] Would execute: {cmd_str}")
            return True, "[DRY-RUN]"

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,  # SECURITY: Never use shell=True
            )

            if result.returncode == 0:
                logger.info(f"Executed: {cmd_str}")
                return True, result.stdout.strip()
            else:
                logger.error(f"Command failed ({result.returncode}): {cmd_str}")
                logger.error(f"  stderr: {result.stderr.strip()}")
                return False, result.stderr.strip()

        except subprocess.TimeoutExpired:
            logger.error(f"Command timed out: {cmd_str}")
            return False, "TIMEOUT"
        except FileNotFoundError:
            logger.error(f"Command not found: {cmd[0]}")
            return False, "NOT_FOUND"
        except Exception as e:
            logger.error(f"Unexpected error running command: {e}")
            return False, str(e)


class PfctlFirewall(Firewall):
    """
    macOS firewall implementation using pfctl (Packet Filter).

    Uses a persistent table 'blocklist' to manage blocked IPs.
    Requires: sudo privileges for pfctl commands.

    pf.conf anchor approach:
        - Creates a table <blocklist> for dynamic IP management
        - Adds block rule: block drop in quick from <blocklist>
    """

    BLOCKLIST_TABLE = "blocklist"

    def setup(self) -> bool:
        """
        Ensure the blocklist table exists in pf configuration.
        Typically requires adding to /etc/pf.conf or an anchor.
        """
        logger.info("Initializing pfctl blocklist table...")

        # Create the table (idempotent)
        success, output = self._run_command([
            "sudo", "pfctl", "-t", self.BLOCKLIST_TABLE, "-T", "show"
        ])

        if not success and not self.dry_run:
            # Table doesn't exist, we'll note this
            logger.warning(
                "Blocklist table may not exist in pf.conf. "
                "Add these lines to /etc/pf.conf:\n"
                f"  table <{self.BLOCKLIST_TABLE}> persist\n"
                f"  block drop in quick from <{self.BLOCKLIST_TABLE}>"
            )

        return True

    def block_ip(self, ip: str) -> bool:
        """Add an IP to the pfctl blocklist table."""
        if self.is_blocked(ip):
            logger.debug(f"IP already blocked: {ip}")
            return True

        success, _ = self._run_command([
            "sudo", "pfctl", "-t", self.BLOCKLIST_TABLE, "-T", "add", ip
        ])

        if success:
            self._blocked_ips.add(ip)
            logger.info(f"🔒 BLOCKED IP: {ip} (via pfctl)")
        return success

    def unblock_ip(self, ip: str) -> bool:
        """Remove an IP from the pfctl blocklist table."""
        success, _ = self._run_command([
            "sudo", "pfctl", "-t", self.BLOCKLIST_TABLE, "-T", "delete", ip
        ])

        if success:
            self._blocked_ips.discard(ip)
            logger.info(f"🔓 UNBLOCKED IP: {ip} (via pfctl)")
        return success

    def list_blocked(self) -> list[str]:
        """List all IPs in the blocklist table."""
        if self.dry_run:
            return list(self._blocked_ips)

        success, output = self._run_command([
            "sudo", "pfctl", "-t", self.BLOCKLIST_TABLE, "-T", "show"
        ])

        if success and output and output != "[DRY-RUN]":
            return [ip.strip() for ip in output.split("\n") if ip.strip()]
        return list(self._blocked_ips)


class IptablesFirewall(Firewall):
    """
    Linux firewall implementation using iptables (Netfilter).

    Uses a dedicated chain 'NETSENTINEL' for clean rule management.
    Requires: sudo privileges for iptables commands.
    """

    CHAIN_NAME = "NETSENTINEL"

    def setup(self) -> bool:
        """Create the NETSENTINEL chain and link it to INPUT."""
        logger.info("Initializing iptables NETSENTINEL chain...")

        # Create chain (ignore error if exists)
        self._run_command([
            "sudo", "iptables", "-N", self.CHAIN_NAME
        ])

        # Link to INPUT chain (only if not already linked)
        check_success, _ = self._run_command([
            "sudo", "iptables", "-C", "INPUT", "-j", self.CHAIN_NAME
        ])
        if not check_success:
            # Rule doesn't exist yet, add it
            self._run_command([
                "sudo", "iptables", "-A", "INPUT", "-j", self.CHAIN_NAME
            ])

        return True

    def block_ip(self, ip: str) -> bool:
        """Add a DROP rule for the IP in the NETSENTINEL chain."""
        if self.is_blocked(ip):
            logger.debug(f"IP already blocked: {ip}")
            return True

        success, _ = self._run_command([
            "sudo", "iptables", "-A", self.CHAIN_NAME,
            "-s", ip, "-j", "DROP"
        ])

        if success:
            self._blocked_ips.add(ip)
            logger.info(f"🔒 BLOCKED IP: {ip} (via iptables)")
        return success

    def unblock_ip(self, ip: str) -> bool:
        """Remove the DROP rule for the IP."""
        success, _ = self._run_command([
            "sudo", "iptables", "-D", self.CHAIN_NAME,
            "-s", ip, "-j", "DROP"
        ])

        if success:
            self._blocked_ips.discard(ip)
            logger.info(f"🔓 UNBLOCKED IP: {ip} (via iptables)")
        return success

    def list_blocked(self) -> list[str]:
        """List all blocked IPs in the NETSENTINEL chain."""
        if self.dry_run:
            return list(self._blocked_ips)

        success, output = self._run_command([
            "sudo", "iptables", "-L", self.CHAIN_NAME, "-n"
        ])

        if success and output:
            # Parse iptables output for source IPs
            blocked = []
            for line in output.split("\n"):
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "DROP":
                    blocked.append(parts[3])
            return blocked
        return list(self._blocked_ips)


def create_firewall(config_path: str = "config.yaml") -> Firewall:
    """
    Factory function — creates the appropriate Firewall instance based on
    the current platform and configuration.

    Args:
        config_path: Path to config.yaml.

    Returns:
        Configured Firewall instance.
    """
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)

    mitigation_config = config.get("mitigation", {})
    dry_run = mitigation_config.get("dry_run", True)

    if sys.platform == "darwin":
        logger.info(f"Platform: macOS — using pfctl (dry_run={dry_run})")
        fw = PfctlFirewall(dry_run=dry_run)
    elif sys.platform.startswith("linux"):
        logger.info(f"Platform: Linux — using iptables (dry_run={dry_run})")
        fw = IptablesFirewall(dry_run=dry_run)
    else:
        logger.warning(f"Unsupported platform: {sys.platform}, defaulting to pfctl dry-run")
        fw = PfctlFirewall(dry_run=True)

    fw.setup()
    return fw
