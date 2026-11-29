"""
NetSentinel — Zeek conn.log Parser
===================================
Parses Zeek's tab-separated conn.log format into structured Python dictionaries.

Zeek conn.log fields (default):
    ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service,
    duration, orig_bytes, resp_bytes, conn_state, local_orig, local_resp,
    missed_bytes, history, orig_pkts, orig_ip_bytes, resp_pkts, resp_ip_bytes,
    tunnel_parents

Reference: https://docs.zeek.org/en/master/logs/conn.html
"""

import json
import logging
from typing import Optional

logger = logging.getLogger("netsentinel.ingestion.parser")

# Default Zeek conn.log field order
CONN_LOG_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes",
    "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents"
]

# Fields that should be converted to numeric types
NUMERIC_FIELDS = {
    "ts": float,
    "id.orig_p": int,
    "id.resp_p": int,
    "duration": float,
    "orig_bytes": int,
    "resp_bytes": int,
    "missed_bytes": int,
    "orig_pkts": int,
    "orig_ip_bytes": int,
    "resp_pkts": int,
    "resp_ip_bytes": int,
}


class ZeekParser:
    """
    Parser for Zeek conn.log files.

    Handles the tab-separated format with Zeek-specific conventions:
    - Lines starting with '#' are header/comment lines
    - The '#fields' comment defines column names
    - Unset values are represented as '-'
    - The '#separator' comment defines the field delimiter (default: tab)
    """

    def __init__(self):
        self.fields: list[str] = CONN_LOG_FIELDS.copy()
        self.separator: str = "\t"
        self._header_parsed: bool = False

    def parse_header_line(self, line: str) -> bool:
        """
        Parse a Zeek log header line (lines starting with '#').

        Args:
            line: Raw line from the log file.

        Returns:
            True if the line was a header line and was processed.
        """
        line = line.strip()
        if not line.startswith("#"):
            return False

        if line.startswith("#separator"):
            # Zeek encodes separator as hex: #separator \x09
            sep_value = line.split(" ", 1)[1] if " " in line else "\\x09"
            try:
                self.separator = bytes(sep_value, "utf-8").decode("unicode_escape")
            except (ValueError, UnicodeDecodeError):
                self.separator = "\t"
            logger.debug(f"Separator set to: {repr(self.separator)}")

        elif line.startswith("#fields"):
            # Extract field names from #fields header
            parts = line.split(self.separator)
            if len(parts) > 1:
                self.fields = parts[1:]  # Skip '#fields' prefix
            else:
                # Fallback: split by whitespace
                parts = line.split()
                self.fields = parts[1:]
            self._header_parsed = True
            logger.debug(f"Fields parsed: {self.fields}")

        return True

    def parse_line(self, line: str) -> Optional[dict]:
        """
        Parse a single conn.log data line into a dictionary.

        Args:
            line: Raw tab-separated data line from conn.log.

        Returns:
            Dictionary with field names as keys, or None if the line
            is a comment/header or cannot be parsed.
        """
        line = line.strip()

        # Skip empty lines
        if not line:
            return None

        # Handle header lines
        if line.startswith("#"):
            self.parse_header_line(line)
            return None

        # Split by separator
        values = line.split(self.separator)

        # Validate field count
        if len(values) < len(self.fields):
            logger.warning(
                f"Field count mismatch: expected {len(self.fields)}, "
                f"got {len(values)}. Line: {line[:100]}"
            )
            # Pad with unset markers
            values.extend(["-"] * (len(self.fields) - len(values)))

        # Build the record dictionary
        record = {}
        for i, field_name in enumerate(self.fields):
            if i >= len(values):
                break

            raw_value = values[i]

            # Handle Zeek's unset marker
            if raw_value == "-":
                record[field_name] = None
                continue

            # Convert numeric fields
            if field_name in NUMERIC_FIELDS:
                try:
                    record[field_name] = NUMERIC_FIELDS[field_name](raw_value)
                except (ValueError, TypeError):
                    record[field_name] = None
                    logger.debug(
                        f"Could not convert field '{field_name}' "
                        f"value '{raw_value}' to {NUMERIC_FIELDS[field_name].__name__}"
                    )
            else:
                record[field_name] = raw_value

        return record

    def parse_file(self, filepath: str) -> list[dict]:
        """
        Parse an entire conn.log file.

        Args:
            filepath: Path to the conn.log file.

        Returns:
            List of parsed connection records.
        """
        records = []
        with open(filepath, "r") as f:
            for line in f:
                record = self.parse_line(line)
                if record is not None:
                    records.append(record)

        logger.info(f"Parsed {len(records)} records from {filepath}")
        return records

    @staticmethod
    def record_to_json(record: dict) -> str:
        """Serialize a parsed record to a JSON string for Redis publishing."""
        return json.dumps(record, default=str)

    @staticmethod
    def json_to_record(json_str: str) -> dict:
        """Deserialize a JSON string back to a record dictionary."""
        return json.loads(json_str)
