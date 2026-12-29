"""
===============================================================================
Reconnaissance Automation Dashboard - DNS Lookup Engine
===============================================================================
File: dns_lookup.py
Description: Handles complete DNS record enumeration (A, AAAA, MX, TXT, NS,
             CNAME) using dnspython with error handling and fallback routines.
===============================================================================
"""

import socket
import dns.resolver
from config import Config


class DNSLookupEngine:
    """
    Engine dedicated to querying and compiling comprehensive DNS record sets
    for a given target domain or IP address.
    """

    RECORD_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME']

    def __init__(self, target):
        """
        Initializes the DNS resolver with specified timeouts.

        Args:
            target (str): Domain name or IP address to query.
        """
        self.target = target.strip()
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = Config.DEFAULT_DNS_TIMEOUT
        self.resolver.lifetime = Config.DEFAULT_DNS_TIMEOUT

    def perform_full_lookup(self):
        """
        Executes lookup for all supported record types and returns structured results.

        Returns:
            dict: Structured dictionary containing retrieved DNS records.
        """
        results = {
            "target": self.target,
            "records": {},
            "reverse_dns": "N/A"
        }

        # Attempt Reverse DNS lookup first
        results["reverse_dns"] = self._get_reverse_dns()

        # If input is an IP address, DNS domain record lookup is skipped
        if self._is_ip_address(self.target):
            results["records"]["A"] = [self.target]
            return results

        # Iterate and query each supported record type
        for r_type in self.RECORD_TYPES:
            results["records"][r_type] = self._query_record_type(r_type)

        return results

    def _query_record_type(self, record_type):
        """
        Queries a specific DNS record type for the configured target.

        Args:
            record_type (str): Type of DNS record (e.g., 'A', 'MX', 'NS')

        Returns:
            list: List of resolved record strings, or empty list if none/failed.
        """
        record_values = []
        try:
            answers = self.resolver.resolve(self.target, record_type)
            for rdata in answers:
                if record_type == 'MX':
                    record_values.append(f"Preference: {rdata.preference} | Exchange: {rdata.exchange.to_text().rstrip('.')}")
                elif record_type == 'TXT':
                    record_values.append(rdata.to_text().strip('"'))
                else:
                    record_values.append(rdata.to_text().rstrip('.'))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            # Normal condition when record type does not exist for domain
            pass
        except dns.exception.Timeout:
            record_values.append("Query Timeout")
        except Exception as err:
            record_values.append(f"Lookup Error: {str(err)}")

        return record_values

    def _get_reverse_dns(self):
        """
        Performs reverse DNS PTR lookup for the target if it is an IP address,
        or resolves target domain to IP and checks PTR.

        Returns:
            str: Resolved PTR record domain name or 'N/A'.
        """
        try:
            if self._is_ip_address(self.target):
                ip_addr = self.target
            else:
                ip_addr = socket.gethostbyname(self.target)

            hostname, _, _ = socket.gethostbyaddr(ip_addr)
            return hostname
        except Exception:
            return "N/A"

    @staticmethod
    def _is_ip_address(value):
        """
        Checks if a string is a valid IPv4 address.
        """
        try:
            socket.inet_aton(value)
            return True
        except socket.error:
            return False