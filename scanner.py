"""
===============================================================================
Reconnaissance Automation Dashboard - Network Scanning Engine
===============================================================================
File: scanner.py
Description: Core scanner class utilizing python-nmap to perform port scanning,
             service detection, OS identification, and NSE script execution.
===============================================================================
"""

import time
import socket
import nmap
from config import Config


class NetworkScannerEngine:
    """
    Wrapper engine interfacing with python-nmap to conduct host discovery,
    port state checks, service version detection, and OS finger-printing.
    """

    def __init__(self):
        """
        Initializes the PortScanner instance and binds custom Nmap paths if running on Windows.
        Handles environments where the Nmap binary is not installed (e.g., serverless hosts).
        """
        self.scanner = None
        self.init_error = None
        try:
            nmap_path = Config.get_nmap_path()
            if nmap_path:
                self.scanner = nmap.PortScanner(nmap_search_path=(nmap_path,))
            else:
                self.scanner = nmap.PortScanner()
        except (nmap.PortScannerError, OSError) as err:
            self.init_error = str(err)

    def verify_nmap_installation(self):
        """
        Checks if Nmap binary is detected and accessible in the system environment.

        Returns:
            tuple: (is_installed (bool), version_info (str))
        """
        if self.scanner is None:
            return False, self.init_error or "Nmap binary not found or not in PATH."
        try:
            version_data = self.scanner.nmap_version()
            version_str = f"{version_data[0]}.{version_data[1]}"
            return True, version_str
        except Exception:
            return False, "Nmap binary not found or not in PATH."

    def execute_scan(self, target, scan_type='default', port_range='1-1024', custom_args=''):
        """
        Executes an Nmap network scan against the designated target.

        Args:
            target (str): Target IP address or hostname.
            scan_type (str): Preset scan profile (e.g., 'default', 'comprehensive', 'quick').
            port_range (str): Ports to scan (e.g., '80,443' or '1-1000').
            custom_args (str): User-supplied raw Nmap CLI flags.

        Returns:
            dict: Structured dictionary containing host state, ports, OS, and NSE output.
        """
        start_time = time.time()

        # Build scan arguments based on selected preset
        arguments = Config.SCAN_PRESETS.get(scan_type, Config.SCAN_PRESETS['default'])
        if custom_args:
            arguments = f"{arguments} {custom_args}"

        scan_payload = {
            "target": target,
            "status": "down",
            "latency": "N/A",
            "ports": [],
            "os_detection": [],
            "nse_scripts": {},
            "raw_output": "",
            "scan_duration": 0
        }

        if self.scanner is None:
            scan_payload["raw_output"] = (
                f"Nmap binary unavailable: {self.init_error or 'not found in PATH.'}"
            )
            return self._fallback_socket_scan(target, scan_payload)

        try:
            # Execute Nmap Scan
            self.scanner.scan(hosts=target, ports=port_range, arguments=arguments)
            scan_duration = round(time.time() - start_time, 2)
            scan_payload["scan_duration"] = scan_duration

            # Save raw execution command output string
            scan_payload["raw_output"] = self.scanner.get_nmap_last_output().decode('utf-8', errors='ignore')

            # Parse scanner output if target host responded
            all_hosts = self.scanner.all_hosts()
            if not all_hosts:
                # Fallback check using standard socket connection if Nmap reports down
                return self._fallback_socket_scan(target, scan_payload)

            host_ip = all_hosts[0]
            scan_payload["status"] = self.scanner[host_ip].state()

            # Latency measurement
            if 'status' in self.scanner[host_ip]:
                scan_payload["latency"] = self.scanner[host_ip]['status'].get('reason', 'up')

            # Extract Open/Closed Ports & Service Versions
            for proto in self.scanner[host_ip].all_protocols():
                lport = self.scanner[host_ip][proto].keys()
                for port in sorted(lport):
                    port_data = self.scanner[host_ip][proto][port]
                    port_entry = {
                        "port": port,
                        "protocol": proto.upper(),
                        "state": port_data.get("state", "unknown"),
                        "service": port_data.get("name", "unknown"),
                        "version": port_data.get("version", ""),
                        "product": port_data.get("product", ""),
                        "extra_info": port_data.get("extrainfo", "")
                    }
                    scan_payload["ports"].append(port_entry)

                    # Extract Script Outputs (NSE) attached to ports
                    if "script" in port_data:
                        for script_id, script_output in port_data["script"].items():
                            scan_payload["nse_scripts"][f"Port {port} ({script_id})"] = script_output

            # Extract OS Detection Matches
            if 'osmatch' in self.scanner[host_ip]:
                for os_match in self.scanner[host_ip]['osmatch']:
                    scan_payload["os_detection"].append({
                        "name": os_match.get("name", "Unknown OS"),
                        "accuracy": os_match.get("accuracy", "0")
                    })

            return scan_payload

        except nmap.PortScannerError as err:
            scan_payload["raw_output"] = f"Nmap Scanner Error: {str(err)}"
            return self._fallback_socket_scan(target, scan_payload)
        except Exception as err:
            scan_payload["raw_output"] = f"Unexpected Error: {str(err)}"
            return scan_payload

    def _fallback_socket_scan(self, target, scan_payload):
        """
        Fallback scanner using pure Python sockets if Nmap is missing privileges
        or blocked by Windows Host Firewall ICMP rules.

        Args:
            target (str): Target address.
            scan_payload (dict): Initial payload structure to populate.

        Returns:
            dict: Updated scan payload with basic open port checks.
        """
        common_ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 8080]
        scan_payload["raw_output"] += "\n[INFO] Running Socket Fallback Discovery..."

        try:
            resolved_ip = socket.gethostbyname(target)
        except socket.gaierror:
            scan_payload["status"] = "down"
            return scan_payload

        open_ports_found = False
        for port in common_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            result = s.connect_ex((resolved_ip, port))
            if result == 0:
                open_ports_found = True
                scan_payload["ports"].append({
                    "port": port,
                    "protocol": "TCP",
                    "state": "open",
                    "service": socket.getservbyport(port, 'tcp') if port in [80, 443, 22, 21] else "unknown",
                    "version": "Fallback Socket Check",
                    "product": "N/A",
                    "extra_info": "Detected via TCP Syn/Ack"
                })
            s.close()

        if open_ports_found:
            scan_payload["status"] = "up"
            scan_payload["latency"] = "Socket Ping Success"

        return scan_payload