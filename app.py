"""
===============================================================================
Reconnaissance Automation Dashboard - Web Application Backend
===============================================================================
File: app.py
Description: Main Flask server handling API routes, background threading,
             scan triggers, history retrieval, and report delivery.
===============================================================================
"""

import os
import uuid
from datetime import datetime
from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_file,
    abort
)

from config import Config
from utils import validate_target, sanitize_filename, save_json_data, load_json_data
from dns_lookup import DNSLookupEngine
from scanner import NetworkScannerEngine
from report_generator import ReportGeneratorEngine

# Initialize Flask Application
app = Flask(__name__)
app.config.from_object(Config)

# Ensure required runtime directories exist (skip if filesystem is read-only)
for _dir in (Config.SCANS_DIR, Config.EXPORTS_DIR):
    try:
        os.makedirs(_dir, exist_ok=True)
    except OSError:
        pass

# In-memory status tracker for active/ongoing scan operations
ACTIVE_SCANS = {}


@app.route('/', methods=['GET'])
def index():
    """
    Renders the primary single-page dashboard interface.
    """
    return render_template('index.html')


@app.route('/api/status', methods=['GET'])
def check_status():
    """
    API endpoint to check system dependencies and Nmap availability.
    """
    scanner_engine = NetworkScannerEngine()
    is_nmap_installed, nmap_version = scanner_engine.verify_nmap_installation()

    return jsonify({
        "status": "online",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "nmap_available": is_nmap_installed,
        "nmap_version": nmap_version,
        "system_os": Config.OS_PLATFORM
    }), 200


@app.route('/scan', methods=['POST'])
def trigger_scan():
    """
    Initiates a new reconnaissance scan for a given target.
    Processes DNS records, Host Discovery, Port Scanning, and OS Detection.
    """
    try:
        data = request.get_json() or {}
        target = data.get('target', '').strip()
        scan_type = data.get('scan_type', 'default')
        port_range = data.get('port_range', '1-1024')
        custom_args = data.get('custom_args', '')

        # Input validation
        is_valid, resolved_ip, message = validate_target(target)
        if not is_valid:
            return jsonify({"status": "error", "message": message}), 400

        scan_id = str(uuid.uuid4())[:8]
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # 1. Execute DNS Reconnaissance
        dns_engine = DNSLookupEngine(target)
        dns_results = dns_engine.perform_full_lookup()

        # 2. Execute Network Scanning
        scanner_engine = NetworkScannerEngine()
        scan_results = scanner_engine.execute_scan(
            target=target,
            scan_type=scan_type,
            port_range=port_range,
            custom_args=custom_args
        )

        # 3. Aggregate Final Payload
        full_report_data = {
            "scan_id": scan_id,
            "target": target,
            "resolved_ip": resolved_ip,
            "timestamp": timestamp,
            "scan_type": scan_type,
            "dns_records": dns_results,
            "network_scan": scan_results
        }

        # Save scan output locally as JSON
        filename = f"scan_{scan_id}_{sanitize_filename(target)}.json"
        filepath = os.path.join(Config.SCANS_DIR, filename)
        save_json_data(filepath, full_report_data)

        return jsonify({
            "status": "success",
            "scan_id": scan_id,
            "data": full_report_data
        }), 200

    except Exception as err:
        return jsonify({
            "status": "error",
            "message": f"An error occurred during scan execution: {str(err)}"
        }), 500


@app.route('/history', methods=['GET'])
def get_history():
    """
    Retrieves all previously recorded scan reports from the local scans directory.
    """
    history_list = []
    seen_files = set()
    scan_dirs = [Config.SCANS_DIR]
    if Config.BUNDLED_SCANS_DIR != Config.SCANS_DIR:
        scan_dirs.append(Config.BUNDLED_SCANS_DIR)

    try:
        for scan_dir in scan_dirs:
            if not os.path.isdir(scan_dir):
                continue
            for file in os.listdir(scan_dir):
                if file.endswith('.json') and file not in seen_files:
                    seen_files.add(file)
                    filepath = os.path.join(scan_dir, file)
                    content = load_json_data(filepath)
                    if content:
                        history_list.append({
                            "scan_id": content.get("scan_id"),
                            "target": content.get("target"),
                            "resolved_ip": content.get("resolved_ip"),
                            "timestamp": content.get("timestamp"),
                            "scan_type": content.get("scan_type"),
                            "file_name": file
                        })

        # Sort history by most recent first
        history_list.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        return jsonify({"status": "success", "history": history_list}), 200

    except Exception as err:
        return jsonify({"status": "error", "message": str(err)}), 500


@app.route('/history/<scan_id>', methods=['GET'])
def get_history_item(scan_id):
    """
    Fetches detailed results for a specific historical scan by ID.
    """
    scan_dirs = [Config.SCANS_DIR]
    if Config.BUNDLED_SCANS_DIR != Config.SCANS_DIR:
        scan_dirs.append(Config.BUNDLED_SCANS_DIR)

    try:
        for scan_dir in scan_dirs:
            if not os.path.isdir(scan_dir):
                continue
            for file in os.listdir(scan_dir):
                if scan_id in file and file.endswith('.json'):
                    filepath = os.path.join(scan_dir, file)
                    data = load_json_data(filepath)
                    return jsonify({"status": "success", "data": data}), 200

        return jsonify({"status": "error", "message": "Scan record not found."}), 404

    except Exception as err:
        return jsonify({"status": "error", "message": str(err)}), 500


@app.route('/report/pdf', methods=['POST'])
def generate_pdf_report():
    """
    Generates and returns a downloadable PDF summary report for a scan dataset.
    """
    try:
        scan_data = request.get_json()
        if not scan_data:
            return jsonify({"status": "error", "message": "No scan data provided."}), 400

        generator = ReportGeneratorEngine(scan_data)
        pdf_path = generator.export_pdf()

        if pdf_path and os.path.exists(pdf_path):
            return send_file(pdf_path, as_attachment=True, download_name=os.path.basename(pdf_path))
        
        return jsonify({"status": "error", "message": "Failed to build PDF report."}), 500

    except Exception as err:
        return jsonify({"status": "error", "message": str(err)}), 500


@app.route('/report/html', methods=['POST'])
def generate_html_report():
    """
    Generates and returns a downloadable standalone HTML report.
    """
    try:
        scan_data = request.get_json()
        if not scan_data:
            return jsonify({"status": "error", "message": "No scan data provided."}), 400

        generator = ReportGeneratorEngine(scan_data)
        html_path = generator.export_html()

        if html_path and os.path.exists(html_path):
            return send_file(html_path, as_attachment=True, download_name=os.path.basename(html_path))

        return jsonify({"status": "error", "message": "Failed to generate HTML report."}), 500

    except Exception as err:
        return jsonify({"status": "error", "message": str(err)}), 500


@app.route('/report/json', methods=['POST'])
def generate_json_report():
    """
    Exports current scan structure directly as a JSON file attachment.
    """
    try:
        scan_data = request.get_json()
        if not scan_data:
            return jsonify({"status": "error", "message": "No scan data provided."}), 400

        generator = ReportGeneratorEngine(scan_data)
        json_path = generator.export_json()

        if json_path and os.path.exists(json_path):
            return send_file(json_path, as_attachment=True, download_name=os.path.basename(json_path))

        return jsonify({"status": "error", "message": "Failed to generate JSON report."}), 500

    except Exception as err:
        return jsonify({"status": "error", "message": str(err)}), 500


@app.route('/report/xml', methods=['POST'])
def generate_xml_report():
    """
    Converts and exports current scan payload into structured XML format.
    """
    try:
        scan_data = request.get_json()
        if not scan_data:
            return jsonify({"status": "error", "message": "No scan data provided."}), 400

        generator = ReportGeneratorEngine(scan_data)
        xml_path = generator.export_xml()

        if xml_path and os.path.exists(xml_path):
            return send_file(xml_path, as_attachment=True, download_name=os.path.basename(xml_path))

        return jsonify({"status": "error", "message": "Failed to generate XML report."}), 500

    except Exception as err:
        return jsonify({"status": "error", "message": str(err)}), 500


# Application Entry Point
if __name__ == '__main__':
    print("==========================================================")
    print(" Starting Reconnaissance Automation Dashboard Server ")
    print(" Target Environment: Windows 10/11 ")
    print("==========================================================")
    app.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG
    )