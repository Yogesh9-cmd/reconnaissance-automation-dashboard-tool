"""
===============================================================================
Reconnaissance Automation Dashboard - Report Generation Engine
===============================================================================
File: report_generator.py
Description: Converts raw scan payload data into downloadable report formats:
             PDF (via ReportLab), HTML, formatted JSON, and XML.
===============================================================================
"""

import os
import xml.etree.ElementTree as ET
from xml.dom import minidom
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from config import Config
from utils import sanitize_filename, save_json_data


class ReportGeneratorEngine:
    """
    Engine responsible for compiling scan results into various exportable document formats.
    """

    def __init__(self, scan_data):
        """
        Initializes report generator with target scan payload data.

        Args:
            scan_data (dict): Complete scan report structure.
        """
        self.data = scan_data
        self.scan_id = scan_data.get("scan_id", "000000")
        self.target = scan_data.get("target", "unknown")
        self.base_filename = f"report_{self.scan_id}_{sanitize_filename(self.target)}"

    def export_pdf(self):
        """
        Generates a professional executive PDF summary report using ReportLab.

        Returns:
            str: Output file path for generated PDF.
        """
        pdf_filename = f"{self.base_filename}.pdf"
        output_path = os.path.join(Config.EXPORTS_DIR, pdf_filename)

        doc = SimpleDocTemplate(output_path, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        story = []

        # Custom Paragraph Styles
        title_style = ParagraphStyle(
            'TitleStyle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=20,
            textColor=colors.HexColor("#00f2fe"),
            spaceAfter=12
        )
        h2_style = ParagraphStyle(
            'H2Style',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=14,
            textColor=colors.HexColor("#38ef7d"),
            spaceBefore=12,
            spaceAfter=6
        )
        body_style = styles['BodyText']

        # Title
        story.append(Paragraph("Reconnaissance Security Assessment Report", title_style))
        story.append(Spacer(1, 10))

        # Metadata Table
        meta_table_data = [
            [Paragraph("<b>Target Domain / Host:</b>", body_style), Paragraph(str(self.target), body_style)],
            [Paragraph("<b>Resolved IP:</b>", body_style), Paragraph(str(self.data.get("resolved_ip", "N/A")), body_style)],
            [Paragraph("<b>Scan Timestamp:</b>", body_style), Paragraph(str(self.data.get("timestamp", "N/A")), body_style)],
            [Paragraph("<b>Scan Preset:</b>", body_style), Paragraph(str(self.data.get("scan_type", "N/A")), body_style)]
        ]
        meta_table = Table(meta_table_data, colWidths=[150, 380])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#00f2fe')),
            ('PADDING', (0, 0), (-1, -1), 6)
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 15))

        # Discovered Ports Section
        story.append(Paragraph("Discovered Open Ports & Services", h2_style))
        ports_list = self.data.get("network_scan", {}).get("ports", [])
        
        if ports_list:
            ports_table_data = [["Port", "Proto", "State", "Service", "Version / Product"]]
            for p in ports_list:
                version_info = f"{p.get('product', '')} {p.get('version', '')}".strip() or "N/A"
                ports_table_data.append([
                    str(p.get('port')),
                    str(p.get('protocol')),
                    str(p.get('state')),
                    str(p.get('service')),
                    version_info
                ])
            ports_table = Table(ports_table_data, colWidths=[50, 50, 60, 100, 270])
            ports_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#121a2b')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#00f2fe')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#1e293b')),
                ('PADDING', (0, 0), (-1, -1), 5)
            ]))
            story.append(ports_table)
        else:
            story.append(Paragraph("No open ports detected.", body_style))

        doc.build(story)
        return output_path

    def export_html(self):
        """
        Exports scan results as a standalone formatted HTML report file.

        Returns:
            str: Output file path for generated HTML document.
        """
        html_filename = f"{self.base_filename}.html"
        output_path = os.path.join(Config.EXPORTS_DIR, html_filename)

        ports_rows = ""
        for p in self.data.get("network_scan", {}).get("ports", []):
            ports_rows += f"""
            <tr>
                <td>{p.get('port')}</td>
                <td>{p.get('protocol')}</td>
                <td><span style="color:#38ef7d;">{p.get('state')}</span></td>
                <td>{p.get('service')}</td>
                <td>{p.get('product', '')} {p.get('version', '')}</td>
            </tr>
            """

        html_content = f"""<!DOCTYPE html>
<html>
<head>
    <title>Recon Report - {self.target}</title>
    <style>
        body {{ background: #0a0e17; color: #e2e8f0; font-family: sans-serif; padding: 20px; }}
        h1 {{ color: #00f2fe; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th, td {{ border: 1px solid #1e293b; padding: 10px; text-align: left; }}
        th {{ background: #121a2b; color: #00f2fe; }}
    </style>
</head>
<body>
    <h1>Reconnaissance Security Report</h1>
    <p><strong>Target:</strong> {self.target} ({self.data.get('resolved_ip')})</p>
    <p><strong>Scan Date:</strong> {self.data.get('timestamp')}</p>
    
    <h2>Discovered Services</h2>
    <table>
        <thead>
            <tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Version</th></tr>
        </thead>
        <tbody>
            {ports_rows if ports_rows else '<tr><td colspan="5">No open ports found.</td></tr>'}
        </tbody>
    </table>
</body>
</html>"""

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)

        return output_path

    def export_json(self):
        """
        Directly saves the structured scan dictionary into an exportable JSON file.
        """
        json_filename = f"{self.base_filename}.json"
        output_path = os.path.join(Config.EXPORTS_DIR, json_filename)
        save_json_data(output_path, self.data)
        return output_path

    def export_xml(self):
        """
        Converts the scan dictionary into a structured XML file.
        """
        xml_filename = f"{self.base_filename}.xml"
        output_path = os.path.join(Config.EXPORTS_DIR, xml_filename)

        root = ET.Element("ReconScanReport", id=self.scan_id)
        ET.SubElement(root, "Target").text = str(self.target)
        ET.SubElement(root, "ResolvedIP").text = str(self.data.get("resolved_ip", ""))
        ET.SubElement(root, "Timestamp").text = str(self.data.get("timestamp", ""))

        ports_node = ET.SubElement(root, "Ports")
        for p in self.data.get("network_scan", {}).get("ports", []):
            p_node = ET.SubElement(ports_node, "Port")
            ET.SubElement(p_node, "Number").text = str(p.get("port"))
            ET.SubElement(p_node, "Protocol").text = str(p.get("protocol"))
            ET.SubElement(p_node, "State").text = str(p.get("state"))
            ET.SubElement(p_node, "Service").text = str(p.get("service"))

        xml_str = minidom.parseString(ET.tostring(root)).toprettyxml(indent="  ")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(xml_str)

        return output_path