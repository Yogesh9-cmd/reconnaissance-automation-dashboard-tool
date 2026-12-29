/* ==========================================================================
   Reconnaissance Automation Dashboard - Frontend Application Logic
   ========================================================================== */

document.addEventListener('DOMContentLoaded', () => {
    // UI Elements
    const targetInput = document.getElementById('target-input');
    const scanPreset = document.getElementById('scan-preset');
    const btnExecute = document.getElementById('btn-execute');
    
    const sysStatusIndicator = document.getElementById('sys-status-indicator');
    const sysStatusText = document.getElementById('sys-status-text');
    
    const progressContainer = document.getElementById('progress-container');
    const progressBar = document.getElementById('progress-bar');
    const progressStatusText = document.getElementById('progress-status-text');
    
    const metaStatus = document.getElementById('meta-status');
    const metaHostname = document.getElementById('meta-hostname');
    const metaIp = document.getElementById('meta-ip');
    const metaRdns = document.getElementById('meta-rdns');
    const metaLatency = document.getElementById('meta-latency');
    
    const dnsTableBody = document.getElementById('dns-table-body');
    const portsTableBody = document.getElementById('ports-table-body');
    const osList = document.getElementById('os-list');
    const nseBox = document.getElementById('nse-box');
    const rawOutput = document.getElementById('raw-output');
    const historyTableBody = document.getElementById('history-table-body');

    // Currently loaded scan data cache
    let currentScanData = null;

    // Initialize Dashboard System Status and History
    checkSystemStatus();
    loadScanHistory();

    // Event Listeners
    btnExecute.addEventListener('click', initiateScan);
    
    targetInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            initiateScan();
        }
    });

    document.querySelectorAll('.btn-export').forEach(button => {
        button.addEventListener('click', (e) => {
            const exportType = e.currentTarget.getAttribute('data-type');
            exportReport(exportType);
        });
    });

    /**
     * Checks Nmap Engine installation status on startup.
     */
    async function checkSystemStatus() {
        try {
            const response = await fetch('/api/status');
            const data = await response.json();
            
            if (data.nmap_available) {
                sysStatusIndicator.className = 'status-indicator online';
                sysStatusText.textContent = `Nmap v${data.nmap_version}`;
            } else {
                sysStatusIndicator.className = 'status-indicator offline';
                sysStatusText.textContent = 'Nmap Offline';
            }
        } catch (err) {
            sysStatusIndicator.className = 'status-indicator offline';
            sysStatusText.textContent = 'Server Unreachable';
        }
    }

    /**
     * Triggers a new network scan via POST /scan API.
     */
    async function initiateScan() {
        const target = targetInput.value.trim();
        const preset = scanPreset.value;

        if (!target) {
            alert('Please enter a target IP address or domain name.');
            return;
        }

        // Lock UI controls during execution
        setUIStateScanning(true);
        updateProgress(20, 'Resolving target DNS records and host state...');

        try {
            const response = await fetch('/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target, scan_type: preset })
            });

            updateProgress(70, 'Analyzing network services, ports, and OS matches...');
            const result = await response.json();

            if (result.status === 'success') {
                updateProgress(100, 'Scan Complete!');
                currentScanData = result.data;
                renderScanResults(result.data);
                loadScanHistory();
            } else {
                alert(`Scan Failed: ${result.message}`);
            }
        } catch (err) {
            alert(`An error occurred while running the scan: ${err.message}`);
        } finally {
            setTimeout(() => {
                setUIStateScanning(false);
            }, 800);
        }
    }

    /**
     * Updates and populates all dashboard sections with scan output.
     */
    function renderScanResults(data) {
        // 1. Metadata Section
        metaHostname.textContent = data.target || '--';
        metaIp.textContent = data.resolved_ip || '--';
        metaRdns.textContent = data.dns_records.reverse_dns || 'N/A';
        
        const isUp = data.network_scan.status === 'up';
        metaStatus.textContent = isUp ? 'ACTIVE' : 'DOWN';
        metaStatus.className = isUp ? 'badge badge-open' : 'badge badge-closed';
        metaLatency.textContent = `${data.network_scan.latency} (${data.network_scan.scan_duration}s)`;

        // 2. DNS Table Section
        dnsTableBody.innerHTML = '';
        const records = data.dns_records.records || {};
        let hasDnsRecords = false;

        for (const [type, values] of Object.entries(records)) {
            if (values && values.length > 0) {
                hasDnsRecords = true;
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td><strong>${type}</strong></td>
                    <td>${values.join('<br>')}</td>
                `;
                dnsTableBody.appendChild(tr);
            }
        }

        if (!hasDnsRecords) {
            dnsTableBody.innerHTML = '<tr><td colspan="2" class="text-center">No DNS records returned for target.</td></tr>';
        }

        // 3. Ports Table Section
        portsTableBody.innerHTML = '';
        const ports = data.network_scan.ports || [];

        if (ports.length > 0) {
            ports.forEach(p => {
                const tr = document.createElement('tr');
                const badgeClass = p.state === 'open' ? 'badge-open' : 'badge-closed';
                const versionString = [p.product, p.version, p.extra_info].filter(Boolean).join(' ');

                tr.innerHTML = `
                    <td><strong>${p.port}</strong></td>
                    <td>${p.protocol}</td>
                    <td><span class="badge ${badgeClass}">${p.state}</span></td>
                    <td>${p.service}</td>
                    <td>${versionString || 'Unknown'}</td>
                `;
                portsTableBody.appendChild(tr);
            });
        } else {
            portsTableBody.innerHTML = '<tr><td colspan="5" class="text-center">No open ports detected.</td></tr>';
        }

        // 4. OS Fingerprint & Script Outputs
        osList.innerHTML = '';
        const osMatches = data.network_scan.os_detection || [];
        if (osMatches.length > 0) {
            osMatches.forEach(os => {
                const li = document.createElement('li');
                li.textContent = `${os.name} (Accuracy: ${os.accuracy}%)`;
                osList.appendChild(li);
            });
        } else {
            osList.innerHTML = '<li>No OS signature matched.</li>';
        }

        const scripts = data.network_scan.nse_scripts || {};
        const scriptKeys = Object.keys(scripts);
        if (scriptKeys.length > 0) {
            let nseText = '';
            for (const [key, val] of Object.entries(scripts)) {
                nseText += `[+] ${key}:\n${val}\n\n`;
            }
            nseBox.textContent = nseText;
        } else {
            nseBox.textContent = 'No NSE script findings.';
        }

        // 5. Raw Output
        rawOutput.textContent = data.network_scan.raw_output || 'No raw output available.';
    }

    /**
     * Downloads PDF, HTML, JSON, or XML reports.
     */
    async function exportReport(format) {
        if (!currentScanData) {
            alert('Please perform a scan first or load a scan from history before exporting.');
            return;
        }

        try {
            const response = await fetch(`/report/${format}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(currentScanData)
            });

            if (!response.ok) {
                alert(`Failed to generate ${format.toUpperCase()} report.`);
                return;
            }

            const blob = await response.blob();
            const downloadUrl = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = downloadUrl;
            a.download = `recon_report_${currentScanData.scan_id}.${format}`;
            document.body.appendChild(a);
            a.click();
            a.remove();
        } catch (err) {
            alert(`Error downloading report: ${err.message}`);
        }
    }

    /**
     * Loads previous scan runs from /history API.
     */
    async function loadScanHistory() {
        try {
            const response = await fetch('/history');
            const data = await response.json();

            if (data.status === 'success') {
                historyTableBody.innerHTML = '';
                const history = data.history || [];

                if (history.length === 0) {
                    historyTableBody.innerHTML = '<tr><td colspan="6" class="text-center">No previous scans found.</td></tr>';
                    return;
                }

                history.forEach(item => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td><strong>#${item.scan_id}</strong></td>
                        <td>${item.target}</td>
                        <td>${item.resolved_ip}</td>
                        <td>${item.timestamp}</td>
                        <td><span class="badge badge-open">${item.scan_type}</span></td>
                        <td>
                            <button class="btn-export load-scan-btn" data-id="${item.scan_id}">
                                <i class="fa-solid fa-folder-open"></i> Open
                            </button>
                        </td>
                    `;
                    historyTableBody.appendChild(tr);
                });

                document.querySelectorAll('.load-scan-btn').forEach(btn => {
                    btn.addEventListener('click', (e) => {
                        const id = e.currentTarget.getAttribute('data-id');
                        loadHistoryItem(id);
                    });
                });
            }
        } catch (err) {
            historyTableBody.innerHTML = '<tr><td colspan="6" class="text-center">Failed to load history.</td></tr>';
        }
    }

    /**
     * Retrieves specific historical scan by ID.
     */
    async function loadHistoryItem(scanId) {
        try {
            const response = await fetch(`/history/${scanId}`);
            const result = await response.json();

            if (result.status === 'success') {
                currentScanData = result.data;
                renderScanResults(result.data);
                window.scrollTo({ top: 0, behavior: 'smooth' });
            } else {
                alert('Scan record could not be loaded.');
            }
        } catch (err) {
            alert(`Error loading historical scan: ${err.message}`);
        }
    }

    function setUIStateScanning(isScanning) {
        btnExecute.disabled = isScanning;
        if (isScanning) {
            progressContainer.classList.remove('hidden');
            btnExecute.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Scanning...';
        } else {
            progressContainer.classList.add('hidden');
            btnExecute.innerHTML = '<i class="fa-solid fa-bolt"></i> Execute Recon';
        }
    }

    function updateProgress(percentage, statusMessage) {
        progressBar.style.width = `${percentage}%`;
        progressStatusText.textContent = statusMessage;
    }
});