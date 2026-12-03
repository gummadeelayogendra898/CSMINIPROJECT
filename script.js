/**
 * CloudFirewall - Cloud-Based Network Traffic Monitoring & Threat Detection
 * Author: G. yogendra (Enrollment No: 92400118357)
 * Subject: 01AI0509 CS Lab Manual
 */

const state = {
    isUnlocked: false,
    enteredPin: "",
    correctPin: "2026",
    isStreaming: true,
    streamIntervalId: null,
    activeTab: "traffic-tab",
    selectedSubnet: "all",

    totalPackets: 0,
    cleanPackets: 0,
    suspiciousCount: 0,
    maliciousCount: 0,
    totalBlocked: 0,

    vectors: {
        sqlInjection: 0,
        ddos: 0,
        portScan: 0,
        bruteForce: 0
    },
    subnets: {
        dmz: {
            packets: 0,
            threats: 0
        },
        app: {
            packets: 0,
            threats: 0
        },
        db: {
            packets: 0,
            threats: 0
        }
    },

    packetsLog: [],
    threatIncidents: [],

    firewallRules: [{
            id: "FW-101",
            name: "Block Tor Exit Node Pool",
            target: "185.220.101.0/24",
            proto: "ANY",
            port: "ANY",
            action: "DROP",
            hits: 14,
            status: "Active"
        },
        {
            id: "FW-102",
            name: "Restrict DB Port 3306 Ingress",
            target: "0.0.0.0/0",
            proto: "TCP",
            port: "3306",
            action: "DROP",
            hits: 38,
            status: "Active"
        },
        {
            id: "FW-103",
            name: "SSH Brute-force Quarantine",
            target: "194.26.29.112",
            proto: "TCP",
            port: "22",
            action: "REJECT",
            hits: 8,
            status: "Active"
        },
        {
            id: "FW-104",
            name: "Known C2 Botnet IP Drop",
            target: "45.154.255.89",
            proto: "ANY",
            port: "ANY",
            action: "DROP",
            hits: 52,
            status: "Active"
        },
        {
            id: "FW-105",
            name: "Internal Admin Gateway Whitelist",
            target: "10.0.1.50",
            proto: "TCP",
            port: "443",
            action: "ALLOW",
            hits: 120,
            status: "Active"
        }
    ],
    inspectedPacket: null
};

const sampleExternalIPs = [
    "192.168.1.105", "172.217.168.206", "13.235.12.89", "185.220.101.42",
    "104.244.42.1", "194.26.29.112", "142.250.193.174", "45.154.255.89",
    "8.8.8.8", "1.1.1.1", "157.240.198.35", "198.51.100.77"
];

const sampleProtocols = ["TCP", "UDP", "HTTP", "DNS", "ICMP"];
const samplePorts = [80, 443, 22, 53, 3306, 8080, 21];
const subnetPools = {
    dmz: "10.0.1.",
    app: "10.0.2.",
    db: "10.0.3."
};

// Initial setup
document.addEventListener("DOMContentLoaded", () => {
    const dateInput = document.getElementById("reportDateInput");
    if (dateInput) dateInput.value = new Date().toISOString().split("T")[0];

    renderFirewallRules();
    seedInitialTrafficData();
    startTrafficStream();
});

// PIN System
function handlePinInput(num) {
    if (state.enteredPin.length < 4) {
        state.enteredPin += num;
        updatePinDots();
    }
    if (state.enteredPin.length === 4) verifyPin();
}

function handlePinClear() {
    state.enteredPin = "";
    updatePinDots();
    setPinStatus("Enter 4-Digit Security PIN (Default: 2026)", "normal");
}

function handlePinBackspace() {
    if (state.enteredPin.length > 0) {
        state.enteredPin = state.enteredPin.slice(0, -1);
        updatePinDots();
    }
}

function updatePinDots() {
    for (let i = 0; i < 4; i++) {
        const dot = document.getElementById(`dot${i}`);
        if (dot) dot.classList.toggle("filled", i < state.enteredPin.length);
    }
}

function verifyPin() {
    if (state.enteredPin === state.correctPin) {
        setPinStatus("PIN Verified. Access Granted!", "success");
        setTimeout(() => unlockConsole(), 400);
    } else {
        setPinStatus("Invalid PIN! Access Denied.", "error");
        setTimeout(() => handlePinClear(), 800);
    }
}

function setPinStatus(msg, type) {
    const el = document.getElementById("pinStatusMsg");
    if (el) {
        el.textContent = msg;
        el.className = `pin-status-msg ${type === 'success' ? 'text-success' : type === 'error' ? 'text-danger' : ''}`;
    }
}

function unlockConsole() {
    state.isUnlocked = true;
    document.getElementById("pinOverlay").classList.add("hidden");
    document.getElementById("appContainer").classList.remove("hidden");
}

function lockConsole() {
    state.isUnlocked = false;
    state.enteredPin = "";
    updatePinDots();
    document.getElementById("appContainer").classList.add("hidden");
    document.getElementById("pinOverlay").classList.remove("hidden");
}

function quickBypassPin() {
    state.enteredPin = "2026";
    updatePinDots();
    verifyPin();
}

// Tab Switching
function switchTab(tabId, btn) {
    document.querySelectorAll(".nav-item").forEach(item => item.classList.remove("active"));
    if (btn) btn.classList.add("active");

    document.querySelectorAll(".tab-pane").forEach(pane => pane.classList.remove("active"));
    document.getElementById(tabId)?.classList.add("active");

    state.activeTab = tabId;
    if (tabId === "analytics-tab") refreshAnalytics();
}

// Packet Engine
function generateRandomPacket(forceAttack = false) {
    const isAttack = forceAttack || Math.random() < 0.18;
    const srcIP = sampleExternalIPs[Math.floor(Math.random() * sampleExternalIPs.length)];
    const proto = sampleProtocols[Math.floor(Math.random() * sampleProtocols.length)];
    const srcPort = Math.floor(Math.random() * 55000) + 1024;

    const subnets = ["dmz", "app", "db"];
    const assignedSubnet = subnets[Math.floor(Math.random() * subnets.length)];
    const destIP = `${subnetPools[assignedSubnet]}${Math.floor(Math.random() * 200) + 2}`;
    const destPort = samplePorts[Math.floor(Math.random() * samplePorts.length)];

    let payload = "GET /api/v1/health HTTP/1.1 (Host: cloudfirewall.internal)";
    let signature = "Standard TLS Handshake / Clean Ingress";
    let verdict = "CLEAN";
    let severity = "NONE";
    let vector = null;

    const matchedRule = state.firewallRules.find(r => r.status === "Active" && (srcIP === r.target || r.target === "0.0.0.0/0") && (r.proto === "ANY" || r.proto === proto));

    if (matchedRule && matchedRule.action === "DROP") {
        matchedRule.hits += 1;
        verdict = "BLOCKED";
        severity = "HIGH";
        signature = `ACL Match [${matchedRule.id}]: Auto-Dropped`;
    } else if (isAttack) {
        const choice = Math.floor(Math.random() * 4);
        if (choice === 0) {
            payload = "POST /api/login?user=admin' OR '1'='1'--";
            signature = "Heuristic Alert: SQL Injection Vector Detected";
            verdict = "MALICIOUS";
            severity = "HIGH";
            vector = "sqlInjection";
        } else if (choice === 1) {
            payload = "TCP_SYN_BURST_FLOOD (Seq=49102, Win=1024, MSS=1460)";
            signature = "Rate Anomaly: SYN Flood Rate Exceeded (>500 rps)";
            verdict = "MALICIOUS";
            severity = "HIGH";
            vector = "ddos";
        } else if (choice === 2) {
            payload = "NMAP_STEALTH_SYN_SCAN (Sweeping Ports 20..1024)";
            signature = "Reconnaissance: Rapid Horizontal Port Sweep";
            verdict = "SUSPICIOUS";
            severity = "LOW";
            vector = "portScan";
        } else {
            payload = "SSH-2.0-OpenSSH_8.2 (Repeated Auth Failures x15)";
            signature = "Credential Spraying: Brute Force Pattern";
            verdict = "MALICIOUS";
            severity = "MEDIUM";
            vector = "bruteForce";
        }
    }

    return {
        id: `PKT-${Math.floor(100000 + Math.random() * 900000)}`,
        timestamp: new Date().toLocaleTimeString(),
        srcIP,
        srcPort,
        destIP,
        destPort,
        proto,
        payloadSize: `${Math.floor(Math.random() * 800) + 64} B`,
        payload,
        signature,
        verdict,
        severity,
        vector,
        subnet: assignedSubnet,
        rawHex: "45 00 00 3c 1c 46 40 00 40 06 b1 e6 c0 a8 01 69"
    };
}

function processIncomingPacket(pkt, render = true) {
    state.totalPackets++;
    if (state.subnets[pkt.subnet]) state.subnets[pkt.subnet].packets++;

    if (pkt.verdict === "CLEAN") {
        state.cleanPackets++;
    } else if (pkt.verdict === "SUSPICIOUS") {
        state.suspiciousCount++;
        addThreatIncident(pkt);
        if (state.subnets[pkt.subnet]) state.subnets[pkt.subnet].threats++;
    } else {
        state.maliciousCount++;
        state.totalBlocked++;
        addThreatIncident(pkt);
        if (state.subnets[pkt.subnet]) state.subnets[pkt.subnet].threats++;
        if (pkt.vector) state.vectors[pkt.vector]++;
    }

    state.packetsLog.unshift(pkt);
    if (state.packetsLog.length > 40) state.packetsLog.pop();

    updateTopBarChips();
    if (render) renderLivePackets();
}

function addThreatIncident(pkt) {
    state.threatIncidents.unshift({
        incidentId: `INC-${Math.floor(1000 + Math.random() * 9000)}`,
        time: pkt.timestamp,
        srcIP: pkt.srcIP,
        destIP: pkt.destIP,
        targetPort: pkt.destPort,
        proto: pkt.proto,
        signature: pkt.signature,
        verdict: pkt.verdict,
        severity: pkt.severity,
        payloadSnippet: pkt.payload
    });

    if (state.threatIncidents.length > 25) state.threatIncidents.pop();
    document.getElementById("threatCountBadge").textContent = state.threatIncidents.length;
    renderThreatIncidents();
}

function startTrafficStream() {
    if (state.streamIntervalId) clearInterval(state.streamIntervalId);
    state.streamIntervalId = setInterval(() => {
        if (state.isStreaming) processIncomingPacket(generateRandomPacket(), true);
    }, 1400);
}

function toggleTrafficStream() {
    state.isStreaming = !state.isStreaming;
    const btn = document.getElementById("streamToggleBtn");
    if (btn) {
        btn.innerHTML = state.isStreaming ? `<i class="fa-solid fa-pause"></i> <span>Pause Capture</span>` : `<i class="fa-solid fa-play"></i> <span>Resume Capture</span>`;
        btn.classList.toggle("active", state.isStreaming);
    }
}

function simulateAttackPacket() {
    processIncomingPacket(generateRandomPacket(true), true);
    refreshAnalytics();
}

function clearTrafficLog() {
    state.packetsLog = [];
    renderLivePackets();
}

function clearAllThreats() {
    state.threatIncidents = [];
    document.getElementById("threatCountBadge").textContent = "0";
    renderThreatIncidents();
}

function seedInitialTrafficData() {
    for (let i = 0; i < 15; i++) {
        processIncomingPacket(generateRandomPacket(i % 5 === 0), false);
    }
    renderLivePackets();
    refreshAnalytics();
}

// Render Functions
function updateTopBarChips() {
    document.getElementById("totalPacketsChip").textContent = state.totalPackets;
    document.getElementById("totalBlockedChip").textContent = state.totalBlocked;
    if (state.totalPackets > 0) {
        document.getElementById("cleanTrafficRatio").textContent = `${((state.cleanPackets / state.totalPackets) * 100).toFixed(1)}%`;
    }
    document.getElementById("suspiciousCountDisplay").textContent = state.suspiciousCount;
    document.getElementById("maliciousCountDisplay").textContent = state.maliciousCount;
}

function renderLivePackets() {
    const tbody = document.getElementById("packetsTableBody");
    if (!tbody) return;

    const searchQuery = (document.getElementById("packetSearchInput")?.value || "").toLowerCase();
    const protoFilter = document.getElementById("protocolFilterSelect")?.value || "ALL";
    const verdictFilter = document.getElementById("verdictFilterSelect")?.value || "ALL";

    const filtered = state.packetsLog.filter(pkt => {
        if (state.selectedSubnet !== "all" && pkt.subnet !== state.selectedSubnet) return false;
        if (protoFilter !== "ALL" && pkt.proto !== protoFilter) return false;
        if (verdictFilter !== "ALL" && pkt.verdict !== verdictFilter) return false;
        if (searchQuery && !pkt.srcIP.includes(searchQuery) && !pkt.signature.toLowerCase().includes(searchQuery)) return false;
        return true;
    });

    tbody.innerHTML = filtered.map(pkt => `
    <tr>
      <td style="font-family: var(--font-mono); font-size:12px;">${pkt.timestamp}</td>
      <td><span class="ip-code">${pkt.srcIP}</span>:${pkt.srcPort}</td>
      <td><span class="ip-code">${pkt.destIP}</span>:${pkt.destPort}</td>
      <td><span class="proto-tag">${pkt.proto}</span></td>
      <td>${pkt.payloadSize}</td>
      <td>${pkt.signature}</td>
      <td><span class="status-badge ${pkt.verdict === 'CLEAN' ? 'clean-badge' : pkt.verdict === 'SUSPICIOUS' ? 'probe-badge' : 'threat-badge'}">${pkt.verdict}</span></td>
      <td><button class="tbl-btn" onclick="openPacketInspectModal('${pkt.id}')"><i class="fa-solid fa-eye"></i> Inspect</button></td>
    </tr>
  `).join("");
}

function filterLivePackets() {
    renderLivePackets();
}

function onSubnetChange() {
    state.selectedSubnet = document.getElementById("clusterSelect").value;
    renderLivePackets();
}

function renderThreatIncidents() {
    const container = document.getElementById("incidentCardsContainer");
    if (!container) return;

    if (state.threatIncidents.length === 0) {
        container.innerHTML = `<div style="text-align:center; padding:30px; color:var(--text-muted);">No active security threats in buffer. All perimeters secure.</div>`;
        return;
    }

    container.innerHTML = state.threatIncidents.map(inc => `
    <div class="incident-card" style="background:var(--bg-secondary); border:1px solid var(--border-color); border-left:5px solid var(--danger-color); padding:16px; border-radius:8px; display:flex; justify-content:space-between; align-items:center;">
      <div>
        <h4 style="margin-bottom:4px;">${inc.signature} <span class="status-badge threat-badge">${inc.severity}</span></h4>
        <div style="font-size:12px; color:var(--text-muted);">
          Ref: ${inc.incidentId} • Attacker: <code class="ip-code">${inc.srcIP}</code> • Target: ${inc.destIP}:${inc.targetPort} (${inc.proto}) • Logged: ${inc.time}
        </div>
      </div>
      <div>
        <button class="tbl-btn" onclick="openQuarantineSlip('${inc.incidentId}')"><i class="fa-solid fa-file-shield"></i> Warning Slip</button>
        <button class="tbl-btn" onclick="quickBlockAttacker('${inc.srcIP}')" style="color:var(--danger-color);"><i class="fa-solid fa-ban"></i> Blacklist IP</button>
      </div>
    </div>
  `).join("");
}

function renderFirewallRules() {
    const tbody = document.getElementById("firewallRulesTableBody");
    if (!tbody) return;

    tbody.innerHTML = state.firewallRules.map((r, idx) => `
    <tr>
      <td style="font-family:var(--font-mono); font-weight:600;">${r.id}</td>
      <td>${r.name}</td>
      <td><span class="ip-code">${r.target}</span></td>
      <td><span class="proto-tag">${r.proto}</span></td>
      <td>${r.port}</td>
      <td><span class="status-badge ${r.action === 'DROP' ? 'threat-badge' : 'clean-badge'}">${r.action}</span></td>
      <td><strong>${r.hits}</strong></td>
      <td><span class="status-badge clean-badge">${r.status}</span></td>
      <td><button class="tbl-btn" onclick="deleteRule(${idx})" style="color:var(--danger-color)"><i class="fa-solid fa-trash"></i></button></td>
    </tr>
  `).join("");
}

function deleteRule(idx) {
    state.firewallRules.splice(idx, 1);
    renderFirewallRules();
}

function handleAddNewRule(e) {
    e.preventDefault();
    const newRule = {
        id: `FW-${Math.floor(100 + Math.random() * 900)}`,
        name: document.getElementById("ruleNameInput").value.trim(),
        target: document.getElementById("ruleTargetInput").value.trim(),
        proto: document.getElementById("ruleProtocolSelect").value,
        port: document.getElementById("rulePortInput").value.trim() || "ANY",
        action: document.getElementById("ruleActionSelect").value,
        hits: 0,
        status: "Active"
    };
    state.firewallRules.unshift(newRule);
    renderFirewallRules();
    document.getElementById("newRuleForm").reset();
    alert(`Rule ${newRule.id} activated!`);
}

function quickBlockAttacker(ip) {
    state.firewallRules.unshift({
        id: `FW-${Math.floor(100 + Math.random() * 900)}`,
        name: `Quarantined Host (${ip})`,
        target: ip,
        proto: "ANY",
        port: "ANY",
        action: "DROP",
        hits: 1,
        status: "Active"
    });
    renderFirewallRules();
    alert(`IP ${ip} has been blocked.`);
}

function openPacketInspectModal(packetId) {
    const packet = state.packetsLog.find(p => p.id === packetId);
    if (!packet) return;
    state.inspectedPacket = packet;

    document.getElementById("packetInspectBody").innerHTML = `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:13px; margin-bottom:14px;">
      <div><strong>Packet ID:</strong> ${packet.id}</div>
      <div><strong>Timestamp:</strong> ${packet.timestamp}</div>
      <div><strong>Source IP:</strong> <code class="ip-code">${packet.srcIP}:${packet.srcPort}</code></div>
      <div><strong>Target IP:</strong> <code class="ip-code">${packet.destIP}:${packet.destPort}</code></div>
      <div><strong>Protocol:</strong> <span class="proto-tag">${packet.proto}</span></div>
      <div><strong>Verdict:</strong> <span class="status-badge ${packet.verdict === 'CLEAN' ? 'clean-badge' : 'threat-badge'}">${packet.verdict}</span></div>
    </div>
    <div style="margin-bottom:12px;">
      <label style="font-size:12px; font-weight:600; color:var(--text-secondary);">Decoded Payload Stream</label>
      <div style="background:var(--bg-secondary); padding:10px; border-radius:4px; font-family:var(--font-mono); font-size:12px;">${packet.payload}</div>
    </div>
    <div>
      <label style="font-size:12px; font-weight:600; color:var(--text-secondary);">Raw Hex Memory Dump (DPI)</label>
      <div class="hex-dump-box">${packet.rawHex} [CHECKSUM OK]</div>
    </div>
  `;
    document.getElementById("packetInspectModal").classList.remove("hidden");
}

function closePacketModal() {
    document.getElementById("packetInspectModal").classList.add("hidden");
}

function blockInspectedIp() {
    if (state.inspectedPacket) {
        quickBlockAttacker(state.inspectedPacket.srcIP);
        closePacketModal();
    }
}

function openQuarantineSlip(incidentId) {
    const inc = state.threatIncidents.find(i => i.incidentId === incidentId) || state.threatIncidents[0];
    if (!inc) return;

    document.getElementById("slipContentBody").innerHTML = `
    <div style="background:#fff; color:#0f172a; padding:20px; border-radius:6px; font-family:sans-serif;">
      <div style="display:flex; justify-content:space-between; border-bottom:2px solid #b91c1c; padding-bottom:10px; margin-bottom:14px;">
        <div>
          <h3 style="color:#b91c1c; margin:0;">CLOUDFIREWALL THREAT WARNING & QUARANTINE SLIP</h3>
          <small style="color:#64748b;">Marwadi University • Faculty of Technology • 01AI0509 CS Lab</small>
        </div>
        <div style="text-align:right; font-family:monospace;">Ref: CF-${inc.incidentId}<br>Date: ${inc.time}</div>
      </div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:12px; margin-bottom:14px;">
        <div><strong>Suspect Host:</strong> <code>${inc.srcIP}</code></div>
        <div><strong>Target:</strong> <code>${inc.destIP}:${inc.targetPort}</code></div>
        <div><strong>Protocol:</strong> ${inc.proto}</div>
        <div><strong>Threat Level:</strong> <span style="color:#b91c1c; font-weight:bold;">${inc.severity} (${inc.verdict})</span></div>
      </div>
      <div style="background:#f8fafc; border:1px dashed #cbd5e1; padding:10px; font-family:monospace; font-size:11px; margin-bottom:14px;">
        Payload Evidence: ${inc.payloadSnippet}
      </div>
      <div style="display:flex; justify-content:space-between; margin-top:20px; padding-top:14px; border-top:1px solid #e2e8f0; font-size:11px;">
        <div>Sign: G. yogendra (Lead Auditor • 92400118357)</div>
        <div>Sign: Faculty Guide / Systems Warden</div>
      </div>
    </div>
  `;
    document.getElementById("quarantineSlipModal").classList.remove("hidden");
}

function closeSlipModal() {
    document.getElementById("quarantineSlipModal").classList.add("hidden");
}

function printQuarantineSlip() {
    window.print();
}

function refreshAnalytics() {
    const total = state.totalPackets || 1;
    document.getElementById("analyticTotalPackets").textContent = state.totalPackets;
    document.getElementById("analyticTotalIncidents").textContent = state.threatIncidents.length;

    document.getElementById("barSqlCount").textContent = `${state.vectors.sqlInjection} (${((state.vectors.sqlInjection / total) * 100).toFixed(1)}%)`;
    document.getElementById("barDdosCount").textContent = `${state.vectors.ddos} (${((state.vectors.ddos / total) * 100).toFixed(1)}%)`;
    document.getElementById("barScanCount").textContent = `${state.vectors.portScan} (${((state.vectors.portScan / total) * 100).toFixed(1)}%)`;
    document.getElementById("barBruteCount").textContent = `${state.vectors.bruteForce} (${((state.vectors.bruteForce / total) * 100).toFixed(1)}%)`;

    document.getElementById("subnetAPackets").textContent = state.subnets.dmz.packets;
    document.getElementById("subnetAThreats").textContent = state.subnets.dmz.threats;
    document.getElementById("subnetBPackets").textContent = state.subnets.app.packets;
    document.getElementById("subnetBThreats").textContent = state.subnets.app.threats;
    document.getElementById("subnetCPackets").textContent = state.subnets.db.packets;
    document.getElementById("subnetCThreats").textContent = state.subnets.db.threats;
}

function generateComprehensiveAuditReport() {
    window.print();
}

function exportIncidentReport() {
    generateComprehensiveAuditReport();
}

function exportThreatIncidentSlips() {
    if (state.threatIncidents.length === 0) simulateAttackPacket();
    openQuarantineSlip(state.threatIncidents[0]?.incidentId);
}

function toggleTheme() {
    document.body.classList.toggle("light-theme");
    document.body.classList.toggle("dark-theme");
}
