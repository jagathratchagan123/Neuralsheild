
/* =====================================================
   NEURALSHIELD AI - COMPLETE FRONTEND JAVASCRIPT
   ===================================================== */

const API_HOST = window.location.hostname === "localhost" ? "localhost" : "127.0.0.1";
const API_URL = `http://${API_HOST}:5000`;

let riskChart = null;
let categoryChart = null;
let analyticsRiskChart = null;
let dailyChart = null;

let currentAnalysis = null;
let selectedModule = "text";
let analysisInProgress = false;
let networkAnalysisInProgress = false;

/* =====================================================
   1. HELPER FUNCTIONS
   ===================================================== */

const $ = (id) => document.getElementById(id);

function refreshIcons() {
    if (window.lucide) {
        window.lucide.createIcons();
    }
}

function showMessage(message) {
    alert(message);
}

async function apiRequest(endpoint, options = {}) {
    const response = await fetch(`${API_URL}${endpoint}`, {
        ...options,
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
            ...(options.headers || {})
        }
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(data.message || `Request failed (${response.status})`);
    }

    return data;
}

function setText(id, value) {
    const element = $(id);
    if (element) element.textContent = value ?? "";
}

function setHTML(id, value) {
    const element = $(id);
    if (element) element.innerHTML = value;
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}

function makeList(id, items, emptyMessage) {
    const element = $(id);
    if (!element) return;

    element.innerHTML = "";

    if (!Array.isArray(items) || items.length === 0) {
        const li = document.createElement("li");
        li.textContent = emptyMessage;
        element.appendChild(li);
        return;
    }

    items.forEach(item => {
        const li = document.createElement("li");
        li.textContent = typeof item === "string"
            ? item
            : JSON.stringify(item);
        element.appendChild(li);
    });
}

/* =====================================================
   2. PAGE NAVIGATION
   ===================================================== */

const pageNames = {
    home: "Home",
    problem: "Cybersecurity Challenge",
    dashboard: "Dashboard",
    modules: "Detection Modules",
    analyzer: "Threat Analyzer",
    networkMonitor: "Network Security Monitor",
    advancedModules: "Advanced Security Tools",
    aiAgent: "NeuralShield AI Agent",
    threatIntelligence: "Global Threat Intelligence Map",
    digitalForensics: "Digital Forensics Lab",
    attackSurface: "Attack Surface Discovery",
    attackLifecycle: "Attack Lifecycle",
    incidentResponse: "Incident Response",
    analytics: "Security Analytics",
    history: "Analysis History",
    safety: "Cyber Safety Center"
};

function showPage(pageId) {
    const target = document.getElementById(pageId);

    if (!target || !target.matches(".main-content > section")) {
        console.warn("Page not found:", pageId);
        return;
    }

    document.querySelectorAll(".main-content > section").forEach(page => {
        page.classList.remove("active-screen");
    });

    target.classList.add("active-screen");

    sessionStorage.setItem("nsCurrentPage", pageId);

    document.querySelectorAll(".nav-link").forEach(link => {
        link.classList.toggle(
            "active",
            link.dataset.page === pageId
        );
    });

    const title = $("pageTitle");

    if (title) {
        title.textContent = pageNames[pageId] || pageId;
    }

    $("sidebar")?.classList.remove("open");

    if (pageId === "dashboard") loadDashboard();
    if (pageId === "analytics") loadAnalytics();
    if (pageId === "history") loadHistory();
    if (pageId === "threatIntelligence") loadThreatIntelligence();
    if (pageId === "digitalForensics") loadForensicHistory();
    if (pageId === "attackSurface") loadSurfaceHistory();

    refreshIcons();

    console.log("Page opened:", pageId);
}

/* =====================================================
   3. SIDEBAR AND NAVIGATION EVENTS
   ===================================================== */

document.addEventListener("click", function (event) {
    const navLink = event.target.closest(".nav-link");

    if (navLink) {
        event.preventDefault();
        showPage(navLink.dataset.page);
        return;
    }

    const goButton = event.target.closest("[data-go]");

    if (goButton) {
        event.preventDefault();
        showPage(goButton.dataset.go);
        return;
    }

    const moduleButton = event.target.closest(".module-btn");

    if (moduleButton) {
        event.preventDefault();
        selectModule(moduleButton.dataset.module || "text");
        showPage("analyzer");
        return;
    }

    const analyzerTab = event.target.closest(".analyzer-tab");

    if (analyzerTab) {
        event.preventDefault();
        selectModule(analyzerTab.dataset.module || "text");
        return;
    }

    const quickPrompt = event.target.closest(".quick-prompt");

    if (quickPrompt) {
        const prompt = quickPrompt.dataset.prompt || "";
        sendChatMessage(prompt);
    }
});

$("sidebarToggle")?.addEventListener("click", () => {
    $("sidebar")?.classList.toggle("collapsed");
});

$("mobileMenuBtn")?.addEventListener("click", () => {
    $("sidebar")?.classList.toggle("open");
});

/* =====================================================
   4. ANALYZER MODULE SELECTION
   ===================================================== */

function selectModule(moduleName) {
    const allowedModules = [
        "text", "whatsapp", "sms", "email",
        "url", "website", "file", "ip"
    ];

    if (!allowedModules.includes(moduleName)) {
        moduleName = "text";
    }

    selectedModule = moduleName;

    if ($("selectedModule")) {
        $("selectedModule").value = moduleName;
    }

    document.querySelectorAll(".analyzer-tab").forEach(tab => {
        tab.classList.toggle(
            "active",
            tab.dataset.module === moduleName
        );
    });

    const placeholders = {
        text: "Paste text here to check for suspicious content...",
        whatsapp: "Paste the WhatsApp message you want to analyze...",
        sms: "Paste the SMS message you want to analyze...",
        email: "Paste the email content you want to analyze...",
        url: "Enter the URL you want to check...",
        website: "Enter a website address or website content...",
        file: "Select a file to review its file name...",
        ip: "Enter an IP address to review..."
    };

    if ($("threatInput")) {
        $("threatInput").placeholder =
            placeholders[moduleName] || placeholders.text;

        $("threatInput").value = "";
    }

    if ($("fileInput")) {
        $("fileInput").value = "";
    }

    const uploadArea = $("uploadArea");

    if (uploadArea) {
        uploadArea.style.display =
            moduleName === "file" ? "block" : "none";
    }

    setText("fileName", "No file selected");

    updateCharacterCount();
    hideAnalysisResult();
}

/* =====================================================
   5. INPUT AND EXAMPLE BUTTONS
   ===================================================== */

function updateCharacterCount() {
    const input = $("threatInput");
    if (!input) return;

    setText("characterCount", `${input.value.length} characters`);
}

$("threatInput")?.addEventListener("input", updateCharacterCount);

$("fileInput")?.addEventListener("change", function () {
    const file = this.files?.[0];

    setText("fileName", file ? file.name : "No file selected");

    if (file) {
        const input = $("threatInput");
        if (input) input.value = file.name;
        updateCharacterCount();
    }
});

$("safeExample")?.addEventListener("click", () => {
    const examples = {
        text: "Your appointment is confirmed for tomorrow at 10 AM. Thank you.",
        whatsapp: "Hello! Are we still meeting at the college library tomorrow?",
        sms: "Your appointment reminder: Your booking is confirmed.",
        email: "Subject: Meeting Confirmation\n\nHello, this email confirms our meeting scheduled for tomorrow at 10 AM.",
        url: "https://www.google.com",
        website: "https://www.wikipedia.org",
        file: "college_assignment.pdf",
        ip: "8.8.8.8"
    };

    if ($("threatInput")) {
        $("threatInput").value = examples[selectedModule] || examples.text;
    }

    updateCharacterCount();
    hideAnalysisResult();
});

$("dangerExample")?.addEventListener("click", () => {
    const examples = {
        text: "URGENT! Your bank account will be blocked. Click this link immediately and enter your password and OTP to verify your account.",
        whatsapp: "Congratulations! You won a free prize. Send your OTP and bank details now to claim your reward.",
        sms: "Your bank account will be suspended today. Verify your account immediately at http://secure-login-example.com",
        email: "Subject: URGENT Account Verification\n\nYour account will be closed. Click this link immediately and provide your password and OTP.",
        url: "http://secure-login-example.com/verify-account",
        website: "http://secure-login-example.com/verify-account",
        file: "bank_account_password_stealer.exe",
        ip: "999.999.999.999"
    };

    if ($("threatInput")) {
        $("threatInput").value = examples[selectedModule] || examples.text;
    }

    updateCharacterCount();
    hideAnalysisResult();
});

$("clearButton")?.addEventListener("click", () => {
    if ($("threatInput")) $("threatInput").value = "";
    if ($("fileInput")) $("fileInput").value = "";

    setText("fileName", "No file selected");

    updateCharacterCount();
    hideAnalysisResult();
});

/* =====================================================
   6. DISPLAY AND RESTORE ANALYSIS RESULT
   ===================================================== */

function hideAnalysisResult() {
    const result = $("result");

    if (result) {
        result.style.display = "none";
    }

    const explanation = $("explanation");

    if (explanation) {
        explanation.style.display = "none";
    }

    currentAnalysis = null;
    stopAnalyzerSpeech("Voice Read-Aloud Ready");

    sessionStorage.removeItem("nsLastAnalysis");
}

function displayAnalysisResult(data) {
    currentAnalysis = data;

    try {
        sessionStorage.setItem(
            "nsLastAnalysis",
            JSON.stringify(data)
        );
    } catch (error) {
        console.error("Could not save analysis result:", error);
    }

    const risk = String(data.risk || "UNKNOWN").toUpperCase();

    const score = Number(
        data.risk_score ?? data.score ?? 0
    );

    setText("resultStatus", risk);
    setText("riskScore", `${score}%`);

    setText(
        "resultDescription",
        data.description ||
        data.summary ||
        `The analysis classified this content as ${risk}.`
    );

    setText(
        "resultMessage",
        data.message ||
        data.explanation ||
        "Analysis completed successfully."
    );

    makeList(
        "reasons",
        data.reasons,
        "No suspicious indicators were returned."
    );

    makeList(
        "recommendations",
        data.recommendations,
        "Continue following safe online practices."
    );

    setText(
        "explanationText",
        data.explanation ||
        data.description ||
        `The analyzer classified this content as ${risk} with a risk score of ${score}%.`
    );

    const explanation = $("explanation");

    if (explanation) {
        explanation.style.display = "block";
    }

    const result = $("result");

    if (result) {
        result.style.display = "block";
    }

    showPage("analyzer");

    if (result) {
        result.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }

    console.log("Analysis result displayed:", risk, score);
}

/* =====================================================
/* =====================================================
   6A. THREAT ANALYZER VOICE READ-ALOUD
   ===================================================== */

function updateAnalyzerVoiceStatus(message) {
    const statusEl = $("analyzerVoiceStatus");
    if (statusEl) {
        statusEl.textContent = message;
    }
}

function formatSpeechItems(items, fallbackText) {
    if (!Array.isArray(items) || items.length === 0) {
        return fallbackText;
    }

    return items
        .map(item => String(item ?? "")
            .replace(/https?:\/\/\S+/gi, "link")
            .replace(/[*#_`]/g, " ")
            .trim()
        )
        .filter(Boolean)
        .join(". ");
}

function buildAnalyzerSpeechText(data) {
    if (!data || typeof data !== "object") {
        return "";
    }

    const indicatorsText = formatSpeechItems(
        data.reasons,
        "No suspicious indicators were returned."
    );
    const recommendationsText = formatSpeechItems(
        data.recommendations,
        "Continue following safe online practices."
    );

    return `Detected indicators. ${indicatorsText}. Recommendations. ${recommendationsText}.`;
}

function stopAnalyzerSpeech(statusMessage = "Read aloud stopped.") {
    if ("speechSynthesis" in window) {
        window.speechSynthesis.cancel();
    }
    updateAnalyzerVoiceStatus(statusMessage);
}

function speakAnalyzerResults(data = currentAnalysis) {
    if (!("speechSynthesis" in window)) {
        updateAnalyzerVoiceStatus("Voice read-aloud is not supported in this browser.");
        return;
    }

    const speechText = buildAnalyzerSpeechText(data);
    if (!speechText) {
        updateAnalyzerVoiceStatus("Run an analysis first to hear the results.");
        return;
    }

    window.speechSynthesis.cancel();

    const utterance = new SpeechSynthesisUtterance(speechText);
    utterance.lang = "en-IN";
    utterance.rate = 1;
    utterance.pitch = 1;
    utterance.volume = 1;

    utterance.onstart = () => {
        updateAnalyzerVoiceStatus("Reading detected indicators and recommendations...");
    };

    utterance.onend = () => {
        updateAnalyzerVoiceStatus("Finished reading analysis results.");
    };

    utterance.onerror = event => {
        if (event?.error === "canceled" || event?.error === "interrupted") {
            return;
        }
        updateAnalyzerVoiceStatus("Could not play voice read-aloud.");
    };

    window.speechSynthesis.speak(utterance);
}

$("stopAnalyzerVoiceBtn")?.addEventListener("click", () => {
    stopAnalyzerSpeech("Read aloud stopped.");
});

$("restartAnalyzerVoiceBtn")?.addEventListener("click", () => {
    speakAnalyzerResults(currentAnalysis);
});

/* =====================================================
   7. RUN THREAT ANALYSIS
   ===================================================== */

async function analyzeThreat() {
    if (analysisInProgress) return;

    const content = $("threatInput")?.value.trim() || "";

    if (!content) {
        showMessage("Please enter content before starting the analysis.");
        return;
    }

    const button = $("analyzeButton");

    analysisInProgress = true;
    stopAnalyzerSpeech("Analyzing content...");

    if (button) {
        button.disabled = true;
        button.innerHTML = "Analyzing...";
    }

    try {
        const data = await apiRequest("/analyze", {
            method: "POST",
            body: JSON.stringify({
                text: content,
                module: selectedModule
            })
        });

        if (data.success === false) {
            throw new Error(data.message || "Analysis failed.");
        }

        displayAnalysisResult(data);
        speakAnalyzerResults(data);

        await Promise.allSettled([
            loadDashboard(),
            loadHistory(),
            loadAnalytics()
        ]);

        showPage("analyzer");

    } catch (error) {
        console.error("Analysis error:", error);

        showMessage(
            error.message ||
            "Could not connect to the Flask backend."
        );

    } finally {
        analysisInProgress = false;

        if (button) {
            button.disabled = false;
            button.innerHTML =
                '<i data-lucide="scan-search"></i> Analyze Threat';
        }

        refreshIcons();
    }
}

$("analyzeButton")?.addEventListener("click", function (event) {
    event.preventDefault();
    event.stopPropagation();

    console.log("ANALYZE BUTTON CLICKED");

    showPage("analyzer");

    analyzeThreat();
});

/* =====================================================
   8. UNDERSTAND RESULT BUTTON
   ===================================================== */

$("understandBtn")?.addEventListener("click", () => {
    const explanation = $("explanation");

    if (!explanation) return;

    explanation.style.display =
        explanation.style.display === "none" ? "block" : "none";
});

/* =====================================================
   9. NETWORK SECURITY MONITOR
   ===================================================== */

// Display selected network log filename.
$("networkLogFile")?.addEventListener("change", function () {
    const file = this.files?.[0];

    setText(
        "networkFileName",
        file ? file.name : "No file selected"
    );

    setText("networkStatusMessage", "");

    const result = $("networkResult");
    if (result) result.style.display = "none";
});

// Safely display the network analysis results.
function displayNetworkResult(data) {
    const risk = String(data.risk || "UNKNOWN").toUpperCase();

    const score = Number(data.risk_score ?? 0);

    setText("networkRiskStatus", risk);
    setText("networkRiskScore", `${score}/100`);

    setText("networkTotalLines", data.total_lines ?? 0);
    setText("networkFailedLogins", data.failed_login_attempts ?? 0);
    setText("networkUniqueIPs", data.unique_source_ips ?? 0);
    setText("networkSensitivePorts", data.sensitive_port_events ?? 0);

    // Security alerts.
    const alertsContainer = $("networkAlerts");

    if (alertsContainer) {
        alertsContainer.innerHTML = "";

        if (!Array.isArray(data.alerts) || data.alerts.length === 0) {
            const message = document.createElement("p");
            message.textContent = "No security alerts were detected.";
            alertsContainer.appendChild(message);
        } else {
            data.alerts.forEach(alert => {
                const card = document.createElement("div");
                card.className = "network-alert-item";

                const heading = document.createElement("h4");
                heading.textContent =
                    `${alert.severity || "ALERT"}: ${alert.title || "Security Alert"}`;

                const description = document.createElement("p");
                description.textContent = alert.description || "";

                card.append(heading, description);

                if (alert.recommendation) {
                    const recommendation = document.createElement("p");
                    recommendation.textContent =
                        `Recommendation: ${alert.recommendation}`;
                    card.appendChild(recommendation);
                }

                alertsContainer.appendChild(card);
            });
        }
    }

    // Source IP summary.
    const ipContainer = $("networkIPSummary");

    if (ipContainer) {
        ipContainer.innerHTML = "";

        if (!Array.isArray(data.source_ips) || data.source_ips.length === 0) {
            const message = document.createElement("p");
            message.textContent = "No source IP information was found.";
            ipContainer.appendChild(message);
        } else {
            data.source_ips.forEach(source => {
                const item = document.createElement("div");
                item.className = "network-ip-item";

                const ip = document.createElement("strong");
                ip.textContent = source.ip || "Unknown IP";

                const details = document.createElement("p");
                details.textContent =
                    `Connections: ${source.connections ?? 0} | Address type: ${source.address_type || "Unknown"}`;

                item.append(ip, details);
                ipContainer.appendChild(item);
            });
        }
    }

    // Recommendations.
    makeList(
        "networkRecommendations",
        data.recommendations,
        "Continue monitoring your network logs."
    );

    setText(
        "networkResultMessage",
        data.message || "Network log analysis completed."
    );

    const result = $("networkResult");

    if (result) {
        result.style.display = "block";

        result.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }

    refreshIcons();

    console.log("Network analysis displayed:", risk, score);
}

// Send the selected file to Flask.
async function analyzeNetworkLogs() {
    if (networkAnalysisInProgress) return;

    const file = $("networkLogFile")?.files?.[0];

    if (!file) {
        showMessage("Please select a .log or .txt network log file first.");
        return;
    }

    const extension = file.name.split(".").pop().toLowerCase();

    if (!["log", "txt"].includes(extension)) {
        showMessage("Only .log and .txt files are supported.");
        return;
    }

    if (file.size === 0) {
        showMessage("The selected file is empty.");
        return;
    }

    if (file.size > 2 * 1024 * 1024) {
        showMessage("File too large. Maximum upload size is 2 MB.");
        return;
    }

    const button = $("networkAnalyzeBtn");

    networkAnalysisInProgress = true;

    if (button) {
        button.disabled = true;
        button.textContent = "Analyzing Network Logs...";
    }

    setText(
        "networkStatusMessage",
        "Uploading and analyzing your network log. Please wait..."
    );

    const result = $("networkResult");

    if (result) {
        result.style.display = "none";
    }

    try {
        const formData = new FormData();
        formData.append("file", file);

        // IMPORTANT:
        // Do not set Content-Type here.
        // The browser automatically adds the multipart boundary.
        const response = await fetch(`${API_URL}/network-analyze`, {
            method: "POST",
            credentials: "include",
            body: formData
        });

        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
            throw new Error(
                data.message || `Network analysis failed (${response.status})`
            );
        }

        if (data.success === false) {
            throw new Error(data.message || "Network analysis failed.");
        }

        displayNetworkResult(data);

        setText(
            "networkStatusMessage",
            `Analysis completed for ${data.filename || file.name}.`
        );

    } catch (error) {
        console.error("Network analysis error:", error);

        setText(
            "networkStatusMessage",
            `Error: ${error.message || "Could not connect to the backend."}`
        );

        showMessage(
            error.message ||
            "Could not connect to the Network Security Analyzer."
        );

    } finally {
        networkAnalysisInProgress = false;

        if (button) {
            button.disabled = false;
            button.innerHTML =
                '<i data-lucide="scan-search"></i> Analyze Network Logs';
        }

        refreshIcons();
    }
}

// Connect Network Analyze button.
$("networkAnalyzeBtn")?.addEventListener("click", function (event) {
    event.preventDefault();
    event.stopPropagation();

    showPage("networkMonitor");
    analyzeNetworkLogs();
});

// Clear selected network file and results.
$("networkClearBtn")?.addEventListener("click", () => {
    if ($("networkLogFile")) {
        $("networkLogFile").value = "";
    }

    setText("networkFileName", "No file selected");
    setText("networkStatusMessage", "");
    setText("networkResultMessage", "");

    const result = $("networkResult");

    if (result) {
        result.style.display = "none";
    }

    setText("networkRiskStatus", "SAFE");
    setText("networkRiskScore", "0/100");
    setText("networkTotalLines", "0");
    setText("networkFailedLogins", "0");
    setText("networkUniqueIPs", "0");
    setText("networkSensitivePorts", "0");

    setHTML("networkAlerts", "<p>No alerts available.</p>");
    setHTML("networkIPSummary", "<p>No IP information available.</p>");

    makeList(
        "networkRecommendations",
        [],
        "Review your network security logs regularly."
    );
});

/* =====================================================
   10. DASHBOARD STATISTICS
   ===================================================== */

async function loadDashboard() {
    try {
        const stats = await apiRequest("/stats");

        setText("totalScans", stats.total ?? stats.total_analyses ?? 0);
        setText("safeResults", stats.safe ?? 0);
        setText("suspiciousResults", stats.suspicious ?? 0);
        setText("highRisk", stats.high_risk ?? 0);

        renderRiskChart(stats);
        renderCategoryChart(stats);

    } catch (error) {
        console.error("Dashboard error:", error);
    }
}

// Dashboard refresh button
document.addEventListener("DOMContentLoaded", () => {
    $("refreshDashboardBtn")?.addEventListener("click", loadDashboard);
});

function renderRiskChart(stats) {
    const canvas = $("riskChart");

    if (!canvas || !window.Chart) return;

    if (riskChart) riskChart.destroy();

    riskChart = new Chart(canvas, {
        type: "doughnut",
        data: {
            labels: ["Safe", "Suspicious", "High Risk"],
            datasets: [{
                data: [
                    stats.safe || 0,
                    stats.suspicious || 0,
                    stats.high_risk || 0
                ],
                backgroundColor: [
                    "#22c55e",
                    "#f59e0b",
                    "#ef4444"
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false
        }
    });
}

function renderCategoryChart(stats) {
    const canvas = $("categoryChart");

    if (!canvas || !window.Chart) return;

    if (categoryChart) categoryChart.destroy();

    const categories =
        stats.category_counts ||
        stats.threat_categories ||
        {};

    categoryChart = new Chart(canvas, {
        type: "bar",
        data: {
            labels: Object.keys(categories),
            datasets: [{
                label: "Analyses",
                data: Object.values(categories),
                backgroundColor: "#a855f7",
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { precision: 0 }
                }
            }
        }
    });
}

$("refreshDashboard")?.addEventListener("click", loadDashboard);

/* =====================================================
   11. SECURITY ANALYTICS
   ===================================================== */

async function loadAnalytics() {
    try {
        const stats = await apiRequest("/stats");

        const total = Number(
            stats.total ?? stats.total_analyses ?? 0
        );

        const safe = Number(stats.safe || 0);
        const suspicious = Number(stats.suspicious || 0);
        const highRisk = Number(stats.high_risk || 0);

        const safePercent = total
            ? Math.round((safe / total) * 100)
            : 0;

        const threatPercent = total
            ? Math.round(((suspicious + highRisk) / total) * 100)
            : 0;

        setText("analyticsTotal", total);
        setText("safePercentage", `${safePercent}%`);
        setText("threatPercentage", `${threatPercent}%`);

        renderAnalyticsRiskChart(stats);
        renderDailyChart(stats);

    } catch (error) {
        console.error("Analytics error:", error);
    }
}

function renderAnalyticsRiskChart(stats) {
    const canvas = $("analyticsRiskChart");

    if (!canvas || !window.Chart) return;

    if (analyticsRiskChart) analyticsRiskChart.destroy();

    analyticsRiskChart = new Chart(canvas, {
        type: "pie",
        data: {
            labels: ["Safe", "Suspicious", "High Risk"],
            datasets: [{
                data: [
                    stats.safe || 0,
                    stats.suspicious || 0,
                    stats.high_risk || 0
                ],
                backgroundColor: [
                    "#22c55e",
                    "#f59e0b",
                    "#ef4444"
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false
        }
    });
}

function renderDailyChart(stats) {
    const canvas = $("dailyChart");

    if (!canvas || !window.Chart) return;

    if (dailyChart) dailyChart.destroy();

    const daily =
        stats.daily_statistics ||
        stats.daily_scans ||
        [];

    dailyChart = new Chart(canvas, {
        type: "line",
        data: {
            labels: daily.map(item => item.date || ""),
            datasets: [{
                label: "Daily Analyses",
                data: daily.map(item => item.total ?? item.count ?? 0),
                borderColor: "#a855f7",
                backgroundColor: "rgba(168, 85, 247, 0.15)",
                fill: true,
                tension: 0.35
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { precision: 0 }
                }
            }
        }
    });
}

/* =====================================================
   12. ANALYSIS HISTORY
   ===================================================== */

async function loadHistory() {
    try {
        const data = await apiRequest("/history");
        const records = data.history || [];

        setText("historyCount", `${records.length} Records`);

        const list = $("historyList");
        const empty = $("historyEmpty");

        if (!list) return;

        list.innerHTML = "";

        if (records.length === 0) {
            if (empty) empty.style.display = "block";
            return;
        }

        if (empty) empty.style.display = "none";

        records.forEach(record => {
            const card = document.createElement("div");
            card.className = "history-item";

            const risk = String(record.risk || "UNKNOWN").toUpperCase();

            const heading = document.createElement("h3");
            heading.textContent = `${record.module || "Analysis"} — ${risk}`;

            const message = document.createElement("p");
            message.textContent = record.content || "";

            const details = document.createElement("small");
            details.textContent =
                `${record.created_at || ""} | Risk score: ${record.score ?? 0}%`;

            card.append(heading, message, details);
            list.appendChild(card);
        });

    } catch (error) {
        console.error("History error:", error);
    }
}

$("clearHistory")?.addEventListener("click", async () => {
    const confirmed = confirm(
        "Are you sure you want to clear all your analysis history?"
    );

    if (!confirmed) return;

    try {
        await apiRequest("/history", {
            method: "DELETE"
        });

        showMessage("Analysis history cleared.");

        await Promise.all([
            loadHistory(),
            loadDashboard(),
            loadAnalytics()
        ]);

    } catch (error) {
        showMessage(error.message);
    }
});

/* =====================================================
   13. AI AGENT
   ===================================================== */

/* =====================================================
   13. CONVERSATIONAL NEURALSHIELD AI AGENT
   ===================================================== */

let aiConversation = [];

function persistAIConversation() {
    try {
        sessionStorage.setItem("nsAIConversation", JSON.stringify(aiConversation.slice(-30)));
    } catch (error) {
        console.warn("Could not save AI conversation:", error);
    }
}

function addChatMessage(message, sender = "user") {
    const container = $("chatMessages");
    if (!container) return;

    const wrapper = document.createElement("div");
    wrapper.className =
        `chat-message ${sender === "bot" ? "bot-message" : "user-message"}`;

    const avatar = document.createElement("div");
    avatar.className = "message-avatar";
    avatar.textContent = sender === "bot" ? "AI" : "You";

    const content = document.createElement("div");
    content.className = "message-content";

    const paragraph = document.createElement("p");
    paragraph.textContent = message;
    content.appendChild(paragraph);

    wrapper.append(avatar, content);
    container.appendChild(wrapper);
    container.scrollTop = container.scrollHeight;
}

async function sendChatMessage(messageOverride = null) {
    const input = $("chatInput");
    const sendButton = $("sendMessageBtn");

    const message = String(
        messageOverride ?? input?.value ?? ""
    ).trim();

    if (!message || sendButton?.disabled) return;

    if (input) input.value = "";

    addChatMessage(message, "user");
    aiConversation.push({ role: "user", content: message });
    persistAIConversation();

    if (sendButton) {
        sendButton.disabled = true;
        sendButton.innerHTML = '<i data-lucide="loader-circle"></i> Thinking...';
        refreshIcons();
    }

    const modeNote = $("aiModeNote");
    if (modeNote) modeNote.textContent = "NeuralShield AI is preparing an answer...";

    try {
        const selectedText = $("threatInput")?.value.trim() || "";

        const data = await apiRequest("/ai-chat", {
            method: "POST",
            body: JSON.stringify({
                message,
                history: aiConversation.slice(-13, -1),
                selectedText
            })
        });

        const reply = data.reply || "I could not generate a response.";
        addChatMessage(reply, "bot");
        aiConversation.push({ role: "assistant", content: reply });
        persistAIConversation();

        if (modeNote) {
            modeNote.textContent = data.mode === "openai"
                ? "CONNECTED TO OPENAI AI · Conversational mode active"
                : "BUILT-IN KNOWLEDGE MODE · Add an API key for broader open-ended answers";
        }

    } catch (error) {
        console.error("AI Agent error:", error);
        const errorReply = error.message ||
            "I could not connect to the AI Agent. Check that Flask is running.";
        addChatMessage(errorReply, "bot");
        if (modeNote) modeNote.textContent = "AI CONNECTION ERROR";
    } finally {
        if (sendButton) {
            sendButton.disabled = false;
            sendButton.innerHTML = '<i data-lucide="send"></i> Send';
        }
        refreshIcons();
    }
}

$("sendMessageBtn")?.addEventListener("click", () => sendChatMessage());

$("chatInput")?.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        sendChatMessage();
    }
});

$("clearChatBtn")?.addEventListener("click", () => {
    aiConversation = [];
    sessionStorage.removeItem("nsAIConversation");

    const container = $("chatMessages");
    if (container) {
        container.innerHTML = "";
        addChatMessage(
            "Conversation cleared. Ask me anything about cybersecurity, networking, ethical hacking, Python, programming or your project.",
            "bot"
        );
    }
    refreshIcons();
});

function restoreAIConversation() {
    try {
        const saved = JSON.parse(sessionStorage.getItem("nsAIConversation") || "[]");
        if (!Array.isArray(saved) || !saved.length) return;

        aiConversation = saved.filter(item =>
            item && ["user", "assistant"].includes(item.role) &&
            typeof item.content === "string"
        ).slice(-30);

        const container = $("chatMessages");
        if (container) {
            container.innerHTML = "";
            aiConversation.forEach(item =>
                addChatMessage(item.content, item.role === "assistant" ? "bot" : "user")
            );
        }
    } catch (error) {
        console.warn("Could not restore AI conversation:", error);
    }
}


/* =====================================================
   14. GLOBAL THREAT INTELLIGENCE MAP
   ===================================================== */

async function loadThreatIntelligence() {
    const list = $("intelEventList");
    const map = $("intelMap");
    if (!list || !map) return;

    try {
        const data = await apiRequest("/threat-intelligence");
        const events = data.events || [];
        const highCount = events.filter(item =>
            ["HIGH", "CRITICAL"].includes(item.severity)
        ).length;
        const countries = new Set(events.map(item => item.country));

        setText("intelTotal", events.length);
        setText("intelHigh", highCount);
        setText("intelCountries", countries.size);
        setText("intelFeedType", data.feed_type || "Demo records");
        setText("intelMapLoading", "");

        map.querySelectorAll(".intel-marker").forEach(marker => marker.remove());

        events.forEach(event => {
            const marker = document.createElement("button");
            marker.type = "button";
            marker.className = `intel-marker ${String(event.severity).toLowerCase()}`;
            marker.style.left = `${Number(event.x)}%`;
            marker.style.top = `${Number(event.y)}%`;
            marker.title = `${event.city}, ${event.country} — ${event.type}`;
            marker.setAttribute("aria-label", marker.title);
            marker.addEventListener("click", () => {
                const matching = document.getElementById(`intel-event-${event.id}`);
                matching?.scrollIntoView({ behavior: "smooth", block: "center" });
                matching?.classList.add("selected");
            });
            map.appendChild(marker);
        });

        list.innerHTML = events.map(event => `
            <article class="intel-event-row" id="intel-event-${escapeHTML(event.id)}">
                <div class="intel-event-severity ${String(event.severity).toLowerCase()}"></div>
                <div class="intel-event-main">
                    <strong>${escapeHTML(event.type)}</strong>
                    <span>${escapeHTML(event.city)}, ${escapeHTML(event.country)}</span>
                    <small>${escapeHTML(event.id)} · ${escapeHTML(event.confidence)}</small>
                </div>
                <span class="intel-severity-label ${String(event.severity).toLowerCase()}">${escapeHTML(event.severity)}</span>
            </article>
        `).join("");

    } catch (error) {
        setText("intelMapLoading", "Could not load the demonstration feed. Check Flask.");
        list.innerHTML = `<p class="muted-note">${escapeHTML(error.message)}</p>`;
    }

    refreshIcons();
}

$("refreshThreatIntelBtn")?.addEventListener("click", loadThreatIntelligence);


/* =====================================================
   15. DIGITAL FORENSICS LAB
   ===================================================== */

$("forensicFileInput")?.addEventListener("change", event => {
    const file = event.target.files?.[0];
    setText("forensicFileName", file ? file.name : "Choose evidence file");
    setText("forensicStatus", file ? `${file.name} · ${(file.size / 1024).toFixed(1)} KB` : "Waiting for a file.");
});

$("forensicAnalyzeBtn")?.addEventListener("click", async () => {
    const file = $("forensicFileInput")?.files?.[0];
    const report = $("forensicReport");
    const button = $("forensicAnalyzeBtn");

    if (!file) {
        setText("forensicStatus", "Please choose a file first.");
        return;
    }
    if (file.size > 2 * 1024 * 1024) {
        setText("forensicStatus", "File exceeds the 2 MB limit.");
        return;
    }

    const formData = new FormData();
    formData.append("file", file);
    button.disabled = true;
    setText("forensicStatus", "Examining file metadata and signature...");

    try {
        const response = await fetch(`${API_URL}/forensics/analyze`, {
            method: "POST",
            body: formData,
            credentials: "include"
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.message || "Forensic examination failed.");

        report.innerHTML = `
            <div class="forensic-report-heading">
                <div><span class="eyebrow">EXAMINATION REPORT #${data.report_id}</span><h3>${escapeHTML(data.filename)}</h3></div>
                <span class="forensic-risk ${String(data.risk).toLowerCase()}">${escapeHTML(data.risk)}</span>
            </div>
            <div class="forensic-metrics">
                <div><small>FILE SIZE</small><strong>${(data.file_size / 1024).toFixed(2)} KB</strong></div>
                <div><small>ENTROPY</small><strong>${Number(data.entropy).toFixed(3)} bits</strong></div>
                <div><small>FILE SIGNATURE</small><strong>${escapeHTML(data.detected_type)}</strong></div>
            </div>
            <div class="hash-block"><small>SHA-256 HASH</small><code>${escapeHTML(data.sha256)}</code><button type="button" class="secondary-btn" id="copyForensicHashBtn">Copy hash</button></div>
            <h4>Investigation Findings</h4>
            <ul class="forensic-findings">${(data.findings || []).map(item => `<li>${escapeHTML(item)}</li>`).join("")}</ul>
            <p class="forensic-footnote">${escapeHTML(data.note)}</p>
        `;
        $("copyForensicHashBtn")?.addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(data.sha256);
                setText("forensicStatus", "SHA-256 hash copied.");
            } catch {
                setText("forensicStatus", "Copy is unavailable in this browser context.");
            }
        });
        setText("forensicStatus", "Examination completed. No file was executed.");
        await loadForensicHistory();

    } catch (error) {
        report.innerHTML = `<div class="empty-forensics"><h3>Examination Failed</h3><p>${escapeHTML(error.message)}</p></div>`;
        setText("forensicStatus", "Could not complete the examination.");
    } finally {
        button.disabled = false;
        refreshIcons();
    }
});

async function loadForensicHistory() {
    const list = $("forensicHistoryList");
    if (!list) return;
    try {
        const data = await apiRequest("/forensics/history");
        const reports = data.reports || [];
        if (!reports.length) {
            list.innerHTML = '<p class="muted-note">No evidence reports saved yet.</p>';
            return;
        }
        list.innerHTML = reports.map(item => `
            <div class="forensic-history-row">
                <div><strong>${escapeHTML(item.filename)}</strong><small>${escapeHTML(item.detected_type)} · ${new Date(item.created_at).toLocaleString()}</small></div>
                <span class="forensic-risk ${String(item.risk).toLowerCase()}">${escapeHTML(item.risk)}</span>
                <code>${escapeHTML(item.sha256.slice(0, 20))}…</code>
            </div>
        `).join("");
    } catch (error) {
        list.innerHTML = `<p class="muted-note">${escapeHTML(error.message)}</p>`;
    }
}
$("refreshForensicHistoryBtn")?.addEventListener("click", loadForensicHistory);


/* =====================================================
   16. ATTACK SURFACE DISCOVERY
   ===================================================== */

$("surfaceAssessBtn")?.addEventListener("click", async () => {
    const target = $("surfaceTargetInput")?.value.trim();
    const result = $("surfaceResult");
    const button = $("surfaceAssessBtn");

    if (!target) {
        setText("surfaceStatus", "Enter localhost or an authorised private network target.");
        return;
    }

    button.disabled = true;
    setText("surfaceStatus", "Resolving the local target and checking the permitted port list...");

    try {
        const data = await apiRequest("/attack-surface/assess", {
            method: "POST",
            body: JSON.stringify({ target })
        });

        const ports = data.open_ports || [];
        result.innerHTML = `
            <div class="surface-result-heading">
                <div><span class="eyebrow">ASSESSMENT #${data.assessment_id}</span><h3>${escapeHTML(data.target)}</h3><p>Resolved address: ${escapeHTML(data.resolved_ip)}</p></div>
                <span class="forensic-risk ${String(data.risk).toLowerCase().replaceAll(" ", "-")}">${escapeHTML(data.risk)}</span>
            </div>
            <div class="surface-result-summary"><strong>${ports.length}</strong><span>open service(s) found from ${data.checked_ports} checked TCP ports</span></div>
            ${ports.length ? `<div class="surface-port-list">${ports.map(item => `<div class="surface-port-row"><strong>${item.port}</strong><span>${escapeHTML(item.service)}</span><span class="surface-open">OPEN</span></div>`).join("")}</div>` : '<p class="muted-note">No responding ports were found in the limited check list.</p>'}
            <div class="surface-recommendation"><strong>Security recommendation</strong><p>${escapeHTML(data.recommendation)}</p></div>
            <p class="forensic-footnote">Scope: ${escapeHTML(data.scope)}. This is a limited TCP connection check, not a full vulnerability scan.</p>
        `;
        setText("surfaceStatus", "Assessment completed.");
        await loadSurfaceHistory();

    } catch (error) {
        result.innerHTML = `<div class="empty-forensics"><h3>Assessment Not Completed</h3><p>${escapeHTML(error.message)}</p></div>`;
        setText("surfaceStatus", "Check the target and authorisation restrictions.");
    } finally {
        button.disabled = false;
        refreshIcons();
    }
});

async function loadSurfaceHistory() {
    const list = $("surfaceHistoryList");
    if (!list) return;
    try {
        const data = await apiRequest("/attack-surface/history");
        const records = data.assessments || [];
        if (!records.length) {
            list.innerHTML = '<p class="muted-note">No target assessments saved yet.</p>';
            return;
        }
        list.innerHTML = records.map(item => `
            <div class="forensic-history-row">
                <div><strong>${escapeHTML(item.target)}</strong><small>${escapeHTML(item.resolved_ip)} · ${new Date(item.created_at).toLocaleString()}</small></div>
                <span class="forensic-risk ${String(item.risk).toLowerCase().replaceAll(" ", "-")}">${escapeHTML(item.risk)}</span>
                <small>${(item.open_ports || []).length} open service(s)</small>
            </div>
        `).join("");
    } catch (error) {
        list.innerHTML = `<p class="muted-note">${escapeHTML(error.message)}</p>`;
    }
}
$("refreshSurfaceHistoryBtn")?.addEventListener("click", loadSurfaceHistory);



/* =====================================================
   ADVANCED TOOL 1 - DOMAIN SECURITY REVIEW
   ===================================================== */

function setInputValue(id, value) {
    const element = $(id);
    if (element) element.value = value;
}

function showAdvancedResult(id, title, risk, findings, note) {
    const result = $(id);
    if (!result) return;

    const safeRisk = ["SAFE", "LOW", "MEDIUM", "HIGH"].includes(risk)
        ? risk
        : "UNKNOWN";

    result.style.display = "block";

    result.innerHTML = `
        <div class="advanced-result-card">
            <strong>${escapeHTML(title)}</strong>
            <h3 class="forensic-risk ${safeRisk.toLowerCase()}">
                ${safeRisk} RISK
            </h3>
            <ul>
                ${findings.map(item => `<li>${escapeHTML(item)}</li>`).join("")}
            </ul>
            <p>${escapeHTML(note)}</p>
        </div>
    `;

    result.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

$("domainSafeExample")?.addEventListener("click", () => {
    setInputValue("domainInput", "https://www.google.com");
    setText("domainResult", "");
    if ($("domainResult")) $("domainResult").style.display = "none";
});

$("domainDangerExample")?.addEventListener("click", () => {
    setInputValue("domainInput", "http://secure-login-example.com/verify");
    setText("domainResult", "");
    if ($("domainResult")) $("domainResult").style.display = "none";
});

$("domainAnalyzeBtn")?.addEventListener("click", () => {
    const value = $("domainInput")?.value.trim() || "";

    if (!value) {
        showMessage("Please enter a domain or URL.");
        return;
    }

    let parsedURL;

    try {
        const normalized = /^https?:\/\//i.test(value)
            ? value
            : `https://${value}`;

        parsedURL = new URL(normalized);

        if (!parsedURL.hostname || !parsedURL.hostname.includes(".")) {
            throw new Error("Invalid domain");
        }
    } catch {
        showAdvancedResult(
            "domainResult",
            "Domain Security Review",
            "HIGH",
            ["The entered address does not appear to be a valid domain or URL."],
            "Check the spelling and enter a valid website address."
        );
        return;
    }

    const hostname = parsedURL.hostname.toLowerCase();
    const warnings = [];

    if (parsedURL.protocol === "http:") {
        warnings.push("This website uses HTTP instead of HTTPS. Its connection is not encrypted.");
    }

    if (parsedURL.username || parsedURL.password) {
        warnings.push("The URL contains embedded username or password information.");
    }

    if (value.includes("@")) {
        warnings.push("The URL contains an @ symbol, which can sometimes be used to disguise the actual destination.");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
        warnings.push("The website uses an IP address instead of a normal domain name.");
    }

    if (/xn--/i.test(hostname)) {
        warnings.push("The domain contains internationalized/punycode characters. Check carefully for lookalike domains.");
    }

    if (/(login|verify|account|secure|update|bank|free|prize|password)/i.test(hostname)) {
        warnings.push("The domain contains words frequently used in deceptive links.");
    }

    if ((hostname.match(/-/g) || []).length >= 3) {
        warnings.push("The domain contains several hyphens. Verify that it belongs to the genuine organization.");
    }

    if (hostname.length > 45) {
        warnings.push("The domain name is unusually long.");
    }

    let risk = "SAFE";

    if (warnings.length >= 3) {
        risk = "HIGH";
    } else if (warnings.length === 2) {
        risk = "MEDIUM";
    } else if (warnings.length === 1) {
        risk = "LOW";
    }

    const findings = warnings.length
        ? warnings
        : ["No obvious suspicious URL patterns were found in this basic review."];

    showAdvancedResult(
        "domainResult",
        "Domain Security Review",
        risk,
        findings,
        "This is a basic pattern-based review. It does not verify website ownership, reputation, malware status, or actual safety. A SAFE result does not guarantee that a website is trustworthy."
    );
});



/* =====================================================
   ADVANCED TOOL 2 - EMAIL HEADER REVIEW
   ===================================================== */

$("emailSafeExample")?.addEventListener("click", () => {
    setInputValue("headerFrom", "support@example.com");
    setInputValue("headerReply", "support@example.com");
    setInputValue("headerSubject", "Meeting Confirmation");

    if ($("headerAuth")) $("headerAuth").value = "pass";

    if ($("emailHeaderResult")) {
        $("emailHeaderResult").style.display = "none";
    }
});

$("emailDangerExample")?.addEventListener("click", () => {
    setInputValue("headerFrom", "alert@unknown-example.com");
    setInputValue("headerReply", "different-address@example.net");
    setInputValue("headerSubject", "URGENT! Verify your bank account");

    if ($("headerAuth")) $("headerAuth").value = "fail";

    if ($("emailHeaderResult")) {
        $("emailHeaderResult").style.display = "none";
    }
});

$("emailHeaderBtn")?.addEventListener("click", () => {
    const from = $("headerFrom")?.value.trim() || "";
    const reply = $("headerReply")?.value.trim() || "";
    const subject = $("headerSubject")?.value.trim() || "";
    const auth = $("headerAuth")?.value || "none";

    const warnings = [];

    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!from) {
        warnings.push("Sender email address is missing.");
    } else if (!emailPattern.test(from)) {
        warnings.push("Sender email address does not have a valid format.");
    }

    if (reply && !emailPattern.test(reply)) {
        warnings.push("Reply-To address does not have a valid email format.");
    }

    if (reply && from.toLowerCase() !== reply.toLowerCase()) {
        warnings.push("Reply-To address differs from the sender address. This may be suspicious.");
    }

    if (auth === "fail") {
        warnings.push("Email authentication indicates failure. The sender may not be properly authenticated.");
    } else if (auth === "none") {
        warnings.push("No email authentication result was supplied.");
    }

    if (/(urgent|password|otp|verify|blocked|suspended|bank|account)/i.test(subject)) {
        warnings.push("The subject contains urgent or sensitive-account wording.");
    }

    let risk = "SAFE";

    if (warnings.some(item =>
        /authentication indicates failure|does not have a valid|missing/i.test(item)
    )) {
        risk = "HIGH";
    } else if (warnings.length >= 3) {
        risk = "HIGH";
    } else if (warnings.length === 2) {
        risk = "MEDIUM";
    } else if (warnings.length === 1) {
        risk = "LOW";
    }

    const findings = warnings.length
        ? warnings
        : ["No obvious issues were found in the supplied sender, reply address, subject, and authentication details."];

    showAdvancedResult(
        "emailHeaderResult",
        "Email Header Security Review",
        risk,
        findings,
        "This review uses only the details entered above. A complete email investigation requires the original email headers and independent authentication checks such as SPF, DKIM, and DMARC."
    );
});



/* =====================================================
   ADVANCED TOOL 3 - MOBILE APP PERMISSION REVIEW
   ===================================================== */

const appPermissions = [
    ["permissionContacts", "Contacts"],
    ["permissionCamera", "Camera"],
    ["permissionLocation", "Location"],
    ["permissionMicrophone", "Microphone"],
    ["permissionSMS", "SMS"],
    ["permissionStorage", "File and Storage"]
];

$("permissionSafeExample")?.addEventListener("click", () => {
    appPermissions.forEach(([id]) => {
        if ($(id)) $(id).checked = false;
    });

    if ($("permissionCamera")) {
        $("permissionCamera").checked = true;
    }

    if ($("permissionResult")) {
        $("permissionResult").style.display = "none";
    }
});

$("permissionDangerExample")?.addEventListener("click", () => {
    appPermissions.forEach(([id]) => {
        if ($(id)) $(id).checked = true;
    });

    if ($("permissionResult")) {
        $("permissionResult").style.display = "none";
    }
});

$("permissionAnalyzeBtn")?.addEventListener("click", () => {
    const selected = appPermissions
        .filter(([id]) => $(id)?.checked)
        .map(([, label]) => label);

    if (selected.length === 0) {
        showAdvancedResult(
            "permissionResult",
            "Mobile App Permission Review",
            "LOW",
            ["No permissions were selected."],
            "No permissions were available to review. Select the permissions requested by the application."
        );
        return;
    }

    const warnings = [];

    const highRiskPermissions = [
        "SMS",
        "Contacts",
        "Microphone",
        "Location"
    ];

    const sensitiveSelected = selected.filter(permission =>
        highRiskPermissions.includes(permission)
    );

    if (selected.includes("SMS")) {
        warnings.push("SMS access can expose messages and may create risks if the app reads or sends messages unnecessarily.");
    }

    if (selected.includes("Contacts")) {
        warnings.push("Contacts access can expose names, phone numbers, and other personal information.");
    }

    if (selected.includes("Location")) {
        warnings.push("Location access can reveal the user's physical location.");
    }

    if (selected.includes("Microphone")) {
        warnings.push("Microphone access may expose private conversations if misused.");
    }

    if (selected.includes("Camera")) {
        warnings.push("Camera access should only be granted when the application's features genuinely need it.");
    }

    if (selected.includes("File and Storage")) {
        warnings.push("File and storage access may expose personal documents and files.");
    }

    if (
        selected.includes("SMS") &&
        selected.includes("Contacts")
    ) {
        warnings.push("The combination of SMS and Contacts access could expose both messages and contact information.");
    }

    if (sensitiveSelected.length >= 3) {
        warnings.push("The application requests several sensitive permissions. Check whether all of them are necessary.");
    }

    let risk = "SAFE";

    if (
        selected.includes("SMS") &&
        selected.includes("Contacts") &&
        sensitiveSelected.length >= 3
    ) {
        risk = "HIGH";
    } else if (sensitiveSelected.length >= 3 || selected.includes("SMS")) {
        risk = "MEDIUM";
    } else if (sensitiveSelected.length > 0) {
        risk = "LOW";
    }

    const findings = [
        `Selected permissions: ${selected.join(", ")}.`,
        ...warnings
    ];

    if (warnings.length === 0) {
        findings.push("No highly sensitive permission combination was identified in this basic review.");
    }

    showAdvancedResult(
        "permissionResult",
        "Mobile App Permission Review",
        risk,
        findings,
        "Permission risk depends on the application's purpose, how it uses the data, and whether access is requested only when needed. This is a demonstration review, not a guarantee that an application is safe or unsafe."
    );
});

/* =====================================================
   17. INCIDENT RESPONSE GUIDE
   ===================================================== */

$("incidentStartBtn")?.addEventListener("click", () => {
    const type = $("incidentType")?.value || "phishing";

    const responses = {
        phishing: [
            "Do not click the suspicious link or open unexpected attachments.",
            "Do not share passwords, OTPs or personal information.",
            "Verify the message through the organisation's official website or phone number.",
            "Report and delete the suspicious message."
        ],
        link: [
            "Close the suspicious website.",
            "Do not enter passwords or banking information.",
            "If you entered a password, change it using the official website.",
            "Run a security scan if you downloaded anything."
        ],
        password: [
            "Contact your bank immediately if banking information or an OTP was shared.",
            "Change the affected password using the official website or application.",
            "Sign out of other sessions where possible.",
            "Monitor your account for unauthorised activity."
        ],
        malware: [
            "Do not open the suspicious file again.",
            "Disconnect the device from the network if you suspect an active infection.",
            "Run a scan using trusted security software.",
            "Seek technical assistance if the device continues behaving unusually."
        ],
        account: [
            "Change your password using the official service.",
            "Enable multi-factor authentication.",
            "Sign out of unknown or unrecognised sessions.",
            "Contact the service provider through its official support channel."
        ]
    };

    const result = $("incidentResult");

    if (!result) return;

    result.style.display = "block";

    result.innerHTML =
        `<strong>Recommended response steps</strong><ol>${responses[type].map(item =>
            `<li>${escapeHTML(item)}</li>`
        ).join("")}</ol>`;

    refreshIcons();
});

/* =====================================================
   18. BACKEND CONNECTION CHECK
   ===================================================== */

async function checkBackend() {
    try {
        const data = await apiRequest("/health");

        console.log("NeuralShield backend connected:", data);

        if ($("aiModeNote")) {
            $("aiModeNote").textContent = data.ai_mode === "openai"
                ? "CONNECTED TO OPENAI AI · Conversational mode active"
                : "BUILT-IN KNOWLEDGE MODE · Add an API key for broader open-ended answers";
        }

        return true;

    } catch (error) {
        console.error("Backend connection failed:", error);
        return false;
    }
}

/* =====================================================
   18A. AUTHENTICATION & TOPBAR USER STATE
   ===================================================== */

async function loadCurrentUser() {
    const guestControls = $("authGuestControls");
    const userControls = $("authUserControls");
    const usernameEl = $("topbarUsername");

    try {
        const data = await apiRequest("/me");
        if (data?.success && data?.user) {
            localStorage.setItem("nsAuthUser", JSON.stringify(data.user));
            if (guestControls) guestControls.hidden = true;
            if (userControls) userControls.hidden = false;
            if (usernameEl) usernameEl.textContent = data.user.username || "Operator";
            refreshIcons();
            return data.user;
        }
    } catch {
        if (window.location.protocol === "file:") {
            try {
                const cachedUser = JSON.parse(localStorage.getItem("nsAuthUser") || "null");
                if (cachedUser?.username) {
                    if (guestControls) guestControls.hidden = true;
                    if (userControls) userControls.hidden = false;
                    if (usernameEl) usernameEl.textContent = cachedUser.username;
                    refreshIcons();
                    return cachedUser;
                }
            } catch {
                // Ignore malformed cached user.
            }
        } else {
            localStorage.removeItem("nsAuthUser");
        }
    }

    if (guestControls) guestControls.hidden = false;
    if (userControls) userControls.hidden = true;
    refreshIcons();
    return null;
}

$("logoutBtn")?.addEventListener("click", async () => {
    try {
        await apiRequest("/logout", { method: "POST" });
        localStorage.removeItem("nsAuthUser");
        await loadCurrentUser();
        await Promise.allSettled([
            loadDashboard(),
            loadHistory(),
            loadAnalytics()
        ]);
    } catch (error) {
        console.error("Logout failed:", error);
    }
});

/* =====================================================
   19. APPLICATION STARTUP AND RESULT RESTORATION
   ===================================================== */

async function initializeApplication() {
    console.log("NEURALSHIELD INITIALIZED");

    refreshIcons();
    restoreAIConversation();

    const savedPage = sessionStorage.getItem("nsCurrentPage");

    showPage(
        savedPage && document.getElementById(savedPage)
            ? savedPage
            : "home"
    );

    if (!sessionStorage.getItem("nsModuleInitialized")) {
        selectModule("text");
        sessionStorage.setItem("nsModuleInitialized", "yes");
    }

    const savedAnalysis = sessionStorage.getItem("nsLastAnalysis");

    if (savedAnalysis) {
        try {
            const parsedAnalysis = JSON.parse(savedAnalysis);

            if (parsedAnalysis && typeof parsedAnalysis === "object") {
                selectedModule = parsedAnalysis.module || "text";

                if ($("selectedModule")) {
                    $("selectedModule").value = selectedModule;
                }

                document.querySelectorAll(".analyzer-tab").forEach(tab => {
                    tab.classList.toggle(
                        "active",
                        tab.dataset.module === selectedModule
                    );
                });

                displayAnalysisResult(parsedAnalysis);
            }

        } catch (error) {
            console.error("Could not restore previous analysis:", error);
            sessionStorage.removeItem("nsLastAnalysis");
        }
    }

    await checkBackend();
    await loadCurrentUser();

    await Promise.allSettled([
        loadDashboard(),
        loadHistory(),
        loadAnalytics()
    ]);

    console.log("NeuralShield AI frontend initialized.");
}

window.addEventListener("beforeunload", function () {
    console.log("NeuralShield page is unloading.");
});

document.addEventListener("DOMContentLoaded", initializeApplication);

/* =========================================
   NEURALSHIELD AI - VOICE ASSISTANT
========================================= */

(function initializeVoiceAssistant() {
    const chatInput = document.getElementById("chatInput");
    const sendButton = document.getElementById("sendMessageBtn");
    const chatMessages = document.getElementById("chatMessages");

    const micButton = document.getElementById("voiceInputBtn");
    const voiceButton = document.getElementById("voiceOutputBtn");
    const stopButton = document.getElementById("stopVoiceBtn");
    const voiceStatus = document.getElementById("voiceStatus");

    if (
        !chatInput ||
        !sendButton ||
        !chatMessages ||
        !micButton ||
        !voiceButton ||
        !stopButton
    ) {
        console.warn("Voice Assistant: Required HTML elements not found.");
        return;
    }

    const SpeechRecognition =
        window.SpeechRecognition ||
        window.webkitSpeechRecognition;

    let recognition = null;
    let isListening = false;
    let voiceRepliesEnabled = true;

    function updateVoiceStatus(message) {
        if (voiceStatus) {
            voiceStatus.textContent = message;
        }
    }

    // VOICE INPUT
    if (SpeechRecognition) {
        recognition = new SpeechRecognition();

        recognition.lang = "en-IN";
        recognition.continuous = false;
        recognition.interimResults = false;

        recognition.onstart = function () {
            isListening = true;
            micButton.classList.add("voice-listening");
            updateVoiceStatus("🎤 Listening... Speak your question.");
        };

        recognition.onresult = function (event) {
            const spokenText =
                event.results[0][0].transcript.trim();

            if (spokenText) {
                chatInput.value = spokenText;
                updateVoiceStatus("Question recognized. Sending to AI...");

                // Use the existing AI Agent send function.
                sendButton.click();
            }
        };

        recognition.onerror = function (event) {
            updateVoiceStatus(
                "Voice input error: " + event.error
            );
        };

        recognition.onend = function () {
            isListening = false;
            micButton.classList.remove("voice-listening");
        };

        micButton.addEventListener("click", function () {
            if (isListening) {
                recognition.stop();
                return;
            }

            try {
                window.speechSynthesis?.cancel();
                recognition.start();
            } catch (error) {
                updateVoiceStatus("Microphone could not start. Try again.");
            }
        });
    } else {
        micButton.disabled = true;
        micButton.title = "Speech recognition is not supported in this browser.";

        updateVoiceStatus(
            "Voice input is not supported in this browser. Try Chrome."
        );
    }

    // VOICE OUTPUT ON/OFF
    voiceButton.addEventListener("click", function () {
        voiceRepliesEnabled = !voiceRepliesEnabled;

        if (!voiceRepliesEnabled) {
            window.speechSynthesis?.cancel();
            voiceButton.classList.remove("voice-active");
            voiceButton.innerHTML = '<i data-lucide="volume-x"></i>';
            voiceButton.title = "Enable voice replies";
            updateVoiceStatus("🔇 Voice replies turned off.");
        } else {
            voiceButton.classList.add("voice-active");
            voiceButton.innerHTML = '<i data-lucide="volume-2"></i>';
            voiceButton.title = "Disable voice replies";
            updateVoiceStatus("🔊 Voice replies turned on.");
        }

        if (typeof refreshIcons === "function") {
            refreshIcons();
        }
    });

    // STOP CURRENT VOICE
    stopButton.addEventListener("click", function () {
        window.speechSynthesis?.cancel();
        updateVoiceStatus("Voice playback stopped.");
    });

    // READ AI RESPONSES ALOUD
    function speakAIResponse(message) {
        if (!voiceRepliesEnabled || !("speechSynthesis" in window)) {
            return;
        }

        const cleanMessage = message
            .replace(/https?:\/\/\S+/gi, "link")
            .replace(/[*#_`]/g, " ")
            .trim();

        if (!cleanMessage) return;

        window.speechSynthesis.cancel();

        const speech = new SpeechSynthesisUtterance(cleanMessage);

        speech.lang = "en-IN";
        speech.rate = 1;
        speech.pitch = 1;
        speech.volume = 1;

        speech.onstart = function () {
            updateVoiceStatus("🔊 NeuralShield AI is speaking...");
        };

        speech.onend = function () {
            updateVoiceStatus("🎤 Voice Assistant Ready");
        };

        speech.onerror = function () {
            updateVoiceStatus("Voice playback could not be completed.");
        };

        window.speechSynthesis.speak(speech);
    }

    // Watch for new AI replies without changing the existing chat logic.
    const chatObserver = new MutationObserver(function (mutations) {
        for (const mutation of mutations) {
            for (const node of mutation.addedNodes) {
                if (node.nodeType !== Node.ELEMENT_NODE) continue;

                const botMessages = [];

                if (node.matches?.(".bot-message")) {
                    botMessages.push(node);
                }

                node.querySelectorAll?.(".bot-message").forEach(function (item) {
                    botMessages.push(item);
                });

                botMessages.forEach(function (botMessage) {
                    const messageContent =
                        botMessage.querySelector(".message-content");

                    if (!messageContent) return;

                    if (botMessage.dataset.voiceRead === "true") return;

                    const reply = messageContent.innerText.trim();

                    if (!reply) return;

                    botMessage.dataset.voiceRead = "true";
                    speakAIResponse(reply);
                });
            }
        }
    });

    chatObserver.observe(chatMessages, {
        childList: true
    });

    // Stop speech when the user clears the conversation.
    const clearButton = document.getElementById("clearChatBtn");

    if (clearButton) {
        clearButton.addEventListener("click", function () {
            window.speechSynthesis?.cancel();
        });
    }

    updateVoiceStatus("🎤 Voice Assistant Ready");
    voiceButton.classList.add("voice-active");

    console.log("NeuralShield AI Voice Assistant initialized.");
})();
