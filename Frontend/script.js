
// ===================================
// 1. PAGE NAVIGATION
// ===================================

const navLinks = document.querySelectorAll(".nav-link");
const pages = document.querySelectorAll(".page");
const pageTitle = document.getElementById("pageTitle");

function openPage(pageName) {

    pages.forEach(function (page) {
        page.classList.remove("active");
    });

    navLinks.forEach(function (link) {
        link.classList.remove("active");
    });

    document.getElementById(pageName).classList.add("active");

    const selectedLink = document.querySelector(
        `.nav-link[data-page="${pageName}"]`
    );

    if (selectedLink) {
        selectedLink.classList.add("active");
        pageTitle.textContent = selectedLink.textContent.trim();
    }

    if (pageName === "timeline") {
        displayTimeline();
    }

    if (pageName === "reports") {
        displayReports();
    }
}

navLinks.forEach(function (link) {

    link.addEventListener("click", function () {

        const pageName = link.dataset.page;

        openPage(pageName);

    });

});

document.querySelectorAll("[data-open]").forEach(function (button) {

    button.addEventListener("click", function () {

        openPage(button.dataset.open);

    });

});


// ===================================
// 2. LOCAL STORAGE
// ===================================

let records = [];

try {
    records = JSON.parse(
        localStorage.getItem("forensicRecords")
    ) || [];
} catch (error) {
    records = [];
}

function saveRecords() {

    localStorage.setItem(
        "forensicRecords",
        JSON.stringify(records)
    );

}

function addRecord(type, content, result, reportData = null) {

    const record = {
        id: "SF-" + Date.now(),
        type: type,
        content: content,
        result: result,
        reportData: reportData,
        date: new Date().toLocaleString()
    };

    records.unshift(record);

    saveRecords();
    updateDashboard();
    displayTimeline();
    displayReports();
}



// ===================================
// 3. DASHBOARD STATISTICS
// ===================================

function updateDashboard() {

    document.getElementById("totalCount").textContent =
        records.length;

    document.getElementById("safeCount").textContent =
        records.filter(r => r.result === "Safe").length;

    document.getElementById("suspiciousCount").textContent =
        records.filter(r => r.result === "Suspicious").length;

    document.getElementById("fakeCount").textContent =
        records.filter(r => r.result === "Potentially Fake").length;

    const recent = document.getElementById("recentRecords");

    recent.innerHTML = "";

    records.slice(0, 5).forEach(function (record) {

        const row = document.createElement("tr");

        row.innerHTML = `
            <td>${escapeHTML(record.content)}</td>
            <td>${escapeHTML(record.type)}</td>
            <td>${escapeHTML(record.date)}</td>
            <td class="${resultClass(record.result)}">
                ${escapeHTML(record.result)}
            </td>
        `;

        recent.appendChild(row);

    });

}

function escapeHTML(value) {

    return String(value).replace(/[&<>"']/g, function (char) {

        return {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        }[char];

    });

}

function resultClass(result) {

    if (result === "Safe") return "safe";

    if (result === "Suspicious") return "suspicious";

    if (result === "Potentially Fake") return "fake";

    return "pending";

}


// ===================================
// 4. DEMO TEXT ANALYSIS
// ===================================

function checkText(text) {

    const lowerText = text.toLowerCase();

    const keywords = [

        "urgent",
        "verify your account",
        "password",
        "otp",
        "click here",
        "winner",
        "won a prize",
        "claim now",
        "send money",
        "free gift"

    ];

    const found = keywords.filter(function (word) {

        return lowerText.includes(word);

    });

    if (found.length >= 2) {

        return {
            result: "Potentially Fake",
            reason: "Multiple suspicious phrases detected: " +
                found.join(", ")
        };

    }

    if (found.length === 1) {

        return {
            result: "Suspicious",
            reason: "A warning phrase was detected: " + found[0]
        };

    }

    return {
        result: "Safe",
        reason: "No demo warning phrases detected. This does not prove the content is safe."
    };

}


// ===================================
// 5. DISPLAY ANALYSIS RESULT
// ===================================

function showResult(elementId, type, content, result, reason) {

    const container = document.getElementById(elementId);

    container.innerHTML = `

        <div class="result-box">

            <h3>Analysis Result</h3>

            <p><strong>Type:</strong> ${escapeHTML(type)}</p>

            <p><strong>Content:</strong> ${escapeHTML(content)}</p>

            <p>
                <strong>Result:</strong>
                <span class="${resultClass(result)}">
                    ${escapeHTML(result)}
                </span>
            </p>

            <p><strong>Observation:</strong> ${escapeHTML(reason)}</p>

            

        </div>

    `;

}

// ===============================
// GMAIL EMAIL DETECTION
// ===============================

const API_BASE = "http://127.0.0.1:8000";

const connectGmailBtn = document.getElementById("connectGmailBtn");
const loadEmailsBtn = document.getElementById("loadEmailsBtn");
const gmailStatus = document.getElementById("gmailStatus");
const gmailEmailList = document.getElementById("gmailEmailList");
const gmailAnalysisResult = document.getElementById("gmailAnalysisResult");
const gmailModal = document.getElementById("gmailModal");
const closeGmailModal = document.getElementById("closeGmailModal");

// Close popup using X button
closeGmailModal.addEventListener("click", function () {
    gmailModal.classList.remove("active");
});

// Close popup by clicking outside
gmailModal.addEventListener("click", function (event) {
    if (event.target === gmailModal) {
        gmailModal.classList.remove("active");
    }
});

// Close popup using Escape key
document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
        gmailModal.classList.remove("active");
    }
});

// Connect Gmail
if (connectGmailBtn) {
    connectGmailBtn.addEventListener("click", function () {
        window.location.href = `${API_BASE}/auth/google`;
    });
}


// Load emails button
if (loadEmailsBtn) {
    loadEmailsBtn.addEventListener("click", loadGmailEmails);
}


// Check Gmail connection when page loads
async function checkGmailConnection() {
    try {
        const response = await fetch(`${API_BASE}/gmail/status`);
        const data = await response.json();

        if (data.connected) {
            gmailStatus.textContent = "Gmail connected successfully!";
            connectGmailBtn.hidden = true;
            loadEmailsBtn.hidden = false;

            // Automatically load emails
            await loadGmailEmails();
        } else {
            gmailStatus.textContent = "Gmail is not connected. Connect your Gmail first.";
            connectGmailBtn.hidden = false;
            loadEmailsBtn.hidden = true;
        }

    } catch (error) {
        gmailStatus.textContent = "Backend is not running. Start FastAPI first.";
        console.error("Gmail connection error:", error);
    }
}


// Load Gmail inbox emails
async function loadGmailEmails() {
    gmailStatus.textContent = "Loading emails...";
    gmailEmailList.innerHTML = "";
    gmailAnalysisResult.innerHTML = "";

    try {
        const response = await fetch(`${API_BASE}/gmail/messages`);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Unable to load emails");
        }

        gmailStatus.textContent = `${data.total} emails loaded`;

        if (!data.emails || data.emails.length === 0) {
            gmailEmailList.innerHTML = "<p>No emails found.</p>";
            return;
        }

        data.emails.forEach(email => {

            const emailCard = document.createElement("div");
            emailCard.className = "email-card";

            emailCard.innerHTML = `
                <h3>${escapeHTML(email.subject || "No Subject")}</h3>

                <p><strong>From:</strong>
                    ${escapeHTML(email.sender || "Unknown Sender")}
                </p>

                <p><strong>Date:</strong>
                    ${escapeHTML(email.date || "Unknown Date")}
                </p>

                <button
                    class="primary-btn analyze-gmail-btn"
                    data-message-id="${escapeHTML(email.id)}">
                    Check This Email
                </button>
            `;

            gmailEmailList.appendChild(emailCard);
        });

    } catch (error) {
        console.error("Email loading error:", error);
        gmailStatus.textContent = error.message;
    }
}


// Analyze selected email with Gemini
gmailEmailList.addEventListener("click", async function (event) {

    const button = event.target.closest(".analyze-gmail-btn");

    if (!button) return;

    const messageId = button.dataset.messageId;

    button.disabled = true;
    button.textContent = "Analyzing...";

    gmailAnalysisResult.innerHTML = "";
    gmailStatus.textContent = "Gemini is analyzing the selected email...";

    try {
        const response = await fetch(
            `${API_BASE}/gmail/analyze/${encodeURIComponent(messageId)}`,
            {
                method: "POST"
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Email analysis failed");
        }

        gmailStatus.textContent = "Analysis completed!";

        // Display Gemini result safely
        const resultBox = document.createElement("div");
        resultBox.className = "gmail-analysis-box";

        const heading = document.createElement("h2");
        heading.textContent = "Email Analysis Result";

        const senderInfo = document.createElement("p");
        senderInfo.textContent = "Sender: " + data.sender;

        const subjectInfo = document.createElement("p");
        subjectInfo.textContent = "Subject: " + data.subject;

        const analysisText = document.createElement("pre");
        analysisText.className = "gmail-analysis-text";
        analysisText.textContent = data.analysis;

        resultBox.appendChild(heading);
        resultBox.appendChild(senderInfo);
        resultBox.appendChild(subjectInfo);
        resultBox.appendChild(analysisText);

        gmailAnalysisResult.appendChild(resultBox);
        gmailModal.classList.add("active");

        // Add to existing dashboard records if available
        if (typeof addRecord === "function") {
            addRecord("Email", data.sender, data.analysis);
        }

    } catch (error) {
        console.error("Email analysis error:", error);
        gmailStatus.textContent = error.message;
        alert("Unable to analyze email: " + error.message);

    } finally {
        button.disabled = false;
        button.textContent = "Check This Email";
    }
});


// Prevent email content from injecting HTML
function escapeHTML(value) {
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}


// Run Gmail connection check
checkGmailConnection();


// ===================================
// 7. URL DETECTION
// ===================================



document.getElementById("urlForm").addEventListener("submit", async function (e) {
    e.preventDefault();

    const input = document.getElementById("urlInput").value.trim();

    if (!input) {
        alert("Please enter a URL");
        return;
    }

    const resultBox = document.getElementById("urlResult");

    resultBox.textContent = "Checking URL... Please wait.";

    try {
        // Check URL using both APIs
        const [urlhausResponse, vtResponse] = await Promise.all([
            fetch(
                "http://127.0.0.1:8000/urlhaus/check?url=" +
                encodeURIComponent(input),
                { method: "POST" }
            ),
            fetch(
                "http://127.0.0.1:8000/virustotal/check?url=" +
                encodeURIComponent(input),
                { method: "POST" }
            )
        ]);

        const urlhaus = await urlhausResponse.json();
        const virustotal = await vtResponse.json();
        console.log("URLhaus Result:", urlhaus);
        console.log("VirusTotal Result:", virustotal);

        let result = "Unknown";
        let reason = "";

        const urlhausOK =
            urlhaus.query_status === "ok";

        const vtCompleted =
            virustotal.status === "completed";

        const stats = vtCompleted
            ? virustotal.stats
            : {};

        const malicious = Number(stats.malicious || 0);
        const suspicious = Number(stats.suspicious || 0);
        const harmless = Number(stats.harmless || 0);
        const undetected = Number(stats.undetected || 0);

        if (urlhausOK || malicious > 0) {
            result = "Malicious";
            reason = `URLhaus or VirusTotal detected a threat. VirusTotal: ${malicious} malicious detections.`;
        }
        else if (suspicious > 0) {
            result = "Suspicious";
            reason = `VirusTotal reported ${suspicious} suspicious detections.`;
        }
        else if (
            urlhaus.query_status === "no_results" &&
            vtCompleted &&
            harmless > 0
        ) {
            result = "No Threats Detected";
            reason = `No matching URLhaus record. VirusTotal: ${harmless} harmless and ${undetected} undetected.`;
        }
        else {
            result = "Unknown";
            reason = "The threat check could not establish a reliable result. Please try again later.";
        }

        addRecord("URL", input, result);

        showResult(
            "urlResult",
            "URL",
            input,
            result,
            reason
        );

        this.reset();

    } catch (error) {
        console.error("URL checking error:", error);

        showResult(
            "urlResult",
            "URL",
            input,
            "Unable to Verify",
            "Could not connect to the checking services. Please try again."
        );
    }
});


// ===================================
// 8. MESSAGE DETECTION
// ===================================

document.getElementById("messageForm")
    .addEventListener("submit", function (event) {

        event.preventDefault();

        const platform =
            document.getElementById("platform").value;

        const message =
            document.getElementById("messageInput").value.trim();

        const analysis = checkText(message);

        addRecord(
            "Message",
            message.substring(0, 60),
            analysis.result
        );

        showResult(
            "messageResult",
            platform + " Message",
            message,
            analysis.result,
            analysis.reason
        );

        this.reset();

    });


// ===================================
// 9. IMAGE PREVIEW
// ===================================


function setupImagePreview(inputId, previewId) {
    const input = document.getElementById(inputId);
    const preview = document.getElementById(previewId);

    if (!input || !preview) return;

    input.addEventListener("change", function () {
        preview.innerHTML = "";

        const file = this.files[0];
        if (!file) return;

        const allowed = ["image/jpeg", "image/png", "image/webp"];

        if (!allowed.includes(file.type)) {
            this.value = "";
            showToast("Select a PNG, JPG or WEBP image.");
            return;
        }

        if (file.size > 8 * 1024 * 1024) {
            this.value = "";
            showToast("Image must be smaller than 8 MB.");
            return;
        }

        const image = document.createElement("img");
        image.src = URL.createObjectURL(file);
        image.alt = "Selected image preview";

        preview.appendChild(image);
    });
}

setupImagePreview("imageFile", "imagePreview");
setupImagePreview("qrFile", "qrPreview");


// DISPLAY FORENSIC REPORT

function displayImageReport(result, filename) {
    const container = document.getElementById("imageResult");

    container.replaceChildren();


    function addSection(title, lines) {
        const filteredLines = lines.filter(
            line => line && !line.endsWith(": None") &&
                !line.endsWith(": Not found") &&
                !line.endsWith(": 0")
        );

        if (filteredLines.length === 0) return;

        const section = document.createElement("div");
        section.className = "forensic-section";

        const heading = document.createElement("h3");
        heading.textContent = title;
        section.appendChild(heading);

        filteredLines.forEach(line => {
            const p = document.createElement("p");
            p.textContent = line;
            section.appendChild(p);
        });

        container.appendChild(section);
    }
    const integrity = result.image_integrity || {};
    const integrityDetails = integrity.details || {};
    const risk = result.content_risk || {};
    const riskDetails = risk.details || {};
    const contacts = result.contacts || {};
    const qr = result.qr_detection || {};
    const text = result.text_analysis || {};

    const heading = document.createElement("h2");
    heading.textContent = "IMAGE FORENSIC REPORT";
    container.appendChild(heading);

    addSection("Image Information", [
        "Filename: " + filename,
        "Format: " + (integrityDetails.format || "Unknown"),
        "Dimensions: " +
        (integrityDetails.width || "Unknown") + " × " +
        (integrityDetails.height || "Unknown")
    ]);

    addSection("1. Content Risk", [
        "Verdict: " + (risk.verdict || "INCONCLUSIVE"),
        "Message: " + (riskDetails.message || "Not available"),
        "Risk count: " + (riskDetails.risk_count ?? 0),
        "Reasons: " +
        ((riskDetails.risk_reasons || []).join(", ") || "None found")
    ]);

    addSection("2. Contact Information", [
        "URLs: " + ((contacts.urls || []).join(", ") || "None"),
        "Emails: " + ((contacts.emails || []).join(", ") || "None"),
        "Phone numbers: " +
        ((contacts.phone_numbers || []).join(", ") || "None")
    ]);


    const disclaimer = document.createElement("p");
    disclaimer.textContent =
        "Note: Automated screening cannot guarantee image authenticity.";

    container.appendChild(disclaimer);
}


// IMAGE FORM SUBMISSION


const imageForm = document.getElementById("imageForm");

if (imageForm) {

    // 1. Paste image using Ctrl + V
    document.addEventListener("paste", function (event) {
        const items = event.clipboardData?.items;
        if (!items) return;

        for (const item of items) {
            if (item.type.startsWith("image/")) {
                event.preventDefault();

                const file = item.getAsFile();
                const dataTransfer = new DataTransfer();
                dataTransfer.items.add(file);

                document.getElementById("imageFile").files =
                    dataTransfer.files;

                document.getElementById("pasteStatus").textContent =
                    "Image pasted successfully!";

                break;
            }
        }
    });

    // 2. Paste image using Paste Image button
    document.getElementById("pasteImageBtn").addEventListener("click", async function (event) {
        event.preventDefault();

        try {
            const items = await navigator.clipboard.read();

            for (const item of items) {
                const imageType = item.types.find(type =>
                    type.startsWith("image/")
                );

                if (!imageType) continue;

                const blob = await item.getType(imageType);
                const file = new File([blob], "pasted-image.png", {
                    type: imageType
                });

                const dataTransfer = new DataTransfer();
                dataTransfer.items.add(file);

                document.getElementById("imageFile").files =
                    dataTransfer.files;

                document.getElementById("pasteStatus").textContent =
                    "Image pasted successfully!";

                return;
            }

            alert("No image found in clipboard.");

        } catch (error) {
            console.error("Paste error:", error);
            alert("Clipboard access failed. Try Ctrl + V.");
        }
    });

    // 3. Analyse uploaded or pasted image
    imageForm.addEventListener("submit", async function (event) {

        event.preventDefault();
        event.stopImmediatePropagation();

        const file = document.getElementById("imageFile").files[0];
        const note = document.getElementById("imageNote").value;
        const resultDiv = document.getElementById("imageResult");

        if (!file) {
            alert("Please select or paste an image first.");
            return;
        }

        const formData = new FormData();
        formData.append("file", file);

        resultDiv.textContent = "Analyzing image... Please wait.";

        try {
            const response = await fetch(
                "http://127.0.0.1:8000/analyze-image",
                {
                    method: "POST",
                    body: formData
                }
            );

            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.detail || "Image analysis failed");
            }

            console.log("IMAGE ANALYSIS RESULT:", result);

            displayImageReport(result, file.name);

            addRecord(
                "Image",
                file.name,
                result.content_risk?.verdict || "Analysis completed",
                {
                    ...result,
                    investigation_notes: note
                }
            );
            if (note) {
                const noteElement = document.createElement("p");
                noteElement.textContent = "Investigation notes: " + note;
                resultDiv.appendChild(noteElement);
            }

        } catch (error) {
            console.error("IMAGE ANALYSIS ERROR:", error);
            resultDiv.textContent = "Analysis error: " + error.message;
        }

    }, true);
}


document.getElementById("pasteImageBtn").addEventListener("click", async function (event) {
    event.preventDefault();
    event.stopPropagation();

    try {
        const items = await navigator.clipboard.read();

        for (const item of items) {
            const imageType = item.types.find(type =>
                type.startsWith("image/")
            );

            if (!imageType) continue;

            const blob = await item.getType(imageType);
            const file = new File([blob], "pasted-image.png", {
                type: imageType
            });

            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(file);

            document.getElementById("imageFile").files =
                dataTransfer.files;

            document.getElementById("pasteStatus").textContent =
                "Image pasted successfully!";

            return;
        }

        alert("No image found in clipboard.");

    } catch (error) {
        console.error("Paste error:", error);
        alert("Clipboard access failed. Try Ctrl + V.");
    }
});



// ===================================
// 10. IMAGE ANALYSIS FORM
// ===================================


// ===================================
// 12. EVIDENCE TIMELINE
// ===================================


function displayTimeline() {

    const container = document.getElementById("timelineRecords");

    container.innerHTML = "";

    if (records.length === 0) {
        container.textContent = "No evidence records available.";
        return;
    }

    records.forEach(function (record) {

        const item = document.createElement("div");
        item.className = "timeline-item";

        item.innerHTML = `
            <strong>${escapeHTML(record.type)} Analysis</strong>
            <p>Case ID: ${escapeHTML(record.id)}</p>
            <p>Content: ${escapeHTML(record.content)}</p>
            <p>Result: ${escapeHTML(record.result)}</p>
            <p>Date: ${escapeHTML(record.date)}</p>
        `;

        const downloadBtn = document.createElement("button");
        downloadBtn.textContent = "Download PDF";
        downloadBtn.className = "primary-btn";

        downloadBtn.addEventListener("click", async function () {

            try {
                const reportType = record.type.toLowerCase();

                const reportData = record.reportData || {
                    case_id: record.id,
                    investigation_type: record.type,
                    content: record.content,
                    verdict: record.result,
                    date: record.date
                };

                const response = await fetch(
                    `http://127.0.0.1:8000/download-report/${reportType}`,
                    {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify(reportData)
                    }
                );

                if (!response.ok) {
                    throw new Error("PDF generation failed");
                }

                const blob = await response.blob();
                const url = URL.createObjectURL(blob);

                const link = document.createElement("a");
                link.href = url;
                link.download = `${record.id}_report.pdf`;
                link.click();

                URL.revokeObjectURL(url);

            } catch (error) {
                console.error("PDF DOWNLOAD ERROR:", error);
                alert("Unable to download PDF: " + error.message);
            }

        });

        item.appendChild(downloadBtn);
        container.appendChild(item);

    });
}



// ===================================
// 13. CLEAR HISTORY
// ===================================

function clearAllRecords() {

    if (confirm("Are you sure you want to delete all records?")) {

        records = [];

        saveRecords();

        updateDashboard();

        displayTimeline();

        displayReports();

        showToast("History cleared successfully.");

    }

}

document.getElementById("clearHistory")
    .addEventListener("click", clearAllRecords);

document.getElementById("deleteData")
    .addEventListener("click", clearAllRecords);


// ===================================
// 14. REPORT GENERATION
// ===================================


function displayReports() {

    const container = document.getElementById("reportRecords");

    container.innerHTML = "";

    records.forEach(function (record) {

        const row = document.createElement("tr");

        row.innerHTML = `
            <td>${escapeHTML(record.id)}</td>
            <td>${escapeHTML(record.content)}</td>
            <td>${escapeHTML(record.type)}</td>
            <td class="${resultClass(record.result)}">
                ${escapeHTML(record.result)}
            </td>
        `;

        // Create individual PDF download button
        const actionCell = document.createElement("td");

        const downloadBtn = document.createElement("button");

        downloadBtn.textContent = "Download PDF";
        downloadBtn.className = "primary-btn";

        downloadBtn.addEventListener("click", async function () {

            try {

                const reportTypeMap = {
                    "email": "email",
                    "url": "url",
                    "message": "message",
                    "image": "image"
                };

                const reportType = reportTypeMap[
                    record.type.toLowerCase()
                ];

                if (!reportType) {
                    throw new Error("Unsupported report type: " + record.type);
                }

                const reportData = record.reportData || {};

                const completeReport = {
                    ...reportData,
                    case_id: record.id,
                    investigation_type: record.type,
                    content: record.content,
                    verdict: record.result,
                    date: record.date
                };

                const response = await fetch(
                    `http://127.0.0.1:8000/download-report/${reportType}`,
                    {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify(completeReport)
                    }
                );

                if (!response.ok) {
                    throw new Error("PDF generation failed");
                }

                const blob = await response.blob();

                const url = URL.createObjectURL(blob);

                const link = document.createElement("a");

                link.href = url;
                link.download = `${record.id}_Forensic_Report.pdf`;

                document.body.appendChild(link);
                link.click();
                link.remove();

                URL.revokeObjectURL(url);

                showToast("Investigation PDF downloaded successfully.");

            } catch (error) {

                console.error("PDF DOWNLOAD ERROR:", error);

                alert("PDF download failed: " + error.message);

            }

        });

        actionCell.appendChild(downloadBtn);

        row.appendChild(actionCell);

        container.appendChild(row);

    });

}


document.getElementById("downloadReport")
    .addEventListener("click", async function () {

        if (records.length === 0) {
            showToast("No investigation records available.");
            return;
        }

        try {
            const response = await fetch(
                "http://127.0.0.1:8000/download-report/overall",
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        report_title: "Overall Investigation Report",
                        generated_on: new Date().toLocaleString(),
                        total_investigations: records.length,
                        investigations: records
                    })
                }
            );

            if (!response.ok) {
                throw new Error("Overall PDF generation failed.");
            }

            const blob = await response.blob();
            const url = URL.createObjectURL(blob);

            const link = document.createElement("a");
            link.href = url;
            link.download = "Overall_Investigation_Report.pdf";
            link.click();

            URL.revokeObjectURL(url);

            showToast("Overall PDF downloaded successfully.");

        } catch (error) {
            console.error("Overall PDF error:", error);
            showToast("PDF download failed: " + error.message);
        }

    });


// ===================================
// 15. DARK MODE
// ===================================

const darkMode = document.getElementById("darkMode");

const themeBtn = document.getElementById("themeBtn");

function setTheme(isDark) {

    document.body.classList.toggle("dark", isDark);

    darkMode.checked = isDark;

    localStorage.setItem(
        "forensicTheme",
        isDark ? "dark" : "light"
    );

}

setTheme(localStorage.getItem("forensicTheme") === "dark");

darkMode.addEventListener("change", function () {

    setTheme(this.checked);

});

themeBtn.addEventListener("click", function () {

    setTheme(!document.body.classList.contains("dark"));

});


// ===================================
// 16. SEARCH
// ===================================

document.getElementById("searchInput")
    .addEventListener("input", function () {

        const query = this.value.toLowerCase().trim();

        if (!query) return;

        const found = records.some(function (record) {

            return (
                record.content.toLowerCase().includes(query) ||
                record.type.toLowerCase().includes(query) ||
                record.result.toLowerCase().includes(query)
            );

        });

        if (found) {

            openPage("timeline");

        }

    });


// ===================================
// 17. TOAST MESSAGE
// ===================================

let toastTimer;

function showToast(message) {

    const toast = document.getElementById("toast");

    toast.textContent = message;

    toast.classList.add("show");

    clearTimeout(toastTimer);

    toastTimer = setTimeout(function () {

        toast.classList.remove("show");

    }, 2500);

}


// ===================================
// 18. INITIALIZE APPLICATION
// ===================================

updateDashboard();

displayTimeline();

displayReports();


// ===============================
// EMAIL DETECTION TAB SWITCHING
// ===============================

const gmailTab = document.getElementById("gmailTab");
const manualTab = document.getElementById("manualTab");

const gmailSection = document.getElementById("gmailSection");
const manualSection = document.getElementById("manualSection");

gmailTab.addEventListener("click", function () {
    gmailSection.style.display = "block";
    manualSection.style.display = "none";

    gmailTab.classList.add("active");
    manualTab.classList.remove("active");
});

manualTab.addEventListener("click", function () {
    gmailSection.style.display = "none";
    manualSection.style.display = "block";

    manualTab.classList.add("active");
    gmailTab.classList.remove("active");
});

// ===============================
// MANUAL EMAIL DETECTION
// ===============================

const emailForm = document.getElementById("emailForm");

if (emailForm) {

    emailForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        const sender = document.getElementById("sender").value.trim();
        const subject = document.getElementById("subject").value.trim();
        const content = document.getElementById("emailContent").value.trim();

        const submitButton = emailForm.querySelector("button[type='submit']");

        submitButton.disabled = true;
        submitButton.textContent = "Analyzing...";

        try {

            const response = await fetch(`${API_BASE}/email/detect`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    sender: sender,
                    subject: subject,
                    body: content
                })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.detail || "Detection failed");
            }

            // Create result
            gmailAnalysisResult.innerHTML = "";

            const resultBox = document.createElement("div");
            resultBox.className = "gmail-analysis-box";

            const heading = document.createElement("h2");
            heading.textContent = "Manual Email Analysis Result";

            const senderInfo = document.createElement("p");
            senderInfo.textContent = "Sender: " + data.sender;

            const subjectInfo = document.createElement("p");
            subjectInfo.textContent = "Subject: " + data.subject;

            const verdict = document.createElement("h3");
            verdict.textContent = "Verdict: " + data.result;

            const risk = document.createElement("p");
            risk.textContent = data.result === "Phishing Email"
                ? "Risk Level: High"
                : "Risk Level: Low";

            const explanation = document.createElement("p");
            explanation.textContent = data.result === "Phishing Email"
                ? "The ML model classified this email as phishing based on its subject and message content."
                : "The ML model classified this email as genuine based on its subject and message content.";

            const note = document.createElement("p");
            note.textContent = "Note: This prediction is not a guarantee that the email is safe.";

            resultBox.appendChild(heading);
            resultBox.appendChild(senderInfo);
            resultBox.appendChild(subjectInfo);
            resultBox.appendChild(verdict);
            resultBox.appendChild(risk);
            resultBox.appendChild(explanation);
            resultBox.appendChild(note);

            gmailAnalysisResult.appendChild(resultBox);

            // Show popup
            gmailModal.classList.add("active");

            // Add dashboard record
            if (typeof addRecord === "function") {
                addRecord("Email", data.sender, data.result);
            }

            emailForm.reset();

        } catch (error) {

            console.error("Manual email error:", error);
            alert("Unable to analyze email: " + error.message);

        } finally {

            submitButton.disabled = false;
            submitButton.textContent = "Analyze Email";

        }

    });

}

document.addEventListener("paste", function (event) {
    const items = event.clipboardData?.items;
    if (!items) return;

    for (const item of items) {
        if (item.type.startsWith("image/")) {
            event.preventDefault();

            const file = item.getAsFile();
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(file);

            document.getElementById("imageFile").files =
                dataTransfer.files;

            document.getElementById("pasteStatus").textContent =
                "Image pasted successfully!";

            break;
        }
    }
});

