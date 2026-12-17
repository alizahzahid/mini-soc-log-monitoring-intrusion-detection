
// ==========================================
// MINI SOC - DASHBOARD JAVASCRIPT
// ==========================================

const $ = (id) => document.getElementById(id);

let currentData = null;


// ==========================================
// PAGE NAVIGATION
// ==========================================

const pages = {
    overview: {
        element: "overviewView",
        title: 'Operations <span>Overview</span>',
        eyebrow: "SECURITY / MONITORING",
        description: "Monitor security activity and analyze suspicious behavior."
    },

    events: {
        element: "eventsView",
        title: 'Event <span>Monitor</span>',
        eyebrow: "RAW TELEMETRY",
        description: "Review and monitor security events from uploaded log files."
    },

    rules: {
        element: "rulesView",
        title: 'Detection <span>Rules</span>',
        eyebrow: "THREAT DETECTION ENGINE",
        description: "Understand the rules used to identify suspicious activity."
    },

    investigation: {
        element: "investigationViewPage",
        title: '<span>Investigation</span> Center',
        eyebrow: "SECURITY INCIDENT RESPONSE",
        description: "Review generated alerts and investigate suspicious behavior."
    },

    settings: {
        element: "settingsView",
        title: 'System <span>Settings</span>',
        eyebrow: "SYSTEM CONFIGURATION",
        description: "View your Mini SOC application configuration."
    }
};


function navigateTo(section) {

    const page = pages[section];

    if (!page) return;

    // Hide every page
    document.querySelectorAll(".page-view").forEach(view => {
        view.classList.remove("active");
    });

    // Display selected page
    const selectedPage = $(page.element);

    if (selectedPage) {
        selectedPage.classList.add("active");
    }

    // Update sidebar
    document.querySelectorAll(".nav[data-section]").forEach(link => {
        link.classList.toggle(
            "active",
            link.dataset.section === section
        );
    });

    // Update page heading
    $("pageTitle").innerHTML = page.title;
    $("pageEyebrow").textContent = page.eyebrow;
    $("pageDescription").textContent = page.description;

    // Update browser URL without reloading
    history.replaceState(null, "", "#" + section);

    // Reset scroll position
    window.scrollTo({
        top: 0,
        behavior: "smooth"
    });

    // Redraw chart when overview becomes visible
    if (section === "overview" && currentData) {
        setTimeout(() => {
            drawChart(currentData.timeline);
        }, 100);
    }
}


// Sidebar click events
document.querySelectorAll(".nav[data-section]").forEach(link => {

    link.addEventListener("click", function (event) {

        event.preventDefault();

        navigateTo(this.dataset.section);

    });

});


// ==========================================
// NOTIFICATIONS
// ==========================================

function toast(message) {

    $("toastText").textContent = message;

    $("toast").classList.add("show");

    setTimeout(() => {
        $("toast").classList.remove("show");
    }, 3000);

}


// ==========================================
// HELPER FUNCTIONS
// ==========================================

function setText(id, value) {

    const element = $(id);

    if (element) {
        element.textContent = value;
    }

}


function escapeHtml(value) {

    return String(value ?? "").replace(/[&<>"']/g, character => {

        return {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        }[character];

    });

}


// ==========================================
// LOAD SAMPLE DATASET
// ==========================================

async function loadSample() {

    try {

        const response = await fetch("/api/analyze", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                sample: true
            })

        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Could not analyze sample");
        }

        render(data);

        toast("Synthetic sample dataset analyzed");

    }

    catch (error) {

        toast(error.message);

        console.error(error);

    }

}


// ==========================================
// UPLOAD LOG FILE
// ==========================================

async function uploadFile(file) {

    if (!file) return;

    const form = new FormData();

    form.append("file", file);

    try {

        const response = await fetch("/api/analyze", {

            method: "POST",

            body: form

        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Upload failed");
        }

        render(data);

        toast(`Analyzed ${file.name}`);

    }

    catch (error) {

        toast(error.message);

        console.error(error);

    }

}


// ==========================================
// RENDER DASHBOARD DATA
// ==========================================

function render(data) {

    currentData = data;

    const stats = data.stats;

    setText("totalEvents", stats.total);
    setText("failedLogins", stats.failed);
    setText("portEvents", stats.ports);
    setText("alertCount", stats.alerts);

    setText("criticalCount", stats.critical);
    setText("highCount", stats.high);
    setText("mediumCount", stats.medium);

    setText("severityTotal", stats.alerts);

    setText("timelineTotal", `${stats.total} EVENTS`);

    setText(
        "updatedAt",
        `UPDATED ${new Date().toLocaleTimeString()}`
    );

    setText(
        "alertTag",
        `${stats.alerts} ALERT${stats.alerts === 1 ? "" : "S"}`
    );

    setText("eventTag", `${stats.total} RECORDS`);

    renderAlerts(data.alerts);

    renderEvents(data.events);

    drawRing(stats);

    // Only draw the chart when its page is visible
    if ($("overviewView").classList.contains("active")) {
        drawChart(data.timeline);
    }

}


// ==========================================
// RENDER DETECTION ALERTS
// ==========================================

function renderAlerts(alerts) {

    const box = $("alertsList");

    if (!alerts.length) {

        box.className = "alerts-list empty-state";

        box.innerHTML = `
            <div class="empty-icon">✓</div>
            <b>No rule matches found</b>
            <span>No alerts were generated from this dataset.</span>
        `;

        return;

    }

    box.className = "alerts-list";

    box.innerHTML = alerts.map(alert => `

        <div class="alert-row">

            <span class="severity-badge ${escapeHtml(alert.severity)}">
                ${escapeHtml(alert.severity.toUpperCase())}
            </span>

            <div>

                <div class="alert-title">
                    ${escapeHtml(alert.rule)}
                </div>

                <div class="alert-detail">
                    ${escapeHtml(alert.detail)}
                </div>

            </div>

            <div class="alert-source">

                ${escapeHtml(alert.source)}

                <br>

                ${escapeHtml(alert.time)}

            </div>

        </div>

    `).join("");

}


// ==========================================
// RENDER RECENT EVENTS
// ==========================================

function renderEvents(events) {

    const body = $("eventsBody");

    if (!events.length) {

        body.innerHTML = `
            <tr>
                <td colspan="5" class="table-empty">
                    No events found.
                </td>
            </tr>
        `;

        return;

    }

    body.innerHTML = events
        .slice()
        .reverse()
        .slice(0, 40)
        .map(event => `

            <tr>

                <td>
                    ${escapeHtml(event.time)}
                </td>

                <td>
                    <span class="event-type">
                        ${escapeHtml(
                            event.type.replaceAll("_", " ").toUpperCase()
                        )}
                    </span>
                </td>

                <td>
                    ${escapeHtml(event.source)}
                </td>

                <td>
                    ${event.port ?? "—"}
                </td>

                <td title="${escapeHtml(event.message)}">
                    ${escapeHtml(event.message)}
                </td>

            </tr>

        `).join("");

}


// ==========================================
// SEVERITY CHART
// ==========================================

function drawRing(stats) {

    const total = stats.alerts || 0;

    const critical = total
        ? stats.critical / total * 360
        : 0;

    const high = total
        ? stats.high / total * 360
        : 0;

    const medium = total
        ? stats.medium / total * 360
        : 0;

    $("severityRing").style.background = `

        conic-gradient(

            #ff5574 0deg ${critical}deg,

            #ffbd5b ${critical}deg ${critical + high}deg,

            #a58bff ${critical + high}deg ${critical + high + medium}deg,

            #1b2c40 ${critical + high + medium}deg 360deg

        )

    `;

}


// ==========================================
// EVENT TIMELINE CHART
// ==========================================

function drawChart(data) {

    const canvas = $("timelineChart");

    const context = canvas.getContext("2d");

    const wrapper = canvas.parentElement;

    const width = wrapper.clientWidth;
    const height = wrapper.clientHeight;

    if (!width || !height) return;

    const dpr = window.devicePixelRatio || 1;

    canvas.width = width * dpr;
    canvas.height = height * dpr;

    context.setTransform(dpr, 0, 0, dpr, 0, 0);

    $("chartEmpty").style.display =
        data.length ? "none" : "grid";

    if (!data.length) return;

    const max = Math.max(
        1,
        ...data.map(item => item.count)
    );

    const padding = 20;
    const base = height - 25;
    const top = 15;

    const step =
        (width - padding * 2) /
        Math.max(1, data.length - 1);

    // Grid lines
    context.strokeStyle = "rgba(120,160,200,.12)";
    context.lineWidth = 1;

    for (let i = 0; i < 4; i++) {

        const y = top + (base - top) * i / 3;

        context.beginPath();
        context.moveTo(padding, y);
        context.lineTo(width - padding, y);
        context.stroke();

    }

    // Chart points
    const points = data.map((item, index) => ({

        x: padding + index * step,

        y: base - (item.count / max) * (base - top),

        item

    }));

    // Gradient fill
    const gradient = context.createLinearGradient(
        0,
        top,
        0,
        base
    );

    gradient.addColorStop(0, "rgba(49,204,240,.26)");
    gradient.addColorStop(1, "rgba(49,204,240,0)");

    context.beginPath();

    context.moveTo(points[0].x, base);

    points.forEach(point => {
        context.lineTo(point.x, point.y);
    });

    context.lineTo(points.at(-1).x, base);

    context.closePath();

    context.fillStyle = gradient;
    context.fill();

    // Main line
    context.beginPath();

    points.forEach((point, index) => {

        if (index) {
            context.lineTo(point.x, point.y);
        } else {
            context.moveTo(point.x, point.y);
        }

    });

    context.strokeStyle = "#43d7f2";
    context.lineWidth = 2;

    context.shadowColor = "#43d7f2";
    context.shadowBlur = 9;

    context.stroke();

    context.shadowBlur = 0;

    // Points
    points.forEach(point => {

        context.beginPath();

        context.arc(
            point.x,
            point.y,
            3,
            0,
            Math.PI * 2
        );

        context.fillStyle = "#a6f4ff";
        context.fill();

    });

    // Time labels
    context.fillStyle = "#6c839f";
    context.font = "9px DM Mono";
    context.textAlign = "center";

    points.forEach((point, index) => {

        if (
            index % Math.ceil(data.length / 6) === 0 ||
            index === points.length - 1
        ) {

            context.fillText(
                point.item.time,
                point.x,
                height - 7
            );

        }

    });

}


// ==========================================
// BUTTON EVENT LISTENERS
// ==========================================

$("sampleBtn").addEventListener("click", loadSample);

$("logFile").addEventListener("change", event => {

    uploadFile(event.target.files[0]);

    // Allow selecting the same file again
    event.target.value = "";

});


// ==========================================
// ABOUT MODAL
// ==========================================

$("helpBtn").addEventListener("click", () => {

    $("modal").classList.add("show");

});

$("closeModal").addEventListener("click", () => {

    $("modal").classList.remove("show");

});

$("modal").addEventListener("click", event => {

    if (event.target === $("modal")) {

        $("modal").classList.remove("show");

    }

});


// ==========================================
// WINDOW RESIZE
// ==========================================

window.addEventListener("resize", () => {

    if (
        currentData &&
        $("overviewView").classList.contains("active")
    ) {

        drawChart(currentData.timeline);

    }

});


// ==========================================
// PARTICLE BACKGROUND ANIMATION
// ==========================================

(() => {

    const canvas = $("particle-canvas");

    const context = canvas.getContext("2d");

    let width;
    let height;
    let particles = [];

    function resize() {

        width = canvas.width = window.innerWidth;
        height = canvas.height = window.innerHeight;

        particles = Array.from(
            { length: 65 },
            () => ({

                x: Math.random() * width,
                y: Math.random() * height,

                vx: (Math.random() - 0.5) * 0.22,
                vy: (Math.random() - 0.5) * 0.22,

                radius: Math.random() * 1.5 + 0.4

            })
        );

    }

    function frame() {

        context.clearRect(0, 0, width, height);

        for (let i = 0; i < particles.length; i++) {

            const particle = particles[i];

            particle.x += particle.vx;
            particle.y += particle.vy;

            if (particle.x < 0 || particle.x > width) {
                particle.vx *= -1;
            }

            if (particle.y < 0 || particle.y > height) {
                particle.vy *= -1;
            }

            context.beginPath();

            context.arc(
                particle.x,
                particle.y,
                particle.radius,
                0,
                Math.PI * 2
            );

            context.fillStyle = "rgba(66,190,232,.65)";
            context.fill();

            // Connect nearby particles
            for (let j = i + 1; j < particles.length; j++) {

                const other = particles[j];

                const dx = particle.x - other.x;
                const dy = particle.y - other.y;

                const distance = Math.hypot(dx, dy);

                if (distance < 125) {

                    context.beginPath();

                    context.moveTo(particle.x, particle.y);
                    context.lineTo(other.x, other.y);

                    context.strokeStyle =
                        `rgba(56,154,205,${(1 - distance / 125) * 0.13})`;

                    context.stroke();

                }

            }

        }

        requestAnimationFrame(frame);

    }

    window.addEventListener("resize", resize);

    resize();

    frame();

})();


// ==========================================
// INITIAL PAGE
// ==========================================

const initialPage = window.location.hash.replace("#", "");

navigateTo(
    pages[initialPage] ? initialPage : "overview"
);

console.log("MINI SOC dashboard initialized successfully.");

