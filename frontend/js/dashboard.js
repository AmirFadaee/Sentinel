
// ==========================================
// SENTINEL SECURITY DASHBOARD
// Full API Integration
// ==========================================

const API_BASE_URL = "/api/v1";

const REFRESH_INTERVAL = 15000;
const EVENTS_PAGE_SIZE = 20;


// ==========================================
// DOM ELEMENTS
// ==========================================

const totalEventsElement = document.getElementById("total-events");
const totalAlertsElement = document.getElementById("total-alerts");
const highAlertsElement = document.getElementById("high-alerts");
const openAlertsElement = document.getElementById("open-alerts");

const alertsTable = document.getElementById("alerts-table");
const eventsTable = document.getElementById("events-table");

const eventCountElement = document.getElementById("event-count");
const threatSourcesElement = document.getElementById("threat-sources");

const severityFilter = document.getElementById("severity-filter");
const alertStatusFilter = document.getElementById("alert-status-filter");

const eventSearch = document.getElementById("event-search");
const eventUsernameFilter = document.getElementById("event-username-filter");
const eventIpFilter = document.getElementById("event-ip-filter");
const eventTypeFilter = document.getElementById("event-type-filter");
const eventStartTime = document.getElementById("event-start-time");
const eventEndTime = document.getElementById("event-end-time");

const applyEventFiltersButton =
    document.getElementById("apply-event-filters");

const resetEventFiltersButton =
    document.getElementById("reset-event-filters");

const previousPageButton =
    document.getElementById("events-prev-page");

const nextPageButton =
    document.getElementById("events-next-page");

const eventsPaginationInfo =
    document.getElementById("events-pagination-info");

const eventsPageNumber =
    document.getElementById("events-page-number");

const alertsCountElement =
    document.getElementById("alerts-count");

const eventModal = document.getElementById("event-modal");
const alertModal = document.getElementById("alert-modal");

const eventDetailsContent =
    document.getElementById("event-details-content");

const alertDetailsContent =
    document.getElementById("alert-details-content");

const systemStatusElement =
    document.getElementById("system-status");

const databaseStatusElement =
    document.getElementById("database-status");


// ==========================================
// APPLICATION STATE
// ==========================================

let currentEventsPage = 1;
let hasNextEventsPage = false;

let isRefreshing = false;


// ==========================================
// API REQUEST
// ==========================================

async function fetchAPI(endpoint) {

    const response = await fetch(`${API_BASE_URL}${endpoint}`);

    let data;

    try {
        data = await response.json();
    }
    catch {
        data = null;
    }

    if (!response.ok) {

        const message =
            data?.detail || `API Error: ${response.status}`;

        throw new Error(message);
    }

    return data;
}


// ==========================================
// HELPER FUNCTIONS
// ==========================================

function escapeHTML(value) {

    return String(value ?? "").replace(/[&<>"']/g, character => {

        const entities = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        };

        return entities[character];
    });
}


function formatDate(dateString) {

    if (!dateString) return "-";

    const date = new Date(dateString);

    if (Number.isNaN(date.getTime())) {
        return "-";
    }

    return date.toLocaleString();
}


function formatJSON(value) {

    if (value === null || value === undefined) {
        return "-";
    }

    if (typeof value === "string") {
        return value;
    }

    return JSON.stringify(value, null, 2);
}


function getSeverityClass(severity) {

    switch (String(severity ?? "").toUpperCase()) {

        case "HIGH":
            return "severity-high";

        case "MEDIUM":
            return "severity-medium";

        case "LOW":
            return "severity-low";

        default:
            return "";
    }
}


function getStatusClass(status) {

    switch (String(status ?? "").toUpperCase()) {

        case "OPEN":
            return "status-open";

        case "CLOSED":
            return "status-closed";

        default:
            return "";
    }
}


function showLoading(element, message, colspan = 1) {

    element.innerHTML = `
        <tr>
            <td colspan="${colspan}" class="loading">
                ${escapeHTML(message)}
            </td>
        </tr>
    `;
}


function showError(element, message, colspan = 1) {

    element.innerHTML = `
        <tr>
            <td colspan="${colspan}" class="error-state">
                ${escapeHTML(message)}
            </td>
        </tr>
    `;
}


function buildQueryString(filters) {

    const params = new URLSearchParams();

    Object.entries(filters).forEach(([key, value]) => {

        if (value !== null && value !== undefined && value !== "") {
            params.append(key, value);
        }

    });

    return params.toString();
}


function detailItem(label, value) {

    return `
        <div class="detail-item">

            <span class="detail-label">
                ${escapeHTML(label)}
            </span>

            <span class="detail-value">
                ${escapeHTML(value ?? "-")}
            </span>

        </div>
    `;
}


function detailCode(label, value) {

    return `
        <div class="detail-section">

            <h3>${escapeHTML(label)}</h3>

            <pre class="detail-code">${escapeHTML(
                formatJSON(value)
            )}</pre>

        </div>
    `;
}


// ==========================================
// HEALTH CHECK
// ==========================================

async function checkSystemHealth() {

    try {

        const health = await fetchAPI("/health");

        systemStatusElement.textContent = "System Online";

        databaseStatusElement.textContent =
            health.database === "connected"
                ? "Database Connected"
                : "Database Disconnected";

    }
    catch (error) {

        systemStatusElement.textContent = "System Offline";
        databaseStatusElement.textContent = "API Unavailable";

        console.error("Health Check Error:", error);
    }
}


// ==========================================
// DASHBOARD STATISTICS
// ==========================================

async function loadStatistics() {

    try {

        const stats = await fetchAPI("/dashboard/stats");

        totalEventsElement.textContent = stats.total_events ?? 0;
        totalAlertsElement.textContent = stats.total_alerts ?? 0;

        highAlertsElement.textContent =
            stats.severity?.HIGH ?? 0;

        openAlertsElement.textContent =
            stats.status?.OPEN ?? 0;


        // Events by Type

        renderBarChart(
            "events-type-chart",
            stats.events_by_type,
            "#3b82f6"
        );


        // Alerts by Severity

        renderBarChart(
            "severity-chart",
            stats.severity,
            "#ef4444"
        );


        // Alerts by Status

        renderBarChart(
            "status-chart",
            stats.status,
            "#10b981"
        );

    }
    catch (error) {

        console.error("Statistics Error:", error);
    }
}


// ==========================================
// SECURITY ALERTS
// ==========================================

async function loadAlerts() {

    try {

        const query = buildQueryString({

            severity: severityFilter.value,

            status: alertStatusFilter.value,

            limit: 500

        });

        const alerts = await fetchAPI(
            `/alerts?${query}`
        );

        alertsTable.innerHTML = "";

        alertsCountElement.textContent =
            `${alerts.length} Alerts`;


        if (alerts.length === 0) {

            alertsTable.innerHTML = `
                <tr>
                    <td colspan="7" class="empty-state">
                        No security alerts found.
                    </td>
                </tr>
            `;

            return alerts;
        }


        alerts.forEach(alert => {

            const row = document.createElement("tr");

            row.innerHTML = `

                <td>
                    ${escapeHTML(alert.alert_type)}
                </td>

                <td class="ip-address">
                    ${escapeHTML(alert.source_ip)}
                </td>

                <td>
                    <span class="severity-badge ${getSeverityClass(alert.severity)}">
                        ${escapeHTML(alert.severity)}
                    </span>
                </td>

                <td>
                    ${escapeHTML(alert.event_count)}
                </td>

                <td>
                    <span class="status-badge ${getStatusClass(alert.status)}">
                        ${escapeHTML(alert.status)}
                    </span>
                </td>

                <td>
                    ${escapeHTML(formatDate(alert.last_seen))}
                </td>

                <td>
                    <button
                        type="button"
                        class="view-button"
                        data-alert-id="${escapeHTML(alert.alert_id)}">
                        Investigate
                    </button>
                </td>

            `;

            alertsTable.appendChild(row);

        });

        return alerts;

    }
    catch (error) {

        console.error("Alerts Error:", error);

        showError(
            alertsTable,
            "Failed to load security alerts.",
            7
        );

        alertsCountElement.textContent = "Unavailable";

        return [];
    }
}


// ==========================================
// SECURITY EVENTS
// ==========================================

function getEventFilters() {

    const filters = {

        search: eventSearch.value.trim(),

        username: eventUsernameFilter.value.trim(),

        source_ip: eventIpFilter.value.trim(),

        event_type: eventTypeFilter.value.trim(),

        start_time: eventStartTime.value
            ? new Date(eventStartTime.value).toISOString()
            : "",

        end_time: eventEndTime.value
            ? new Date(eventEndTime.value).toISOString()
            : ""

    };

    return filters;
}


async function loadEvents() {

    try {

        showLoading(
            eventsTable,
            "Loading security events...",
            7
        );

        const filters = getEventFilters();

        const offset =
            (currentEventsPage - 1) * EVENTS_PAGE_SIZE;


        const query = buildQueryString({

            ...filters,

            limit: EVENTS_PAGE_SIZE + 1,

            offset: offset

        });


        const events = await fetchAPI(
            `/events?${query}`
        );


        // One extra record tells us whether another page exists.

        hasNextEventsPage =
            events.length > EVENTS_PAGE_SIZE;

        const visibleEvents =
            events.slice(0, EVENTS_PAGE_SIZE);


        eventsTable.innerHTML = "";


        if (visibleEvents.length === 0) {

            eventsTable.innerHTML = `
                <tr>
                    <td colspan="7" class="empty-state">
                        No security events found.
                    </td>
                </tr>
            `;

        }


        visibleEvents.forEach(event => {

            const row = document.createElement("tr");

            row.innerHTML = `

                <td>
                    <span class="event-badge">
                        ${escapeHTML(event.event_type)}
                    </span>
                </td>

                <td>
                    ${escapeHTML(event.username || "Unknown")}
                </td>

                <td class="ip-address">
                    ${escapeHTML(event.source_ip || "-")}
                </td>

                <td>
                    ${escapeHTML(event.process || "-")}
                </td>

                <td>
                    ${escapeHTML(event.host || "-")}
                </td>

                <td>
                    ${escapeHTML(formatDate(event.timestamp))}
                </td>

                <td>
                    <button
                        type="button"
                        class="view-button"
                        data-event-id="${escapeHTML(event.event_id)}">
                        Details
                    </button>
                </td>

            `;

            eventsTable.appendChild(row);

        });


        eventCountElement.textContent =
            `${visibleEvents.length} Events`;

        eventsPaginationInfo.textContent =
            `Showing ${visibleEvents.length} events on this page`;

        eventsPageNumber.textContent =
            `Page ${currentEventsPage}`;

        previousPageButton.disabled =
            currentEventsPage === 1;

        nextPageButton.disabled =
            !hasNextEventsPage;

    }
    catch (error) {

        console.error("Events Error:", error);

        showError(
            eventsTable,
            "Failed to load security events.",
            7
        );

        eventCountElement.textContent = "Unavailable";

        eventsPaginationInfo.textContent =
            "Unable to retrieve events";

        previousPageButton.disabled = true;
        nextPageButton.disabled = true;
    }
}


// ==========================================
// EVENT FILTERS
// ==========================================

function applyEventFilters() {

    currentEventsPage = 1;

    const start = eventStartTime.value;
    const end = eventEndTime.value;

    if (start && end && new Date(start) > new Date(end)) {

        alert("Start Time cannot be later than End Time.");

        return;
    }

    loadEvents();
}


function resetEventFilters() {

    eventSearch.value = "";
    eventUsernameFilter.value = "";
    eventIpFilter.value = "";
    eventTypeFilter.value = "";
    eventStartTime.value = "";
    eventEndTime.value = "";

    currentEventsPage = 1;

    loadEvents();
}


// ==========================================
// EVENT PAGINATION
// ==========================================

function goToPreviousEventsPage() {

    if (currentEventsPage <= 1) {
        return;
    }

    currentEventsPage--;

    loadEvents();
}


function goToNextEventsPage() {

    if (!hasNextEventsPage) {
        return;
    }

    currentEventsPage++;

    loadEvents();
}


// ==========================================
// EVENT DETAILS MODAL
// ==========================================

async function openEventDetails(eventId) {

    eventModal.classList.add("active");
    eventModal.setAttribute("aria-hidden", "false");

    eventDetailsContent.innerHTML = `
        <p class="loading">Loading event details...</p>
    `;

    try {

        const event = await fetchAPI(
            `/events/${encodeURIComponent(eventId)}`
        );


        eventDetailsContent.innerHTML = `

            <div class="detail-section">

                <h3>Event Information</h3>

                <div class="detail-grid">

                    ${detailItem("Event ID", event.event_id)}

                    ${detailItem("Event Type", event.event_type)}

                    ${detailItem("Timestamp", formatDate(event.timestamp))}

                    ${detailItem("Created At", formatDate(event.created_at))}

                    ${detailItem("Host", event.host)}

                    ${detailItem("Process", event.process)}

                    ${detailItem("Process ID", event.pid)}

                    ${detailItem("Username", event.username)}

                    ${detailItem("Source IP", event.source_ip)}

                    ${detailItem("Source Port", event.source_port)}

                </div>

            </div>

            ${detailCode("Event Details", event.details)}

            ${detailCode("Raw Log", event.raw)}

        `;

    }
    catch (error) {

        console.error("Event Details Error:", error);

        eventDetailsContent.innerHTML = `
            <p class="error-state">
                ${escapeHTML(error.message)}
            </p>
        `;
    }
}


// ==========================================
// ALERT INVESTIGATION
// ==========================================

async function openAlertDetails(alertId) {

    alertModal.classList.add("active");
    alertModal.setAttribute("aria-hidden", "false");

    alertDetailsContent.innerHTML = `
        <p class="loading">Loading alert investigation...</p>
    `;

    try {

        const [alert, relatedEvents] = await Promise.all([

            fetchAPI(
                `/alerts/${encodeURIComponent(alertId)}`
            ),

            fetchAPI(
                `/alerts/${encodeURIComponent(alertId)}/events`
            )

        ]);


        let usernames = "-";

        if (Array.isArray(alert.target_usernames)) {
            usernames = alert.target_usernames.join(", ") || "-";
        }


        let relatedEventsHTML = "";


        if (relatedEvents.length === 0) {

            relatedEventsHTML = `
                <tr>
                    <td colspan="5" class="empty-state">
                        No related events found.
                    </td>
                </tr>
            `;

        }
        else {

            relatedEventsHTML = relatedEvents.map(event => `

                <tr>

                    <td>
                        ${escapeHTML(event.event_type)}
                    </td>

                    <td>
                        ${escapeHTML(event.username || "-")}
                    </td>

                    <td class="ip-address">
                        ${escapeHTML(event.source_ip || "-")}
                    </td>

                    <td>
                        ${escapeHTML(formatDate(event.timestamp))}
                    </td>

                    <td>
                        <button
                            type="button"
                            class="view-button"
                            data-event-id="${escapeHTML(event.event_id)}">
                            Details
                        </button>
                    </td>

                </tr>

            `).join("");

        }


        alertDetailsContent.innerHTML = `

            <div class="detail-section">

                <h3>Alert Information</h3>

                <div class="detail-grid">

                    ${detailItem("Alert ID", alert.alert_id)}

                    ${detailItem("Rule ID", alert.rule_id)}

                    ${detailItem("Rule Name", alert.rule_name)}

                    ${detailItem("Alert Type", alert.alert_type)}

                    ${detailItem("Severity", alert.severity)}

                    ${detailItem("Status", alert.status)}

                    ${detailItem("Source IP", alert.source_ip)}

                    ${detailItem("Event Count", alert.event_count)}

                    ${detailItem("Window Minutes", alert.window_minutes)}

                    ${detailItem("First Seen", formatDate(alert.first_seen))}

                    ${detailItem("Last Seen", formatDate(alert.last_seen))}

                    ${detailItem("Target Usernames", usernames)}

                </div>

            </div>


            <div class="detail-section">

                <h3>Description</h3>

                <p class="detail-code">
                    ${escapeHTML(alert.description)}
                </p>

            </div>


            <div class="detail-section">

                <h3>Related Security Events (${relatedEvents.length})</h3>

                <div class="table-wrapper">

                    <table class="related-events-table">

                        <thead>
                            <tr>
                                <th>Event Type</th>
                                <th>Username</th>
                                <th>Source IP</th>
                                <th>Timestamp</th>
                                <th>Details</th>
                            </tr>
                        </thead>

                        <tbody>
                            ${relatedEventsHTML}
                        </tbody>

                    </table>

                </div>

            </div>

        `;

    }
    catch (error) {

        console.error("Alert Investigation Error:", error);

        alertDetailsContent.innerHTML = `
            <p class="error-state">
                ${escapeHTML(error.message)}
            </p>
        `;
    }
}


// ==========================================
// MODAL MANAGEMENT
// ==========================================

function closeModal(modalId) {

    const modal = document.getElementById(modalId);

    if (!modal) return;

    modal.classList.remove("active");
    modal.setAttribute("aria-hidden", "true");
}


document.querySelectorAll("[data-close-modal]").forEach(element => {

    element.addEventListener("click", () => {

        closeModal(element.dataset.closeModal);

    });

});


document.addEventListener("keydown", event => {

    if (event.key === "Escape") {

        closeModal("event-modal");
        closeModal("alert-modal");

    }

});


// ==========================================
// TABLE ACTIONS
// ==========================================

alertsTable.addEventListener("click", event => {

    const button = event.target.closest("[data-alert-id]");

    if (!button) return;

    openAlertDetails(button.dataset.alertId);

});


eventsTable.addEventListener("click", event => {

    const button = event.target.closest("[data-event-id]");

    if (!button) return;

    openEventDetails(button.dataset.eventId);

});


alertDetailsContent.addEventListener("click", event => {

    const button = event.target.closest("[data-event-id]");

    if (!button) return;

    closeModal("alert-modal");

    openEventDetails(button.dataset.eventId);

});


// ==========================================
// THREAT SOURCES
// ==========================================

async function loadThreatSources() {

    try {

        const alerts = await fetchAPI("/alerts?limit=500");

        const sourceCounts = {};

        alerts.forEach(alert => {

            const ip = alert.source_ip;

            if (ip) {
                sourceCounts[ip] =
                    (sourceCounts[ip] || 0) + 1;
            }

        });


        const sortedSources = Object.entries(sourceCounts)

            .sort((a, b) => b[1] - a[1])

            .slice(0, 5);


        threatSourcesElement.innerHTML = "";


        if (sortedSources.length === 0) {

            threatSourcesElement.innerHTML = `
                <p class="empty-state">
                    No threat sources detected.
                </p>
            `;

            return;
        }


        sortedSources.forEach(([ip, count]) => {

            const item = document.createElement("div");

            item.className = "threat-item";

            item.innerHTML = `

                <span class="ip-address">
                    ${escapeHTML(ip)}
                </span>

                <span class="threat-count">
                    ${count} Alert(s)
                </span>

            `;

            threatSourcesElement.appendChild(item);

        });

    }
    catch (error) {

        console.error("Threat Sources Error:", error);

        threatSourcesElement.innerHTML = `
            <p class="error-state">
                Failed to load threat sources.
            </p>
        `;
    }
}


// ==========================================
// SECURITY ANALYTICS CHARTS
// ==========================================

function renderBarChart(containerId, data, barColor) {

    const container = document.getElementById(containerId);

    if (!container) return;

    const entries = Object.entries(data || {});


    if (entries.length === 0) {

        container.innerHTML = `
            <div class="chart-empty">
                No data available
            </div>
        `;

        return;
    }


    const maxValue = Math.max(
        ...entries.map(([, value]) => value),
        1
    );


    container.innerHTML = entries.map(([label, value]) => {

        const percentage = (value / maxValue) * 100;

        return `

            <div class="chart-row">

                <span class="chart-label">
                    ${escapeHTML(label)}
                </span>

                <div class="chart-track">

                    <div
                        class="chart-fill"
                        style="width: ${percentage}%; background: ${barColor};">
                    </div>

                </div>

                <span class="chart-value">
                    ${escapeHTML(value)}
                </span>

            </div>

        `;

    }).join("");
}


// ==========================================
// REFRESH DASHBOARD
// ==========================================

async function refreshDashboard() {

    if (isRefreshing) return;

    isRefreshing = true;

    try {

        await Promise.all([

            checkSystemHealth(),

            loadStatistics(),

            loadAlerts(),

            loadEvents(),

            loadThreatSources()

        ]);

        console.log(
            "Sentinel Dashboard Updated:",
            new Date().toLocaleTimeString()
        );

    }
    finally {

        isRefreshing = false;

    }
}


// ==========================================
// EVENT LISTENERS
// ==========================================

severityFilter.addEventListener("change", loadAlerts);

alertStatusFilter.addEventListener("change", loadAlerts);

applyEventFiltersButton.addEventListener(
    "click",
    applyEventFilters
);

resetEventFiltersButton.addEventListener(
    "click",
    resetEventFilters
);

previousPageButton.addEventListener(
    "click",
    goToPreviousEventsPage
);

nextPageButton.addEventListener(
    "click",
    goToNextEventsPage
);


// ==========================================
// INITIALIZE DASHBOARD
// ==========================================

document.addEventListener("DOMContentLoaded", () => {

    refreshDashboard();

    setInterval(
        refreshDashboard,
        REFRESH_INTERVAL
    );

});
