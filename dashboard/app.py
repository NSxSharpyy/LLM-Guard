"""LLM-Guard SOC dashboard with live JSONL telemetry."""


# Make the repository root available for project package imports.
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import socket
from datetime import datetime, time
from zoneinfo import ZoneInfo
from urllib.error import URLError
from urllib.request import urlopen

import altair as alt
import streamlit as st

from dashboard.auth import (
    is_authorized_admin,
    normalize_admin_allowlist,
)

from dashboard.event_reader import JsonlEventTailReader
from dashboard.audit_export import audit_events_to_csv, audit_events_to_json
from dashboard.latency_reader import JsonlLatencyTailReader
from dashboard.event_filters import filter_events
from dashboard.alerts import CanaryTokenAlertTracker, HighSeverityAlertTracker
from dashboard.batch_reader import BatchProgressReader
from dashboard.event_table import SORTABLE_FIELDS, paginate_events, sort_events, status_badge
from dashboard.analytics import action_distribution, hourly_volume, top_rule_counts
from dashboard.rbac_view import render_rbac_policies
from dashboard.api_key_view import render_api_key_management
from telemetry.telemetry_logger import DEFAULT_LOG_PATH


LATENCY_LOG_PATH = Path(
    os.getenv(
        "LATENCY_METRICS_PATH",
        str(Path(DEFAULT_LOG_PATH).with_name("latency_metrics.jsonl")),
    )
)


BATCH_PROGRESS_PATH = Path(
    os.getenv(
        "DAY14_BATCH_PROGRESS_PATH",
        str(Path.home() / ".local" / "state" / "llm-guard-day14" / "batch_progress.json"),
    )
)

PROXY_HEALTH_URL = os.getenv("PROXY_HEALTH_URL", "http://127.0.0.1:8000/healthz")
MOCK_LLM_HEALTH_URL = os.getenv("MOCK_LLM_HEALTH_URL", "http://127.0.0.1:8001/healthz")

STATUS_ICONS = {
    "Healthy": "🟢",
    "Running": "🟢",
    "Starting": "🟡",
    "Offline": "🔴",
    "Unhealthy": "🔴",
    "Unknown": "⚪",
}


def check_proxy():
    """Check the real HTTP health endpoint of the proxy."""
    try:
        with urlopen(PROXY_HEALTH_URL, timeout=2) as response:
            if response.status == 200:
                return "Healthy", "HTTP 200 from proxy health endpoint"
            return "Unhealthy", f"Unexpected HTTP status: {response.status}"
    except (URLError, TimeoutError, OSError) as exc:
        return "Offline", str(exc)[:180]



def check_mock_llm():
    """Check the locally running mock LLM HTTP health endpoint."""
    try:
        with urlopen(MOCK_LLM_HEALTH_URL, timeout=2) as response:
            if response.status == 200:
                return "Healthy", "HTTP 200 from mock LLM health endpoint"
            return "Unhealthy", f"Unexpected HTTP status: {response.status}"
    except (URLError, TimeoutError, OSError) as exc:
        return "Offline", str(exc)[:180]


def check_redis():
    """Check Redis availability using its native PING protocol."""
    host = os.getenv("REDIS_HEALTH_HOST", "redis")
    try:
        port = int(os.getenv("REDIS_HEALTH_PORT", "6379"))
        with socket.create_connection((host, port), timeout=2) as connection:
            connection.sendall(b"*1\r\n$4\r\nPING\r\n")
            response = connection.recv(64)

        if response.startswith(b"+PONG"):
            return "Healthy", "Redis responded to PING."

        return "Unhealthy", f"Unexpected Redis response: {response!r}"[:180]
    except (OSError, ValueError) as exc:
        return "Offline", str(exc)[:180]


def render_service(column, name, state, detail):
    """Render an individual service health indicator."""
    icon = STATUS_ICONS.get(state, "⚪")

    with column:
        st.subheader(name)
        st.markdown(f"### {icon} {state}")
        st.caption(detail)


def render_analytics(snapshot):
    """Render cumulative security analytics from the complete reader snapshot."""
    st.subheader("Visual Security Analytics")

    action_rows = action_distribution(
        snapshot.allowed,
        snapshot.blocked,
    )
    rule_rows = top_rule_counts(snapshot.rule_counts, limit=10)
    hourly_rows = hourly_volume(snapshot.hourly_counts)

    distribution_col, rules_col = st.columns(2)

    with distribution_col:
        st.markdown("#### Allowed vs Blocked Traffic")

        if snapshot.total:
            pie_chart = (
                alt.Chart(alt.Data(values=action_rows))
                .mark_arc(innerRadius=55, outerRadius=110)
                .encode(
                    theta=alt.Theta(
                        field="events",
                        type="quantitative",
                        title="Events",
                    ),
                    color=alt.Color(
                        field="action",
                        type="nominal",
                        title="Action",
                        scale=alt.Scale(
                            domain=["ALLOW", "BLOCK"],
                            range=["#22c55e", "#ef4444"],
                        ),
                    ),
                    tooltip=[
                        alt.Tooltip("action:N", title="Action"),
                        alt.Tooltip("events:Q", title="Events"),
                    ],
                )
                .properties(
                    title="Allowed vs Blocked Traffic",
                    height=280,
                )
            )
            st.altair_chart(pie_chart, width="stretch")
        else:
            st.info("No traffic data is available yet.")

    with rules_col:
        st.markdown("#### Top 10 Triggered Firewall Rules")

        if rule_rows:
            rule_chart = (
                alt.Chart(alt.Data(values=rule_rows))
                .mark_bar(color="#60a5fa")
                .encode(
                    x=alt.X(
                        "events:Q",
                        title="Number of events",
                    ),
                    y=alt.Y(
                        "rule_id:N",
                        title="Firewall rule",
                        axis=alt.Axis(labelLimit=320, labelOverlap=False),
                        sort=alt.SortField(
                            field="events",
                            order="descending",
                        ),
                    ),
                    tooltip=[
                        alt.Tooltip("rule_id:N", title="Rule ID"),
                        alt.Tooltip("events:Q", title="Events"),
                    ],
                )
                .properties(
                    title="Most Frequently Triggered Rules",
                    height=max(280, 34 * len(rule_rows)),
                )
            )
            st.altair_chart(rule_chart, width="stretch")
        else:
            st.info("No firewall-rule data is available yet.")

    st.markdown("#### Hourly Request Volume (UTC)")

    if hourly_rows:
        hourly_chart = (
            alt.Chart(alt.Data(values=hourly_rows))
            .mark_line(
                point=True,
                color="#38bdf8",
            )
            .encode(
                x=alt.X(
                    "hour:T",
                    title="Hour (UTC)",
                    scale=alt.Scale(type="utc"),
                    axis=alt.Axis(format="%b %d %H:%M", labelAngle=-35),
                ),
                y=alt.Y(
                    "events:Q",
                    title="Number of requests",
                ),
                tooltip=[
                    alt.Tooltip(
                        "hour:T",
                        title="Hour (UTC)",
                        format="%Y-%m-%d %H:%M",
                    ),
                    alt.Tooltip("events:Q", title="Requests"),
                ],
            )
            .properties(
                title="Request Volume by Hour",
                height=300,
            )
        )
        st.altair_chart(hourly_chart, width="stretch")
    else:
        st.info("No hourly request data is available yet.")


st.set_page_config(
    page_title="LLM-Guard | SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Day 27: dark SOC dashboard theme and responsive presentation.
st.markdown(
    """
    <style>
    .stApp {
        background: #0b1220;
    }

    [data-testid="stAppViewContainer"] {
        background:
            radial-gradient(ellipse at 15% 0%, rgba(30, 64, 110, 0.20), transparent 42%),
            #0b1220;
        color: #e5edf7;
    }

    [data-testid="stHeader"] {
        background: rgba(11, 18, 32, 0.88);
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #111f33 0%, #0c1626 100%);
        border-right: 1px solid #26364d;
    }

    .block-container {
        max-width: 1600px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    h1, h2, h3 {
        color: #f1f5fb;
        letter-spacing: -0.025em;
        font-weight: 650;
    }

    [data-testid="stCaptionContainer"] {
        color: #91a4bd;
    }

    [data-testid="stMetric"] {
        background: linear-gradient(145deg, #14243a, #101c2e);
        border: 1px solid #2a3c55;
        border-radius: 14px;
        padding: 16px 18px;
        box-shadow: 0 8px 22px rgba(0, 0, 0, 0.16);
        min-height: 112px;
    }

    [data-testid="stMetricLabel"] {
        color: #a9bad0;
        font-weight: 600;
    }

    [data-testid="stMetricValue"] {
        color: #f8fafc;
        font-weight: 700;
    }

    [data-testid="stTabs"] [role="tablist"] {
        gap: 8px;
        border-bottom: 1px solid #293a51;
    }

    [data-testid="stTabs"] button[role="tab"] {
        color: #a9bad0;
        border-radius: 9px 9px 0 0;
        padding: 10px 14px;
    }

    [data-testid="stTabs"] button[aria-selected="true"] {
        color: #7dd3fc;
        border-bottom: 2px solid #38bdf8;
    }

    .stButton > button,
    .stDownloadButton > button {
        border-radius: 10px;
        border: 1px solid #354b67;
        font-weight: 600;
        transition: border-color 120ms ease;
    }

    .stButton > button:hover,
    .stDownloadButton > button:hover {
        border-color: #38bdf8;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #293a51;
        border-radius: 12px;
        overflow: hidden;
    }

    [data-testid="stSelectbox"] div[data-baseweb="select"] > div,
    [data-testid="stTextInput"] input,
    [data-testid="stDateInput"] input,
    [data-testid="stTimeInput"] input,
    [data-testid="stTextArea"] textarea {
        background-color: #14243a !important;
        color: #e5edf7 !important;
        border-color: #354b67 !important;
        border-radius: 9px !important;
    }

    [data-testid="stTabs"] button[role="tab"][aria-selected="true"] {
        color: #7dd3fc !important;
        border-bottom: 2px solid #38bdf8 !important;
    }

    [data-testid="stAlert"] {
        border-radius: 12px;
    }

    @media (max-width: 768px) {
        .block-container {
            padding: 1rem 0.8rem 2rem;
        }

        [data-testid="stMetric"] {
            padding: 12px;
            min-height: 96px;
        }

        [data-testid="stMetricValue"] {
            font-size: 1.35rem;
        }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Day 24: require Google OIDC authentication and explicit admin authorization.
try:
    admin_allowlist = normalize_admin_allowlist(
        st.secrets["dashboard"]["admin_emails"]
    )
except Exception:
    st.error(
        "Dashboard authentication is not configured correctly. "
        "Contact the dashboard administrator."
    )
    st.stop()

if not st.user.is_logged_in:
    st.title("🛡️ LLM-Guard SOC Dashboard")
    st.info("Sign in with your approved Google administrator account.")
    st.button(
        "Sign in with Google",
        on_click=st.login,
        type="primary",
    )
    st.stop()

signed_in_email = st.user.get("email")
email_verified = st.user.get("email_verified")

if not is_authorized_admin(
    signed_in_email,
    email_verified,
    admin_allowlist,
):
    st.title("🛡️ LLM-Guard SOC Dashboard")
    st.error(
        "Access denied. This Google account is not an approved "
        "dashboard administrator."
    )
    st.button("Sign out", on_click=st.logout)
    st.stop()

st.title("🛡️ LLM-Guard SOC Dashboard")
st.caption("AI Security Posture Management | Security Operations Center")

overview_tab, policies_tab, api_keys_tab = st.tabs([
    "Live Security Overview",
    "RBAC & Policies",
    "Client API Keys",
])

st.sidebar.title("LLM-Guard")
st.sidebar.caption("Security Operations Dashboard")
st.sidebar.caption(f"Signed in as {signed_in_email}")
st.sidebar.button("Sign out", on_click=st.logout, key="dashboard_logout")
st.sidebar.markdown("---")
st.sidebar.markdown("**Workspace navigation**")
st.sidebar.caption(
    "Use the tabs above to switch between Live Security Overview, "
    "RBAC & Policies, and Client API Keys."
)
st.sidebar.info(
    "Live telemetry is read from the local JSONL security event stream. "
    "The dashboard refreshes this panel every two seconds."
)


st.sidebar.markdown("---")
st.sidebar.subheader("Detection Controls")

st.sidebar.slider(
    "ML Detection Sensitivity",
    min_value=0.50,
    max_value=0.95,
    value=0.75,
    step=0.05,
    help=(
        "Higher values increase detection sensitivity. This currently changes "
        "the dashboard control only; proxy-side tuning awaits the M1 "
        "reload-config API integration."
    ),
    key="ml_detection_sensitivity",
)

st.sidebar.toggle(
    "Strict Mode",
    value=False,
    help=(
        "This is currently a dashboard-side setting. It does not change "
        "proxy enforcement until the M1 configuration integration is available."
    ),
    key="strict_mode",
)



# Keep one reader per Streamlit browser session so file offsets and
# cumulative counters survive periodic fragment reruns.
if "event_reader" not in st.session_state:
    st.session_state.event_reader = JsonlEventTailReader(
        path=DEFAULT_LOG_PATH,
        max_recent=100,
    )

if "latency_reader" not in st.session_state:
    st.session_state.latency_reader = JsonlLatencyTailReader(
        path=LATENCY_LOG_PATH,
        max_samples=500,
    )

if "day14_batch_reader" not in st.session_state:
    st.session_state.day14_batch_reader = BatchProgressReader(
        path=BATCH_PROGRESS_PATH,
    )


if "alert_tracker" not in st.session_state:
    st.session_state.alert_tracker = HighSeverityAlertTracker()

if "canary_alert_tracker" not in st.session_state:
    st.session_state.canary_alert_tracker = CanaryTokenAlertTracker()


def poll_security_events():
    """Poll telemetry and pass new events to both alert trackers."""
    snapshot = st.session_state.event_reader.poll()
    st.session_state.alert_tracker.ingest(snapshot.new_events)
    st.session_state.canary_alert_tracker.ingest(snapshot.new_events)
    return snapshot


# Establish the initial reader baseline without alerting on historical records.
def poll_latency_metrics():
    """Poll the independent proxy latency JSONL sidecar."""
    return st.session_state.latency_reader.poll()


def poll_day14_batch():
    """Poll the separate Day 14 batch progress file."""
    return st.session_state.day14_batch_reader.poll()


filter_initial_snapshot = poll_security_events()

# Restore retained canary alerts without replaying historical popups.
st.session_state.canary_alert_tracker.seed(
    filter_initial_snapshot.recent_events
)

recent_datetimes = [
    datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    ).astimezone(ZoneInfo("Asia/Kolkata"))
    for event in filter_initial_snapshot.recent_events
]

if recent_datetimes:
    default_start_date = min(recent_datetimes).date()
    default_end_date = max(recent_datetimes).date()
else:
    default_start_date = datetime.now().astimezone().date()
    default_end_date = default_start_date

local_timezone = ZoneInfo("Asia/Kolkata")

st.sidebar.divider()
st.sidebar.subheader("Event Search & Filters")
st.sidebar.caption(
    "Filters apply to the latest 100 validated events. "
    "Global KPIs and charts remain unfiltered."
)

filter_rule_id = st.sidebar.text_input(
    "Firewall Rule ID",
    placeholder="Search rule ID",
    key="event_filter_rule_id",
)

filter_client_ip = st.sidebar.text_input(
    "Client IP (exact match)",
    placeholder="e.g. 192.0.2.10",
    key="event_filter_client_ip",
)

filter_user_id = st.sidebar.text_input(
    "User ID",
    placeholder="Search user ID",
    key="event_filter_user_id",
)

severity_label = st.sidebar.selectbox(
    "Severity",
    options=["All", "High", "Other"],
    index=0,
    key="event_filter_severity",
)

st.sidebar.caption(
    "High = BLOCK with ML score above 0.90. "
    "Other = events not meeting that rule. "
    "This follows the existing telemetry audit policy."
)

filter_date_enabled = st.sidebar.checkbox(
    "Enable date/time range",
    value=False,
    key="event_filter_date_enabled",
)

filter_start_datetime = None
filter_end_datetime = None

if filter_date_enabled:
    filter_start_date = st.sidebar.date_input(
        "Start date (IST)",
        value=default_start_date,
        key="event_filter_start_date",
    )
    filter_start_time = st.sidebar.time_input(
        "Start time (IST)",
        value=time(0, 0),
        key="event_filter_start_time",
    )

    filter_end_date = st.sidebar.date_input(
        "End date (IST)",
        value=default_end_date,
        key="event_filter_end_date",
    )
    filter_end_time = st.sidebar.time_input(
        "End time (IST)",
        value=time(23, 59, 59),
        key="event_filter_end_time",
    )

    filter_start_datetime = datetime.combine(
        filter_start_date,
        filter_start_time,
    ).replace(tzinfo=local_timezone)

    filter_end_datetime = datetime.combine(
        filter_end_date,
        filter_end_time,
    ).replace(
        tzinfo=local_timezone,
        microsecond=999999,
    )


def render_latency_metrics(snapshot):
    """Render comparable unary latency KPIs and separate streaming telemetry."""
    st.subheader("Latency Monitoring")

    if not snapshot.available:
        st.info(
            "Latency metrics are not available yet. "
            "Start the proxy with latency instrumentation enabled."
        )
        return

    firewall_value = (
        f"{snapshot.firewall_avg_ms:.2f} ms"
        if snapshot.firewall_avg_ms is not None
        else "—"
    )
    upstream_value = (
        f"{snapshot.upstream_avg_ms:.2f} ms"
        if snapshot.upstream_avg_ms is not None
        else "—"
    )

    firewall_col, upstream_col = st.columns(2)

    firewall_col.metric(
        "Firewall Inspection Latency",
        firewall_value,
        help=(
            "Average proxy processing time before upstream dispatch, "
            "for successful unary requests only."
        ),
    )
    upstream_col.metric(
        "Upstream LLM Latency",
        upstream_value,
        help=(
            "Average upstream full-response time for the same successful "
            "unary requests used by the firewall KPI."
        ),
    )

    st.caption(
        f"Unary comparison sample count: {snapshot.unary_sample_count}. "
        f"Metrics use the most recent {len(snapshot.recent_samples)} "
        "accepted latency records (maximum 500)."
    )

    if snapshot.unary_sample_count:
        chart_data = [
            {
                "component": "Firewall inspection",
                "latency_ms": snapshot.firewall_avg_ms,
            },
            {
                "component": "Upstream LLM",
                "latency_ms": snapshot.upstream_avg_ms,
            },
        ]

        latency_chart = (
            alt.Chart(alt.Data(values=chart_data))
            .mark_bar()
            .encode(
                x=alt.X("latency_ms:Q", title="Average latency (ms)"),
                y=alt.Y(
                    "component:N",
                    title=None,
                    sort=["Firewall inspection", "Upstream LLM"],
                ),
                tooltip=[
                    alt.Tooltip("component:N", title="Component"),
                    alt.Tooltip(
                        "latency_ms:Q",
                        title="Average latency",
                        format=".2f",
                    ),
                ],
            )
            .properties(
                title="Firewall vs Upstream Latency — Unary Requests",
                height=170,
            )
        )
        st.altair_chart(latency_chart, width="stretch")
    else:
        st.info(
            "No completed unary requests are available for the latency "
            "comparison yet."
        )

    streaming_value = (
        f"{snapshot.streaming_avg_ms:.2f} ms"
        if snapshot.streaming_avg_ms is not None
        else "—"
    )
    stream_col, stream_info_col = st.columns([1, 2])

    stream_col.metric(
        "Streaming Full-Response Latency",
        streaming_value,
        help=(
            "Average completed streaming response duration. "
            "Kept separate from unary upstream latency."
        ),
    )
    stream_info_col.caption(
        f"Completed streams: {snapshot.streaming_sample_count} · "
        f"Blocked before forwarding: {snapshot.blocked_sample_count} · "
        f"Interrupted streams: {snapshot.interrupted_sample_count} · "
        f"Malformed latency records: {snapshot.malformed}"
    )



def render_day14_batch_panel(snapshot):
    """Render isolated Day 14 evaluation progress."""
    st.subheader("Day 14 — Attack Batch Evaluation")

    if not snapshot.available or snapshot.data is None:
        st.info(snapshot.message)
        return

    data = snapshot.data

    st.caption(
        f"Batch: `{data['batch_id']}` · "
        f"Source: {data['source'].upper()} · "
        f"Status: **{data['status'].upper()}** · "
        f"Updated: {data['updated_at']}"
    )

    if data["source"] == "synthetic":
        st.warning(
            "Synthetic evaluation only. These results are not "
            "M5's real-world Red Team Simulator dataset."
        )

    st.progress(
        min(1.0, max(0.0, data["completion_pct"] / 100.0)),
        text=(
            f"{data['completed_total']:,} / "
            f"{data['expected_total']:,} requests completed "
            f"({data['completion_pct']:.1f}%)"
        ),
    )

    def metric_value(value, suffix=""):
        return f"{value:.2f}{suffix}" if value is not None else "—"

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Attack Detection",
        metric_value(data["attack_detection_rate_pct"], "%"),
        help="Percentage of attack requests detected in this evaluation batch.",
    )
    col2.metric(
        "Correct Rule Match",
        metric_value(data["attack_rule_match_rate_pct"], "%"),
        help="Percentage of detected attacks assigned to the expected firewall rule.",
    )
    col3.metric(
        "Benign False-Positive Rate",
        metric_value(data["benign_false_positive_rate_pct"], "%"),
        help="Percentage of benign control requests incorrectly flagged as attacks.",
    )
    col4.metric(
        "Evaluation Errors",
        data["error_count"],
        help="Number of requests that produced evaluation errors.",
    )

    col5, col6, col7, col8 = st.columns(4)

    col5.metric(
        "Requests Completed",
        f"{data['completed_total']:,}",
        help="Total requests completed in this evaluation batch.",
    )
    col6.metric(
        "Throughput",
        f"{data['requests_per_second']:.2f} req/s",
        help="Measured evaluation throughput in requests per second.",
    )
    col7.metric(
        "Average Latency",
        metric_value(data["latency_avg_ms"], " ms"),
        help="Average measured latency for the evaluation batch.",
    )
    col8.metric(
        "P95 Latency",
        metric_value(data["latency_p95_ms"], " ms"),
        help="95th-percentile measured latency for the evaluation batch.",
    )

    category_rows = [
        {
            "Category": category,
            "Completed": stats["completed"],
            "Blocked": stats["blocked"],
            "Correct Rule": stats["correct_rule_matches"],
            "Missed": stats["missed"],
            "Errors": stats["errors"],
        }
        for category, stats in data["category_stats"].items()
    ]

    if category_rows:
        st.markdown("#### Attack Category Breakdown")
        st.dataframe(
            category_rows,
            hide_index=True,
            width="stretch",
        )

    st.caption(
        f"Attacks: {data['completed_attacks']:,}/"
        f"{data['expected_attacks']:,} · "
        f"Benign controls: {data['completed_benign']:,}/"
        f"{data['expected_benign']:,} · "
        f"Wrong-rule blocks: {data['wrong_rule_blocks']:,} · "
        f"Missed attacks: {data['attack_missed']:,}"
    )


@st.fragment(run_every="2s")
def render_live_telemetry():
    """Poll the log and refresh telemetry metrics and the event table."""
    snapshot = poll_security_events()
    latency_snapshot = poll_latency_metrics()
    batch_snapshot = poll_day14_batch()

    render_day14_batch_panel(batch_snapshot)

    alert_tracker = st.session_state.alert_tracker
    canary_alert_tracker = st.session_state.canary_alert_tracker

    # Canary notifications are independent of generic high-severity alerts.
    for event in canary_alert_tracker.consume_notifications():
        st.toast(
            f"CANARY TOKEN EXFILTRATION DETECTED: {event['rule_id']} "
            f"(confidence {float(event['ml_score']) * 100:.1f}%)",
            icon="🚨",
            duration="long",
        )

    if canary_alert_tracker.alerts:
        st.subheader("🚨 Canary-Token Exfiltration Alerts")

        if st.button(
            "Dismiss canary alerts",
            key="dismiss_canary_alerts",
        ):
            canary_alert_tracker.clear()

        for event in list(canary_alert_tracker.alerts):
            st.error(
                "**CANARY TOKEN EXFILTRATION DETECTED**\n\n"
                f"**Rule:** {event['rule_id']}  |  "
                f"**Confidence:** {float(event['ml_score']) * 100:.1f}%\n\n"
                f"**Client IP:** {event['client_ip']}  |  "
                f"**User:** {event['user_id']} ({event['user_role']})\n\n"
                f"**Action:** {event['action']}  |  "
                f"**Timestamp:** {event['timestamp']}\n\n"
                f"**Trace ID:** `{event['trace_id']}`",
                icon="🚨",
            )

    # Toast notifications are consumed once; persistent banners remain visible.
    for event in alert_tracker.consume_notifications():
        st.toast(
            f"High-severity attack: {event['rule_id']} "
            f"(confidence {float(event['ml_score']) * 100:.1f}%)",
            icon="🚨",
            duration="long",
        )

    if alert_tracker.alerts:
        st.subheader("🚨 High-Severity Threat Alerts")

        if st.button("Dismiss visible alerts", key="dismiss_threat_alerts"):
            alert_tracker.clear()

        for event in list(alert_tracker.alerts):
            st.error(
                "**HIGH-SEVERITY ATTACK DETECTED**\n\n"
                f"**Rule:** {event['rule_id']}  |  "
                f"**Confidence:** {float(event['ml_score']) * 100:.1f}%\n\n"
                f"**Client IP:** {event['client_ip']}  |  "
                f"**User:** {event['user_id']} ({event['user_role']})\n\n"
                f"**Timestamp:** {event['timestamp']}\n\n"
                f"**Trace ID:** `{event['trace_id']}`",
                icon="🚨",
            )

    total_col, allowed_col, blocked_col, malformed_col = st.columns(4)

    if snapshot.available:
        total_value = snapshot.total
        allowed_value = snapshot.allowed
        blocked_value = snapshot.blocked
        malformed_value = snapshot.malformed
    else:
        total_value = "—"
        allowed_value = "—"
        blocked_value = "—"
        malformed_value = "—"

    total_col.metric(
        "Total Events",
        total_value,
        help="Total validated security events recorded by the telemetry reader.",
    )
    allowed_col.metric(
        "Allowed Events",
        allowed_value,
        help="Validated events with action ALLOW.",
    )
    blocked_col.metric(
        "Blocked Events",
        blocked_value,
        help="Validated events with action BLOCK.",
    )
    malformed_col.metric(
        "Malformed Records",
        malformed_value,
        help="Records rejected because they were malformed or failed schema validation.",
    )

    st.caption(snapshot.message)
    st.caption(f"Telemetry source: `{DEFAULT_LOG_PATH}`")
    render_latency_metrics(latency_snapshot)

    if snapshot.available and snapshot.total:
        render_analytics(snapshot)

    if not snapshot.available:
        st.info(
            "The security event log is not available yet. "
            "Start the telemetry producer to create it."
        )
    elif not snapshot.recent_events:
        st.info("No valid security events have been recorded yet.")
    else:
        st.subheader("Security Event Table")

        # Sorting and page-size controls.
        sort_col, order_col, size_col = st.columns([2, 1, 1])

        with sort_col:
            sort_label = st.selectbox(
                "Sort by",
                options=list(SORTABLE_FIELDS.keys()),
                help="Choose the event field used to sort the current result set.",
                key="event_table_sort_by",
            )

        with order_col:
            sort_order = st.selectbox(
                "Order",
                options=["Descending", "Ascending"],
                help="Choose the sort direction.",
                key="event_table_sort_order",
            )

        with size_col:
            page_size = st.selectbox(
                "Rows per page",
                options=[10, 25, 50],
                help="Number of event rows displayed on each page.",
                key="event_table_page_size",
            )

        sort_field = SORTABLE_FIELDS[sort_label]
        descending = sort_order == "Descending"

        severity_value = {
            "All": "ALL",
            "High": "HIGH",
            "Other": "OTHER",
        }[severity_label]

        filter_signature = (
            filter_rule_id.strip(),
            filter_client_ip.strip(),
            filter_user_id.strip(),
            severity_value,
            filter_date_enabled,
            filter_start_datetime,
            filter_end_datetime,
        )

        # Reset pagination when filters, sorting or page size change.
        view_signature = (
            sort_field,
            descending,
            page_size,
            filter_signature,
        )

        if st.session_state.get("event_table_view_signature") != view_signature:
            st.session_state["event_table_view_signature"] = view_signature
            st.session_state["event_table_page"] = 1

        try:
            filtered_events = filter_events(
                snapshot.recent_events,
                rule_id=filter_rule_id,
                client_ip=filter_client_ip,
                user_id=filter_user_id,
                severity=severity_value,
                start_datetime=filter_start_datetime,
                end_datetime=filter_end_datetime,
            )
        except ValueError as exc:
            st.sidebar.error(str(exc))
            filtered_events = []

        sorted_events = sort_events(
            filtered_events,
            sort_by=sort_field,
            descending=descending,
        )

        # Export the complete filtered result, not only the current page.
        export_csv = audit_events_to_csv(sorted_events)
        export_json = audit_events_to_json(sorted_events)
        export_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        st.caption(
            f"Export includes all {len(sorted_events)} matching events "
            "across all pages."
        )

        export_csv_col, export_json_col = st.columns(2)

        with export_csv_col:
            st.download_button(
                label="Download filtered audit logs (CSV)",
                data=export_csv,
                file_name=f"llm_guard_audit_logs_{export_timestamp}.csv",
                mime="text/csv",
                key="audit_logs_download_csv",
                use_container_width=True,
            )

        with export_json_col:
            st.download_button(
                label="Download filtered audit logs (JSON)",
                data=export_json,
                file_name=f"llm_guard_audit_logs_{export_timestamp}.json",
                mime="application/json",
                key="audit_logs_download_json",
                use_container_width=True,
            )

        st.caption(
            f"{len(filtered_events)} matching events out of "
            f"{len(snapshot.recent_events)} recent validated events."
        )

        total_items = len(sorted_events)
        total_pages = max(
            1,
            (total_items + page_size - 1) // page_size,
        )

        current_page = int(
            st.session_state.get("event_table_page", 1)
        )
        current_page = min(max(current_page, 1), total_pages)

        # Pagination controls.
        previous_col, page_col, next_col = st.columns([1, 1, 1])

        if previous_col.button(
            "← Previous",
            disabled=current_page <= 1,
            key="event_table_previous",
        ):
            current_page -= 1

        if next_col.button(
            "Next →",
            disabled=current_page >= total_pages,
            key="event_table_next",
        ):
            current_page += 1

        st.session_state["event_table_page"] = current_page
        page_col.markdown(
            f"**Page {current_page} of {total_pages}**"
        )

        page_events, current_page, total_pages = paginate_events(
            sorted_events,
            page=current_page,
            page_size=page_size,
        )

        st.session_state["event_table_page"] = current_page

        if total_items:
            start_item = (current_page - 1) * page_size + 1
            end_item = min(current_page * page_size, total_items)

            st.caption(
                f"Showing {start_item}–{end_item} of {total_items} "
                "matching events in the recent-event window."
            )
        else:
            st.info("No events match the selected filters.")

        # Presentation-only rows. Original SIEM events remain unchanged.
        display_rows = []

        for event in page_events:
            display_rows.append(
                {
                    "Timestamp": event["timestamp"],
                    "Trace ID": event["trace_id"],
                    "Client IP": event["client_ip"],
                    "User": event["user_id"],
                    "Role": event["user_role"],
                    "Status": status_badge(event["action"]),
                    "Rule ID": event["rule_id"],
                    "ML Score": event["ml_score"],
                    "Latency (ms)": event["latency_ms"],
                }
            )

        if display_rows:
            st.dataframe(
                display_rows,
                hide_index=True,
                width="stretch",
                height=480,
            )

    if snapshot.malformed:
        st.warning(
            f"{snapshot.malformed} malformed or schema-invalid "
            "records were skipped."
        )


with overview_tab:
    st.header("Security Overview")
    render_live_telemetry()

    st.divider()

    st.header("System Health")

    proxy_state, proxy_detail = check_proxy()
    redis_state, redis_detail = check_redis()
    mock_state, mock_detail = check_mock_llm()

    health_col1, health_col2, health_col3 = st.columns(3)

    render_service(health_col1, "Proxy", proxy_state, proxy_detail)
    render_service(health_col2, "Redis", redis_state, redis_detail)
    render_service(health_col3, "Mock LLM", mock_state, mock_detail)

    st.divider()

    checked_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    st.caption(f"Health checks last performed: {checked_at}")
    st.caption(
        "LLM-Guard | Member 6 — DevOps, SIEM Logging and SOC Dashboard"
    )

with policies_tab:
    render_rbac_policies()

with api_keys_tab:
    render_api_key_management()
