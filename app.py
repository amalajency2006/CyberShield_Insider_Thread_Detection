%%writefile /content/CyberShield_Website/app.py

import os
import html
import joblib
import gradio as gr
import pandas as pd
import matplotlib.pyplot as plt
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

# -------------------- MODEL SETUP --------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL = joblib.load(os.path.join(BASE_DIR, "insider_threat_model.pkl"))
SCALER = joblib.load(os.path.join(BASE_DIR, "insider_threat_scaler.pkl"))

FEATURES = [
    "total_logins",
    "total_logoffs",
    "after_hours_logins",
    "unique_pcs",
    "active_days",
    "after_hours_ratio"
]

ADMIN_USERNAME = os.environ.get("CYBERSHIELD_ADMIN", "admin")
ADMIN_PASSWORD = os.environ.get("CYBERSHIELD_PASSWORD", "CyberShield@123")

# -------------------- PREMIUM DARK DESIGN --------------------

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

.gradio-container {
    background: #080d18 !important;
    color: #e8edf7 !important;
    font-family: Inter, sans-serif !important;
    max-width: 1550px !important;
}
body {
    background: #080d18 !important;
}
#hero {
    background: linear-gradient(120deg,#111a31,#21123c);
    border: 1px solid #344267;
    border-radius: 20px;
    padding: 30px;
    text-align: center;
    margin-bottom: 20px;
}
#hero h1 {
    color: #a78bfa;
    font-size: 40px;
    font-weight: 800;
    margin: 0;
}
#hero p {
    color: #aab6ce;
    letter-spacing: 2px;
}
.metric {
    background: linear-gradient(145deg,#151e33,#101728);
    border: 1px solid #293957;
    border-radius: 15px;
    padding: 18px;
    min-height: 105px;
}
.metric small {
    color: #9aa9c4;
    letter-spacing: 1px;
}
.metric h2 {
    color: white;
    font-size: 30px;
    margin: 8px 0 0;
}
.metric.normal {
    border-color: #176b58;
}
.metric.normal h2 {
    color: #42d6a0;
}
.metric.suspicious {
    border-color: #813c58;
}
.metric.suspicious h2 {
    color: #ff718f;
}
.note {
    background: #111a2c;
    border-left: 4px solid #8b5cf6;
    padding: 16px;
    border-radius: 9px;
    color: #c4cee0;
}
button.primary {
    background: linear-gradient(90deg,#6d45dc,#9333ea) !important;
    border: none !important;
}
h2, h3 {
    color: #c4b5fd !important;
}
"""

# -------------------- GRAPH HELPERS --------------------

def make_plot(values, labels, title):
    fig, ax = plt.subplots(figsize=(7, 4))
    fig.patch.set_facecolor("#111827")
    ax.set_facecolor("#111827")

    if len(values) > 0:
        ax.bar(labels, values)

    ax.set_title(title, color="white")
    ax.tick_params(axis="x", colors="white", rotation=15)
    ax.tick_params(axis="y", colors="white")
    ax.spines["bottom"].set_color("#64748b")
    ax.spines["left"].set_color("#64748b")
    fig.tight_layout()
    return fig


def make_pie(normal, suspicious):
    fig, ax = plt.subplots(figsize=(6, 4))
    fig.patch.set_facecolor("#111827")
    ax.set_facecolor("#111827")

    ax.pie(
        [normal, suspicious],
        labels=["Normal", "Suspicious"],
        autopct="%1.1f%%",
        startangle=90
    )

    ax.set_title("Employee Detection Overview", color="white")
    fig.tight_layout()
    return fig


def make_daily_plot(daily):
    fig, ax = plt.subplots(figsize=(8, 4))
    fig.patch.set_facecolor("#111827")
    ax.set_facecolor("#111827")

    if not daily.empty:
        ax.plot(daily["Date"].astype(str), daily["Logins"], marker="o")
        ax.tick_params(axis="x", rotation=30, colors="white")
        ax.tick_params(axis="y", colors="white")

    ax.set_title("Daily Login Activity", color="white")
    ax.set_xlabel("Date", color="white")
    ax.set_ylabel("Logins", color="white")
    fig.tight_layout()
    return fig


# -------------------- PDF REPORT --------------------

def make_pdf(result, total, normal, suspicious):
    path = os.path.join(BASE_DIR, "CyberShield_Security_Report.pdf")

    doc = SimpleDocTemplate(path, pagesize=A4)
    styles = getSampleStyleSheet()

    story = [
        Paragraph(
            "CyberShield - Insider Threat Detection Report",
            styles["Title"]
        ),
        Spacer(1, 12),
        Paragraph(
            "Generated: " + datetime.now().strftime("%d-%m-%Y %H:%M"),
            styles["Normal"]
        ),
        Spacer(1, 12),
        Paragraph(f"Total Employees: {total}", styles["Normal"]),
        Paragraph(f"Normal Employees: {normal}", styles["Normal"]),
        Paragraph(f"Suspicious Employees: {suspicious}", styles["Normal"]),
        Spacer(1, 15)
    ]

    rows = [["Employee", "Status", "Risk Score", "After-hours"]]

    for _, r in result.head(25).iterrows():
        rows.append([
            str(r["user"]),
            str(r["status"]),
            str(r["risk_score"]),
            str(r["after_hours_logins"])
        ])

    table = Table(rows, repeatRows=1)

    table.setStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312e81")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 6)
    ])

    story.append(table)
    doc.build(story)

    return path


# -------------------- MAIN ANALYSIS --------------------

def analyse(file, old_history):

    empty = pd.DataFrame()

    if file is None:
        return (
            "<div class='note'>Please upload a CSV file first.</div>",
            empty, None, empty, None, None,
            empty, empty, empty, None, old_history or [],
            None, None
        )

    try:
        df = pd.read_csv(file)

        required = ["id", "date", "user", "pc", "activity"]
        missing = [c for c in required if c not in df.columns]

        if missing:
            return (
                "<div class='note'>Missing columns: "
                + html.escape(str(missing)) + "</div>",
                empty, None, empty, None, None,
                empty, empty, empty, None, old_history or [],
                None, None
            )

        raw_dates = df["date"].copy()

        df["date"] = pd.to_datetime(
            raw_dates,
            format="%m/%d/%Y %H:%M:%S",
            errors="coerce"
        )

        if df["date"].isna().all():
            df["date"] = pd.to_datetime(
                raw_dates,
                errors="coerce"
            )

        df = df.dropna(subset=["date"]).copy()

        if df.empty:
            raise ValueError("No valid date records found.")

        df["activity_clean"] = (
            df["activity"].astype(str).str.strip().str.lower()
        )

        df["hour"] = df["date"].dt.hour
        df["date_only"] = df["date"].dt.date

        df["after_hours_login"] = (
            df["activity_clean"].eq("logon") &
            ((df["hour"] < 7) | (df["hour"] >= 19))
        )

        result = df.groupby("user").agg(
            total_logins=(
                "activity_clean",
                lambda x: x.eq("logon").sum()
            ),
            total_logoffs=(
                "activity_clean",
                lambda x: x.eq("logoff").sum()
            ),
            after_hours_logins=(
                "after_hours_login",
                "sum"
            ),
            unique_pcs=("pc", "nunique"),
            active_days=("date_only", "nunique")
        ).reset_index()

        result["after_hours_ratio"] = (
            result["after_hours_logins"] /
            result["total_logins"].replace(0, 1)
        )

        scaled = SCALER.transform(result[FEATURES])
        predictions = MODEL.predict(scaled)

        result["status"] = [
            "Normal" if p == 1 else "Suspicious"
            for p in predictions
        ]

        # Risk score is a heuristic indicator, not model probability.

        after_limit = result["after_hours_logins"].quantile(0.90)
        pc_limit = result["unique_pcs"].quantile(0.90)
        login_limit = result["total_logins"].quantile(0.90)

        def calculate_risk(row):
            score = 0

            if row["after_hours_ratio"] > 0.25:
                score += 35

            if row["after_hours_logins"] > after_limit:
                score += 25

            if row["unique_pcs"] > pc_limit:
                score += 20

            if row["total_logins"] > login_limit:
                score += 20

            if row["status"] == "Suspicious":
                score = max(score, 50)

            return min(int(score), 100)

        result["risk_score"] = result.apply(
            calculate_risk, axis=1
        )

        def explain(row):
            reasons = []

            if row["after_hours_ratio"] > 0.25:
                reasons.append("High after-hours login ratio")

            if row["after_hours_logins"] > after_limit:
                reasons.append("Frequent after-hours logins")

            if row["unique_pcs"] > pc_limit:
                reasons.append("High device usage")

            if row["total_logins"] > login_limit:
                reasons.append("High login frequency")

            if not reasons:
                return "No major unusual indicator"

            return ", ".join(reasons)

        result["suspicious_reason"] = result.apply(
            explain, axis=1
        )

        total = len(result)
        normal = int((result["status"] == "Normal").sum())
        suspicious = int((result["status"] == "Suspicious").sum())

        share = suspicious / total * 100 if total else 0

        summary = f"""
        <div style="display:grid;
        grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
        gap:12px">

          <div class="metric">
            <small>TOTAL EMPLOYEES</small>
            <h2>{total:,}</h2>
          </div>

          <div class="metric normal">
            <small>NORMAL</small>
            <h2>{normal:,}</h2>
          </div>

          <div class="metric suspicious">
            <small>SUSPICIOUS</small>
            <h2>{suspicious:,}</h2>
          </div>

          <div class="metric">
            <small>FLAGGED SHARE</small>
            <h2>{share:.1f}%</h2>
          </div>

        </div>

        <div class="note" style="margin-top:12px">
        Analysis completed. Flagged activity indicates unusual behaviour,
        not proof of malicious action.
        </div>
        """

        pie = make_pie(normal, suspicious)

        top_risk = result.nlargest(10, "risk_score")

        risk_fig = make_plot(
            top_risk["risk_score"].tolist(),
            top_risk["user"].astype(str).tolist(),
            "Top Employee Risk Scores"
        )

        suspicious_path = os.path.join(
            BASE_DIR, "Suspicious_Employee_Report.csv"
        )

        complete_path = os.path.join(
            BASE_DIR, "Complete_Employee_Detection_Report.csv"
        )

        result[result["status"] == "Suspicious"].to_csv(
            suspicious_path, index=False
        )

        result.to_csv(complete_path, index=False)

        alerts = result[
            result["status"] == "Suspicious"
        ].sort_values("risk_score", ascending=False)

        timeline = df[
            df["user"].isin(alerts["user"])
        ][["date", "user", "pc", "activity"]]

        timeline = timeline.sort_values(
            "date", ascending=False
        ).head(100)

        login_events = df[
            df["activity_clean"] == "logon"
        ].copy()

        daily = (
            login_events.groupby(
                login_events["date"].dt.date
            ).size().reset_index(name="Logins")
        )

        daily.columns = ["Date", "Logins"]
        daily_fig = make_daily_plot(daily)

        history = list(old_history or [])

        history.append({
            "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "employees": total,
            "suspicious": suspicious
        })

        history = history[-50:]
        history_df = pd.DataFrame(history)

        pdf_path = make_pdf(
            result, total, normal, suspicious
        )

        return (
            summary,
            result,
            pie,
            result,
            suspicious_path,
            complete_path,
            alerts,
            history_df,
            timeline,
            risk_fig,
            history,
            daily_fig,
            pdf_path
        )

    except Exception as e:
        msg = html.escape(str(e))

        return (
            f"<div class='note'>Analysis error: {msg}</div>",
            empty, None, empty, None, None,
            empty, empty, empty, None,
            old_history or [], None, None
        )


# -------------------- EMPLOYEE INVESTIGATION --------------------

def search_employee(employee_id, data):

    if data is None or data.empty:
        return (
            pd.DataFrame(),
            "<div class='note'>Analyse a CSV file first.</div>"
        )

    if not employee_id or not employee_id.strip():
        return data, "<div class='note'>Enter an employee ID.</div>"

    matches = data[
        data["user"].astype(str).str.contains(
            employee_id.strip(),
            case=False,
            na=False
        )
    ]

    if matches.empty:
        return matches, "<div class='note'>No matching employee found.</div>"

    row = matches.iloc[0]

    detail = f"""
    <div class="note">
      <h3>Employee Investigation</h3>
      <p><b>Employee ID:</b> {html.escape(str(row['user']))}</p>
      <p><b>Status:</b> {html.escape(str(row['status']))}</p>
      <p><b>Risk Score:</b> {int(row['risk_score'])}/100</p>
      <p><b>Total Logins:</b> {int(row['total_logins'])}</p>
      <p><b>Total Logoffs:</b> {int(row['total_logoffs'])}</p>
      <p><b>After-hours Logins:</b> {int(row['after_hours_logins'])}</p>
      <p><b>Devices Used:</b> {int(row['unique_pcs'])}</p>
      <p><b>Active Days:</b> {int(row['active_days'])}</p>
      <p><b>Indicators:</b>
      {html.escape(str(row['suspicious_reason']))}</p>
    </div>
    """

    return matches, detail


def filter_risk(data, minimum):

    if data is None or data.empty:
        return pd.DataFrame()

    return data[
        data["risk_score"] >= minimum
    ].sort_values("risk_score", ascending=False)


# -------------------- ADMIN DEMO LOGIN --------------------

def admin_login(username, password):

    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        return (
            "<div class='note'>Admin demo login successful.</div>",
            True
        )

    return (
        "<div class='note'>Invalid username or password.</div>",
        False
    )


# -------------------- USER INTERFACE --------------------

with gr.Blocks(
    title="CyberShield | Insider Threat Detection",
    theme=gr.themes.Base(
        primary_hue="violet",
        secondary_hue="cyan",
        neutral_hue="slate"
    ),
    css=CSS
) as app:

    data_state = gr.State(pd.DataFrame())
    history_state = gr.State([])

    gr.HTML("""
    <div id="hero">
      <h1>🛡️ CYBERSHIELD</h1>
      <p>INSIDER THREAT DETECTION & USER BEHAVIOUR ANALYTICS</p>
      <span style="color:#42d6a0;">
      ● SECURITY ANALYTICS PLATFORM
      </span>
    </div>
    """)

    with gr.Tabs():

        # 1. SECURITY DASHBOARD

        with gr.Tab("Security Dashboard"):
            gr.Markdown("## Security Overview")

            dashboard = gr.HTML(
                "<div class='note'>Upload a CSV in Analyse Activity to view security metrics.</div>"
            )

            dashboard_chart = gr.Plot(
                label="Detection Overview"
            )

        # 2. ANALYSE ACTIVITY

        with gr.Tab("Analyse Activity"):
            gr.Markdown("## Employee Activity Analysis")

            upload = gr.File(
                label="Upload Employee Activity CSV",
                file_types=[".csv"],
                type="filepath"
            )

            analyse_button = gr.Button(
                "⚡ Analyse with ML Model",
                variant="primary"
            )

            results = gr.Dataframe(
                label="Employee Detection Results",
                interactive=False
            )

            with gr.Row():
                suspicious_download = gr.File(
                    label="Suspicious Employee CSV"
                )

                complete_download = gr.File(
                    label="Complete Employee CSV"
                )

                pdf_download = gr.File(
                    label="Download PDF Report"
                )

        # 3. EMPLOYEE INVESTIGATION

        with gr.Tab("Employee Investigation"):
            employee_id = gr.Textbox(
                label="Search Employee ID",
                placeholder="Enter employee ID..."
            )

            search_button = gr.Button("Search Employee")

            employee_results = gr.Dataframe(
                label="Employee Records",
                interactive=False
            )

            employee_detail = gr.HTML()

        # 4. SECURITY ALERTS

        with gr.Tab("Security Alerts"):
            gr.Markdown("## Suspicious Employee Alerts")

            alerts_table = gr.Dataframe(
                label="Flagged Employees",
                interactive=False
            )

        # 5. DETECTION HISTORY

        with gr.Tab("Detection History"):
            gr.Markdown("## Previous Analysis Sessions")

            history_table = gr.Dataframe(
                label="Analysis History",
                interactive=False
            )

        # 6. MODEL INTELLIGENCE

        with gr.Tab("Model Intelligence"):
            gr.Markdown("## Model Intelligence")

            gr.HTML("""
            <div class="note">
            <h3>Model: Isolation Forest</h3>

            An unsupervised machine learning algorithm used to identify
            unusual employee activity patterns.

            <p><b>Input:</b> Employee login and device behaviour features.</p>
            <p><b>Output:</b> Normal or Suspicious anomaly label.</p>
            </div>
            """)

        # 7. LIVE MONITORING

        with gr.Tab("Live Monitoring"):
            gr.Markdown("## Security Monitoring Centre")

            gr.HTML("""
            <div class="note">
            <h3>● Monitoring Interface</h3>
            This page displays the latest uploaded-dataset analysis.
            It is a monitoring-style dashboard, not a live network sensor.
            Upload new logs in Analyse Activity to refresh the results.
            </div>
            """)

            live_alerts = gr.Dataframe(
                label="Latest Threat Events",
                interactive=False
            )

        # 8. RISK SCORES

        with gr.Tab("Risk Scores"):
            gr.Markdown("## Employee Risk Assessment")

            minimum_risk = gr.Slider(
                0, 100,
                value=0,
                step=5,
                label="Minimum Risk Score"
            )

            risk_button = gr.Button("Filter Risk Scores")

            risk_table = gr.Dataframe(
                label="Employee Risk Scores",
                interactive=False
            )

            risk_chart = gr.Plot(
                label="Highest Employee Risk Scores"
            )

        # 9. LOGIN ACTIVITY GRAPHS

        with gr.Tab("Login Activity Graphs"):
            gr.Markdown("## Login Behaviour Analytics")

            login_chart = gr.Plot(
                label="Daily Login Activity"
            )

        # 10. ACTIVITY TIMELINE

        with gr.Tab("Activity Timeline"):
            gr.Markdown("## Suspicious Employee Activity Timeline")

            timeline_table = gr.Dataframe(
                label="Suspicious User Events",
                interactive=False
            )

        # 11. ADMIN LOGIN

        with gr.Tab("Admin Login"):
            gr.Markdown("## Administrator Access")

            admin_user = gr.Textbox(
                label="Admin Username"
            )

            admin_pass = gr.Textbox(
                label="Admin Password",
                type="password"
            )

            admin_button = gr.Button(
                "Login",
                variant="primary"
            )

            admin_message = gr.HTML()
            admin_state = gr.State(False)

            gr.Markdown(
                "Demo credentials by default: username `admin`, "
                "password `CyberShield@123`. "
                "This is a demonstration login, not access protection."
            )
            # 12. ABOUT PROJECT

        with gr.Tab("About Project"):
            gr.Markdown("## About CyberShield")

            gr.HTML("""
            <div class="note">
            <h3>CyberShield - Insider Threat Detection & User Behaviour Analytics</h3>

            CyberShield is a machine-learning-based project designed
            to analyse employee computer login behaviour and highlight
            unusual activity patterns.

            <h3>Project Objectives</h3>

            <ul>
              <li>Analyse employee login and logoff activity.</li>
              <li>Identify unusual after-hours access patterns.</li>
              <li>Review device usage and employee activity.</li>
              <li>Generate reports to support security investigation.</li>
            </ul>

            <h3>Technology Stack</h3>

            Python, Pandas, Scikit-learn, Isolation Forest,
            Gradio and Matplotlib.
            </div>
            """)
            # 13. ML EXPLANATION

        with gr.Tab("ML Explanation"):
            gr.Markdown("## How the Machine Learning Model Works")

            gr.HTML("""
            <div class="note">
            <h3>Isolation Forest Algorithm</h3>

            Isolation Forest is an unsupervised anomaly detection algorithm.
            It identifies unusual patterns by isolating observations that
            differ from the majority of employee behaviour.

            <h3>Detection Workflow</h3>

            <p>
            CSV Upload → Data Cleaning → Feature Extraction →
            Feature Scaling → Isolation Forest → Normal / Suspicious Result
            </p>

            <h3>Features Used</h3>

            <ul>
              <li>Total logins</li>
              <li>Total logoffs</li>
              <li>After-hours logins</li>
              <li>Unique computers used</li>
              <li>Active days</li>
              <li>After-hours login ratio</li>
            </ul>

            <p><b>Note:</b> Suspicious means unusual behaviour was detected.
            It does not prove malicious activity. Risk score is a heuristic
            indicator, not a model probability.</p>
            </div>
            """)
            # 14. PROJECT INFORMATION

        with gr.Tab("Project Information"):
            gr.Markdown("## CyberShield Project Information")

            gr.HTML("""
            <div class="note">
            <h3>CyberShield Security Analytics Platform</h3>

            <p>Machine Learning Based Insider Threat Detection.</p>

            <p>Designed for employee behaviour analysis,
            anomaly detection and security reporting.</p>

            <p>All findings should be reviewed by a security analyst
            before any action is taken.</p>
            </div>
            """)

    # -------------------- CONNECT BUTTONS --------------------

    analyse_button.click(
        fn=analyse,
        inputs=[upload, history_state],
        outputs=[
            dashboard,
            results,
            dashboard_chart,
            data_state,
            suspicious_download,
            complete_download,
            alerts_table,
            history_table,
            timeline_table,
            risk_chart,
            history_state,
            login_chart,
            pdf_download
        ]
    ).then(
        fn=lambda x: x,
        inputs=[alerts_table],
        outputs=[live_alerts]
    )

    search_button.click(
        fn=search_employee,
        inputs=[employee_id, data_state],
        outputs=[employee_results, employee_detail]
    )

    risk_button.click(
        fn=filter_risk,
        inputs=[data_state, minimum_risk],
        outputs=[risk_table]
    )

    admin_button.click(
        fn=admin_login,
        inputs=[admin_user, admin_pass],
        outputs=[admin_message, admin_state]
    )

    gr.HTML("""
    <div style="text-align:center;padding:20px;color:#8290aa;">
      CYBERSHIELD • INSIDER THREAT & USER BEHAVIOUR ANALYTICS
    </div>
    """)


# -------------------- LAUNCH --------------------

app.launch(
    server_name="0.0.0.0",
    server_port=int(os.environ.get("PORT", 7861)),
    share="COLAB_RELEASE_TAG" in os.environ
)
