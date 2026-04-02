import base64
import html
import os
from datetime import datetime
from io import BytesIO
import firebase_admin
import streamlit as st
from firebase_admin import credentials, db
from PIL import Image
from streamlit_autorefresh import st_autorefresh
# ================= CONFIG =================
FIREBASE_DB_URL = "https://helmet-detection-d7ecb-default-rtdb.firebaseio.com/"
LOGIN_USERNAME = "admin"
LOGIN_PASSWORD = "password"
TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d-%m-%Y %I:%M:%S %p",
    "%d/%m/%Y %I:%M:%S %p",
)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
cred_path = os.path.join(BASE_DIR, "firebase_key.json")
# ================= HELPERS =================
def decode_proof_image(proof_value):
    if not proof_value:
        return None
    encoded = str(proof_value)
    if encoded.startswith("data:") and "," in encoded:
        encoded = encoded.split(",", 1)[1]
    try:
        return base64.b64decode(encoded)
    except Exception:
        return None
def parse_violation_time(record):
    epoch_value = record.get("epoch")
    if isinstance(epoch_value, (int, float)):
        epoch_float = float(epoch_value)
        if epoch_float > 1_000_000_000_000:
            epoch_float /= 1000.0
        try:
            return datetime.fromtimestamp(epoch_float)
        except Exception:
            pass
    timestamp = str(record.get("timestamp", "")).strip()
    if timestamp and timestamp != "N/A":
        for fmt in TIME_FORMATS:
            try:
                return datetime.strptime(timestamp, fmt)
            except ValueError:
                continue
    return None
def split_date_time(record, raw_timestamp):
    parsed_time = parse_violation_time(record)
    if parsed_time:
        return parsed_time.strftime("%d-%m-%Y"), parsed_time.strftime("%I:%M:%S %p")
    timestamp_text = str(raw_timestamp).strip()
    if not timestamp_text or timestamp_text == "N/A":
        return "N/A", "N/A"
    parts = timestamp_text.split()
    if len(parts) >= 2:
        return parts[0], " ".join(parts[1:])
    return timestamp_text, "N/A"
def safe_text(value):
    return html.escape(str(value))
def stat_card(label, value):
    st.markdown(
        f"""
        <div class="stat-card">
            <div class="stat-label">{safe_text(label)}</div>
            <div class="stat-value">{safe_text(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
def pdf_escape(text):
    escaped = str(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in escaped)
def filename_safe(text):
    keep = [ch for ch in str(text) if ch.isalnum() or ch in ("-", "_")]
    cleaned = "".join(keep).strip("-_")
    return cleaned or "unknown"
def normalize_image_to_jpeg(image_bytes):
    if not image_bytes:
        return None, None, None
    try:
        image = Image.open(BytesIO(image_bytes))
        if image.mode != "RGB":
            image = image.convert("RGB")
        width, height = image.size
        output = BytesIO()
        image.save(output, format="JPEG", quality=88)
        return output.getvalue(), width, height
    except Exception:
        return None, None, None
def build_pdf_report(plate, reason, timestamp, proof_image_bytes=None):
    generated_at = datetime.now().strftime("%d %b %Y %I:%M:%S %p")
    pdf_commands = [
        "BT",
        "/F1 19 Tf",
        "50 790 Td (AI Traffic Enforcement - E-Challan) Tj",
        "/F1 12 Tf",
        f"0 -42 Td (Plate Number: {pdf_escape(plate)}) Tj",
        f"0 -22 Td (Violation: {pdf_escape(reason)}) Tj",
        f"0 -22 Td (Time: {pdf_escape(timestamp)}) Tj",
        f"0 -22 Td (Generated: {pdf_escape(generated_at)}) Tj",
    ]
    image_jpeg, image_width, image_height = normalize_image_to_jpeg(proof_image_bytes)
    has_image = bool(image_jpeg and image_width and image_height)
    if has_image:
        max_width = 495.0
        max_height = 420.0
        scale = min(max_width / image_width, max_height / image_height, 1.0)
        draw_width = image_width * scale
        draw_height = image_height * scale
        x_pos = (595.0 - draw_width) / 2.0
        y_pos = 90.0
        pdf_commands.extend(
            [
                "0 -26 Td (Image Proof:) Tj",
                "ET",
                "q",
                f"{draw_width:.2f} 0 0 {draw_height:.2f} {x_pos:.2f} {y_pos:.2f} cm",
                "/Im0 Do",
                "Q",
            ]
        )
    else:
        pdf_commands.extend(
            [
                "0 -26 Td (Image Proof: Not available) Tj",
                "ET",
            ]
        )
    content = "\n".join(pdf_commands + [""]).encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    ]
    if has_image:
        page_object = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> /XObject << /Im0 6 0 R >> >> "
            b"/Contents 5 0 R >>"
        )
    else:
        page_object = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        )
    objects.extend(
        [
            page_object,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            f"<< /Length {len(content)} >>\nstream\n".encode("latin-1") + content + b"endstream",
        ]
    )
    if has_image:
        image_object = (
            f"<< /Type /XObject /Subtype /Image /Width {image_width} /Height {image_height} "
            f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {len(image_jpeg)} >>\nstream\n"
        ).encode("latin-1") + image_jpeg + b"\nendstream"
        objects.append(image_object)
    pdf = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = [0]
    for obj_index, obj_data in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf += f"{obj_index} 0 obj\n".encode("latin-1")
        pdf += obj_data + b"\nendobj\n"
    xref_pos = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n".encode("latin-1")
    pdf += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        pdf += f"{offset:010} 00000 n \n".encode("latin-1")
    pdf += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode(
        "latin-1"
    )
    return pdf
# ================= PAGE SETTINGS =================
st.set_page_config(
    page_title="AI TRAFFIC VIOLATION DASHBOARD",
    page_icon="🚨",
    layout="wide",
)
# ================= THEME =================
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;600;700;800&family=Space+Grotesk:wght@500;700&display=swap');
    .stApp {
        background:
            radial-gradient(circle at 18% 12%, rgba(59, 130, 246, 0.12), transparent 34%),
            radial-gradient(circle at 82% 8%, rgba(20, 184, 166, 0.10), transparent 30%),
            linear-gradient(150deg, #000000 0%, #05070d 55%, #000000 100%);
        color: #e2e8f0;
        font-family: "Manrope", sans-serif;
    }
    .main .block-container {
        padding-top: 1.4rem;
        padding-bottom: 2rem;
    }
    .hero {
        background: linear-gradient(110deg, #0f172a 0%, #0f766e 48%, #1d4ed8 100%);
        border-radius: 20px;
        padding: 1.25rem 1.5rem;
        color: #f8fafc;
        box-shadow: 0 14px 32px rgba(15, 23, 42, 0.25);
        margin-bottom: 1rem;
    }
    .hero-kicker {
        letter-spacing: 0.08em;
        text-transform: uppercase;
        opacity: 0.85;
        font-size: 0.78rem;
        margin-bottom: 0.4rem;
        font-weight: 600;
    }
    .hero-title {
        font-family: "Space Grotesk", sans-serif;
        margin: 0;
        font-size: clamp(1.4rem, 2.2vw, 2.2rem);
        line-height: 1.18;
    }
    .hero-meta {
        margin-top: 0.5rem;
        opacity: 0.9;
        font-size: 0.92rem;
    }
    .stat-card {
        background: rgba(255, 255, 255, 0.72);
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 16px;
        padding: 0.85rem 1rem;
        box-shadow: 0 10px 25px rgba(15, 23, 42, 0.07);
        backdrop-filter: blur(4px);
    }
    .stat-label {
        color: #334155;
        font-size: 0.88rem;
        font-weight: 600;
        margin-bottom: 0.2rem;
    }
    .stat-value {
        color: #0f172a;
        font-size: 1.7rem;
        font-family: "Space Grotesk", sans-serif;
        font-weight: 700;
        line-height: 1;
    }
    .section-title {
        font-family: "Space Grotesk", sans-serif;
        font-weight: 700;
        color: #0f172a;
        margin: 1rem 0 0.6rem 0;
        font-size: 1.22rem;
    }
    .record-info {
        background: rgba(15, 23, 42, 0.45);
        border: 1px solid rgba(148, 163, 184, 0.28);
        border-radius: 14px;
        padding: 1rem 1.1rem;
        min-height: 100%;
    }
    .record-info h3 {
        margin: 8px 0;
        color: #f8fafc;
        font-family: "Space Grotesk", sans-serif;
        font-size: 1.24rem;
    }
    .record-meta-grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 0.75rem;
        margin-top: 0.35rem;
    }
    .record-meta-item {
        background: rgba(15, 23, 42, 0.45);
        border: 1px solid rgba(148, 163, 184, 0.28);
        border-radius: 10px;
        padding: 0.6rem 0.7rem;
    }
    .record-meta-label {
        color: #cbd5e1;
        font-size: 0.85rem;
        font-weight: 600;
        margin-bottom: 0.2rem;
    }
    .record-meta-value {
        color: #f8fafc;
        font-family: "Space Grotesk", sans-serif;
        font-size: 1.1rem;
        font-weight: 700;
        line-height: 1.2;
    }
    div[data-testid="stImage"] img {
        border-radius: 14px;
        border: 2px solid rgba(100, 116, 139, 0.18);
    }
    .stButton > button,
    .stDownloadButton > button {
        background: #2563eb !important;
        color: #ffffff !important;
        border-radius: 10px;
        border: 1px solid #1e40af !important;
        font-weight: 700;
        font-size: 1.02rem;
    }
    .login-card {
        background: rgba(15, 23, 42, 0.82);
        border: 1px solid rgba(148, 163, 184, 0.32);
        border-radius: 16px;
        padding: 1.25rem 1.2rem;
        box-shadow: 0 12px 30px rgba(15, 23, 42, 0.35);
    }
    .login-title {
        margin: 0 0 0.35rem 0;
        color: #f8fafc;
        font-family: "Space Grotesk", sans-serif;
        font-size: 1.25rem;
    }
    .login-subtitle {
        margin: 0 0 0.85rem 0;
        color: #cbd5e1;
        font-size: 0.92rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)
# ================= LOGIN =================
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if not st.session_state.authenticated:
    left, center, right = st.columns([2, 3, 2])
    with center:
        st.markdown(
            """
            <div class="login-card">
                <h2 class="login-title">Dashboard Login</h2>
                <p class="login-subtitle">Use your credentials to continue.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="Enter username")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Login", use_container_width=True, type="primary")
        if submitted:
            if username == LOGIN_USERNAME and password == LOGIN_PASSWORD:
                st.session_state.authenticated = True
                st.rerun()
            else:
                st.error("Invalid username or password.")
    st.stop()
# Auto refresh every 10 seconds (only after successful login)
st_autorefresh(interval=10000, key="auto_refresh")
# ================= SAFE FIREBASE INIT =================
try:
    if not firebase_admin._apps:
        if not os.path.exists(cred_path):
            st.error("firebase_key.json not found in project folder.")
            st.stop()
        cred = credentials.Certificate(cred_path)
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_DB_URL})
except Exception as e:
    st.error(f"Firebase Initialization Error: {e}")
    st.stop()
violations_ref = db.reference("violations")
# ================= HEADER =================
st.markdown(
    f"""
    <div class="hero">
        <div class="hero-kicker">Real-Time Monitoring</div>
        <h1 class="hero-title">AI TRAFFIC VIOLATION DASHBOARD</h1>
        <div class="hero-meta">Auto-refresh every 10 seconds | Last sync: {datetime.now().strftime("%d %b %Y %I:%M:%S %p")}</div>
    </div>
    """,
    unsafe_allow_html=True,
)
action_col_1, action_col_2 = st.columns([6, 1])
with action_col_2:
    if st.button("Refresh", use_container_width=True):
        st.rerun()
# ================= FETCH DATA =================
try:
    violations = violations_ref.get()
except Exception as e:
    st.error(f"Database Error: {e}")
    st.stop()
if not violations:
    st.warning("No violations found in database.")
    st.stop()
all_violations = sorted(
    list(violations.values()),
    key=lambda x: x.get("epoch", 0),
    reverse=True,
)
# ================= SEARCH & FILTERS =================
filter_col_1, filter_col_2 = st.columns([2, 1])
with filter_col_1:
    search_plate = st.text_input(
        "Search by Plate Number",
        placeholder="Enter full or partial plate number",
    )
reason_options = sorted(
    {
        str(v.get("reason", "General Violation"))
        for v in all_violations
        if v.get("reason")
    }
)
with filter_col_2:
    selected_reasons = st.multiselect(
        "Filter by Violation Type",
        options=reason_options,
        placeholder="All types",
    )
violations_list = all_violations
if search_plate:
    violations_list = [
        v
        for v in violations_list
        if search_plate.upper() in str(v.get("plate_number", "")).upper()
    ]
if selected_reasons:
    selected_reason_set = set(selected_reasons)
    violations_list = [
        v
        for v in violations_list
        if str(v.get("reason", "General Violation")) in selected_reason_set
    ]
if not violations_list:
    st.info("No records match the current search/filter.")
    st.stop()
# ================= COUNTERS =================
total = len(violations_list)
no_helmet = sum("No Helmet" in str(v.get("reason", "")) for v in violations_list)
triple = sum("Triple Riding" in str(v.get("reason", "")) for v in violations_list)
proof_count = sum(bool(v.get("proof_image_base64")) for v in violations_list)
stat_col_1, stat_col_2, stat_col_3, stat_col_4 = st.columns(4)
with stat_col_1:
    stat_card("Total Violations", total)
with stat_col_2:
    stat_card("No Helmet Cases", no_helmet)
with stat_col_3:
    stat_card("Triple Riding Cases", triple)
with stat_col_4:
    stat_card("Records With Proof", proof_count)
st.markdown('<div class="section-title">Recent Violations</div>', unsafe_allow_html=True)
# ================= DISPLAY DATA =================
for i, data in enumerate(violations_list[:30]):
    raw_plate = str(data.get("plate_number", "Unknown"))
    raw_reason = str(data.get("reason", "General Violation"))
    raw_timestamp = str(data.get("timestamp", "N/A"))
    plate = safe_text(raw_plate)
    reason = raw_reason
    reason_safe = safe_text(raw_reason)
    timestamp = safe_text(raw_timestamp)
    date_value, time_value = split_date_time(data, raw_timestamp)
    date_safe = safe_text(date_value)
    time_safe = safe_text(time_value)
    epoch = data.get("epoch", i)
    with st.container(border=True):
        col1, col2 = st.columns([2, 1], gap="medium", vertical_alignment="top")
        with col1:
            st.markdown(
                f"""
                <div class='record-info'>
                    <h3>Plate Number: {plate}</h3>
                    <h3>Violation: {reason_safe}</h3>
                    <div class='record-meta-grid'>
                        <div class='record-meta-item'>
                            <div class='record-meta-label'>Date</div>
                            <div class='record-meta-value'>{date_safe}</div>
                        </div>
                        <div class='record-meta-item'>
                            <div class='record-meta-label'>Time</div>
                            <div class='record-meta-value'>{time_safe}</div>
                        </div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with col2:
            proof_bytes = decode_proof_image(data.get("proof_image_base64"))
            if proof_bytes:
                st.image(
                    proof_bytes,
                    caption="Image Proof",
                    use_container_width=True,
                )
            else:
                st.caption("No proof image available")
            button_col_1, button_col_2 = st.columns(2)
            with button_col_1:
                button_key = f"challan_{raw_plate}_{epoch}_{i}"
                if st.button(
                    "Issue E-Challan",
                    key=button_key,
                    use_container_width=True,
                    type="primary",
                ):
                    st.success(f"E-Challan generated for {raw_plate}")
            with button_col_2:
                pdf_key = f"download_pdf_{raw_plate}_{epoch}_{i}"
                pdf_name = f"challan_{filename_safe(raw_plate)}_{epoch}.pdf"
                st.download_button(
                    "Download PDF",
                    data=build_pdf_report(raw_plate, raw_reason, raw_timestamp, proof_bytes),
                    file_name=pdf_name,
                    mime="application/pdf",
                    key=pdf_key,
                    use_container_width=True,
                    type="primary",
                )
st.markdown("---")
st.caption("© 2026 AI Traffic Enforcement System")
