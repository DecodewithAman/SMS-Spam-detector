import io
import re
import zipfile
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from xml.sax.saxutils import escape

import cv2
import joblib
import numpy as np
import pandas as pd
import streamlit as st

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

# =========================================================
# PAGE CONFIGURATION
# =========================================================
st.set_page_config(
    page_title="SmartSMS | Message Security",
    page_icon="📩",
    layout="wide"
)

# =========================================================
# DARK BLUE GLASSMORPHISM THEME - KEEP THIS AS ONE CSS BLOCK
# =========================================================
st.markdown("""
<style>
/* Google Fonts */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Poppins:wght@500;600;700;800&display=swap');

/* Main font */
html, body, [class*="css"] {
    font-family: 'Inter', sans-serif !important;
}

/* Headings */
h1, h2, h3 {
    font-family: 'Poppins', sans-serif !important;
    font-weight: 700 !important;
    letter-spacing: 0.5px;
}

/* Buttons */
.stButton button, .stDownloadButton button {
    font-family: 'Poppins', sans-serif !important;
    font-weight: 600 !important;
}
[data-testid="stAppViewContainer"] {
    background: linear-gradient(135deg, #061426 0%, #0b1f3a 52%, #102d50 100%);
    color: #f4f8ff;
}
[data-testid="stHeader"] { background: rgba(6, 20, 38, 0.75); }
[data-testid="stMain"] { background: transparent; }
.block-container { padding-top: 1.8rem; padding-bottom: 3rem; }
h1, h2, h3 { color: #66d9ff !important; }
p, label, span, div { color: inherit; }
.stTextInput input, .stTextArea textarea,
.stSelectbox div[data-baseweb="select"],
.stFileUploader section {
    background-color: #132c49 !important;
    color: #ffffff !important;
    border: 1px solid #247ba8 !important;
    border-radius: 10px !important;
}
.stButton button, .stDownloadButton button {
    background: linear-gradient(90deg, #087ca7, #16b8d4);
    color: white !important;
    border: 1px solid transparent;
    border-radius: 10px;
    font-weight: 700;
}
.stButton button:hover, .stDownloadButton button:hover {
    border: 1px solid #66d9ff;
    box-shadow: 0 0 14px rgba(22, 184, 212, 0.35);
}
[data-testid="stMetric"], [data-testid="stExpander"],
[data-testid="stAlert"], [data-testid="stFileUploader"],
[data-testid="stDataFrame"], [data-testid="stVerticalBlockBorderWrapper"] {
    background: rgba(18, 48, 78, 0.55) !important;
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border: 1px solid rgba(75, 190, 255, 0.25) !important;
    border-radius: 15px !important;
}
[data-testid="stMetric"] { padding: 12px; }
hr { border-color: rgba(70, 180, 255, 0.35) !important; }
small { color: #b8d8ed !important; }
</style>
""", unsafe_allow_html=True)

# =========================================================
# LOAD THE EXISTING TRAINED MODELS
# =========================================================
BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "spam_model.pkl"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.pkl"

@st.cache_resource
def load_models():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")
    if not VECTORIZER_PATH.exists():
        raise FileNotFoundError(f"Vectorizer file not found: {VECTORIZER_PATH}")
    return joblib.load(MODEL_PATH), joblib.load(VECTORIZER_PATH)

try:
    model, tfidf = load_models()
    model_error = None
except Exception as exc:
    model, tfidf = None, None
    model_error = str(exc)

# =========================================================
# SESSION STATE
# =========================================================
DEFAULTS = {
    "total": 0,
    "spam": 0,
    "ham": 0,
    "sms_history": [],
    "latest_report": None,
}
for key, value in DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value

# =========================================================
# HELPER FUNCTIONS
# =========================================================
def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"https?://\S+|www\.\S+", " ", text)
    text = re.sub(r"[^a-zA-Z\s]", " ", text)
    return re.sub(r"\s+", " ", text).strip()

def predict_spam(message):
    cleaned = clean_text(message)
    features = tfidf.transform([cleaned])
    prediction = model.predict(features)[0]
    label = str(prediction).strip().lower()
    is_spam = label in {"1", "spam", "true", "yes", "junk"}
    if label in {"0", "ham", "normal", "false", "no", "legitimate"}:
        is_spam = False
    return is_spam

def detect_links(message):
    return re.findall(r"(?:https?://|www\.)[^\s<>()]+", str(message), flags=re.I)

def detect_category(message):
    msg = str(message).lower()
    if any(w in msg for w in ["otp", "bank", "account blocked", "credit card", "debit card", "kyc"]):
        return "Banking / OTP Scam"
    if any(w in msg for w in ["won", "winner", "lottery", "prize", "reward", "claim your"]):
        return "Lottery / Prize Message"
    if any(w in msg for w in ["job offer", "work from home", "hiring", "vacancy", "salary"]):
        return "Possible Fake Job Offer"
    if detect_links(msg):
        return "Link-Containing Message"
    if any(w in msg for w in ["discount", "sale", "offer", "free", "buy now"]):
        return "Promotional Message"
    return "Other / Unclassified Message"

SUSPICIOUS_WORDS = [
    "urgent", "immediately", "verify", "verification", "blocked", "suspend",
    "click", "claim", "winner", "prize", "lottery", "otp", "password",
    "bank", "account", "kyc", "payment", "transfer", "refund", "free",
    "gift", "limited time", "act now"
]

def calculate_risk_score(message, is_spam):
    msg = str(message).lower()
    score = min(sum(10 for word in SUSPICIOUS_WORDS if word in msg), 60)
    if detect_links(msg):
        score += 20
    if is_spam:
        score += 30
    score = min(score, 100)
    if score >= 70:
        level = "High"
    elif score >= 40:
        level = "Medium"
    elif score >= 20:
        level = "Low"
    else:
        level = "Very Low"
    return score, level

def generate_safety_advice(message, category, risk_score):
    msg = str(message).lower()
    reasons = []
    if detect_links(msg):
        reasons.append("The message contains a web link.")
    if any(w in msg for w in ["otp", "password", "pin", "cvv"]):
        reasons.append("It mentions sensitive authentication information.")
    if any(w in msg for w in ["urgent", "immediately", "act now", "blocked"]):
        reasons.append("It uses urgency or fear-based language.")
    if any(w in msg for w in ["prize", "winner", "lottery", "claim"]):
        reasons.append("It makes a prize or reward claim.")
    if not reasons:
        reasons.append("No obvious high-risk wording was detected by the rule checks.")
    if risk_score >= 40:
        advice = "Do not click links or share OTPs, passwords, PINs or banking details. Verify the claim using the organisation's official app or phone number."
    else:
        advice = "Stay alert. Do not share private information, and verify unexpected requests through an official channel."
    return reasons, advice

def detect_fake_bank_alert(message):
    msg = str(message).lower()
    bank_terms = ["bank", "account", "card", "kyc", "upi"]
    pressure_terms = ["blocked", "suspended", "expire", "verify", "update", "urgent"]
    credential_terms = ["otp", "pin", "password", "cvv", "click"]
    hits = sum(any(term in msg for term in group) for group in [bank_terms, pressure_terms, credential_terms])
    if hits >= 2:
        return "Suspicious bank-alert pattern detected"
    return "No strong fake-bank-alert pattern detected"

def analyze_sender(sender):
    sender = str(sender).strip()
    reasons = []
    score = 0
    if not sender:
        return 0, "Unknown", ["No sender information was entered."]
    if re.search(r"https?://|www\.", sender, re.I):
        score += 40
        reasons.append("Sender field contains a URL.")
    if re.search(r"\d{7,}", sender):
        score += 20
        reasons.append("Sender contains a long numeric sequence.")
    if len(sender) > 18:
        score += 10
        reasons.append("Sender name is unusually long.")
    if re.search(r"[^a-zA-Z0-9+_-]", sender):
        score += 10
        reasons.append("Sender contains unusual characters.")
    if not reasons:
        reasons.append("No obvious formatting warning was found.")
    level = "High" if score >= 40 else "Medium" if score >= 20 else "Low"
    return min(score, 100), level, reasons

def analyze_phishing_url(url):
    url = str(url).strip()
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    reasons = []
    score = 0
    if not host:
        return 100, "Invalid URL", ["The URL could not be parsed."]
    if parsed.scheme.lower() != "https":
        score += 15
        reasons.append("The URL does not use HTTPS.")
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        score += 30
        reasons.append("The link uses an IP address instead of a domain name.")
    if len(host) > 35:
        score += 15
        reasons.append("The domain name is unusually long.")
    if host.count("-") >= 2:
        score += 10
        reasons.append("The domain contains multiple hyphens.")
    if "@" in url:
        score += 25
        reasons.append("The URL contains an @ symbol.")
    if any(word in host for word in ["login", "verify", "secure", "update", "banking", "wallet"]):
        score += 15
        reasons.append("The domain contains a commonly abused keyword.")
    if not reasons:
        reasons.append("No obvious URL-pattern warning was detected.")
    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return score, level, reasons

def translate_message(message, source_language):
    if source_language == "English":
        return message
    language_codes = {"Hindi": "hi", "Marathi": "mr"}
    try:
        from deep_translator import GoogleTranslator
        return GoogleTranslator(source=language_codes[source_language], target="en").translate(message)
    except Exception as exc:
        raise RuntimeError(f"Translation failed: {exc}")

def scan_qr_code(uploaded_file):
    file_bytes = np.frombuffer(uploaded_file.getvalue(), np.uint8)
    image = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)
    if image is None:
        return None
    detector = cv2.QRCodeDetector()
    data, points, _ = detector.detectAndDecode(image)
    return data if data else None

def make_pdf_report(report):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=42, leftMargin=42, topMargin=42, bottomMargin=42)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("SmartTitle", parent=styles["Title"], textColor=colors.HexColor("#087ca7"))
    body_style = styles["BodyText"]
    story = [
        Paragraph("SmartSMS Security Report", title_style),
        Spacer(1, 12),
        Paragraph("Generated: " + escape(datetime.now().strftime("%d %b %Y, %I:%M %p")), body_style),
        Spacer(1, 12),
    ]
    rows = [
        ["Result", report["prediction"]],
        ["Category", report["category"]],
        ["Risk score", str(report["risk_score"]) + "/100"],
        ["Risk level", report["risk_level"]],
    ]
    table = Table(rows, colWidths=[1.5 * inch, 4.8 * inch])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#dceefa")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story += [table, Spacer(1, 16), Paragraph("Message", styles["Heading2"]),
              Paragraph(escape(report["message"])[:3000].replace("\n", "<br/>"), body_style),
              Spacer(1, 12),
              Paragraph("Note: This is an automated screening aid, not a guarantee that a message or link is safe.", body_style)]
    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()

# =========================================================
# APP HEADER
# =========================================================
st.title("📩 SmartSMS")
st.subheader("AI-Powered Message Security System")
st.caption("Detect suspicious messages, review risk indicators and stay safer online.")

if model_error:
    st.error("Could not load the trained model files. Check that both .pkl files are inside the models folder.")
    st.code(model_error)
    st.stop()

# =========================================================
# MAIN SMS SCANNER
# =========================================================
st.markdown("---")
st.header("🔍 SMS Spam & Scam Scanner")

col1, col2 = st.columns([2, 1])
with col1:
    message = st.text_area("Enter the SMS message", height=150, placeholder="Paste a message here...")
with col2:
    language = st.selectbox("Message language", ["English", "Hindi", "Marathi"])
    sender = st.text_input("Sender ID (optional)", placeholder="e.g. BANKXX")

analyze_button = st.button("Analyze Message", type="primary", use_container_width=True)

if analyze_button:
    if not message.strip():
        st.warning("Please enter an SMS message first.")
    else:
        try:
            analysis_message = translate_message(message, language)
            is_spam = predict_spam(analysis_message)
            risk_score, risk_level = calculate_risk_score(message + " " + analysis_message, is_spam)
            category = detect_category(message + " " + analysis_message)
            prediction_text = "SPAM / SUSPICIOUS" if is_spam else "NORMAL / NOT FLAGGED"
            report = {
                "message": message,
                "prediction": prediction_text,
                "category": category,
                "risk_score": risk_score,
                "risk_level": risk_level,
            }
            st.session_state.latest_report = report
            st.session_state.total += 1
            if is_spam:
                st.session_state.spam += 1
            else:
                st.session_state.ham += 1
            st.session_state.sms_history.insert(0, {
                "Time": datetime.now().strftime("%d-%m-%Y %H:%M"),
                "Message": message[:120],
                "Result": prediction_text,
                "Risk": f"{risk_score}/100 ({risk_level})",
            })
            st.session_state.sms_history = st.session_state.sms_history[:100]

            if is_spam:
                st.error("🚨 Model result: SPAM / SUSPICIOUS")
            else:
                st.success("✅ Model result: NORMAL / NOT FLAGGED")
            m1, m2, m3 = st.columns(3)
            m1.metric("Risk score", f"{risk_score}/100")
            m2.metric("Risk level", risk_level)
            m3.metric("Message category", category)

            if language != "English":
                with st.expander("View English translation"):
                    st.write(analysis_message)

            reasons, advice = generate_safety_advice(message + " " + analysis_message, category, risk_score)
            st.subheader("🛡️ AI Safety Advisor")
            for reason in reasons:
                st.write("• " + reason)
            st.info(advice)

            st.subheader("🏦 Fake Bank Alert Check")
            st.write(detect_fake_bank_alert(message))

            links = detect_links(message)
            st.subheader("🔗 Links found in message")
            if links:
                for link in links:
                    st.code(link)
            else:
                st.write("No web link detected.")

            if sender.strip():
                sender_score, sender_level, sender_reasons = analyze_sender(sender)
                st.subheader("📱 Sender Intelligence")
                st.write(f"Pattern risk: **{sender_score}/100 ({sender_level})**")
                for reason in sender_reasons:
                    st.write("• " + reason)
                st.caption("This checks formatting patterns only. It cannot authenticate the sender.")
        except Exception as exc:
            st.error(f"Analysis could not be completed: {exc}")

# =========================================================
# BULK SMS SCANNER
# =========================================================
st.markdown("---")
st.header("📚 Bulk SMS Scanner")
st.caption("Upload a CSV file containing SMS messages. This scanner uses your existing English-language model.")
csv_file = st.file_uploader("Upload SMS CSV", type=["csv"], key="bulk_csv")
if csv_file is not None:
    try:
        bulk_df = pd.read_csv(csv_file)
        if bulk_df.empty:
            st.warning("The CSV file is empty.")
        else:
            text_columns = bulk_df.select_dtypes(include=["object"]).columns.tolist()
            if not text_columns:
                st.error("No text column was found in this CSV.")
            else:
                selected_column = st.selectbox("Select the SMS text column", text_columns)
                if st.button("Scan CSV", key="scan_bulk"):
                    results = []
                    for item in bulk_df[selected_column].fillna("").astype(str):
                        if not item.strip():
                            results.append(("EMPTY", 0, "Very Low"))
                        else:
                            spam_flag = predict_spam(item)
                            score, level = calculate_risk_score(item, spam_flag)
                            results.append(("SPAM" if spam_flag else "NORMAL", score, level))
                    bulk_df["SmartSMS Result"] = [r[0] for r in results]
                    bulk_df["Risk Score"] = [r[1] for r in results]
                    bulk_df["Risk Level"] = [r[2] for r in results]
                    st.dataframe(bulk_df, use_container_width=True)
                    st.download_button(
                        "Download scan results",
                        bulk_df.to_csv(index=False).encode("utf-8"),
                        file_name="smartsms_bulk_scan_results.csv",
                        mime="text/csv"
                    )
    except Exception as exc:
        st.error(f"Could not read or scan this CSV: {exc}")

# =========================================================
# QR CODE SCAM CHECKER
# =========================================================
st.markdown("---")
st.header("📷 QR Code Scam Checker")
qr_file = st.file_uploader("Upload an image containing a QR code", type=["png", "jpg", "jpeg"], key="qr_upload")
if qr_file is not None:
    qr_data = scan_qr_code(qr_file)
    if qr_data:
        st.success("QR code content decoded.")
        st.code(qr_data)
        if re.match(r"^(https?://|www\.)", qr_data, re.I):
            st.warning("This QR code contains a web link. Do not open it unless you trust the source.")
            url_score, url_level, url_reasons = analyze_phishing_url(qr_data)
            st.write(f"URL pattern score: **{url_score}/100 ({url_level})**")
            for reason in url_reasons:
                st.write("• " + reason)
        else:
            st.info("The QR code does not appear to contain a standard web link.")
    else:
        st.warning("No readable QR code was detected in this image.")

# =========================================================
# PHISHING URL ANALYZER
# =========================================================
st.markdown("---")
st.header("🌐 Phishing URL Analyzer")
url_input = st.text_input("Paste a suspicious URL", placeholder="https://example.com")
if st.button("Analyze URL", key="analyze_url"):
    if not url_input.strip():
        st.warning("Enter a URL first.")
    else:
        score, level, reasons = analyze_phishing_url(url_input)
        st.metric("URL pattern risk", f"{score}/100")
        st.write(f"Risk level: **{level}**")
        for reason in reasons:
            st.write("• " + reason)
        st.caption("Pattern-based screening only. It does not check live reputation, malware databases, domain age, certificates or shortened-link destinations. A low score does not guarantee safety.")

# =========================================================
# MODEL COMPARISON
# =========================================================
st.markdown("---")
st.header("📊 ML Model Comparison")
st.caption("Optional experiment comparing common classifiers on the public SMS Spam Collection dataset.")
if st.button("Run Model Comparison"):
    with st.spinner("Downloading dataset and training comparison models..."):
        try:
            from sklearn.model_selection import train_test_split
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.naive_bayes import MultinomialNB
            from sklearn.linear_model import LogisticRegression
            from sklearn.svm import LinearSVC
            from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

            dataset_url = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
            with urllib.request.urlopen(dataset_url, timeout=30) as response:
                zip_bytes = response.read()
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                data_name = next(name for name in zf.namelist() if name.endswith("SMSSpamCollection"))
                raw = pd.read_csv(zf.open(data_name), sep="\t", header=None, names=["label", "message"])
            raw["target"] = raw["label"].map({"ham": 0, "spam": 1})
            raw = raw.dropna(subset=["target", "message"])
            X_train, X_test, y_train, y_test = train_test_split(
                raw["message"], raw["target"], test_size=0.2, random_state=42, stratify=raw["target"]
            )
            vectorizer = TfidfVectorizer(stop_words="english")
            X_train_vec = vectorizer.fit_transform(X_train)
            X_test_vec = vectorizer.transform(X_test)
            classifiers = {
                "Multinomial Naive Bayes": MultinomialNB(),
                "Logistic Regression": LogisticRegression(max_iter=1000),
                "Linear SVC": LinearSVC(),
            }
            rows = []
            for name, clf in classifiers.items():
                clf.fit(X_train_vec, y_train)
                pred = clf.predict(X_test_vec)
                rows.append({
                    "Model": name,
                    "Accuracy": round(accuracy_score(y_test, pred), 4),
                    "Precision": round(precision_score(y_test, pred, zero_division=0), 4),
                    "Recall": round(recall_score(y_test, pred, zero_division=0), 4),
                    "F1 Score": round(f1_score(y_test, pred, zero_division=0), 4),
                })
            comparison = pd.DataFrame(rows).sort_values("F1 Score", ascending=False)
            st.dataframe(comparison, use_container_width=True)
            st.success("Model comparison completed.")
        except Exception as exc:
            st.error(f"Model comparison failed: {exc}")

# =========================================================
# ANALYTICS DASHBOARD
# =========================================================
st.markdown("---")
st.header("📈 SMS Analytics Dashboard")
a, b, c = st.columns(3)
a.metric("Total scans this session", st.session_state.total)
b.metric("Spam flagged", st.session_state.spam)
c.metric("Normal flagged", st.session_state.ham)
if st.session_state.total:
    chart_data = pd.DataFrame({
        "Type": ["Spam", "Normal"],
        "Count": [st.session_state.spam, st.session_state.ham]
    }).set_index("Type")
    st.bar_chart(chart_data)

# =========================================================
# SMS HISTORY
# =========================================================
st.markdown("---")
st.header("🕘 SMS History")
if st.session_state.sms_history:
    history_df = pd.DataFrame(st.session_state.sms_history)
    st.dataframe(history_df, use_container_width=True)
    if st.button("Clear session history"):
        st.session_state.sms_history = []
        st.session_state.total = 0
        st.session_state.spam = 0
        st.session_state.ham = 0
        st.session_state.latest_report = None
        st.rerun()
else:
    st.info("No messages scanned in this session yet.")
st.caption("History and counters are stored only for the current Streamlit session.")

# =========================================================
# PDF SECURITY REPORT
# =========================================================
st.markdown("---")
st.header("📄 PDF Security Report")
if st.session_state.latest_report:
    pdf_bytes = make_pdf_report(st.session_state.latest_report)
    st.download_button(
        "Download latest PDF report",
        data=pdf_bytes,
        file_name="SmartSMS_Security_Report.pdf",
        mime="application/pdf"
    )
else:
    st.info("Analyze a message first to generate its PDF report.")

# =========================================================
# FOOTER
# =========================================================
st.markdown("---")
st.caption("SmartSMS | Data Science Project | By Aman and Dushant")
st.caption("Important: SmartSMS is an educational screening tool. It can make mistakes; always verify suspicious messages independently.")
