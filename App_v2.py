
import numpy as np
import streamlit as st
import joblib
import re
import ipaddress
import cv2
import io
import zipfile
import urllib.request
import pandas as pd

from reportlab.lib.pagesizes import A4
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse
from deep_translator import GoogleTranslator


# ==========================================
# LOAD TRAINED MODELS
# ==========================================

BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"

model = joblib.load(MODEL_DIR / "spam_model.pkl")
tfidf = joblib.load(MODEL_DIR / "tfidf_vectorizer.pkl")


# ==========================================
# TEXT CLEANING
# ==========================================

def clean_text(text):
    text = text.lower()
    text = re.sub(r"http\S+|www\S+", "", text)
    text = re.sub(r"[^a-zA-Z\s]", "", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


# ==========================================
# MESSAGE EXPLANATION
# ==========================================

def explain_message(message):
    keywords = [
        "free", "winner", "won", "prize",
        "claim", "urgent", "congratulations",
        "cash", "reward", "offer", "click",
        "loan", "verify", "otp", "bank",
        "password", "account"
    ]

    return [
        word for word in keywords
        if re.search(
            r"\b" + re.escape(word) + r"\b",
            message.lower()
        )
    ]


# ==========================================
# LINK DETECTION
# ==========================================

def detect_links(message):
    return re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        message,
        re.IGNORECASE
    )


# ==========================================
# SCAM CATEGORY
# ==========================================
def generate_pdf_report(message, prediction, category, risk_score, risk_level):

    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.pagesizes import A4

    buffer = io.BytesIO()

    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()

    content = []

    content.append(Paragraph("SmartSMS Security Report", styles["Title"]))
    content.append(Spacer(1, 20))

    content.append(Paragraph("SMS Analysis Report", styles["Heading2"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"Message: {message}", styles["BodyText"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"Prediction: {prediction}", styles["BodyText"]))
    content.append(Paragraph(f"Scam Category: {category}", styles["BodyText"]))
    content.append(Paragraph(f"Risk Score: {risk_score}/100", styles["BodyText"]))
    content.append(Paragraph(f"Risk Level: {risk_level}", styles["BodyText"]))

    content.append(Spacer(1, 20))
    content.append(Paragraph("Stay alert. Never share OTPs or passwords.", styles["Heading2"]))

    doc.build(content)

    buffer.seek(0)

    return buffer
def detect_category(message):
    msg = message.lower()

    if any(word in msg for word in [
        "otp", "bank", "account blocked",
        "credit card", "debit card"
    ]):
        return "🏦 Banking / OTP Scam"

    elif any(word in msg for word in [
        "won", "winner", "lottery", "prize", "reward"
    ]):
        return "🎁 Lottery / Prize Message"

    elif any(word in msg for word in [
        "job offer", "work from home",
        "hiring", "vacancy", "salary"
    ]):
        return "💼 Possible Fake Job Offer"

    elif any(word in msg for word in [
        "http://", "https://", "www."
    ]):
        return "🔗 Link-Containing Message"

    elif any(word in msg for word in [
        "discount", "sale", "offer", "free"
    ]):
        return "🛍️ Promotional Message"

    return "⚠️ Other / Unclassified Message"


# ==========================================
# FEATURE 1: SCAM RISK SCORE
# ==========================================

def calculate_risk_score(message, prediction):
    msg = message.lower()
    score = 0

    suspicious_words = [
        "otp", "urgent", "verify", "click",
        "account blocked", "password",
        "bank", "winner", "prize",
        "limited time", "claim now"
    ]

    for word in suspicious_words:
        if word in msg:
            score += 10

    if detect_links(message):
        score += 20

    if prediction == 1:
        score += 30

    score = min(score, 100)

    if score >= 70:
        level = "High Risk"
    elif score >= 40:
        level = "Medium Risk"
    elif score >= 20:
        level = "Low Risk"
    else:
        level = "Very Low Risk"

    return score, level


# ==========================================
# FEATURE 2: AI SAFETY ADVISOR
# ==========================================

def generate_safety_advice(message, category, risk_score):
    msg = message.lower()
    reasons = []
    advice = []

    if "otp" in msg:
        reasons.append("The message asks for your OTP.")
        advice.append("Never share your OTP with anyone.")

    if "password" in msg:
        reasons.append("The message asks for your password.")
        advice.append("Never share your password through SMS.")

    if detect_links(message):
        reasons.append("The message contains a link.")
        advice.append("Avoid clicking unknown or suspicious links.")

    if any(word in msg for word in [
        "urgent", "immediately", "limited time",
        "account blocked", "verify"
    ]):
        reasons.append("The message creates urgency or pressure.")
        advice.append("Do not rush. Verify independently.")

    if any(word in msg for word in [
        "winner", "prize", "lottery", "claim now"
    ]):
        reasons.append("The message may contain a fake prize offer.")
        advice.append("Do not pay money to claim an unexpected prize.")

    if any(word in msg for word in [
        "bank", "credit card", "account"
    ]):
        reasons.append("The message mentions banking or account details.")
        advice.append("Contact your bank using its official number.")

    if not reasons:
        reasons.append("No obvious suspicious signs were detected.")
        advice.append("Stay alert and verify unexpected messages.")

    if risk_score >= 70:
        status = "High Risk"
        advice.append("Do not respond. Block and report if suspicious.")
    elif risk_score >= 40:
        status = "Medium Risk"
        advice.append("Verify the sender before taking any action.")
    else:
        status = "Low Risk"
        advice.append("Continue using normal safety precautions.")

    return status, reasons, advice


# ==========================================
# FEATURE 3: FAKE BANK ALERT DETECTION
# ==========================================

def detect_fake_bank_alert(message):
    msg = message.lower()

    bank_keywords = [
        "bank", "sbi", "hdfc", "icici",
        "axis bank", "kotak", "pnb",
        "account", "debit card", "credit card"
    ]

    scam_keywords = [
        "account blocked", "account suspended",
        "update kyc", "kyc expired",
        "verify your account", "otp",
        "click here", "immediately",
        "urgent", "link", "transaction failed",
        "suspended", "blocked", "verify",
        "kyc", "password"
    ]

    has_bank_keyword = any(
        word in msg for word in bank_keywords
    )

    has_scam_keyword = any(
        word in msg for word in scam_keywords
    )

    has_link = bool(detect_links(message))

    if has_bank_keyword and (has_scam_keyword or has_link):
        return (
            True,
            "Possible Fake Bank Alert",
            "Do not click links or share OTPs. "
            "Verify directly through your bank's official app or website."
        )

    return (
        False,
        "No obvious fake bank alert detected",
        "Always verify unexpected banking messages independently."
    )


# ==========================================
# FEATURE 4: QR CODE SCANNER
# ==========================================

def scan_qr_code(uploaded_file):
    file_bytes = uploaded_file.getvalue()

    image_array = np.frombuffer(
        file_bytes,
        dtype=np.uint8
    )

    image = cv2.imdecode(
        image_array,
        cv2.IMREAD_COLOR
    )

    if image is None:
        return None

    detector = cv2.QRCodeDetector()
    decoded_text, points, _ = detector.detectAndDecode(image)

    if decoded_text:
        return decoded_text

    return None


# ==========================================
# FEATURE 5: SENDER INTELLIGENCE
# ==========================================

def analyze_sender(sender):
    sender = sender.strip()
    reasons = []
    score = 0

    if not sender:
        return 0, "Unknown", ["No sender information provided."]

    if len(sender) < 5:
        score += 20
        reasons.append("Sender ID is unusually short.")

    if len(sender) > 15:
        score += 20
        reasons.append("Sender ID is unusually long.")

    if not sender.replace("+", "").replace("-", "").replace(" ", "").isdigit():
        if any(char.isdigit() for char in sender):
            score += 15
            reasons.append("Sender ID contains a mixed letter-number pattern.")

    if sender.lower() in ["unknown", "private", "anonymous", "hidden"]:
        score += 40
        reasons.append("Sender identity is hidden or unknown.")

    score = min(score, 100)

    if score >= 50:
        level = "High Risk"
    elif score >= 20:
        level = "Medium Risk"
    else:
        level = "Low Risk"

    if not reasons:
        reasons.append("No obvious suspicious sender pattern detected.")

    return score, level, reasons


# ==========================================
# FEATURE 6: PHISHING URL ANALYZER
# ==========================================

def analyze_phishing_url(url):
    score = 0
    reasons = []

    try:
        url = url.strip()

        if not url:
            return 0, "Invalid URL", ["Please enter a URL."]

        # Add a scheme if the user enters only a domain
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
            url = "https://" + url

        parsed = urlparse(url)
        domain = parsed.hostname

        if not domain:
            return 0, "Invalid URL", ["Please enter a valid URL."]

        if parsed.scheme.lower() not in ["http", "https"]:
            return 0, "Invalid URL", ["Only HTTP and HTTPS URLs are supported."]

        if parsed.scheme.lower() != "https":
            score += 15
            reasons.append("URL does not use HTTPS.")

        domain = domain.lower()

        if domain.startswith("www."):
            domain = domain[4:]

        # Check IP address
        try:
            ipaddress.ip_address(domain)
            score += 30
            reasons.append("URL uses an IP address instead of a domain name.")
        except ValueError:
            pass

        # Check suspicious keywords
        suspicious_words = [
            "login", "verify", "update", "secure",
            "account", "banking", "password",
            "claim", "free", "winner"
        ]

        if any(word in url.lower() for word in suspicious_words):
            score += 20
            reasons.append("URL contains suspicious keywords.")

        # Check URL length
        if len(url) > 100:
            score += 15
            reasons.append("URL is unusually long.")

        # Check @ symbol
        if "@" in parsed.netloc:
            score += 30
            reasons.append("URL contains an unusual @ symbol.")

        # Check shortened domains
        shortened_domains = [
            "bit.ly", "tinyurl.com", "t.co",
            "is.gd", "cutt.ly", "shorturl.at"
        ]

        if domain in shortened_domains:
            score += 25
            reasons.append("URL uses a shortened link.")

        score = min(score, 100)

        if score >= 60:
            level = "High Risk"
        elif score >= 30:
            level = "Medium Risk"
        else:
            level = "Low Risk"

        if not reasons:
            reasons.append("No obvious suspicious URL patterns detected.")

        return score, level, reasons

    except Exception:
        return 0, "Invalid URL", ["Unable to analyze this URL."]


# ==========================================
# PAGE SETTINGS
# ==========================================

st.set_page_config(
    page_title="SmartSMS",
    page_icon="📩",
    layout="centered"
)


# ==========================================
# ANALYTICS INITIALIZATION
# ==========================================

if "total" not in st.session_state:
    st.session_state.total = 0

if "spam" not in st.session_state:
    st.session_state.spam = 0

if "ham" not in st.session_state:
    st.session_state.ham = 0

if "sms_history" not in st.session_state:
    st.session_state.sms_history = []


# ==========================================
# WEBSITE DESIGN
# ==========================================

st.title("📩 SmartSMS")
st.subheader("AI-Powered SMS Security System")

st.write("Check suspicious messages using Machine Learning.")

message = st.text_area(
    "Enter your SMS message:",
    height=150
)


# ==========================================
# MULTILINGUAL SUPPORT
# ==========================================

language = st.selectbox(
    "🌍 Select SMS Language",
    ["English", "Hindi", "Marathi"]
)

translation_consent = True

if language != "English":
    translation_consent = st.checkbox(
        "I agree to send this message to Google Translate "
        "for translation. I will not enter OTPs or sensitive information."
    )


# ==========================================
# ANALYZE MESSAGE
# ==========================================

if st.button("Analyze Message"):

    if not message.strip():
        st.warning("Please enter a message.")

    elif language != "English" and not translation_consent:
        st.warning("Please provide translation consent.")

    else:
        analysis_message = message

        # Translation
        if language != "English":
            try:
                with st.spinner("Translating message..."):
                    analysis_message = GoogleTranslator(
                        source="auto",
                        target="en"
                    ).translate(message)

                st.info("Translated Message:")
                st.write(analysis_message)

            except Exception:
                st.error("Translation failed. Check your internet connection.")
                st.stop()

        # Machine Learning Prediction
        cleaned = clean_text(analysis_message)
        features = tfidf.transform([cleaned])
        prediction = model.predict(features)[0]

        # Risk Score
        risk_text = message + " " + analysis_message

        risk_score, risk_level = calculate_risk_score(
            risk_text,
            prediction
        )

        # Message Category
        category = detect_category(analysis_message)

        # Save SMS History
        st.session_state.sms_history.append({
            "Date & Time": datetime.now().strftime("%d-%m-%Y %I:%M %p"),
            "Message": message,
            "Prediction": "SPAM" if prediction == 1 else "NORMAL",
            "Risk Score": f"{risk_score}/100",
            "Risk Level": risk_level,
            "Category": category
        })

        # Analytics Counters
        st.session_state.total += 1

        if prediction == 1:
            st.session_state.spam += 1
        else:
            st.session_state.ham += 1

        # Spam Detection Result
        st.divider()
        st.subheader("🔍 Spam Detection Result")

        if prediction == 1:
            st.error("🚨 SPAM MESSAGE DETECTED")
            st.write("This message may contain suspicious content.")
        else:
            st.success("✅ NORMAL MESSAGE")
            st.write("No spam detected by the model.")

        # Scam Risk Score
        st.divider()
        st.subheader("⚠️ Scam Risk Score")

        st.metric("Risk Score", f"{risk_score}/100", risk_level)
        st.progress(risk_score / 100)

        # Message Explanation
        st.divider()
        st.subheader("🔍 Message Explanation")

        reasons = explain_message(analysis_message)

        if reasons:
            st.write("Suspicious words found:")
            st.write(", ".join(reasons))
        else:
            st.write("No words from our basic suspicious-word list were found.")

        # Link Security
        st.subheader("🔗 Link Security Check")

        links = detect_links(message)

        if links:
            st.warning("This message contains links. Be careful before opening them.")
            for link in links:
                st.code(link)
        else:
            st.success("No links detected.")

        # Message Category
        st.divider()
        st.subheader("📂 Message Category")
        st.info(category)

        # Fake Bank Alert
        bank_alert, bank_title, bank_advice = detect_fake_bank_alert(risk_text)

        st.divider()
        st.subheader("🏦 Fake Bank Alert Detection")

        if bank_alert:
            st.error("🚨 " + bank_title)
            st.warning(bank_advice)
        else:
            st.success("✅ " + bank_title)
            st.info(bank_advice)

        # Safety Advisor
        advisor_status, advisor_reasons, advisor_advice = (
            generate_safety_advice(
                risk_text,
                category,
                risk_score
            )
        )

        st.divider()
        st.subheader("🛡️ AI Safety Advisor")

        st.write(f"Risk Assessment: **{advisor_status}**")
        st.markdown("**Why is this message suspicious?**")

        for reason in advisor_reasons:
            st.write("⚠️ " + reason)

        st.markdown("**What should you do?**")

        for tip in advisor_advice:
            st.write("✅ " + tip)


# ==========================================
# ANALYTICS DASHBOARD
# ==========================================

st.divider()
st.header("📊 Analytics Dashboard")

col1, col2 = st.columns(2)

with col1:
    st.metric("Total Messages", st.session_state.total)
    st.metric("Spam Detected", st.session_state.spam)

with col2:
    st.metric("Normal Messages", st.session_state.ham)

spam_rate = (
    st.session_state.spam / st.session_state.total * 100
    if st.session_state.total > 0 else 0
)

st.metric("Spam Percentage", f"{spam_rate:.2f}%")


# ==========================================
# BULK SMS SCANNER
# ==========================================

st.divider()
st.header("📂 Bulk SMS Scanner")

st.write("Upload a CSV file containing SMS messages to scan multiple messages.")

uploaded_file = st.file_uploader(
    "Upload SMS CSV file",
    type=["csv"],
    key="bulk_sms_file"
)

if uploaded_file is not None:
    try:
        bulk_df = pd.read_csv(uploaded_file)

        if "message" not in bulk_df.columns:
            st.error("CSV must contain a column named 'message'.")

        elif bulk_df.empty:
            st.warning("The uploaded CSV is empty.")

        else:
            bulk_df["message"] = bulk_df["message"].fillna("").astype(str)

            bulk_df["Prediction"] = [
                "SPAM" if p == 1 else "NORMAL"
                for p in model.predict(
                    tfidf.transform(
                        bulk_df["message"].apply(clean_text)
                    )
                )
            ]

            spam_count = (bulk_df["Prediction"] == "SPAM").sum()
            normal_count = (bulk_df["Prediction"] == "NORMAL").sum()

            st.success("Bulk scanning completed!")

            col1, col2 = st.columns(2)
            col1.metric("Spam Messages", int(spam_count))
            col2.metric("Normal Messages", int(normal_count))

            st.subheader("📊 Scan Results")
            st.dataframe(bulk_df, use_container_width=True)

            csv_data = bulk_df.to_csv(index=False)

            st.download_button(
                label="⬇️ Download Scan Report",
                data=csv_data,
                file_name="SmartSMS_Bulk_Report.csv",
                mime="text/csv"
            )

    except Exception as e:
        st.error(f"Unable to process CSV: {e}")


# ==========================================
# MACHINE LEARNING MODEL COMPARISON
# ==========================================

st.divider()
st.header("🤖 ML Model Comparison")

st.write(
    "Compare three machine learning algorithms "
    "using the SMS Spam Collection dataset."
)


@st.cache_data(show_spinner=False)
def load_sms_dataset():
    url = (
        "https://archive.ics.uci.edu/static/"
        "public/228/sms+spam+collection.zip"
    )

    with urllib.request.urlopen(url, timeout=60) as response:
        zip_data = response.read()

    with zipfile.ZipFile(io.BytesIO(zip_data)) as archive:
        filename = next(
            name for name in archive.namelist()
            if name.endswith("SMSSpamCollection")
        )

        dataset = archive.read(filename)

    df = pd.read_csv(
        io.BytesIO(dataset),
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="latin-1"
    )

    return df


@st.cache_data(show_spinner=False)
def compare_models(df):
    from sklearn.model_selection import train_test_split
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.linear_model import LogisticRegression
    from sklearn.svm import LinearSVC
    from sklearn.metrics import (
        accuracy_score,
        precision_score,
        recall_score,
        f1_score
    )

    X_train, X_test, y_train, y_test = train_test_split(
        df["message"],
        df["label"],
        test_size=0.2,
        random_state=42,
        stratify=df["label"]
    )

    vectorizer = TfidfVectorizer(max_features=5000)

    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)

    models = {
        "Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(max_iter=1000),
        "Linear SVM": LinearSVC()
    }

    results = []

    for name, current_model in models.items():
        current_model.fit(X_train_tfidf, y_train)
        predictions = current_model.predict(X_test_tfidf)

        results.append({
            "Model": name,
            "Accuracy": round(accuracy_score(y_test, predictions) * 100, 2),
            "Precision": round(
                precision_score(y_test, predictions, pos_label="spam",
                                zero_division=0) * 100, 2
            ),
            "Recall": round(
                recall_score(y_test, predictions, pos_label="spam",
                             zero_division=0) * 100, 2
            ),
            "F1-score": round(
                f1_score(y_test, predictions, pos_label="spam",
                         zero_division=0) * 100, 2
            )
        })

    return pd.DataFrame(results)


if st.button("🚀 Compare ML Models"):
    try:
        with st.spinner("Downloading dataset and training models..."):
            comparison_data = load_sms_dataset()
            results = compare_models(comparison_data)

        st.success("Model comparison completed!")

        st.subheader("📊 Model Performance")
        st.dataframe(results, use_container_width=True, hide_index=True)

        st.subheader("📈 Performance Chart")
        st.bar_chart(
            results.set_index("Model")[
                ["Accuracy", "Precision", "Recall", "F1-score"]
            ]
        )

        best_model = results.loc[results["F1-score"].idxmax()]

        st.success(
            f"Best model by spam F1-score: {best_model['Model']}"
        )

        st.caption(
            "Dataset: UCI SMS Spam Collection. "
            "All models use the same stratified train/test split."
        )

    except Exception as e:
        st.error(f"Model comparison failed: {e}")


# ==========================================
# QR CODE SCAM DETECTION
# ==========================================

st.divider()
st.header("📷 QR Code Scam Detection")

st.write("Upload a QR code image to extract and inspect its content.")

uploaded_qr = st.file_uploader(
    "Upload QR Code Image",
    type=["png", "jpg", "jpeg"],
    key="qr_upload"
)

if uploaded_qr is not None:
    if st.button("Scan QR Code"):
        try:
            qr_result = scan_qr_code(uploaded_qr)

            if qr_result:
                st.success("QR Code scanned successfully!")
                st.subheader("Extracted QR Content")
                st.code(qr_result)

                if detect_links(qr_result):
                    st.warning(
                        "This QR code contains a link. "
                        "Do not open it unless you trust the source."
                    )
                else:
                    st.info(
                        "No web link detected. Still verify the content "
                        "before taking action."
                    )
            else:
                st.error("No QR code detected. Please upload a clear QR image.")

        except Exception as e:
            st.error(f"QR scanning failed: {e}")


# ==========================================
# SMS HISTORY DASHBOARD
# ==========================================

st.divider()
st.header("📜 SMS History Dashboard")

if st.session_state.sms_history:
    history_df = pd.DataFrame(st.session_state.sms_history)

    st.write(f"Total Analyzed Messages: {len(history_df)}")

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )

    if st.button("🗑️ Clear SMS History"):
        st.session_state.sms_history = []
        st.success("SMS history cleared successfully!")
        st.rerun()

else:
    st.info("No SMS history available yet. Analyze a message first.")


# ==========================================
# SENDER INTELLIGENCE SYSTEM
# ==========================================

st.divider()
st.header("🔍 Sender Intelligence System")

st.write("Enter the sender ID or phone number to check suspicious patterns.")

sender_input = st.text_input(
    "Enter Sender ID / Phone Number",
    placeholder="Example: +919876543210",
    key="sender_input"
)

if st.button("Analyze Sender"):
    if sender_input.strip():
        sender_score, sender_level, sender_reasons = analyze_sender(sender_input)

        st.subheader("Sender Analysis Result")
        st.metric("Sender Risk Score", f"{sender_score}/100")

        if sender_level == "High Risk":
            st.error(sender_level)
        elif sender_level == "Medium Risk":
            st.warning(sender_level)
        else:
            st.success(sender_level)

        st.write("**Analysis Details:**")

        for reason in sender_reasons:
            st.write("•", reason)

        st.info(
            "This analysis checks sender patterns only. "
            "It cannot verify the sender's real identity."
        )
    else:
        st.warning("Please enter a sender ID or phone number.")


# ==========================================
# FEATURE 7: PHISHING URL ANALYZER
# ==========================================

st.divider()
st.header("🌐 Phishing URL Analyzer")

st.write(
    "Check URLs for suspicious patterns before opening them."
)

url_input = st.text_input(
    "Enter URL to analyze",
    placeholder="Example: https://example.com",
    key="url_input"
)

if st.button("Analyze URL"):
    if url_input.strip():
        url_score, url_level, url_reasons = analyze_phishing_url(url_input)

        if url_level == "Invalid URL":
            st.error(url_level)
        else:
            st.subheader("URL Analysis Result")

            st.metric(
                "URL Risk Score",
                f"{url_score}/100"
            )

            st.progress(url_score / 100)

            if url_level == "High Risk":
                st.error(url_level)
            elif url_level == "Medium Risk":
                st.warning(url_level)
            else:
                st.success(url_level)

            st.write("**Analysis Details:**")

            for reason in url_reasons:
                st.write("⚠️", reason)

            st.info(
                "This is a pattern-based check, not a live website "
                "or malware reputation check. A low score does not "
                "guarantee that a URL is safe. Do not open suspicious links."
            )
    else:
        st.warning("Please enter a URL.")


# ==========================================
# FOOTER
# ==========================================

st.divider()
st.caption("SmartSMS | Project By Aman and Dushant")
