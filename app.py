import joblib
import streamlit as st
from sentence_transformers import SentenceTransformer

import url_module

st.set_page_config(page_title="SMS Phishing Detector v3", layout="centered")


@st.cache_resource
def load_models():
    text_bundle = joblib.load("phishing_detector_v2_1.joblib")
    embedder = SentenceTransformer(text_bundle["embedding_model"])
    embedder.max_seq_length = 128
    url_bundle = url_module.load_url_model("url_model_v3.joblib", "popular_domains.txt")
    return text_bundle["classifier"], embedder, text_bundle.get("threshold", 0.5), url_bundle


clf, embedder, threshold, url_bundle = load_models()
scam_index = list(clf.classes_).index(1)

st.title("SMS Phishing & Smishing Detector (v3)")
st.write(
    "Paste an SMS or WhatsApp message to check its scam risk. The message text and any "
    "links inside it are analysed separately, then combined. Built for Nigerian-context "
    "scams such as BVN, PIN, OTP, fake-fee and fake-admission messages."
)

msg = st.text_area("Message text:", height=140)

if st.button("Analyze message"):
    if not msg.strip():
        st.warning("Please enter a message first.")
    else:
        text_risk = float(clf.predict_proba(embedder.encode([msg]))[0][scam_index])
        links = url_module.analyze_links(msg, url_bundle)
        final = url_module.combine(text_risk, links)

        if final >= threshold:
            st.error(f"LIKELY SCAM / PHISHING (risk: {final:.0%})")
        elif final >= 0.30:
            st.warning(
                f"SUSPICIOUS (risk: {final:.0%}). Do not click links or share anything. "
                "Verify through the official app or website."
            )
        else:
            st.success(f"Looks normal (risk: {final:.0%})")

        st.subheader("Why")
        st.write(f"**Message text score:** {text_risk:.0%}")
        if not links:
            st.write("**Links:** none found in this message.")
        for r in links:
            st.write(f"**Link:** `{r['url']}`  (link risk: {r['risk']:.0%})")
            if r["reasons"]:
                for why in r["reasons"]:
                    st.write(f"- {why}")
            else:
                st.write("- no specific warning signs found in the address itself")
        st.caption("Links are only analysed as text. They are never opened.")

st.caption(
    "This is a learning project tested on small datasets, so it can be wrong. "
    "Never share your PIN, OTP, BVN or password with anyone."
)
