"""
PDF Unlocker - web version - Viking Fire Protection Inc.
Upload tender PDFs, get back copies that accept markups.
"""
import hmac
import time

import streamlit as st

from unlocker_core import unlock_many, zip_outputs

BLUE = "#114D98"

st.set_page_config(page_title="PDF Unlocker", page_icon="🔓", layout="centered")
st.markdown(
    f"""
    <style>
      .viking-title {{ color:{BLUE}; font-weight:800; letter-spacing:.18em; font-size:.85rem; margin-bottom:0; }}
      .viking-sub   {{ color:gray; margin-top:0; }}
    </style>
    <p class="viking-title">VIKING FIRE PROTECTION INC.</p>
    """,
    unsafe_allow_html=True,
)
st.title("PDF Unlocker")
st.markdown('<p class="viking-sub">Removes the locks that block markups on tender PDFs.</p>',
            unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Password gate (second layer on top of the app's private-sharing setting)
# ---------------------------------------------------------------------------
def require_password():
    try:
        expected = str(st.secrets["APP_PASSWORD"])
    except Exception:
        expected = ""
    if not expected:
        st.error("This app is not configured: add APP_PASSWORD under App settings > Secrets.")
        st.stop()
    if st.session_state.get("auth_ok"):
        return
    pw = st.text_input("Password", type="password")
    if pw:
        if hmac.compare_digest(pw.encode(), expected.encode()):
            st.session_state["auth_ok"] = True
            st.rerun()
        time.sleep(1.5)  # slows down guessing
        st.error("Wrong password.")
    st.stop()


require_password()

# ---------------------------------------------------------------------------
# Main screen
# ---------------------------------------------------------------------------
LABELS = {
    "unlocked": ("Unlocked", "✅"),
    "clean": ("Already OK", "▫️"),
    "password": ("Needs the open password - skipped", "🔑"),
    "portfolio": ("Portfolio opened", "📂"),
    "error": ("Error", "❌"),
}

with st.form("upload_form", clear_on_submit=False):
    uploads = st.file_uploader("Drop one or more PDFs here", type=["pdf"], accept_multiple_files=True)
    go = st.form_submit_button("Unlock", type="primary")

if go:
    if not uploads:
        st.warning("Add at least one PDF first.")
    else:
        with st.spinner("Unlocking..."):
            files = [(u.name, u.getvalue()) for u in uploads]
            results, outputs = unlock_many(files)
            st.session_state["results"] = results
            st.session_state["outputs"] = outputs
            st.session_state["zip"] = zip_outputs(outputs) if len(outputs) > 1 else None

results = st.session_state.get("results")
if results:
    for label, status, detail in results:
        text, icon = LABELS.get(status, (status, ""))
        extra = f" - {detail}" if detail else ""
        st.write(f"{icon} **{label}** - {text}{extra}")

    outputs = st.session_state.get("outputs", {})
    st.divider()
    if len(outputs) == 1:
        name, data = next(iter(outputs.items()))
        st.download_button("Download PDF", data, file_name=name.split("/")[-1],
                           mime="application/pdf", type="primary")
    elif len(outputs) > 1:
        st.download_button("Download all as ZIP", st.session_state["zip"],
                           file_name="unlocked_pdfs.zip", mime="application/zip", type="primary")
    else:
        st.info("Nothing to download.")
    st.caption("Files are processed in memory and are not kept on the server. "
               "Browsers mark downloads as 'from the internet'; if Windows opens a file in Protected View, "
               "right-click it > Properties > Unblock.")
