"""Streamlit frontend for PROJECT TRAP scam awareness."""

from __future__ import annotations

import hashlib
import html
from typing import Any

import streamlit as st

st.set_page_config(
	page_title="PROJECT TRAP — Scam Detector",
	page_icon="🛡️",
	layout="wide",
	initial_sidebar_state="collapsed",
)

try:
	import backend
except Exception as exc:  # Keep a visible explanation if backend dependencies fail.
	backend = None  # type: ignore[assignment]
	BACKEND_IMPORT_ERROR = str(exc)
else:
	BACKEND_IMPORT_ERROR = ""

	st.markdown(
	"""
	<style>
	:root { color-scheme: light; }
	.stApp { background: #f6f4fb; color: #252641; }
	.block-container { max-width: 1320px; padding: 1.4rem 2rem 3rem; }
	[data-testid="stHeader"] { background: transparent; }
	.trap-hero { background: linear-gradient(115deg,#18294c,#263f70); border-radius: 20px;
	  padding: 1.45rem 2rem; color: white; margin-bottom: 1.25rem;
	  box-shadow: 0 10px 24px rgba(27,39,75,.14); }
	.trap-hero h1 { color: white; font-size: 2.15rem; margin: 0 0 .25rem; letter-spacing: .01em; }
	.trap-hero .tagline { color: #f1edff; font-size: 1.12rem; margin: 0; }
	.trap-hero .subtitle { color: #c9d4ed; font-size: .93rem; margin: .28rem 0 0; }
	.section-title { color:#202d52; font-size:1.35rem; font-weight:700; margin:.2rem 0 .2rem; }
	.section-copy { color:#73758c; margin:0 0 .8rem; }
	div[data-testid="stMetric"] { background:#fff; border:1px solid #eeebf5; border-radius:16px;
	  padding: .8rem 1rem; box-shadow:0 5px 16px rgba(36,38,72,.055); }
	div[data-testid="stMetricLabel"] { color:#777991; }
	div[data-testid="stMetricValue"] { color:#252b4c; }
	div.stButton > button { border-radius:11px; font-weight:650; min-height:2.7rem; }
	div.stButton > button[kind="primary"], div[data-testid="stFormSubmitButton"] > button[kind="primary"] {
	  color:#fff; border:0; background:linear-gradient(100deg,#744de0,#9b59d2);
	  box-shadow:0 5px 12px rgba(125,77,214,.22); }
	div.stButton > button[kind="secondary"], div[data-testid="stFormSubmitButton"] > button[kind="secondary"] {
	  background:#fff; color:#4e4c72; border:1px solid #e6e1f0; }
	div[data-testid="stTextArea"] textarea, div[data-testid="stTextInput"] input {
	  background:#fff; border-radius:12px; border-color:#e4e1ed; }
	div[data-testid="stFileUploader"] section { background:#fff; border:1px dashed #d9d3e8; border-radius:12px; }
	.trap-card { background:#fff; border:1px solid #eeebf5; border-radius:17px;
	  padding:1.1rem 1.2rem; box-shadow:0 6px 19px rgba(36,38,72,.06); margin:.35rem 0 .8rem; }
	.verdict-card { border-radius:17px; padding:1.25rem 1.3rem; margin:.3rem 0 .85rem;
	  border:1px solid transparent; }
	.verdict-card h2 { margin:0 0 .25rem; font-size:1.55rem; }
	.verdict-card p { margin:0; }
	.verdict-safe { background:#e9f6ed; color:#23643d; border-color:#d0ebd9; }
	.verdict-caution { background:#fff5d9; color:#765719; border-color:#f5e6ae; }
	.verdict-scam { background:#fdebed; color:#8d3c4b; border-color:#f5d2d7; }
	.reasons-card { background:#fff; border:1px solid #eeebf5; border-radius:14px; padding:.75rem 1rem; }
	.reason { margin:.35rem 0; color:#43455f; }
	.safety-card { background:#fff8e6; border:1px solid #f4e7bd; color:#625632;
	  border-radius:14px; padding:.85rem 1rem; }
	.safety-card ul { margin:.4rem 0 0; padding-left:1.2rem; }
	.risk-track { height:12px; border-radius:99px; overflow:hidden; background:#eceaf2; margin:.45rem 0 1rem; }
	.risk-fill { height:100%; border-radius:99px; background:linear-gradient(90deg,#52b788 0%,#eacb58 52%,#e67882 100%); }
	.trap-divider { text-align:center; color:#9997aa; font-size:.82rem; margin:.35rem 0; }
	.small-muted { color:#777991; font-size:.9rem; }
	</style>
	""",
	unsafe_allow_html=True,
)

st.markdown(
	"""
	<style>
	:root { color-scheme: light; }
	.stApp { background: #f6f4fb; color: #252641; }
	.block-container { max-width: 1320px; padding: 1.4rem 2rem 3rem; }
	[data-testid="stHeader"] { background: transparent; }
	.trap-hero { background: linear-gradient(115deg,#18294c,#263f70); border-radius: 20px;
	  padding: 1.45rem 2rem; color: white; margin-bottom: 1.25rem;
	  box-shadow: 0 10px 24px rgba(27,39,75,.14); }
	.trap-hero h1 { color: white; font-size: 2.15rem; margin: 0 0 .25rem; letter-spacing: .01em; }
	.trap-hero .tagline { color: #f1edff; font-size: 1.12rem; margin: 0; }
	.trap-hero .subtitle { color: #c9d4ed; font-size: .93rem; margin: .28rem 0 0; }
	.section-title { color:#202d52; font-size:1.35rem; font-weight:700; margin:.2rem 0 .2rem; }
	.section-copy { color:#73758c; margin:0 0 .8rem; }
	div[data-testid="stMetric"] { background:#fff; border:1px solid #eeebf5; border-radius:16px;
	  padding: .8rem 1rem; box-shadow:0 5px 16px rgba(36,38,72,.055); }
	div[data-testid="stMetricLabel"] { color:#777991; }
	div[data-testid="stMetricValue"] { color:#252b4c; }
	div.stButton > button { border-radius:11px; font-weight:650; min-height:2.7rem; }
	div.stButton > button[kind="primary"], div[data-testid="stFormSubmitButton"] > button[kind="primary"] {
	  color:#fff; border:0; background:linear-gradient(100deg,#744de0,#9b59d2);
	  box-shadow:0 5px 12px rgba(125,77,214,.22); }
	div.stButton > button[kind="secondary"], div[data-testid="stFormSubmitButton"] > button[kind="secondary"] {
	  background:#fff; color:#4e4c72; border:1px solid #e6e1f0; }
	div[data-testid="stTextArea"] textarea, div[data-testid="stTextInput"] input {
	  background:#fff; border-radius:12px; border-color:#e4e1ed; }
	div[data-testid="stFileUploader"] section { background:#fff; border:1px dashed #d9d3e8; border-radius:12px; }
	.trap-card { background:#fff; border:1px solid #eeebf5; border-radius:17px;
	  padding:1.1rem 1.2rem; box-shadow:0 6px 19px rgba(36,38,72,.06); margin:.35rem 0 .8rem; }
	.verdict-card { border-radius:17px; padding:1.25rem 1.3rem; margin:.3rem 0 .85rem;
	  border:1px solid transparent; }
	.verdict-card h2 { margin:0 0 .25rem; font-size:1.55rem; }
	.verdict-card p { margin:0; }
	.verdict-safe { background:#e9f6ed; color:#23643d; border-color:#d0ebd9; }
	.verdict-caution { background:#fff5d9; color:#765719; border-color:#f5e6ae; }
	.verdict-scam { background:#fdebed; color:#8d3c4b; border-color:#f5d2d7; }
	.reasons-card { background:#fff; border:1px solid #eeebf5; border-radius:14px; padding:.75rem 1rem; }
	.reason { margin:.35rem 0; color:#43455f; }
	.safety-card { background:#fff8e6; border:1px solid #f4e7bd; color:#625632;
	  border-radius:14px; padding:.85rem 1rem; }
	.safety-card ul { margin:.4rem 0 0; padding-left:1.2rem; }
	.risk-track { height:12px; border-radius:99px; overflow:hidden; background:#eceaf2; margin:.45rem 0 1rem; }
	.risk-fill { height:100%; border-radius:99px; background:linear-gradient(90deg,#52b788 0%,#eacb58 52%,#e67882 100%); }
	.trap-divider { text-align:center; color:#9997aa; font-size:.82rem; margin:.35rem 0; }
	.small-muted { color:#777991; font-size:.9rem; }
	</style>
	""",
	unsafe_allow_html=True,
)

st.markdown(
	"""
	<section class="trap-hero">
	  <h1>🛡️ PROJECT TRAP</h1>
	  <p class="tagline">Trap The Scam Before It Traps You</p>
	  <p class="subtitle">AI-Powered Scam Detection for India</p>
	</section>
	""",
	unsafe_allow_html=True,
)

st.info(
	"Awareness guidance only—not a guarantee. Never paste passwords, one-time codes, "
	"banking details, or identity numbers."
)

if backend is None:
	st.error(
		"The PROJECT TRAP backend could not be loaded. Check that backend.py and its "
		"dependencies are present and that the project environment is active. "
		f"Import detail: {BACKEND_IMPORT_ERROR}"
	)
	st.stop()


def _get_callable(*names: str) -> Any | None:
	"""Return the first callable backend API for compatible naming variants."""
	for name in names:
		candidate = getattr(backend, name, None)
		if callable(candidate):
			return candidate
	return None


def _count_successful_check(result: dict[str, Any]) -> None:
	"""Update session-only dashboard counters from a valid analysis response."""
	st.session_state["trap_messages_checked"] = st.session_state.get("trap_messages_checked", 0) + 1
	verdict = str(result.get("verdict", "")).casefold()
	if verdict == "likely scam":
		st.session_state["trap_scams_caught"] = st.session_state.get("trap_scams_caught", 0) + 1
	elif verdict == "legitimate-looking":
		st.session_state["trap_safe_messages"] = st.session_state.get("trap_safe_messages", 0) + 1


def _set_message_example(message: str) -> None:
	"""Populate the input from a synthetic example before the next render."""
	st.session_state["trap_message_input"] = message


def _show_analysis(result: Any) -> None:
	if not isinstance(result, dict):
		st.error("The analysis service returned an unexpected response.")
		return
	if result.get("status") != "success":
		st.error(result.get("message", "Analysis could not be completed. Please try again."))
		return

	verdict = str(result.get("verdict", "Uncertain"))
	score = result.get("risk_score", 0)
	if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
		st.error("The analysis returned an invalid risk score.")
		return

	verdict_key = verdict.casefold()
	if verdict_key == "legitimate-looking":
		label, icon, card_class = "SAFE", "✅", "verdict-safe"
		message = "This message looks safe and genuine."
	elif verdict_key == "likely scam":
		label, icon, card_class = "LIKELY SCAM", "🚨", "verdict-scam"
		message = "This message has warning signs. Verify independently before acting."
	else:
		label, icon, card_class = "SUSPICIOUS", "⚠️", "verdict-caution"
		message = "Review the warning signs and verify through an official source."

	st.markdown(
		f'<div class="verdict-card {card_class}"><h2>{icon} {label}</h2>'
		f'<p>{message}</p><p><small>Backend assessment: {html.escape(verdict)}</small></p></div>',
		unsafe_allow_html=True,
	)
	st.markdown(f"**Risk Score: {score} / 100**")
	st.markdown(
		f'<div class="risk-track"><div class="risk-fill" style="width:{score}%"></div></div>',
		unsafe_allow_html=True,
	)

	reasons = result.get("red_flags") or []
	if isinstance(reasons, str):
		reasons = [reasons]
	st.markdown("**Reasons**")
	if reasons:
		reasons_html = "".join(
			f'<p class="reason">⚠️ {html.escape(str(reason))}</p>' for reason in reasons
		)
		st.markdown(f'<div class="reasons-card">{reasons_html}</div>', unsafe_allow_html=True)
	else:
		st.markdown('<div class="reasons-card">✅ No clear warning signs were identified.</div>', unsafe_allow_html=True)

	if result.get("explanation"):
		st.markdown("**Explanation**")
		st.write(result["explanation"])
	if result.get("safe_next_step"):
		st.info(f"**Safe next step:** {result['safe_next_step']}")
	sources = result.get("sources") or []
	if sources:
		st.caption("Sources: " + ", ".join(str(source) for source in sources))

	st.markdown(
		"<div class='safety-card'><strong>🧭 Safety Tips</strong><ul>"
		"<li>Never click on unknown links</li>"
		"<li>Do not share personal or banking details</li>"
		"<li>If in doubt, verify with official source</li></ul></div>",
		unsafe_allow_html=True,
	)


st.markdown("### Your Dashboard")
stats = st.columns(3)
stats[0].metric("📨 Messages Checked", st.session_state.get("trap_messages_checked", 0))
stats[1].metric("🛡️ Scams Caught", st.session_state.get("trap_scams_caught", 0))
stats[2].metric("✅ Safe Messages", st.session_state.get("trap_safe_messages", 0))

left, right = st.columns([1.08, .92], gap="large")
with left:
	st.markdown('<p class="section-title">Check a Message</p>', unsafe_allow_html=True)
	st.markdown(
		'<p class="section-copy">Paste the message below or upload a screenshot to analyze:</p>',
		unsafe_allow_html=True,
	)
	if "trap_message_input" not in st.session_state:
		st.session_state["trap_message_input"] = ""
	uploaded_image = st.file_uploader(
		"📎 Upload Screenshot",
		type=["png", "jpg", "jpeg", "webp"],
		key="trap_screenshot_upload",
		help="Upload a screenshot and review the extracted text before analysis.",
	)
	if uploaded_image is not None:
		image_bytes = uploaded_image.getvalue()
		image_hash = hashlib.sha256(image_bytes).hexdigest()
		if st.session_state.get("trap_uploaded_image_hash") != image_hash:
			st.session_state["trap_uploaded_image_hash"] = image_hash
			try:
				from io import BytesIO

				from PIL import Image
				import pytesseract

				from PIL import ImageOps
				img = Image.open(BytesIO(image_bytes)).convert("RGB")
				img = img.resize((img.width*2, img.height*2))
				img = ImageOps.grayscale(img)
				extracted = pytesseract.image_to_string(img).strip()
				if extracted:
					st.session_state["trap_message_input"] = extracted[:10_000]
					st.session_state["trap_ocr_notice"] = "Screenshot text extracted. Review it, then analyze."
				else:
					st.session_state["trap_ocr_notice"] = "No readable text was found. You can paste the message manually."
			except Exception:
				st.session_state["trap_ocr_notice"] = "Screenshot OCR is unavailable here. Please paste the message text manually."
	ocr_notice = st.session_state.pop("trap_ocr_notice", None)
	if ocr_notice:
		st.info(ocr_notice)
	with st.form("analysis_form", clear_on_submit=False):
		suspicious_text = st.text_area(
			"Message text",
			key="trap_message_input",
			height=170,
			max_chars=10_000,
			placeholder="e.g. Get ₹5000 cashback! Click here: bit.ly/fake-link",
			label_visibility="collapsed",
			help="Maximum 10,000 characters. Remove credentials or personal information first.",
		)
		analyze_clicked = st.form_submit_button("Analyze Message", type="primary", use_container_width=True)

	# Example buttons sit outside the form so each click can populate the text field.
	st.markdown('<div class="trap-divider">— OR —</div>', unsafe_allow_html=True)
	st.markdown("**Try Example Messages**")
	example_left, example_right = st.columns(2)
	with example_left:
		st.button(
			"✅ Try Safe Example",
			use_container_width=True,
			on_click=_set_message_example,
			args=(
				"Your appointment at the campus library is confirmed for 10:00 AM tomorrow. "
				"You can view the schedule in the official student portal.",
			),
		)
	with example_right:
		st.button(
			"🚨 Try Scam Example",
			use_container_width=True,
			on_click=_set_message_example,
			args=(
				"Get ₹5000 cashback now! Your reward expires in 10 minutes. "
				"Click here: bit.ly/fake-link",
			),
		)

with right:
	st.markdown('<p class="section-title">Result</p>', unsafe_allow_html=True)
	if "trap_last_analysis" in st.session_state:
		_show_analysis(st.session_state["trap_last_analysis"])
	else:
		st.markdown(
			'<div class="trap-card"><strong>🔎 Your result will appear here</strong>'
			'<p class="small-muted">Analyze a message to see its estimated risk and the reasons behind it.</p></div>',
			unsafe_allow_html=True,
		)
		st.markdown(
			"<div class='safety-card'><strong>🧭 Safety Tips</strong><ul>"
			"<li>Never click on unknown links</li>"
			"<li>Do not share personal or banking details</li>"
			"<li>If in doubt, verify with official source</li></ul></div>",
			unsafe_allow_html=True,
		)

if analyze_clicked:
	if uploaded_image is not None and not suspicious_text.strip():
		st.error("No text is available from the screenshot. Paste the message before analyzing.")
	else:
		analyze = _get_callable("analyze_message")
		if analyze is None:
			st.error("The backend does not provide message analysis yet.")
		elif not suspicious_text.strip():
			st.error("Paste a message or URL before analyzing.")
		else:
			try:
				with st.spinner("Checking for warning signs…"):
					_analysis_result = analyze(suspicious_text)
				st.session_state["trap_last_analysis"] = _analysis_result
			except Exception:
				st.error("Analysis is temporarily unavailable. Please try again.")
			else:
				if (
					isinstance(_analysis_result, dict)
					and _analysis_result.get("status") == "success"
					and isinstance(_analysis_result.get("risk_score"), int)
					and not isinstance(_analysis_result.get("risk_score"), bool)
					and 0 <= _analysis_result["risk_score"] <= 100
				):
					_count_successful_check(_analysis_result)
				st.rerun()

st.divider()
st.markdown("### 💬 Ask a scam-safety question")
with st.form("question_form", clear_on_submit=True):
	question = st.text_input(
		"Your question",
		max_chars=10_000,
		placeholder="How can I verify whether a job offer is genuine?",
	)
	ask_clicked = st.form_submit_button("Ask Question", type="secondary")

if ask_clicked:
	answer_function = _get_callable("answer_question", "answer_safety_question")
	if answer_function is None:
		st.error("The backend does not provide safety-question answering yet.")
	elif not question.strip():
		st.error("Enter a scam-safety question first.")
	else:
		try:
			with st.spinner("Looking through scam-safety guidance…"):
				_answer_result = answer_function(question)
			st.session_state["trap_last_answer"] = _answer_result
		except Exception:
			st.error("The answer service is temporarily unavailable. Please try again.")
		else:
			if not isinstance(_answer_result, dict) or _answer_result.get("status") == "error":
				st.error(
					_answer_result.get("message", "The question could not be answered.")
					if isinstance(_answer_result, dict)
					else "The question service returned an unexpected response."
				)
			else:
				st.markdown("#### Answer")
				st.write(_answer_result.get("answer", "No answer was returned."))
				_sources = _answer_result.get("sources") or []
				if _sources:
					st.caption("Sources: " + ", ".join(str(source) for source in _sources))
				if _answer_result.get("history_saved") is False:
					st.caption("This answer could not be added to chat history.")
elif "trap_last_answer" in st.session_state:
	_last_answer = st.session_state["trap_last_answer"]
	if isinstance(_last_answer, dict) and _last_answer.get("status") != "error":
		st.markdown("#### Latest answer")
		st.write(_last_answer.get("answer", "No answer was returned."))
		_sources = _last_answer.get("sources") or []
		if _sources:
			st.caption("Sources: " + ", ".join(str(source) for source in _sources))


def _load_sidebar_data() -> None:
	"""Fetch recent reports and chat through backend-owned functions."""
	st.sidebar.title("Your activity")
	get_reports = _get_callable("get_recent_reports")
	get_history = _get_callable("get_recent_chat_messages")

	with st.sidebar.expander("Recent reports", expanded=True):
		if get_reports is None:
			st.caption("Reports are not available in the backend yet.")
		else:
			try:
				response = get_reports()
			except Exception:
				st.error("Could not load reports right now.")
			else:
				reports = response.get("reports", []) if isinstance(response, dict) else response
				if isinstance(response, dict) and response.get("status") == "error":
					st.caption(response.get("message", "Reports are unavailable."))
				elif not reports:
					st.caption("No saved reports yet.")
				else:
					for report in reports[:10]:
						if not isinstance(report, dict):
							continue
						with st.container(border=True):
							st.markdown(f"**#{report.get('id', '—')} · {report.get('user_verdict', 'Report')}**")
							st.caption(f"Estimated risk: {report.get('risk_score', '—')}/100 · {report.get('created_at', '')}")
							if report.get("red_flags"):
								st.caption(f"Warning signs: {report['red_flags']}")

	with st.sidebar.expander("Recent chat", expanded=False):
		if get_history is None:
			st.caption("Chat history is not available in the backend yet.")
		else:
			try:
				response = get_history()
			except Exception:
				st.error("Could not load chat history right now.")
			else:
				messages = response.get("messages", []) if isinstance(response, dict) else response
				if isinstance(response, dict) and response.get("status") == "error":
					st.caption(response.get("message", "Chat history is unavailable."))
				elif not messages:
					st.caption("No recent chat messages yet.")
				else:
					for message in messages[-12:]:
						if isinstance(message, dict):
							st.markdown(f"**{str(message.get('role', 'message')).capitalize()}:** {message.get('content', '')}")
							if message.get("created_at"):
								st.caption(str(message["created_at"]))


_load_sidebar_data()
