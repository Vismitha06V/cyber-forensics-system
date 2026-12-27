/* Evidence Integrity: page logic.
 * Kept in its own file (no inline scripts or event attributes) so the Content Security Policy
 * can block anything injected into the page. Text from the server is written with textContent
 * or escaped first.
 */
(function () {
  "use strict";

  const VIEWS = ["loading", "signin", "home", "timeline", "integrity", "datasets", "cases", "settings", "terms", "privacy"];
  const LANGS = ["en", "kn", "hi"];

  // ---- Languages: English, Kannada and Hindi. Server messages stay in English. ----
  const I18N = {
    en: {
      back: "← Back", settings: "Settings", signout: "Sign out",
      s_eyebrow: "Evidence integrity", s_h1: "Seal the evidence once. Check any copy later.",
      s_p: "Every network flow is hashed, grouped into blocks and chained together. Any copy can be checked against the sealed chain, and each altered row is listed by its number.",
      s_seal_t: "Seal", s_seal_d: "Hash every row and link the blocks into one chain.",
      s_verify_t: "Verify", s_verify_d: "Compare any copy with the sealed chain.",
      s_trace_t: "Trace", s_trace_d: "Review the timeline and the flagged events.",
      signin_title: "Sign in", signin_submit: "Sign in", register_title: "Create account", register_submit: "Create account",
      label_email: "Email", label_password: "Password",
      toggle_register: "New here? Create an account", toggle_signin: "I already have an account",
      signin_signing: "Signing in...", signin_creating: "Creating account...",
      home_eyebrow: "Overview", home_title: "Where do you want to start?",
      home_sub: "Each area opens full screen. Use Back to return here.",
      r1_t: "Timeline and summary", r1_d: "Every analyzed flow in time order, with attack categories and anomaly flags.",
      r2_t: "Integrity check", r2_d: "Check the original evidence, or a tampered copy, against the sealed chain.",
      r3_t: "Datasets", r3_d: "Datasets for each team, kept separate.",
      r4_t: "Cases", r4_d: "Group the datasets of one investigation together.",
      tl_eyebrow: "01 · Timeline", tl_title: "Timeline and summary",
      tl_sub: "Analyzed CIC-IDS2017 network flows, in time order.", tl_summary: "Summary", tl_events: "Events",
      tl_search_ph: "Search label, category or severity", tl_all_labels: "All labels", tl_anom_only: "Anomalies only",
      tl_search: "Search", tl_prev: "Previous", tl_next: "Next",
      th_no: "#", th_time: "Timestamp", th_real: "Real label", th_pred: "Predicted", th_cat: "Category", th_sev: "Severity", th_anom: "Anomaly",
      tl_loading: "Loading...", tl_showing: "Showing {shown} of {matched} matching flows.",
      tl_none: "No flows match these filters.", tl_page: "Page {page} of {pages}",
      c_flows: "Flows analyzed", c_anom: "Flagged anomalies",
      in_eyebrow: "02 · Integrity", in_title: "Integrity check",
      in_sub: "Compare evidence with the sealed hash chain. Each altered row is listed by its number.",
      in_verify_orig: "Verify original evidence", in_verify_tamp: "Verify tampered copy",
      in_none: "No check run yet.", in_raw: "Raw result", in_checking: "Verifying...", in_done: "Verification complete.",
      in_orig_title: "Original evidence", in_tamp_title: "Tampered copy",
      in_no_changes: "{title}: no changes detected", in_altered: "{title}: {n} altered row(s) detected",
      ds_eyebrow: "03 · Datasets", ds_title: "Datasets", ds_sub: "Each team's data is kept separate.",
      ds_available: "Available", ds_sample_desc: "Balanced sample of 29,091 flows, sealed in 30 blocks", ds_ready: "Ready",
      ds_team: "Team datasets", ds_team_line: "Team: {team}",
      ds_no_team: "Your account is not on a team yet, so there are no team datasets to show. An admin can add you to one.",
      ds_none: "No datasets for your team yet.", ds_loading: "Loading...",
      ds_upload_t: "Upload and seal a CSV",
      ds_upload_help: "The file must have the columns label, predicted_label and is_anomaly. It is sealed on upload and kept on the server, unchanged.",
      ds_name: "Dataset name", ds_file: "CSV file (up to 25 MB)", ds_upload_btn: "Upload and seal",
      ds_uploading: "Uploading and sealing...", ds_need_name: "Give the dataset a name.", ds_need_file: "Choose a CSV file first.",
      ds_check_t: "Check a copy",
      ds_check_help: "Choose a sealed dataset, then a copy of it. Any changed rows are listed by row number, counted from 0.",
      ds_sealed_ds: "Sealed dataset", ds_copy: "Copy to check", ds_check_btn: "Check copy",
      ds_report_btn: "Download report (HTML)", ds_checking: "Checking...", ds_need_ds: "Upload a dataset first, then check copies of it.",
      ds_need_copy: "Choose the copy to check.", ds_ok: "Checked against the sealed record.",
      ds_warn: "Warning: the server's stored original no longer matches its seal. Ask an admin to investigate.",
      ds_no_changes: "No changes detected in {rows} rows.", ds_altered: "{n} altered row(s): {rows}",
      ds_report_ok: "Report downloaded.", ds_sealed_msg: "Sealed {rows} rows in {blocks}.",
      ds_row_info: "{rows} rows, sealed in {blocks}, uploaded by {by} on {date}", ds_sealed_tag: "Sealed",
      block_one: "{n} block", block_many: "{n} blocks",
      ds_custody_btn: "Custody log", ds_custody_t: "Chain of custody", ds_custody_summary: "{name}: {message}",
      cs_eyebrow: "04 · Cases", cs_title: "Cases",
      cs_sub: "Group the datasets of one investigation. Every change is logged in each dataset's chain of custody.",
      cs_list_t: "Your team's cases", cs_none: "No cases for your team yet.", cs_open: "Open",
      cs_new_t: "New case", cs_new_help: "Give the case a short title and a note on what is being investigated.",
      cs_title_lbl: "Title", cs_desc_lbl: "Note", cs_create_btn: "Create case", cs_created: "Case created.",
      cs_detail_meta: "Team: {team} · Created by {by} on {date}", cs_no_datasets: "No datasets in this case yet.",
      cs_add_lbl: "Add a dataset from your team", cs_add_btn: "Add to case", cs_added: "Dataset added to the case.",
      cs_none_to_add: "No more datasets from your team to add.", cs_custody: "Custody: {message}",
      cs_datasets_n: "{n} dataset(s)",
      st_eyebrow: "Settings", st_title: "Account and preferences",
      st_sub: "Your account, password, theme and legal pages.", st_account: "Account", st_email: "Email",
      st_role: "Role", st_session: "Session", st_password: "Password",
      st_new_pw: "New password (8 characters or more)", st_confirm_pw: "Confirm new password",
      st_change: "Change password", st_pw_changed: "Password changed.", st_pw_mismatch: "The two passwords do not match.",
      st_appearance: "Appearance", st_theme: "Theme", st_dark: "Dark", st_light: "Light", st_lang: "Language",
      st_legal: "Legal", st_terms: "Terms and conditions", st_privacy: "Privacy policy", st_open: "Open",
      net_err: "Cannot reach the server. Check your connection and try again.",
      session_ended: "Your session has ended. Please sign in again.", signed_out: "You have signed out.",
      http_err: "Server returned HTTP {status}", loading_msg: "Loading...",
      legal_eyebrow: "Legal", terms_title: "Terms and conditions", priv_title: "Privacy policy",
      legal_note: "Placeholder text. Replace this with your final wording before publishing.",
      terms_p: "This tool is provided for analysis and demonstration. It proves whether a data file has changed since it was sealed. It does not prove that the original collection was authentic, and it is not certified for legal use.",
      priv_p: "The demo dataset is public network-traffic data with no personal identifiers. Account email addresses are stored by the sign-in provider. The server keeps verification logs and a chain of custody for each uploaded dataset, which record the account email, the action and the time. The final wording will state exactly what is stored and for how long.",
      st_log: "Server log (admin)", st_log_help: "Recent events. Passwords, tokens and email addresses are never written here.",
      st_log_refresh: "Refresh", st_log_empty: "No entries yet.",
    },
    kn: {
      back: "← ಹಿಂದೆ", settings: "ಸೆಟ್ಟಿಂಗ್‌ಗಳು", signout: "ಸೈನ್ ಔಟ್",
      s_eyebrow: "ಸಾಕ್ಷ್ಯದ ಸಮಗ್ರತೆ", s_h1: "ಸಾಕ್ಷ್ಯವನ್ನು ಒಮ್ಮೆ ಮುದ್ರಿಸಿ. ನಂತರ ಯಾವುದೇ ಪ್ರತಿಯನ್ನು ಪರಿಶೀಲಿಸಿ.",
      s_p: "ಪ್ರತಿ ನೆಟ್‌ವರ್ಕ್ ಫ್ಲೋ ಅನ್ನು ಹ್ಯಾಷ್ ಮಾಡಿ, ಬ್ಲಾಕ್‌ಗಳಾಗಿ ಗುಂಪು ಮಾಡಿ ಒಂದೇ ಸರಣಿಯಾಗಿ ಜೋಡಿಸಲಾಗುತ್ತದೆ. ಯಾವುದೇ ಪ್ರತಿಯನ್ನು ಮುದ್ರಿತ ಸರಣಿಯೊಂದಿಗೆ ಪರಿಶೀಲಿಸಬಹುದು, ಮತ್ತು ಬದಲಾದ ಪ್ರತಿ ಸಾಲನ್ನು ಅದರ ಸಂಖ್ಯೆಯೊಂದಿಗೆ ತೋರಿಸಲಾಗುತ್ತದೆ.",
      s_seal_t: "ಮುದ್ರೆ", s_seal_d: "ಪ್ರತಿ ಸಾಲನ್ನು ಹ್ಯಾಷ್ ಮಾಡಿ ಬ್ಲಾಕ್‌ಗಳನ್ನು ಒಂದು ಸರಣಿಯಾಗಿ ಜೋಡಿಸಿ.",
      s_verify_t: "ಪರಿಶೀಲನೆ", s_verify_d: "ಯಾವುದೇ ಪ್ರತಿಯನ್ನು ಮುದ್ರಿತ ಸರಣಿಯೊಂದಿಗೆ ಹೋಲಿಸಿ.",
      s_trace_t: "ಜಾಡು ಹಿಡಿಯಿರಿ", s_trace_d: "ಕಾಲರೇಖೆ ಮತ್ತು ಗುರುತಿಸಲಾದ ಘಟನೆಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.",
      signin_title: "ಸೈನ್ ಇನ್", signin_submit: "ಸೈನ್ ಇನ್", register_title: "ಖಾತೆ ರಚಿಸಿ", register_submit: "ಖಾತೆ ರಚಿಸಿ",
      label_email: "ಇಮೇಲ್", label_password: "ಪಾಸ್‌ವರ್ಡ್",
      toggle_register: "ಹೊಸ ಬಳಕೆದಾರರೇ? ಖಾತೆ ರಚಿಸಿ", toggle_signin: "ಈಗಾಗಲೇ ಖಾತೆ ಇದೆ",
      signin_signing: "ಸೈನ್ ಇನ್ ಆಗುತ್ತಿದೆ...", signin_creating: "ಖಾತೆ ರಚಿಸಲಾಗುತ್ತಿದೆ...",
      home_eyebrow: "ಅವಲೋಕನ", home_title: "ನೀವು ಎಲ್ಲಿಂದ ಪ್ರಾರಂಭಿಸಲು ಬಯಸುತ್ತೀರಿ?",
      home_sub: "ಪ್ರತಿ ವಿಭಾಗವು ಪೂರ್ಣ ಪರದೆಯಲ್ಲಿ ತೆರೆಯುತ್ತದೆ. ಇಲ್ಲಿಗೆ ಹಿಂತಿರುಗಲು ಹಿಂದೆ ಬಟನ್ ಬಳಸಿ.",
      r1_t: "ಕಾಲರೇಖೆ ಮತ್ತು ಸಾರಾಂಶ", r1_d: "ವಿಶ್ಲೇಷಿಸಿದ ಪ್ರತಿ ಫ್ಲೋ ಅನ್ನು ಕಾಲಕ್ರಮದಲ್ಲಿ, ದಾಳಿ ವರ್ಗಗಳು ಮತ್ತು ಅನಾಮಲಿ ಗುರುತುಗಳೊಂದಿಗೆ ತೋರಿಸಲಾಗುತ್ತದೆ.",
      r2_t: "ಸಮಗ್ರತೆ ಪರಿಶೀಲನೆ", r2_d: "ಮೂಲ ಸಾಕ್ಷ್ಯ ಅಥವಾ ತಿರುಚಿದ ಪ್ರತಿಯನ್ನು ಮುದ್ರಿತ ಸರಣಿಯೊಂದಿಗೆ ಪರಿಶೀಲಿಸಿ.",
      r3_t: "ಡೇಟಾಸೆಟ್‌ಗಳು", r3_d: "ಪ್ರತಿ ತಂಡಕ್ಕೆ ಪ್ರತ್ಯೇಕ ಡೇಟಾಸೆಟ್‌ಗಳು.",
      r4_t: "ಪ್ರಕರಣಗಳು", r4_d: "ಒಂದು ತನಿಖೆಯ ಡೇಟಾಸೆಟ್‌ಗಳನ್ನು ಒಟ್ಟಿಗೆ ಗುಂಪು ಮಾಡಿ.",
      tl_eyebrow: "01 · ಕಾಲರೇಖೆ", tl_title: "ಕಾಲರೇಖೆ ಮತ್ತು ಸಾರಾಂಶ",
      tl_sub: "ವಿಶ್ಲೇಷಿಸಿದ CIC-IDS2017 ನೆಟ್‌ವರ್ಕ್ ಫ್ಲೋಗಳು, ಕಾಲಕ್ರಮದಲ್ಲಿ.", tl_summary: "ಸಾರಾಂಶ", tl_events: "ಘಟನೆಗಳು",
      tl_search_ph: "ಲೇಬಲ್, ವರ್ಗ ಅಥವಾ ತೀವ್ರತೆಯಿಂದ ಹುಡುಕಿ", tl_all_labels: "ಎಲ್ಲಾ ಲೇಬಲ್‌ಗಳು", tl_anom_only: "ಅನಾಮಲಿಗಳು ಮಾತ್ರ",
      tl_search: "ಹುಡುಕು", tl_prev: "ಹಿಂದಿನ", tl_next: "ಮುಂದಿನ",
      th_no: "#", th_time: "ಸಮಯ", th_real: "ನಿಜವಾದ ಲೇಬಲ್", th_pred: "ಊಹಿಸಲಾದ", th_cat: "ವರ್ಗ", th_sev: "ತೀವ್ರತೆ", th_anom: "ಅನಾಮಲಿ",
      tl_loading: "ಲೋಡ್ ಆಗುತ್ತಿದೆ...", tl_showing: "{matched} ಫ್ಲೋಗಳಲ್ಲಿ {shown} ತೋರಿಸಲಾಗಿದೆ.",
      tl_none: "ಈ ಫಿಲ್ಟರ್‌ಗಳಿಗೆ ಯಾವುದೇ ಫ್ಲೋ ಹೊಂದಿಕೆಯಾಗುವುದಿಲ್ಲ.", tl_page: "ಪುಟ {page} / {pages}",
      c_flows: "ವಿಶ್ಲೇಷಿಸಿದ ಫ್ಲೋಗಳು", c_anom: "ಗುರುತಿಸಲಾದ ಅನಾಮಲಿಗಳು",
      in_eyebrow: "02 · ಸಮಗ್ರತೆ", in_title: "ಸಮಗ್ರತೆ ಪರಿಶೀಲನೆ",
      in_sub: "ಸಾಕ್ಷ್ಯವನ್ನು ಮುದ್ರಿತ ಹ್ಯಾಷ್ ಸರಣಿಯೊಂದಿಗೆ ಹೋಲಿಸಿ. ಬದಲಾದ ಪ್ರತಿ ಸಾಲನ್ನು ಅದರ ಸಂಖ್ಯೆಯೊಂದಿಗೆ ತೋರಿಸಲಾಗುತ್ತದೆ.",
      in_verify_orig: "ಮೂಲ ಸಾಕ್ಷ್ಯ ಪರಿಶೀಲಿಸಿ", in_verify_tamp: "ತಿರುಚಿದ ಪ್ರತಿ ಪರಿಶೀಲಿಸಿ",
      in_none: "ಇನ್ನೂ ಪರಿಶೀಲನೆ ನಡೆಸಿಲ್ಲ.", in_raw: "ಮೂಲ ಫಲಿತಾಂಶ", in_checking: "ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...", in_done: "ಪರಿಶೀಲನೆ ಪೂರ್ಣಗೊಂಡಿದೆ.",
      in_orig_title: "ಮೂಲ ಸಾಕ್ಷ್ಯ", in_tamp_title: "ತಿರುಚಿದ ಪ್ರತಿ",
      in_no_changes: "{title}: ಯಾವುದೇ ಬದಲಾವಣೆ ಕಂಡುಬಂದಿಲ್ಲ", in_altered: "{title}: {n} ಬದಲಾದ ಸಾಲು(ಗಳು) ಕಂಡುಬಂದಿವೆ",
      ds_eyebrow: "03 · ಡೇಟಾಸೆಟ್‌ಗಳು", ds_title: "ಡೇಟಾಸೆಟ್‌ಗಳು", ds_sub: "ಪ್ರತಿ ತಂಡದ ಡೇಟಾ ಪ್ರತ್ಯೇಕವಾಗಿ ಇಡಲಾಗುತ್ತದೆ.",
      ds_available: "ಲಭ್ಯವಿರುವವು", ds_sample_desc: "29,091 ಫ್ಲೋಗಳ ಸಮತೋಲಿತ ಮಾದರಿ, 30 ಬ್ಲಾಕ್‌ಗಳಲ್ಲಿ ಮುದ್ರಿತ", ds_ready: "ಸಿದ್ಧ",
      ds_team: "ತಂಡದ ಡೇಟಾಸೆಟ್‌ಗಳು", ds_team_line: "ತಂಡ: {team}",
      ds_no_team: "ನಿಮ್ಮ ಖಾತೆ ಇನ್ನೂ ಯಾವುದೇ ತಂಡಕ್ಕೆ ಸೇರಿಲ್ಲ, ಆದ್ದರಿಂದ ತೋರಿಸಲು ತಂಡದ ಡೇಟಾಸೆಟ್‌ಗಳಿಲ್ಲ. ನಿರ್ವಾಹಕರು ನಿಮ್ಮನ್ನು ತಂಡಕ್ಕೆ ಸೇರಿಸಬಹುದು.",
      ds_none: "ನಿಮ್ಮ ತಂಡಕ್ಕೆ ಇನ್ನೂ ಡೇಟಾಸೆಟ್‌ಗಳಿಲ್ಲ.", ds_loading: "ಲೋಡ್ ಆಗುತ್ತಿದೆ...",
      ds_upload_t: "CSV ಅಪ್‌ಲೋಡ್ ಮಾಡಿ ಮುದ್ರಿಸಿ",
      ds_upload_help: "ಫೈಲ್‌ನಲ್ಲಿ label, predicted_label ಮತ್ತು is_anomaly ಕಾಲಂಗಳಿರಬೇಕು. ಅಪ್‌ಲೋಡ್ ಸಮಯದಲ್ಲಿ ಮುದ್ರಿಸಲಾಗುತ್ತದೆ ಮತ್ತು ಬದಲಾವಣೆಯಿಲ್ಲದೆ ಸರ್ವರ್‌ನಲ್ಲಿ ಇಡಲಾಗುತ್ತದೆ.",
      ds_name: "ಡೇಟಾಸೆಟ್ ಹೆಸರು", ds_file: "CSV ಫೈಲ್ (25 MB ವರೆಗೆ)", ds_upload_btn: "ಅಪ್‌ಲೋಡ್ ಮಾಡಿ ಮುದ್ರಿಸಿ",
      ds_uploading: "ಅಪ್‌ಲೋಡ್ ಮತ್ತು ಮುದ್ರಣ ನಡೆಯುತ್ತಿದೆ...", ds_need_name: "ಡೇಟಾಸೆಟ್‌ಗೆ ಹೆಸರು ನೀಡಿ.", ds_need_file: "ಮೊದಲು CSV ಫೈಲ್ ಆಯ್ಕೆಮಾಡಿ.",
      ds_check_t: "ಪ್ರತಿಯನ್ನು ಪರಿಶೀಲಿಸಿ",
      ds_check_help: "ಮುದ್ರಿತ ಡೇಟಾಸೆಟ್ ಆಯ್ಕೆಮಾಡಿ, ನಂತರ ಅದರ ಪ್ರತಿಯನ್ನು ಆಯ್ಕೆಮಾಡಿ. ಬದಲಾದ ಸಾಲುಗಳನ್ನು ಸಾಲಿನ ಸಂಖ್ಯೆಯೊಂದಿಗೆ (0 ರಿಂದ ಎಣಿಸಲಾಗಿದೆ) ತೋರಿಸಲಾಗುತ್ತದೆ.",
      ds_sealed_ds: "ಮುದ್ರಿತ ಡೇಟಾಸೆಟ್", ds_copy: "ಪರಿಶೀಲಿಸಬೇಕಾದ ಪ್ರತಿ", ds_check_btn: "ಪ್ರತಿ ಪರಿಶೀಲಿಸಿ",
      ds_report_btn: "ವರದಿ ಡೌನ್‌ಲೋಡ್ (HTML)", ds_checking: "ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...",
      ds_need_ds: "ಮೊದಲು ಡೇಟಾಸೆಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ, ನಂತರ ಅದರ ಪ್ರತಿಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.", ds_need_copy: "ಪರಿಶೀಲಿಸಬೇಕಾದ ಪ್ರತಿಯನ್ನು ಆಯ್ಕೆಮಾಡಿ.",
      ds_ok: "ಮುದ್ರಿತ ದಾಖಲೆಯೊಂದಿಗೆ ಪರಿಶೀಲಿಸಲಾಗಿದೆ.",
      ds_warn: "ಎಚ್ಚರಿಕೆ: ಸರ್ವರ್‌ನಲ್ಲಿರುವ ಮೂಲ ಪ್ರತಿ ಇನ್ನು ಅದರ ಮುದ್ರೆಗೆ ಹೊಂದಿಕೆಯಾಗುತ್ತಿಲ್ಲ. ತನಿಖೆಗಾಗಿ ನಿರ್ವಾಹಕರನ್ನು ಕೇಳಿ.",
      ds_no_changes: "{rows} ಸಾಲುಗಳಲ್ಲಿ ಯಾವುದೇ ಬದಲಾವಣೆ ಕಂಡುಬಂದಿಲ್ಲ.", ds_altered: "{n} ಬದಲಾದ ಸಾಲು(ಗಳು): {rows}",
      ds_report_ok: "ವರದಿ ಡೌನ್‌ಲೋಡ್ ಆಗಿದೆ.", ds_sealed_msg: "{rows} ಸಾಲುಗಳನ್ನು {blocks} ರಲ್ಲಿ ಮುದ್ರಿಸಲಾಗಿದೆ.",
      ds_row_info: "{rows} ಸಾಲುಗಳು, {blocks} ರಲ್ಲಿ ಮುದ್ರಿತ, {by} ಅವರಿಂದ {date} ರಂದು ಅಪ್‌ಲೋಡ್", ds_sealed_tag: "ಮುದ್ರಿತ",
      block_one: "{n} ಬ್ಲಾಕ್", block_many: "{n} ಬ್ಲಾಕ್‌ಗಳು",
      ds_custody_btn: "ಕಸ್ಟಡಿ ಲಾಗ್", ds_custody_t: "ಸಾಕ್ಷ್ಯದ ಕಸ್ಟಡಿ ಸರಣಿ", ds_custody_summary: "{name}: {message}",
      cs_eyebrow: "04 · ಪ್ರಕರಣಗಳು", cs_title: "ಪ್ರಕರಣಗಳು",
      cs_sub: "ಒಂದು ತನಿಖೆಯ ಡೇಟಾಸೆಟ್‌ಗಳನ್ನು ಗುಂಪು ಮಾಡಿ. ಪ್ರತಿ ಬದಲಾವಣೆಯನ್ನು ಡೇಟಾಸೆಟ್‌ನ ಕಸ್ಟಡಿ ಸರಣಿಯಲ್ಲಿ ದಾಖಲಿಸಲಾಗುತ್ತದೆ.",
      cs_list_t: "ನಿಮ್ಮ ತಂಡದ ಪ್ರಕರಣಗಳು", cs_none: "ನಿಮ್ಮ ತಂಡಕ್ಕೆ ಇನ್ನೂ ಪ್ರಕರಣಗಳಿಲ್ಲ.", cs_open: "ತೆರೆ",
      cs_new_t: "ಹೊಸ ಪ್ರಕರಣ", cs_new_help: "ಪ್ರಕರಣಕ್ಕೆ ಚಿಕ್ಕ ಶೀರ್ಷಿಕೆ ಮತ್ತು ತನಿಖೆಯಲ್ಲಿರುವ ವಿಷಯದ ಟಿಪ್ಪಣಿ ನೀಡಿ.",
      cs_title_lbl: "ಶೀರ್ಷಿಕೆ", cs_desc_lbl: "ಟಿಪ್ಪಣಿ", cs_create_btn: "ಪ್ರಕರಣ ರಚಿಸಿ", cs_created: "ಪ್ರಕರಣ ರಚಿಸಲಾಗಿದೆ.",
      cs_detail_meta: "ತಂಡ: {team} · ರಚಿಸಿದವರು {by}, {date} ರಂದು", cs_no_datasets: "ಈ ಪ್ರಕರಣದಲ್ಲಿ ಇನ್ನೂ ಡೇಟಾಸೆಟ್‌ಗಳಿಲ್ಲ.",
      cs_add_lbl: "ನಿಮ್ಮ ತಂಡದ ಡೇಟಾಸೆಟ್ ಸೇರಿಸಿ", cs_add_btn: "ಪ್ರಕರಣಕ್ಕೆ ಸೇರಿಸಿ", cs_added: "ಡೇಟಾಸೆಟ್ ಪ್ರಕರಣಕ್ಕೆ ಸೇರಿಸಲಾಗಿದೆ.",
      cs_none_to_add: "ನಿಮ್ಮ ತಂಡದ ಇನ್ನಷ್ಟು ಡೇಟಾಸೆಟ್‌ಗಳು ಸೇರಿಸಲು ಉಳಿದಿಲ್ಲ.", cs_custody: "ಕಸ್ಟಡಿ: {message}",
      cs_datasets_n: "{n} ಡೇಟಾಸೆಟ್(ಗಳು)",
      st_eyebrow: "ಸೆಟ್ಟಿಂಗ್‌ಗಳು", st_title: "ಖಾತೆ ಮತ್ತು ಆದ್ಯತೆಗಳು",
      st_sub: "ನಿಮ್ಮ ಖಾತೆ, ಪಾಸ್‌ವರ್ಡ್, ಥೀಮ್ ಮತ್ತು ಕಾನೂನು ಪುಟಗಳು.", st_account: "ಖಾತೆ", st_email: "ಇಮೇಲ್",
      st_role: "ಪಾತ್ರ", st_session: "ಸೆಷನ್", st_password: "ಪಾಸ್‌ವರ್ಡ್",
      st_new_pw: "ಹೊಸ ಪಾಸ್‌ವರ್ಡ್ (8 ಅಕ್ಷರಗಳು ಅಥವಾ ಹೆಚ್ಚು)", st_confirm_pw: "ಹೊಸ ಪಾಸ್‌ವರ್ಡ್ ದೃಢೀಕರಿಸಿ",
      st_change: "ಪಾಸ್‌ವರ್ಡ್ ಬದಲಾಯಿಸಿ", st_pw_changed: "ಪಾಸ್‌ವರ್ಡ್ ಬದಲಾಯಿಸಲಾಗಿದೆ.", st_pw_mismatch: "ಎರಡೂ ಪಾಸ್‌ವರ್ಡ್‌ಗಳು ಹೊಂದಿಕೆಯಾಗುತ್ತಿಲ್ಲ.",
      st_appearance: "ನೋಟ", st_theme: "ಥೀಮ್", st_dark: "ಡಾರ್ಕ್", st_light: "ಲೈಟ್", st_lang: "ಭಾಷೆ",
      st_legal: "ಕಾನೂನು", st_terms: "ನಿಯಮಗಳು ಮತ್ತು ಷರತ್ತುಗಳು", st_privacy: "ಗೌಪ್ಯತಾ ನೀತಿ", st_open: "ತೆರೆ",
      net_err: "ಸರ್ವರ್ ತಲುಪಲು ಸಾಧ್ಯವಾಗುತ್ತಿಲ್ಲ. ನಿಮ್ಮ ಸಂಪರ್ಕ ಪರಿಶೀಲಿಸಿ ಮತ್ತು ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ.",
      session_ended: "ನಿಮ್ಮ ಸೆಷನ್ ಮುಗಿದಿದೆ. ದಯವಿಟ್ಟು ಮತ್ತೆ ಸೈನ್ ಇನ್ ಮಾಡಿ.", signed_out: "ನೀವು ಸೈನ್ ಔಟ್ ಆಗಿದ್ದೀರಿ.",
      http_err: "ಸರ್ವರ್ HTTP {status} ಹಿಂತಿರುಗಿಸಿದೆ", loading_msg: "ಲೋಡ್ ಆಗುತ್ತಿದೆ...",
      legal_eyebrow: "ಕಾನೂನು", terms_title: "ನಿಯಮಗಳು ಮತ್ತು ಷರತ್ತುಗಳು", priv_title: "ಗೌಪ್ಯತಾ ನೀತಿ",
      legal_note: "ಇದು ತಾತ್ಕಾಲಿಕ ಪಠ್ಯ. ಪ್ರಕಟಿಸುವ ಮೊದಲು ಅಂತಿಮ ಪದಗಳೊಂದಿಗೆ ಬದಲಿಸಿ.",
      terms_p: "ಈ ಸಾಧನವು ವಿಶ್ಲೇಷಣೆ ಮತ್ತು ಪ್ರದರ್ಶನಕ್ಕಾಗಿ ಒದಗಿಸಲಾಗಿದೆ. ಮುದ್ರೆ ಹಾಕಿದ ನಂತರ ಡೇಟಾ ಫೈಲ್ ಬದಲಾಗಿದೆಯೇ ಎಂಬುದನ್ನು ಇದು ತೋರಿಸುತ್ತದೆ. ಮೂಲ ಸಂಗ್ರಹವು ನಿಜವಾದದ್ದೆಂದು ಇದು ಸಾಬೀತುಪಡಿಸುವುದಿಲ್ಲ, ಮತ್ತು ಇದು ಕಾನೂನು ಬಳಕೆಗೆ ಪ್ರಮಾಣೀಕರಿಸಲಾಗಿಲ್ಲ.",
      priv_p: "ಡೆಮೊ ಡೇಟಾಸೆಟ್ ವೈಯಕ್ತಿಕ ಗುರುತುಗಳಿಲ್ಲದ ಸಾರ್ವಜನಿಕ ನೆಟ್‌ವರ್ಕ್ ಟ್ರಾಫಿಕ್ ಡೇಟಾ. ಖಾತೆ ಇಮೇಲ್ ವಿಳಾಸಗಳನ್ನು ಸೈನ್-ಇನ್ ಒದಗಿಸುವವರು ಸಂಗ್ರಹಿಸುತ್ತಾರೆ. ಪ್ರತಿ ಅಪ್‌ಲೋಡ್ ಮಾಡಿದ ಡೇಟಾಸೆಟ್‌ಗೆ ಸರ್ವರ್ ಪರಿಶೀಲನೆ ಲಾಗ್‌ಗಳು ಮತ್ತು ಕಸ್ಟಡಿ ಸರಣಿಯನ್ನು ಇಡುತ್ತದೆ, ಅದರಲ್ಲಿ ಖಾತೆ ಇಮೇಲ್, ಕ್ರಿಯೆ ಮತ್ತು ಸಮಯ ದಾಖಲಾಗುತ್ತದೆ. ಏನು ಸಂಗ್ರಹವಾಗುತ್ತದೆ ಮತ್ತು ಎಷ್ಟು ಕಾಲ ಎಂಬುದನ್ನು ಅಂತಿಮ ಪಠ್ಯವು ನಿಖರವಾಗಿ ಹೇಳುತ್ತದೆ.",
      st_log: "ಸರ್ವರ್ ಲಾಗ್ (ನಿರ್ವಾಹಕ)", st_log_help: "ಇತ್ತೀಚಿನ ಘಟನೆಗಳು. ಪಾಸ್‌ವರ್ಡ್, ಟೋಕನ್ ಮತ್ತು ಇಮೇಲ್ ವಿಳಾಸಗಳನ್ನು ಇಲ್ಲಿ ಎಂದಿಗೂ ಬರೆಯಲಾಗುವುದಿಲ್ಲ.",
      st_log_refresh: "ಮತ್ತೆ ಲೋಡ್ ಮಾಡಿ", st_log_empty: "ಇನ್ನೂ ಯಾವುದೇ ನಮೂದುಗಳಿಲ್ಲ.",
    },
    hi: {
      back: "← वापस", settings: "सेटिंग्स", signout: "साइन आउट",
      s_eyebrow: "साक्ष्य की अखंडता", s_h1: "साक्ष्य को एक बार सील करें। बाद में किसी भी प्रति की जाँच करें।",
      s_p: "हर नेटवर्क फ़्लो को हैश किया जाता है, ब्लॉकों में बाँटा जाता है और एक शृंखला में जोड़ा जाता है। किसी भी प्रति की सील्ड शृंखला से जाँच की जा सकती है, और बदली गई हर पंक्ति उसके नंबर के साथ दिखाई जाती है।",
      s_seal_t: "सील करें", s_seal_d: "हर पंक्ति को हैश करें और ब्लॉकों को एक शृंखला में जोड़ें।",
      s_verify_t: "सत्यापित करें", s_verify_d: "किसी भी प्रति की सील्ड शृंखला से तुलना करें।",
      s_trace_t: "ट्रेस करें", s_trace_d: "समयरेखा और चिह्नित घटनाओं की समीक्षा करें।",
      signin_title: "साइन इन", signin_submit: "साइन इन", register_title: "खाता बनाएँ", register_submit: "खाता बनाएँ",
      label_email: "ईमेल", label_password: "पासवर्ड",
      toggle_register: "नए हैं? खाता बनाएँ", toggle_signin: "पहले से खाता है",
      signin_signing: "साइन इन हो रहा है...", signin_creating: "खाता बनाया जा रहा है...",
      home_eyebrow: "अवलोकन", home_title: "आप कहाँ से शुरू करना चाहते हैं?",
      home_sub: "हर क्षेत्र पूरी स्क्रीन पर खुलता है। यहाँ लौटने के लिए वापस दबाएँ।",
      r1_t: "समयरेखा और सारांश", r1_d: "हर विश्लेषित फ़्लो समय के क्रम में, हमले की श्रेणियों और विसंगति चिह्नों के साथ।",
      r2_t: "अखंडता जाँच", r2_d: "मूल साक्ष्य या छेड़छाड़ की गई प्रति को सील्ड शृंखला से जाँचें।",
      r3_t: "डेटासेट", r3_d: "हर टीम के लिए अलग डेटासेट।",
      r4_t: "मामले", r4_d: "एक जाँच के डेटासेट एक साथ समूहित करें।",
      tl_eyebrow: "01 · समयरेखा", tl_title: "समयरेखा और सारांश",
      tl_sub: "विश्लेषित CIC-IDS2017 नेटवर्क फ़्लो, समय के क्रम में।", tl_summary: "सारांश", tl_events: "घटनाएँ",
      tl_search_ph: "लेबल, श्रेणी या गंभीरता से खोजें", tl_all_labels: "सभी लेबल", tl_anom_only: "केवल विसंगतियाँ",
      tl_search: "खोजें", tl_prev: "पिछला", tl_next: "अगला",
      th_no: "#", th_time: "समय", th_real: "असली लेबल", th_pred: "अनुमानित", th_cat: "श्रेणी", th_sev: "गंभीरता", th_anom: "विसंगति",
      tl_loading: "लोड हो रहा है...", tl_showing: "{matched} मिलते फ़्लो में से {shown} दिख रहे हैं।",
      tl_none: "इन फ़िल्टर से कोई फ़्लो नहीं मिला।", tl_page: "पेज {page} / {pages}",
      c_flows: "विश्लेषित फ़्लो", c_anom: "चिह्नित विसंगतियाँ",
      in_eyebrow: "02 · अखंडता", in_title: "अखंडता जाँच",
      in_sub: "साक्ष्य की हैश शृंखला से तुलना करें। बदली गई हर पंक्ति उसके नंबर के साथ दिखाई जाती है।",
      in_verify_orig: "मूल साक्ष्य सत्यापित करें", in_verify_tamp: "छेड़छाड़ वाली प्रति सत्यापित करें",
      in_none: "अभी तक कोई जाँच नहीं चलाई गई।", in_raw: "कच्चा परिणाम", in_checking: "सत्यापित हो रहा है...", in_done: "सत्यापन पूरा हुआ।",
      in_orig_title: "मूल साक्ष्य", in_tamp_title: "छेड़छाड़ वाली प्रति",
      in_no_changes: "{title}: कोई बदलाव नहीं मिला", in_altered: "{title}: {n} बदली गई पंक्ति(याँ) मिलीं",
      ds_eyebrow: "03 · डेटासेट", ds_title: "डेटासेट", ds_sub: "हर टीम का डेटा अलग रखा जाता है।",
      ds_available: "उपलब्ध", ds_sample_desc: "29,091 फ़्लो का संतुलित नमूना, 30 ब्लॉकों में सील्ड", ds_ready: "तैयार",
      ds_team: "टीम के डेटासेट", ds_team_line: "टीम: {team}",
      ds_no_team: "आपका खाता अभी किसी टीम में नहीं है, इसलिए दिखाने के लिए टीम के डेटासेट नहीं हैं। एडमिन आपको किसी टीम में जोड़ सकता है।",
      ds_none: "आपकी टीम के लिए अभी कोई डेटासेट नहीं है।", ds_loading: "लोड हो रहा है...",
      ds_upload_t: "CSV अपलोड करें और सील करें",
      ds_upload_help: "फ़ाइल में label, predicted_label और is_anomaly कॉलम होने चाहिए। अपलोड पर इसे सील किया जाता है और बिना बदलाव के सर्वर पर रखा जाता है।",
      ds_name: "डेटासेट का नाम", ds_file: "CSV फ़ाइल (25 MB तक)", ds_upload_btn: "अपलोड करें और सील करें",
      ds_uploading: "अपलोड और सील हो रहा है...", ds_need_name: "डेटासेट का नाम दें।", ds_need_file: "पहले CSV फ़ाइल चुनें।",
      ds_check_t: "प्रति की जाँच करें",
      ds_check_help: "एक सील्ड डेटासेट चुनें, फिर उसकी प्रति। बदली गई पंक्तियाँ पंक्ति नंबर के साथ (0 से गिनती) दिखाई जाती हैं।",
      ds_sealed_ds: "सील्ड डेटासेट", ds_copy: "जाँची जाने वाली प्रति", ds_check_btn: "प्रति जाँचें",
      ds_report_btn: "रिपोर्ट डाउनलोड करें (HTML)", ds_checking: "जाँच हो रही है...",
      ds_need_ds: "पहले एक डेटासेट अपलोड करें, फिर उसकी प्रतियों की जाँच करें।", ds_need_copy: "जाँची जाने वाली प्रति चुनें।",
      ds_ok: "सील्ड रिकॉर्ड से जाँच की गई।",
      ds_warn: "चेतावनी: सर्वर पर रखी मूल प्रति अब अपनी सील से मेल नहीं खाती। जाँच के लिए एडमिन से कहें।",
      ds_no_changes: "{rows} पंक्तियों में कोई बदलाव नहीं मिला।", ds_altered: "{n} बदली गई पंक्ति(याँ): {rows}",
      ds_report_ok: "रिपोर्ट डाउनलोड हो गई।", ds_sealed_msg: "{rows} पंक्तियाँ {blocks} में सील की गईं।",
      ds_row_info: "{rows} पंक्तियाँ, {blocks} में सील्ड, {by} द्वारा {date} को अपलोड", ds_sealed_tag: "सील्ड",
      block_one: "{n} ब्लॉक", block_many: "{n} ब्लॉक",
      ds_custody_btn: "कस्टडी लॉग", ds_custody_t: "कस्टडी की शृंखला", ds_custody_summary: "{name}: {message}",
      cs_eyebrow: "04 · मामले", cs_title: "मामले",
      cs_sub: "एक जाँच के डेटासेट एक साथ रखें। हर बदलाव डेटासेट की कस्टडी शृंखला में दर्ज होता है।",
      cs_list_t: "आपकी टीम के मामले", cs_none: "आपकी टीम के लिए अभी कोई मामला नहीं है।", cs_open: "खोलें",
      cs_new_t: "नया मामला", cs_new_help: "मामले को एक छोटा शीर्षक और जाँच के विषय पर एक टिप्पणी दें।",
      cs_title_lbl: "शीर्षक", cs_desc_lbl: "टिप्पणी", cs_create_btn: "मामला बनाएँ", cs_created: "मामला बन गया।",
      cs_detail_meta: "टीम: {team} · बनाया {by} ने, {date} को", cs_no_datasets: "इस मामले में अभी कोई डेटासेट नहीं है।",
      cs_add_lbl: "अपनी टीम का एक डेटासेट जोड़ें", cs_add_btn: "मामले में जोड़ें", cs_added: "डेटासेट मामले में जोड़ दिया गया।",
      cs_none_to_add: "आपकी टीम का और कोई डेटासेट जोड़ने के लिए नहीं है।", cs_custody: "कस्टडी: {message}",
      cs_datasets_n: "{n} डेटासेट",
      st_eyebrow: "सेटिंग्स", st_title: "खाता और पसंद",
      st_sub: "आपका खाता, पासवर्ड, थीम और कानूनी पृष्ठ।", st_account: "खाता", st_email: "ईमेल",
      st_role: "भूमिका", st_session: "सत्र", st_password: "पासवर्ड",
      st_new_pw: "नया पासवर्ड (8 अक्षर या अधिक)", st_confirm_pw: "नए पासवर्ड की पुष्टि करें",
      st_change: "पासवर्ड बदलें", st_pw_changed: "पासवर्ड बदल गया।", st_pw_mismatch: "दोनों पासवर्ड मेल नहीं खाते।",
      st_appearance: "दिखावट", st_theme: "थीम", st_dark: "डार्क", st_light: "लाइट", st_lang: "भाषा",
      st_legal: "कानूनी", st_terms: "नियम और शर्तें", st_privacy: "गोपनीयता नीति", st_open: "खोलें",
      net_err: "सर्वर तक नहीं पहुँच पा रहे। अपना कनेक्शन जाँचें और फिर से कोशिश करें।",
      session_ended: "आपका सत्र समाप्त हो गया है। कृपया फिर से साइन इन करें।", signed_out: "आप साइन आउट हो गए हैं।",
      http_err: "सर्वर ने HTTP {status} लौटाया", loading_msg: "लोड हो रहा है...",
      legal_eyebrow: "कानूनी", terms_title: "नियम और शर्तें", priv_title: "गोपनीयता नीति",
      legal_note: "यह अस्थायी पाठ है। प्रकाशित करने से पहले इसे अंतिम शब्दों से बदलें।",
      terms_p: "यह उपकरण विश्लेषण और प्रदर्शन के लिए उपलब्ध है। यह बताता है कि सील होने के बाद कोई डेटा फ़ाइल बदली है या नहीं। यह साबित नहीं करता कि मूल संग्रह प्रामाणिक था, और यह कानूनी उपयोग के लिए प्रमाणित नहीं है।",
      priv_p: "डेमो डेटासेट बिना किसी व्यक्तिगत पहचान के सार्वजनिक नेटवर्क-ट्रैफ़िक डेटा है। खाते के ईमेल पते साइन-इन प्रदाता के पास रहते हैं। सर्वर हर अपलोड किए गए डेटासेट के लिए सत्यापन लॉग और कस्टडी शृंखला रखता है, जिसमें खाते का ईमेल, कार्रवाई और समय दर्ज होते हैं। अंतिम शब्दों में साफ़ लिखा जाएगा कि क्या संग्रहीत है और कितने समय तक।",
      st_log: "सर्वर लॉग (एडमिन)", st_log_help: "हाल की घटनाएँ। पासवर्ड, टोकन और ईमेल पते यहाँ कभी नहीं लिखे जाते।",
      st_log_refresh: "ताज़ा करें", st_log_empty: "अभी तक कोई प्रविष्टि नहीं।",
    },
  };

  const state = {
    user: null, signinMode: "signin", lang: "en",
    tl: { loaded: false, offset: 0, limit: 100, matched: 0 },
    caseId: null,
  };
  const $ = (id) => document.getElementById(id);

  function t(key, vars) {
    const table = I18N[state.lang] || I18N.en;
    let text = table[key] !== undefined ? table[key] : I18N.en[key];
    if (text === undefined) return key;
    if (vars) Object.keys(vars).forEach((k) => { text = text.split("{" + k + "}").join(String(vars[k])); });
    return text;
  }

  function blockWord(count) {
    return t(count === 1 ? "block_one" : "block_many", { n: count });
  }

  // Anything from the server is escaped before it reaches the page.
  function esc(value) {
    return String(value).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[c]);
  }

  function setMessage(id, text, isError) {
    const el = $(id);
    el.textContent = text || "";
    el.className = "status" + (isError ? " error" : "");
  }

  function makeEl(tag, text, className) {
    const el = document.createElement(tag);
    el.textContent = text;
    if (className) el.className = className;
    return el;
  }

  function makeButton(text, onClick) {
    const b = makeEl("button", text, "btn");
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function isInvestigator() {
    return !!state.user && (state.user.role === "investigator" || state.user.role === "admin");
  }

  // Server messages come in English. These map the known ones to Kannada and Hindi.
  // Anything not listed here stays in English.
  const ERRORS = {
    "Email or password is incorrect.": {
      kn: "ಇಮೇಲ್ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ತಪ್ಪಾಗಿದೆ.", hi: "ईमेल या पासवर्ड गलत है।" },
    "An account with this email already exists.": {
      kn: "ಈ ಇಮೇಲ್‌ನೊಂದಿಗೆ ಖಾತೆ ಈಗಾಗಲೇ ಇದೆ.", hi: "इस ईमेल से पहले से एक खाता मौजूद है।" },
    "The account could not be created. Check the email and password.": {
      kn: "ಖಾತೆ ರಚಿಸಲಾಗಲಿಲ್ಲ. ಇಮೇಲ್ ಮತ್ತು ಪಾಸ್‌ವರ್ಡ್ ಪರಿಶೀಲಿಸಿ.", hi: "खाता नहीं बनाया जा सका। ईमेल और पासवर्ड जाँचें।" },
    "This account's email is not confirmed yet. Open the confirmation email from Supabase, or turn off 'Confirm email' in the Supabase dashboard.": {
      kn: "ಈ ಖಾತೆಯ ಇಮೇಲ್ ಇನ್ನೂ ದೃಢೀಕರಣಗೊಂಡಿಲ್ಲ. Supabase ದೃಢೀಕರಣ ಇಮೇಲ್ ತೆರೆಯಿರಿ, ಅಥವಾ Supabase ಡ್ಯಾಶ್‌ಬೋರ್ಡ್‌ನಲ್ಲಿ 'Confirm email' ಆಫ್ ಮಾಡಿ.",
      hi: "इस खाते का ईमेल अभी तक कन्फ़र्म नहीं हुआ है। Supabase की पुष्टि वाला ईमेल खोलें, या Supabase डैशबोर्ड में 'Confirm email' बंद करें।" },
    "Please sign in.": {
      kn: "ದಯವಿಟ್ಟು ಸೈನ್ ಇನ್ ಮಾಡಿ.", hi: "कृपया साइन इन करें।" },
    "Your session has ended. Please sign in again.": {
      kn: "ನಿಮ್ಮ ಸೆಷನ್ ಮುಗಿದಿದೆ. ದಯವಿಟ್ಟು ಮತ್ತೆ ಸೈನ್ ಇನ್ ಮಾಡಿ.", hi: "आपका सत्र समाप्त हो गया है। कृपया फिर से साइन इन करें।" },
    "Registration is temporarily unavailable.": {
      kn: "ನೋಂದಣಿ ಸದ್ಯಕ್ಕೆ ಲಭ್ಯವಿಲ್ಲ.", hi: "पंजीकरण अभी उपलब्ध नहीं है।" },
    "Sign-in is temporarily unavailable.": {
      kn: "ಸೈನ್ ಇನ್ ಸದ್ಯಕ್ಕೆ ಲಭ್ಯವಿಲ್ಲ.", hi: "साइन इन अभी उपलब्ध नहीं है।" },
    "Too many attempts. Try again in 15 minutes.": {
      kn: "ಹಲವು ಪ್ರಯತ್ನಗಳಾದವು. 15 ನಿಮಿಷಗಳ ನಂತರ ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ.", hi: "बहुत अधिक प्रयास हो गए। 15 मिनट बाद फिर कोशिश करें।" },
    "Too many sign-in attempts. Try again in 15 minutes.": {
      kn: "ಸೈನ್ ಇನ್ ಪ್ರಯತ್ನಗಳು ಹೆಚ್ಚಾಗಿವೆ. 15 ನಿಮಿಷಗಳ ನಂತರ ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ.", hi: "साइन इन के प्रयास बहुत अधिक हो गए। 15 मिनट बाद फिर कोशिश करें।" },
    "Too many requests. Wait a minute and try again.": {
      kn: "ಹಲವು ವಿನಂತಿಗಳಾಗಿವೆ. ಒಂದು ನಿಮಿಷ ಕಾದು ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ.", hi: "बहुत अधिक अनुरोध हो गए। एक मिनट रुककर फिर कोशिश करें।" },
    "Your account does not have access to this.": {
      kn: "ನಿಮ್ಮ ಖಾತೆಗೆ ಇದಕ್ಕೆ ಪ್ರವೇಶವಿಲ್ಲ.", hi: "आपके खाते के पास इसकी अनुमति नहीं है।" },
    "Your account has no team yet. Ask an admin to set one.": {
      kn: "ನಿಮ್ಮ ಖಾತೆಗೆ ಇನ್ನೂ ತಂಡವಿಲ್ಲ. ನಿರ್ವಾಹಕರನ್ನು ಕೇಳಿ.", hi: "आपके खाते की अभी कोई टीम नहीं है। एडमिन से टीम सेट करने को कहें।" },
    "A dataset can only be added to a case of the same team.": {
      kn: "ಡೇಟಾಸೆಟ್ ಅನ್ನು ಅದೇ ತಂಡದ ಕೇಸ್‌ಗೆ ಮಾತ್ರ ಸೇರಿಸಬಹುದು.", hi: "डेटासेट को केवल उसी टीम के केस में जोड़ा जा सकता है।" },
    "Case not found.": { kn: "ಕೇಸ್ ಸಿಗಲಿಲ್ಲ.", hi: "केस नहीं मिला।" },
    "Dataset not found.": { kn: "ಡೇಟಾಸೆಟ್ ಸಿಗಲಿಲ್ಲ.", hi: "डेटासेट नहीं मिला।" },
    "The file is empty.": { kn: "ಫೈಲ್ ಖಾಲಿಯಾಗಿದೆ.", hi: "फ़ाइल खाली है।" },
    "The file has no rows.": { kn: "ಫೈಲ್‌ನಲ್ಲಿ ಯಾವುದೇ ಸಾಲುಗಳಿಲ್ಲ.", hi: "फ़ाइल में कोई पंक्ति नहीं है।" },
    "The file is larger than 25 MB.": { kn: "ಫೈಲ್ 25 MB ಗಿಂತ ದೊಡ್ಡದಾಗಿದೆ.", hi: "फ़ाइल 25 MB से बड़ी है।" },
    "The file is not a readable CSV.": { kn: "ಫೈಲ್ ಓದಬಹುದಾದ CSV ಅಲ್ಲ.", hi: "फ़ाइल पढ़ने योग्य CSV नहीं है।" },
    "Some rows are missing label, predicted_label or is_anomaly.": {
      kn: "ಕೆಲವು ಸಾಲುಗಳಲ್ಲಿ label, predicted_label ಅಥವಾ is_anomaly ಇಲ್ಲ.", hi: "कुछ पंक्तियों में label, predicted_label या is_anomaly नहीं है।" },
    "The copy is empty.": { kn: "ನಕಲು ಖಾಲಿಯಾಗಿದೆ.", hi: "प्रति खाली है।" },
    "The password could not be changed. Sign in again and retry.": {
      kn: "ಪಾಸ್‌ವರ್ಡ್ ಬದಲಾಯಿಸಲಾಗಲಿಲ್ಲ. ಮತ್ತೆ ಸೈನ್ ಇನ್ ಮಾಡಿ ಮತ್ತು ಪ್ರಯತ್ನಿಸಿ.", hi: "पासवर्ड नहीं बदला जा सका। फिर से साइन इन करके कोशिश करें।" },
  };
  const ERROR_PREFIXES = [
    { en: "The file is missing these columns: ", kn: "ಫೈಲ್‌ನಲ್ಲಿ ಈ ಕಾಲಮ್‌ಗಳು ಇಲ್ಲ: ", hi: "फ़ाइल में ये कॉलम नहीं हैं: " },
    { en: "The copy is missing these columns: ", kn: "ನಕಲಿನಲ್ಲಿ ಈ ಕಾಲಮ್‌ಗಳು ಇಲ್ಲ: ", hi: "प्रति में ये कॉलम नहीं हैं: " },
  ];

  function localizeError(message) {
    if (state.lang === "en" || typeof message !== "string") return message;
    const exact = ERRORS[message];
    if (exact && exact[state.lang]) return exact[state.lang];
    for (const p of ERROR_PREFIXES) {
      if (message.startsWith(p.en) && p[state.lang]) return p[state.lang] + message.slice(p.en.length);
    }
    return message;
  }

  async function api(path, options) {
    const init = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
    if (init.body instanceof FormData) {
      // Uploads: the browser sets the multipart header itself.
    } else if (init.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(init.body);
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (err) {
      throw new Error(t("net_err"));
    }
    let data = {};
    try { data = await res.json(); } catch (err) { data = {}; }
    const checking = path === "/auth/me" || path.startsWith("/auth/login") || path.startsWith("/auth/register");
    if (res.status === 401 && !checking) {
      showSignIn(t("session_ended"));
    }
    if (!res.ok) {
      let message = t("http_err", { status: res.status });
      if (typeof data.detail === "string") message = localizeError(data.detail);
      else if (Array.isArray(data.detail)) message = data.detail.map((d) => d.msg).join(". ");
      const err = new Error(message);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // Downloads a file the server returns (the HTML report) without leaving the page.
  async function downloadPost(path, form) {
    let res;
    try {
      res = await fetch(path, { method: "POST", body: form, credentials: "same-origin" });
    } catch (err) {
      throw new Error(t("net_err"));
    }
    if (res.status === 401) showSignIn(t("session_ended"));
    if (!res.ok) {
      let message = t("http_err", { status: res.status });
      try { const data = await res.json(); if (typeof data.detail === "string") message = localizeError(data.detail); } catch (err) { /* keep default */ }
      throw new Error(message);
    }
    const blob = await res.blob();
    const match = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "");
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = match ? match[1] : "evidence-check-report.html";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function show(name) {
    VIEWS.forEach((v) => { $("view-" + v).hidden = (v !== name); });
    const signedOut = !state.user;
    $("topbar").hidden = (name === "loading" || name === "signin");
    $("backBtn").hidden = (name === "home" || name === "signin" || name === "loading");
    $("settingsBtn").hidden = signedOut;
    $("signoutBtn").hidden = signedOut;
    $("accountLabel").textContent = state.user ? state.user.email : "";
    window.scrollTo(0, 0);
  }

  function go(name) {
    if (!state.user) { showSignIn(); return; }
    show(name);
    if (name === "timeline" && !state.tl.loaded) loadTimeline(0);
    if (name === "settings") fillSettings();
    if (name === "datasets") loadDatasets();
    if (name === "cases") loadCases();
  }

  function showSignIn(message) {
    state.user = null;
    state.tl.loaded = false;
    show("signin");
    setMessage("signin-msg", message || "", false);
  }

  // Holds the lock screen for SPLASH_MS while the session is checked, then shows the right page.
  const SPLASH_MS = 4000;
  async function startUp() {
    show("loading");
    const pause = new Promise((resolve) => setTimeout(resolve, SPLASH_MS));
    const session = api("/auth/me").then((user) => user, () => null);
    const [, user] = await Promise.all([pause, session]);
    state.user = user;
    if (user) show("home"); else showSignIn();
  }

  // ---- Languages ----

  function setSigninMode(mode) {
    state.signinMode = mode;
    const register = mode === "register";
    $("signin-title").textContent = t(register ? "register_title" : "signin_title");
    $("signin-submit").textContent = t(register ? "register_submit" : "signin_submit");
    $("toggle-mode").textContent = t(register ? "toggle_signin" : "toggle_register");
    $("password").autocomplete = register ? "new-password" : "current-password";
    setMessage("signin-msg", "", false);
  }

  function refreshCurrentView() {
    const current = VIEWS.find((v) => !$("view-" + v).hidden);
    if (current === "timeline") loadTimeline(state.tl.offset);
    if (current === "datasets") loadDatasets();
    if (current === "cases") loadCases();
  }

  function applyLang(lang) {
    state.lang = LANGS.includes(lang) ? lang : "en";
    try { localStorage.setItem("lang", state.lang); } catch (err) { /* keep for this visit */ }
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll("[data-i18n-ph]").forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
    document.querySelectorAll("[data-lang-select]").forEach((el) => { el.value = state.lang; });
    setSigninMode(state.signinMode);
  }

  // ---- Sign-in and registration ----

  async function submitSignin(event) {
    event.preventDefault();
    const email = $("email").value.trim();
    const password = $("password").value;
    setMessage("signin-msg", t(state.signinMode === "register" ? "signin_creating" : "signin_signing"), false);
    try {
      if (state.signinMode === "register") {
        const data = await api("/auth/register", { method: "POST", body: { email, password } });
        $("password").value = "";
        setSigninMode("signin");
        setMessage("signin-msg", data.message, false);
        return;
      }
      const data = await api("/auth/login", { method: "POST", body: { email, password } });
      $("password").value = "";
      state.user = data.user;
      show("home");
    } catch (err) {
      setMessage("signin-msg", err.message, true);
    }
  }

  async function signOut() {
    try { await api("/auth/logout", { method: "POST" }); } catch (err) { /* ending the page session anyway */ }
    showSignIn(t("signed_out"));
  }

  // ---- Timeline ----

  function renderCards(s) {
    const cards = $("cards");
    cards.replaceChildren();
    const add = (value, label, cls) => {
      const box = makeEl("div", "", "stat " + (cls || ""));
      box.appendChild(makeEl("div", typeof value === "number" ? value.toLocaleString("en-US") : String(value), "value"));
      box.appendChild(makeEl("div", label, "label"));
      cards.appendChild(box);
    };
    add(s.total, t("c_flows"));
    add(s.anomalies, t("c_anom"), "anomaly");
    Object.keys(s.by_category).forEach((k) =>
      add(s.by_category[k], k.replace(/_/g, " "), k === "normal_traffic" ? "normal" : ""));
  }

  function fillLabels(labels) {
    const select = $("tlLabel");
    if (select.options.length === labels.length + 1) return;
    const current = select.value;
    select.length = 1;
    labels.forEach((label) => {
      const option = document.createElement("option");
      option.value = label;
      option.textContent = label;
      select.appendChild(option);
    });
    select.value = current;
  }

  function renderEvents(events, offset) {
    const body = $("events").querySelector("tbody");
    body.replaceChildren();
    events.forEach((e, i) => {
      const row = document.createElement("tr");
      row.appendChild(makeEl("td", String(offset + i + 1)));
      row.appendChild(makeEl("td", e.timestamp));
      row.appendChild(makeEl("td", e.label));
      row.appendChild(makeEl("td", e.predicted_label));
      row.appendChild(makeEl("td", String(e.category).replace(/_/g, " ")));
      row.appendChild(makeEl("td", e.severity));
      row.appendChild(makeEl("td", e.is_anomaly ? "YES" : "", e.is_anomaly ? "flag" : ""));
      body.appendChild(row);
    });
    $("events").hidden = events.length === 0;
  }

  async function loadTimeline(offset) {
    state.tl.offset = Math.max(0, offset || 0);
    setMessage("timelineStatus", t("tl_loading"), false);
    const params = new URLSearchParams({ offset: String(state.tl.offset), limit: String(state.tl.limit) });
    const q = $("tlSearch").value.trim();
    if (q) params.set("q", q);
    const label = $("tlLabel").value;
    if (label) params.set("label", label);
    if ($("tlAnomalies").checked) params.set("anomalies", "true");
    try {
      const data = await api("/timeline?" + params.toString());
      state.tl.loaded = true;
      state.tl.matched = data.matched;
      renderCards(data.summary);
      fillLabels(data.labels);
      renderEvents(data.events, state.tl.offset);
      const pages = Math.max(1, Math.ceil(data.matched / state.tl.limit));
      const page = Math.floor(state.tl.offset / state.tl.limit) + 1;
      $("rowCount").textContent = data.matched.toLocaleString("en-US");
      $("tlPage").textContent = t("tl_page", { page, pages });
      $("tlPrev").disabled = state.tl.offset === 0;
      $("tlNext").disabled = state.tl.offset + state.tl.limit >= data.matched;
      setMessage("timelineStatus", data.matched === 0
        ? t("tl_none")
        : t("tl_showing", { shown: data.events.length, matched: data.matched.toLocaleString("en-US") }), false);
    } catch (err) {
      setMessage("timelineStatus", err.message, true);
    }
  }

  // ---- Integrity ----

  async function showVerify(copy, titleKey) {
    setMessage("verifyStatus", t("in_checking"), false);
    try {
      const data = await api("/verify?copy=" + encodeURIComponent(copy));
      const title = t(titleKey);
      const ok = data.altered_count === 0;
      $("verifyPlaceholder").hidden = true;
      const verdict = $("verdict");
      verdict.hidden = false;
      verdict.className = "verdict " + (ok ? "ok" : "bad");
      verdict.textContent = ok
        ? t("in_no_changes", { title })
        : t("in_altered", { title, n: data.altered_count });
      const raw = $("verifyRaw");
      raw.hidden = false;
      raw.textContent = JSON.stringify(data, null, 2);
      setMessage("verifyStatus", t("in_done"), false);
    } catch (err) {
      setMessage("verifyStatus", err.message, true);
    }
  }

  // ---- Team datasets ----

  async function loadDatasets() {
    setMessage("datasetStatus", t("ds_loading"), false);
    try {
      const data = await api("/datasets");
      const hasTeam = !!data.team;
      $("datasetTeam").textContent = hasTeam ? t("ds_team_line", { team: data.team }) : t("ds_no_team");

      const list = $("datasetList");
      list.replaceChildren();
      if (hasTeam && data.datasets.length === 0) list.appendChild(makeEl("p", t("ds_none"), "empty"));
      data.datasets.forEach((d) => {
        const row = document.createElement("div");
        row.className = "dataset-row";
        const info = document.createElement("div");
        info.appendChild(makeEl("strong", d.name));
        info.appendChild(makeEl("span", t("ds_row_info", {
          rows: d.rows.toLocaleString("en-US"), blocks: blockWord(d.blocks),
          by: d.uploaded_by, date: d.uploaded_at.slice(0, 10),
        }), "meta"));
        row.appendChild(info);
        const side = document.createElement("div");
        side.className = "row-actions";
        side.appendChild(makeEl("span", t("ds_sealed_tag"), "tag"));
        side.appendChild(makeButton(t("ds_custody_btn"), () => showCustody(d.id, d.name)));
        row.appendChild(side);
        list.appendChild(row);
      });

      fillCheckChoices(data.datasets);
      $("uploadSection").hidden = !(isInvestigator() && hasTeam);
      $("checkSection").hidden = !isInvestigator();
      setMessage("datasetStatus", "", false);
    } catch (err) {
      setMessage("datasetStatus", err.message, true);
    }
  }

  function fillCheckChoices(datasets) {
    const select = $("checkDataset");
    select.replaceChildren();
    datasets.forEach((d) => {
      const option = document.createElement("option");
      option.value = d.id;
      option.textContent = d.name + " (" + d.rows.toLocaleString("en-US") + ")";
      select.appendChild(option);
    });
  }

  async function showCustody(id, name) {
    try {
      const data = await api("/datasets/" + encodeURIComponent(id) + "/custody");
      $("custodySection").hidden = false;
      $("custodySummary").textContent = t("ds_custody_summary", { name, message: data.message });
      $("custodyLog").textContent = data.entries.map((e) =>
        "#" + e.n + "  " + e.at + "  " + e.actor + "  " + e.action + "  " +
        JSON.stringify(e.details) + "\n     hash " + e.hash.slice(0, 24) + "..."
      ).join("\n");
    } catch (err) {
      setMessage("datasetStatus", err.message, true);
    }
  }

  async function uploadDataset(event) {
    event.preventDefault();
    const name = $("datasetName").value.trim();
    const file = $("datasetFile").files[0];
    if (!name) { setMessage("uploadMsg", t("ds_need_name"), true); return; }
    if (!file) { setMessage("uploadMsg", t("ds_need_file"), true); return; }
    const form = new FormData();
    form.append("name", name);
    form.append("file", file);
    setMessage("uploadMsg", t("ds_uploading"), false);
    try {
      const data = await api("/datasets", { method: "POST", body: form });
      $("upload-form").reset();
      setMessage("uploadMsg", t("ds_sealed_msg", { rows: data.rows.toLocaleString("en-US"), blocks: blockWord(data.blocks) }), false);
      loadDatasets();
    } catch (err) {
      setMessage("uploadMsg", err.message, true);
    }
  }

  async function checkCopy(event) {
    event.preventDefault();
    const asReport = !!(event.submitter && event.submitter.dataset.format === "report");
    const id = $("checkDataset").value;
    const file = $("copyFile").files[0];
    const verdict = $("checkVerdict");
    verdict.hidden = true;
    if (!id) { setMessage("checkMsg", t("ds_need_ds"), true); return; }
    if (!file) { setMessage("checkMsg", t("ds_need_copy"), true); return; }
    const form = new FormData();
    form.append("file", file);
    const path = "/datasets/" + encodeURIComponent(id) + "/check" + (asReport ? "?format=report" : "");
    setMessage("checkMsg", t("ds_checking"), false);
    if (asReport) {
      try {
        await downloadPost(path, form);
        setMessage("checkMsg", t("ds_report_ok"), false);
      } catch (err) {
        setMessage("checkMsg", err.message, true);
      }
      return;
    }
    try {
      const data = await api(path, { method: "POST", body: form });
      const shown = data.altered_rows.slice(0, 50).join(", ") +
        (data.altered_count > 50 ? " ... (" + data.altered_count + ")" : "");
      verdict.hidden = false;
      verdict.className = "verdict " + (data.altered_count === 0 ? "ok" : "bad");
      verdict.textContent = data.altered_count === 0
        ? t("ds_no_changes", { rows: data.records_checked.toLocaleString("en-US") })
        : t("ds_altered", { n: data.altered_count, rows: shown });
      if (data.stored_original_intact) {
        setMessage("checkMsg", t("ds_ok"), false);
      } else {
        setMessage("checkMsg", t("ds_warn"), true);
      }
    } catch (err) {
      setMessage("checkMsg", err.message, true);
    }
  }

  // ---- Cases ----

  async function loadCases() {
    setMessage("caseMsg", t("ds_loading"), false);
    try {
      const data = await api("/cases");
      const list = $("caseList");
      list.replaceChildren();
      if (data.cases.length === 0) list.appendChild(makeEl("p", t("cs_none"), "empty"));
      data.cases.forEach((c) => {
        const row = document.createElement("div");
        row.className = "dataset-row";
        const info = document.createElement("div");
        info.appendChild(makeEl("strong", c.title));
        info.appendChild(makeEl("span", t("cs_datasets_n", { n: c.datasets }) + " · " + c.created_by + " · " + c.created_at.slice(0, 10), "meta"));
        row.appendChild(info);
        row.appendChild(makeButton(t("cs_open"), () => openCase(c.id)));
        list.appendChild(row);
      });
      $("caseNewSection").hidden = !(isInvestigator() && state.user.team);
      setMessage("caseMsg", "", false);
    } catch (err) {
      setMessage("caseMsg", err.message, true);
    }
  }

  async function createCase(event) {
    event.preventDefault();
    const form = new FormData();
    form.append("title", $("caseTitle").value.trim());
    form.append("description", $("caseDesc").value.trim());
    try {
      const data = await api("/cases", { method: "POST", body: form });
      $("case-form").reset();
      setMessage("caseMsg", t("cs_created"), false);
      await loadCases();
      renderCase(data);
    } catch (err) {
      setMessage("caseMsg", err.message, true);
    }
  }

  async function openCase(id) {
    try {
      const data = await api("/cases/" + encodeURIComponent(id));
      renderCase(data);
    } catch (err) {
      setMessage("caseMsg", err.message, true);
    }
  }

  async function renderCase(data) {
    state.caseId = data.id;
    $("caseDetail").hidden = false;
    $("caseDetailTitle").textContent = data.title;
    $("caseDetailMeta").textContent = data.description
      ? data.description + "  ·  " + t("cs_detail_meta", { team: data.team, by: data.created_by, date: data.created_at.slice(0, 10) })
      : t("cs_detail_meta", { team: data.team, by: data.created_by, date: data.created_at.slice(0, 10) });

    const list = $("caseDatasets");
    list.replaceChildren();
    if (data.datasets.length === 0) list.appendChild(makeEl("p", t("cs_no_datasets"), "empty"));
    data.datasets.forEach((d) => {
      const row = document.createElement("div");
      row.className = "dataset-row";
      const info = document.createElement("div");
      info.appendChild(makeEl("strong", d.name));
      info.appendChild(makeEl("span", t("cs_custody", { message: d.custody_message }), "meta"));
      row.appendChild(info);
      row.appendChild(makeEl("span", d.custody_intact ? "OK" : "!", d.custody_intact ? "tag" : "tag flag"));
      list.appendChild(row);
    });

    const addForm = $("case-add-form");
    addForm.hidden = !isInvestigator();
    if (isInvestigator()) await fillCaseAddChoices(data);
  }

  async function fillCaseAddChoices(caseData) {
    try {
      const inCase = new Set(caseData.datasets.map((d) => d.id));
      const data = await api("/datasets");
      const select = $("caseAddDataset");
      select.replaceChildren();
      const options = data.datasets.filter((d) => !inCase.has(d.id));
      options.forEach((d) => {
        const option = document.createElement("option");
        option.value = d.id;
        option.textContent = d.name;
        select.appendChild(option);
      });
      $("case-add-form").querySelector("button").disabled = options.length === 0;
      if (options.length === 0) setMessage("caseDetailMsg", t("cs_none_to_add"), false);
      else setMessage("caseDetailMsg", "", false);
    } catch (err) {
      setMessage("caseDetailMsg", err.message, true);
    }
  }

  async function addToCase(event) {
    event.preventDefault();
    if (!state.caseId) return;
    const form = new FormData();
    form.append("dataset_id", $("caseAddDataset").value);
    try {
      const data = await api("/cases/" + encodeURIComponent(state.caseId) + "/datasets", { method: "POST", body: form });
      setMessage("caseDetailMsg", t("cs_added"), false);
      renderCase(data);
      loadCases();
    } catch (err) {
      setMessage("caseDetailMsg", err.message, true);
    }
  }

  // ---- Settings ----

  function fillSettings() {
    $("settingsName").textContent = state.user ? state.user.email : "";
    $("settingsRole").textContent = state.user ? state.user.role : "";
    setMessage("passwordMsg", "", false);
    const isAdmin = !!state.user && state.user.role === "admin";
    $("logSection").hidden = !isAdmin;
    if (isAdmin) loadLog();
  }

  // Admin only. The server never writes passwords, tokens or emails into this log.
  async function loadLog() {
    const box = $("logBox");
    try {
      const data = await api("/admin/logs?lines=200");
      const lines = Array.isArray(data.lines) ? data.lines : [];
      box.textContent = lines.length ? lines.join("\n") : t("st_log_empty");
      setMessage("logMsg", "", false);
    } catch (err) {
      box.textContent = "";
      setMessage("logMsg", err.message, true);
    }
  }

  async function changePassword(event) {
    event.preventDefault();
    const first = $("newPassword").value;
    const second = $("confirmPassword").value;
    if (first !== second) { setMessage("passwordMsg", t("st_pw_mismatch"), true); return; }
    try {
      await api("/auth/password", { method: "PUT", body: { new_password: first } });
      $("newPassword").value = "";
      $("confirmPassword").value = "";
      setMessage("passwordMsg", t("st_pw_changed"), false);
    } catch (err) {
      setMessage("passwordMsg", err.message, true);
    }
  }

  // ---- Theme ----

  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("theme", theme); } catch (err) { /* private mode: keep it for this visit */ }
  }

  // ---- Wiring ----

  document.addEventListener("click", (event) => {
    const el = event.target.closest("[data-go], [data-action]");
    if (!el) return;
    if (el.dataset.go) { go(el.dataset.go); return; }
    switch (el.dataset.action) {
      case "verify-original": showVerify("original", "in_orig_title"); break;
      case "verify-tampered": showVerify("tampered", "in_tamp_title"); break;
      case "sign-out": signOut(); break;
      case "toggle-mode": setSigninMode(state.signinMode === "register" ? "signin" : "register"); break;
      case "theme": setTheme(el.dataset.value); break;
      default: break;
    }
  });

  document.addEventListener("change", (event) => {
    if (event.target.matches("[data-lang-select]")) {
      applyLang(event.target.value);
      refreshCurrentView();
    }
  });

  $("signin-form").addEventListener("submit", submitSignin);
  $("password-form").addEventListener("submit", changePassword);
  $("logRefresh").addEventListener("click", loadLog);
  $("upload-form").addEventListener("submit", uploadDataset);
  $("check-form").addEventListener("submit", checkCopy);
  $("case-form").addEventListener("submit", createCase);
  $("case-add-form").addEventListener("submit", addToCase);
  $("tl-form").addEventListener("submit", (event) => { event.preventDefault(); loadTimeline(0); });
  $("tlLabel").addEventListener("change", () => loadTimeline(0));
  $("tlAnomalies").addEventListener("change", () => loadTimeline(0));
  $("tlPrev").addEventListener("click", () => loadTimeline(state.tl.offset - state.tl.limit));
  $("tlNext").addEventListener("click", () => loadTimeline(state.tl.offset + state.tl.limit));

  // Going back in the browser must not show a signed-in page without checking first.
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) startUp();
  });

  (function init() {
    let theme = "dark";
    let lang = "en";
    try {
      theme = localStorage.getItem("theme") || "dark";
      lang = localStorage.getItem("lang") || "en";
    } catch (err) { /* keep defaults */ }
    setTheme(theme);
    applyLang(lang);
    startUp();
  })();
})();
