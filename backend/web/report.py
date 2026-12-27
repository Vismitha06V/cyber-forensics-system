"""A self-contained HTML report of one check. Print it to PDF from the browser if a PDF is needed.

Every value taken from an upload (file names, dataset names, team names) is escaped before it is written.
"""
import html

FIELDS = "label, predicted_label and is_anomaly"


def _e(value) -> str:
    return html.escape(str(value), quote=True)


def render_report(meta: dict, result: dict, custody: list, custody_message: str,
                  copy_name: str, actor: str, generated_at: str) -> str:
    verdict = ("No changes detected." if result["altered_count"] == 0
               else f"{result['altered_count']} altered row(s) detected.")
    altered = ", ".join(str(r) for r in result["altered_rows"]) or "none"
    stored = "Yes" if result["stored_original_intact"] else "No: the stored original no longer matches its seal"

    custody_rows = "".join(
        "<tr><td>{n}</td><td>{at}</td><td>{actor}</td><td>{action}</td><td>{hash}</td></tr>".format(
            n=_e(e["n"]), at=_e(e["at"]), actor=_e(e["actor"]), action=_e(e["action"]),
            hash=_e(e["hash"][:16]) + "...")
        for e in custody)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Evidence check report: {_e(meta["name"])}</title>
<style>
  body {{ font-family: Arial, Helvetica, sans-serif; color: #111; max-width: 860px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }}
  h1 {{ font-size: 22px; margin: 0 0 4px; }}
  h2 {{ font-size: 16px; margin: 28px 0 8px; border-bottom: 1px solid #ccc; padding-bottom: 4px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f2f2f2; width: 32%; }}
  .verdict {{ font-size: 18px; font-weight: bold; margin: 16px 0; }}
  .ok {{ color: #006b8a; }} .bad {{ color: #b0005f; }}
  .muted {{ color: #555; font-size: 12px; }}
  code {{ font-family: Consolas, monospace; word-break: break-all; }}
  @media print {{ body {{ margin: 0; }} h2 {{ break-after: avoid; }} }}
</style>
</head>
<body>
<h1>Evidence check report</h1>
<div class="muted">Generated {_e(generated_at)} by {_e(actor)}</div>

<div class="verdict {'ok' if result['altered_count'] == 0 else 'bad'}">{_e(verdict)}</div>

<h2>Dataset</h2>
<table>
  <tr><th>Name</th><td>{_e(meta["name"])}</td></tr>
  <tr><th>Team</th><td>{_e(meta["team"])}</td></tr>
  <tr><th>Uploaded</th><td>{_e(meta["uploaded_at"])} by {_e(meta["uploaded_by"])}</td></tr>
  <tr><th>Sealed rows</th><td>{_e(meta["rows"])}</td></tr>
  <tr><th>Sealed blocks</th><td>{_e(meta["blocks"])} (plus the genesis block)</td></tr>
  <tr><th>Sealed fields</th><td>{_e(FIELDS)}. Other columns are not covered by the seal.</td></tr>
</table>

<h2>Copy checked</h2>
<table>
  <tr><th>File name</th><td>{_e(copy_name)}</td></tr>
  <tr><th>SHA-256 of the file received</th><td><code>{_e(result["copy_sha256"])}</code></td></tr>
  <tr><th>Rows compared</th><td>{_e(result["records_checked"])}</td></tr>
  <tr><th>Altered or missing rows</th><td>{_e(result["altered_count"])}: row numbers (counted from 0): {_e(altered)}</td></tr>
</table>

<h2>Seal</h2>
<table>
  <tr><th>Seal chain</th><td>{_e(result["chain_message"])}</td></tr>
  <tr><th>Stored original matches its seal</th><td>{_e(stored)}</td></tr>
</table>

<h2>Chain of custody</h2>
<p class="muted">Custody status: {_e(custody_message)}</p>
<table>
  <tr><th>No.</th><th>Time (UTC)</th><th>By</th><th>Action</th><th>Entry hash</th></tr>
  {custody_rows or '<tr><td colspan="5">No entries.</td></tr>'}
</table>
</body>
</html>
"""
