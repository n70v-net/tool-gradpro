"""Reports are kept on this computer: a text copy and a page that opens in any browser."""
import html, time

import paths

def folder():
    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    return paths.REPORTS

def save(kind, subject, parts):
    name = f"{kind}-{time.strftime('%Y%m%d-%H%M%S')}"
    md = folder() / f"{name}.md"
    md.write_text(f"# {subject}\n\n" + "\n\n".join(f"## {p.get('severity', '')} {p['title']}\n{p['body']}" for p in parts) + "\n", encoding="utf-8")
    cards = "".join(f"<section><small>{html.escape(p.get('severity', ''))}</small><h2>{html.escape(p['title'])}</h2><pre>{html.escape(p['body'])}</pre></section>" for p in parts)
    page = folder() / f"{name}.html"
    page.write_text('<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><title>تقرير</title><style>body{font:16px/1.7 "Segoe UI",Tahoma,sans-serif;max-width:900px;margin:24px auto;padding:0 16px}'
                    'section{background:#f3f4f6;border-radius:16px;padding:16px;margin:12px 0}h2{font-size:17px;margin:0}pre{white-space:pre-wrap;word-break:break-word;font-family:inherit;font-size:14px;line-height:1.8;unicode-bidi:plaintext}small{color:#c62828}</style>'
                    f"<h1>{html.escape(subject)}</h1><p>{time.strftime('%F %H:%M')}</p>{cards}", encoding="utf-8")
    return page

def latest(kind):
    files = sorted(folder().glob(f"{kind}-*.md"))
    return files[-1] if files else None
