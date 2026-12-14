"""Single-file HTML report: no external assets, every dynamic value escaped.

The report is an artefact for a human, not a data exchange format; JSON stays
the machine-readable output. Nothing here fetches, executes or links out, so a
report can be opened offline and stored next to its evidence.
"""

from html import escape

from sbom_scanner.baseline import KIND_LABELS, KIND_TONES
from sbom_scanner.cache import humanize
from sbom_scanner.models import Coverage, Verdict
from sbom_scanner.scanner import ScanReport

_VERDICT_LABEL = {
    Verdict.AFFECTED: ('受影响', 'bad'),
    Verdict.UNKNOWN: ('无法判定', 'warn'),
    Verdict.NOT_AFFECTED: ('不受影响', 'ok'),
}

_MODE = {'online': '在线', 'offline': '离线', 'cached': '缓存复用'}

BASELINE_LIMIT = 30

_NOTE_TEXT = {
    'upstream_version_filter': '候选列表由上游按版本收窄，空列表不能当作“没有公告”的证据',
    'version_prefilter_rejected': '上游拒绝了一条按版本查询，该组件已退回按包全量取，结论来自更宽的范围',
    'version_prefilter_unavailable': '有版本无法被本地比较器解析，该组件改为按包全量取',
}

_STYLE = """
:root {
  --bg: #f6f7f9; --panel: #ffffff; --ink: #1a1d21; --muted: #626a73;
  --line: #dfe3e8; --bad: #b42318; --bad-bg: #fef3f2; --ok: #067647;
  --ok-bg: #ecfdf3; --warn: #b54708; --warn-bg: #fffaeb; --accent: #175cd3;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14171a; --panel: #1c2024; --ink: #e9edf1; --muted: #9aa4ae;
    --line: #2d3339; --bad: #ff8f85; --bad-bg: #2a1614; --ok: #6ce9a6;
    --ok-bg: #12251a; --warn: #fdb022; --warn-bg: #2a1f10; --accent: #84c5ff;
  }
}
* { box-sizing: border-box; }
body { margin: 0; padding: 32px 20px 64px; background: var(--bg); color: var(--ink);
  font: 15px/1.6 -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; }
main { max-width: 1080px; margin: 0 auto; }
h1 { font-size: 26px; margin: 4px 0 6px; letter-spacing: -.01em; }
h2 { font-size: 17px; margin: 36px 0 12px; }
p { margin: 0; }
.kicker { color: var(--muted); font-size: 12px; letter-spacing: .12em; text-transform: uppercase; }
.sub { color: var(--muted); font-size: 13px; }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px; margin-top: 20px; }
.meta div { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; }
.meta dt { color: var(--muted); font-size: 12px; }
.meta dd { margin: 2px 0 0; font-size: 14px; word-break: break-all; }
.banner { margin-top: 20px; border-radius: 10px; padding: 12px 14px; border: 1px solid var(--line); }
.banner.complete { background: var(--ok-bg); border-color: var(--ok); }
.banner.partial { background: var(--warn-bg); border-color: var(--warn); }
.banner strong { display: block; margin-bottom: 4px; }
.banner ul { margin: 6px 0 0; padding-left: 20px; font-size: 13px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin-top: 20px; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; }
.card b { display: block; font-size: 24px; line-height: 1.2; }
.card span { color: var(--muted); font-size: 12px; }
.card.bad b { color: var(--bad); }
.card.warn b { color: var(--warn); }
table { width: 100%; border-collapse: collapse; background: var(--panel);
  border: 1px solid var(--line); border-radius: 10px; overflow: hidden; font-size: 13px; }
th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: rgba(127, 127, 127, .07); font-size: 12px; color: var(--muted); font-weight: 600; }
tr:last-child td { border-bottom: 0; }
code { font: 12px/1.5 "Cascadia Mono", "SFMono-Regular", Consolas, monospace; }
.tag { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px; white-space: nowrap; }
.tag.bad { color: var(--bad); background: var(--bad-bg); }
.tag.warn { color: var(--warn); background: var(--warn-bg); }
.tag.ok { color: var(--ok); background: var(--ok-bg); }
.tag.neutral { color: var(--muted); background: rgba(127, 127, 127, .12); }
details { margin-top: 6px; }
details summary { cursor: pointer; color: var(--muted); font-size: 12px; }
details ul { margin: 6px 0 0; padding-left: 18px; }
.empty { color: var(--muted); font-size: 13px; background: var(--panel);
  border: 1px dashed var(--line); border-radius: 10px; padding: 16px; }
.notes { color: var(--muted); font-size: 13px; }
.notes li { margin-bottom: 4px; }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--line); padding-top: 12px; }
"""


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _tag(verdict: Verdict) -> str:
    label, tone = _VERDICT_LABEL[verdict]
    return f'<span class="tag {tone}">{label}</span>'


def _coverage_banner(report: ScanReport) -> str:
    reasons = report.coverage_reasons()
    if report.coverage is Coverage.COMPLETE:
        return ('<section class="banner complete"><strong>覆盖完整</strong>'
                '<p>输入解析、候选查询与逐条判定全部完成，结论可当作完整集合使用。</p></section>')
    items = ''.join(f'<li><code>{_e(reason)}</code></li>' for reason in reasons)
    return ('<section class="banner partial"><strong>覆盖不完整，不能把“未列出”当作安全</strong>'
            f'<ul>{items}</ul></section>')


def _cards(report: ScanReport) -> str:
    counts = report.counts
    cards = [
        ('', counts['components'], '组件'),
        ('', counts['advisories'], '适配公告判定'),
        ('bad', counts['affected'], '受影响'),
        ('warn', counts['unknown'], '无法判定'),
        ('', counts['unscanned'], '未查询'),
    ]
    body = ''.join(f'<div class="card {tone}"><b>{value}</b><span>{_e(label)}</span></div>'
                   for tone, value, label in cards)
    return f'<section class="cards">{body}</section>'


def _findings(report: ScanReport) -> str:
    findings = report.findings
    if not findings:
        return '<p class="empty">没有受影响或无法判定的公告。</p>'
    rows = []
    for component, item in findings:
        locations = '<br>'.join(f'<code>{_e(occurrence.location)}</code>'
                                for occurrence in component.occurrences)
        fixed = '、'.join(f'<code>{_e(version)}</code>' for version in item.fixed) or '—'
        evidence = ''.join(f'<li><code>{_e(line)}</code></li>' for line in item.evidence)
        rows.append(
            f'<tr><td>{_tag(item.verdict)}</td>'
            f'<td><code>{_e(component.name)}</code> <span class="sub">{_e(component.version)}</span></td>'
            f'<td><code>{_e(item.advisory)}</code><br><span class="sub">{_e(item.reason)}</span></td>'
            f'<td>{fixed}</td>'
            f'<td>{locations}</td>'
            f'<td><details><summary>证据 {len(item.evidence)} 条</summary><ul>{evidence}</ul></details></td></tr>')
    return ('<table><thead><tr><th>判定</th><th>组件</th><th>公告</th><th>修复候选</th>'
            '<th>安装位置</th><th>证据</th></tr></thead><tbody>'
            + ''.join(rows) + '</tbody></table>')


def _components(report: ScanReport) -> str:
    rows = []
    for component in report.components:
        passed = sum(1 for item in component.assessments if item.verdict is Verdict.NOT_AFFECTED)
        if component.lookup_status == 'blocked':
            lookup = '<span class="tag neutral">未查询</span>'
        elif component.lookup_status == 'partial':
            lookup = '<span class="tag warn">不完整</span>'
        else:
            lookup = '<span class="tag ok">完整</span>'
        scope = ('上游按版本收窄' if component.lookup_scope == 'version' else '按包全量')
        diagnostics = ''.join(f'<li><code>{_e(item)}</code></li>' for item in component.lookup_diagnostics)
        detail = (f'<details><summary>诊断 {len(component.lookup_diagnostics)} 条</summary>'
                  f'<ul>{diagnostics}</ul></details>') if diagnostics else ''
        rows.append(
            f'<tr><td><code>{_e(component.name)}</code> <span class="sub">{_e(component.version)}</span></td>'
            f'<td>{_e(component.ecosystem)}</td><td>{lookup}<br><span class="sub">{scope}</span></td>'
            f'<td>{len(component.occurrences)}</td><td>{len(component.assessments)}</td>'
            f'<td>{passed}{detail}</td></tr>')
    return ('<table><thead><tr><th>组件</th><th>生态</th><th>查询</th><th>实例</th>'
            '<th>公告</th><th>不受影响</th></tr></thead><tbody>'
            + ''.join(rows) + '</tbody></table>')


def _notes(report: ScanReport) -> str:
    items = [f'<li>{_e(_NOTE_TEXT.get(note, note))}</li>' for note in report.notes]
    items.extend(_reuse(report))
    if not items:
        return '<p class="sub">无附加说明。</p>'
    return f'<ul class="notes">{"".join(items)}</ul>'


def _reuse(report: ScanReport) -> list[str]:
    if report.reuse is None:
        return []
    return [f'<li>本次没有重新查询候选：直接复用了 {humanize(report.reuse.age_seconds)}前的完整结果'
            f'（复用窗口 {humanize(report.reuse.window_seconds)}，来源报告 '
            f'<code>{_e(report.reuse.source_scan_id[:12])}…</code>）。'
            '因此报告不包含该时间点之后上游新增的公告。</li>']


def _baseline(report: ScanReport) -> str:
    diff = report.baseline
    if diff is None:
        return ''
    status = ('可比' if diff.comparable
              else '不可比（' + '、'.join(f'<code>{_e(item)}</code>'
                                          for item in diff.incomparable_reasons) + '）')
    verdict = '结论已变' if diff.verdict_changed else '结论未变'
    counts = ' '.join(
        f'<span class="tag {KIND_TONES[kind]}">{_e(KIND_LABELS[kind])} {diff.counts[kind]}</span>'
        for kind in KIND_LABELS if diff.counts.get(kind))
    if not diff.changes:
        table = '<p class="empty">与基线相比没有新增、消失或升级。</p>'
    else:
        rows = []
        for change in diff.changes[:BASELINE_LIMIT]:
            rows.append(
                f'<tr><td><span class="tag {KIND_TONES[change.kind]}">'
                f'{_e(KIND_LABELS[change.kind])}</span></td>'
                f'<td><code>{_e(change.component)}</code></td>'
                f'<td><code>{_e(change.advisory)}</code></td>'
                f'<td><code>{_e(change.detail)}</code></td></tr>')
        table = ('<table><thead><tr><th>类别</th><th>组件</th><th>公告</th><th>依据</th>'
                 '</tr></thead><tbody>' + ''.join(rows) + '</tbody></table>')
        if len(diff.changes) > BASELINE_LIMIT:
            table += (f'<p class="sub">另有 {len(diff.changes) - BASELINE_LIMIT} 条，'
                      '见 JSON 报告的 baseline.changes。</p>')
    return (f'<p class="sub">基线 <code>{_e(diff.baseline_id[:12])}…</code>'
            f'（{_e(diff.baseline_generated_at)}，覆盖 {_e(diff.baseline_coverage)}）· '
            f'{verdict} · {status}</p>'
            f'<p class="sub">“确认修复”要求本次运行可比且覆盖完整，并仍取到公告原文、'
            f'本地判定版本已落在受影响区间之外；只剩“上游不再返回”不算修复。'
            f'仍在受影响 {diff.counts["still_affected"]} 条（版本未变）。</p>'
            f'<p>{counts}</p>{table}')


def render_html(report: ScanReport) -> str:
    """Return a complete standalone document; safe for any stored string."""
    counts = report.counts
    generated = _e(report.generated_at)
    title = f'SBOM 扫描报告 · {report.input_name}'
    window = (f' · 复用 {humanize(report.reuse.age_seconds)}前的数据'
              f'（窗口 {humanize(report.reuse.window_seconds)}）') if report.reuse else ''
    reasons = ''.join(f'<li><code>{_e(item)}</code></li>' for item in report.parse_diagnostics)
    parse_detail = (f'<details><summary>解析诊断 {len(report.parse_diagnostics)} 条</summary>'
                    f'<ul>{reasons}</ul></details>') if report.parse_diagnostics else ''
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
<header>
<p class="kicker">SBOM 依赖漏洞报告</p>
<h1>{_e(report.input_name)}</h1>
<p class="sub">{_e(_MODE.get(report.mode, report.mode))}扫描 · {generated} · {_e(report.config.scope)} 作用域{window}</p>
</header>
<dl class="meta">
<div><dt>输入 SHA-256</dt><dd><code>{_e(report.input_sha256)}</code></dd></div>
<div><dt>报告指纹</dt><dd><code>{_e(report.id)}</code></dd></div>
<div><dt>结论摘要</dt><dd><code>{_e(report.verdict_digest())}</code></dd></div>
<div><dt>证据清单</dt><dd><code>{_e(report.manifest)}</code></dd></div>
</dl>
{_coverage_banner(report)}
{_cards(report)}
<h2>受影响与无法判定</h2>
<p class="sub">共 {counts['affected']} 条受影响、{counts['unknown']} 条无法判定、{counts['not_affected']} 条判定为不受影响。</p>
{_findings(report)}
<h2>与基线比较</h2>
{_baseline(report) or '<p class="sub">本次没有提供基线报告。</p>'}
<h2>组件与查询状态</h2>
<p class="sub">公告数为该组件被判定的公告条数；“上游按版本收窄”表示候选列表由 OSV 预筛，短列表不等于没有更多漏洞。{parse_detail}</p>
{_components(report)}
<h2>方法与限制</h2>
{_notes(report)}
<footer>
<p>本报告由{_e(_MODE.get(report.mode, report.mode))}模式生成，只包含该次查询得到的公告，不代表实时最新。
证据存放于 <code>{_e(report.store_path)}</code>，可用同一清单与输入离线复现。</p>
</footer>
</main>
</body>
</html>
"""
