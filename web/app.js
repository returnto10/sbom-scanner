import {sourceFor, readManifest} from './inputs.js';

const $ = id => document.getElementById(id);
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
function button(text, action) {
  const b = el('button',text);
  b.type = 'button';
  b.onclick = action;
  return b;
}
const storageKey = 'sbom-scanner:history:v1';
let items = [], current, local = false, job;
try {
  const cached = JSON.parse(localStorage.getItem(storageKey) || '[]');
  if (Array.isArray(cached)) items = cached.filter(x => x?.data?.report?.summary && x.saved).slice(0,10);
} catch { /* Site storage may be unavailable. */ }

function persist() {
  try {
    localStorage.setItem(storageKey, JSON.stringify(items.filter(x => x.saved)));
    return true;
  } catch { return false; }
}
function route() {
  let id = location.hash.slice(1);
  if (!['scan','help','history','result'].includes(id) || (id==='result' && !current)) id = 'scan';
  for (const page of ['scan','help','history','result']) $(page).hidden = id !== page;
  for (const a of document.querySelectorAll('nav a')) a.classList.toggle('active',a.hash === '#' + id);
  if (id === 'history') historyList();
  scrollTo(0,0);
}
window.onhashchange = route;
function tabs(useFile) {
  local = useFile;
  $('remote').hidden = local;
  $('url').disabled = local;
  $('local').hidden = !local;
  $('fileTab').setAttribute('aria-pressed', String(local));
  $('repoTab').setAttribute('aria-pressed', String(!local));
  $('progress').hidden = true;
  $('consent').checked = false;
  $('remember').checked = false;
  updateButton();
}
$('repoTab').onclick = () => tabs(false);
$('fileTab').onclick = () => tabs(true);
$('example').onclick = () => {
  $('url').value = 'https://github.com/returnto10/sbom-scanner';
  $('path').value = 'package-lock.json';
  $('url').focus();
};
function updateButton() {
  $('run').firstChild.textContent = $('consent').checked ? '开始扫描 ' : '生成清单 ';
}
$('consent').onchange = updateButton;
function message(text, error=false) {
  $('progress').hidden = !text;
  $('progress').className = error ? 'error' : '';
  $('progress').textContent = text;
}
function finish() {
  if (!job) return;
  clearTimeout(job.timer);
  job.abort.abort();
  job.worker?.terminate();
  job = null;
  for (const k of ['fields','repoTab','fileTab','clear']) $(k).disabled = false;
  $('cancel').hidden = true;
  $('run').hidden = false;
}
function fail(text) {
  finish();
  message(text,true);
}
$('cancel').onclick = () => fail('本次任务已取消。');
$('form').onsubmit = async event => {
  event.preventDefault();
  if (job) return;
  const request = job = {abort: new AbortController()};
  const consent = $('consent').checked, saved = $('remember').checked;
  const baseline = items.find(x=>x.id === $('compare').value)?.data.report;
  for (const k of ['fields','repoTab','fileTab','clear']) $(k).disabled = true;
  $('cancel').hidden = false;
  $('run').hidden = true;
  request.timer = setTimeout(()=>fail('读取清单超时，请检查网络或改用本地文件。'),35000);
  try {
    const file = $('file').files[0];
    const source = local ? {file,name:file?.name,label:'本地文件'} : sourceFor($('url').value, $('path').value);
    message('读取清单…');
    const text = await readManifest(source,request.abort.signal);
    if (job !== request) return;
    clearTimeout(request.timer);
    request.timer = setTimeout(()=>fail('任务已超时。请检查网络，大型项目建议使用 CLI。'), 240000);
    message('正在准备浏览器环境，首次加载约 12 MB…');
    const worker = request.worker = new Worker('./worker.js');
    worker.onerror = () => fail('扫描引擎加载失败，请检查网络并刷新页面。');
    worker.onmessage = ({data}) => {
      if (job !== request) return;
      if (data.error) return fail(data.error);
      if (!data.result) return message(data.phase + (data.calls ? ' · 第 ' + data.calls + ' 次请求' : ' · 首次加载约 12 MB'));
      finish();
      message('');
      current = {id: String(Date.now()), label: source.label + ' / ' + source.name,
                 saved, data:data.result, consent};
      items = [current,...items].slice(0,10);
      if (saved && !persist()) {
        current.saved = false;
        current.warning = '未能写入站点存储，仅在当前页保留。请下载报告。';
      }
      $('consent').checked = $('remember').checked = false;
      updateButton();
      options();
      show(current);
    };
    worker.postMessage({text,name:source.name,consent,baseline});
  } catch(e) {
    if (job === request) fail(e instanceof TypeError ? '读取失败，请检查网络、GitHub 地址和文件的 UTF-8 编码。' : e.message);
  }
};

function options() {
  $('compareBox').hidden = items.length === 0;
  $('compare').replaceChildren(new Option('不使用基线',''));
  for (const x of items) $('compare').add(new Option(x.label + ' · ' + date(x),x.id));
}
function date(x) {
  return new Date(Number(x.id)).toLocaleString('zh-CN',{hour12:false});
}
function historyList() {
  const out = $('records');
  out.replaceChildren();
  $('clear').hidden = !items.length;
  if (!items.length) out.append(el('p','暂无记录。完成扫描后可在这里查看结果。','card'));
  for (const x of items) {
    const block = el('article',null,'row card record');
    const info = el('div');
    const s = x.data.report.summary;
    info.append(el('strong',x.label),el('small',date(x) + ' · ' + s.components + ' 个组件 · ' +
      (x.consent ? s.affected + ' 项受影响' : '仅清单') + (x.saved ? ' · 已保存' : ' · 仅本页')));
    const tools = el('div',null,'tools');
    tools.append(button('查看报告',()=>show(x)),button('设为基线',()=>{
      $('compare').value = x.id;
      location.hash = 'scan';
    }),button('删除',()=>{
      if (!confirm('删除此条记录？')) return;
      items = items.filter(y=>y!==x);
      if (current===x) current=null;
      if (x.saved && !persist()) alert('无法更新本机存储，请清除站点数据。');
      historyList(); options();
    }));
    block.append(info,tools); out.append(block);
  }
}
$('clear').onclick = () => {
  if (!confirm('删除此浏览器中的全部扫描记录？')) return;
  items = []; current=null;
  try { localStorage.removeItem(storageKey); } catch { alert('请手动清除站点数据。'); }
  historyList(); options();
};
$('back').onclick = () => { location.hash='scan'; };

function download(value,name,html=false) {
  const blob = new Blob([html ? value : JSON.stringify(value,null,2)],{type:html?'text/html;charset=utf-8':'application/json'});
  const a = el('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
function grid(title, columns, rows, expanded) {
  const box = el('details');
  box.open = expanded;
  box.append(el('summary',title+' · '+rows.length));
  const wrap = el('div',null,'table'), table=el('table'), head=el('tr');
  for (const column of columns) head.append(el('th',column));
  table.append(head); wrap.append(table); box.append(wrap);
  let pos=0;
  const more=button('显示更多',draw);
  function draw() {
    const end=Math.min(pos+80, rows.length);
    for (; pos<end; pos++) {
      const row=el('tr');
      for (const value of rows[pos]) {
        const td=el('td'); td.append(value instanceof Node ? value : String(value)); row.append(td);
      }
      table.append(row);
    }
    more.hidden=pos>=rows.length;
  }
  box.append(more); draw();
  return box;
}
function show(item) {
  current = item;
  const {report:r,cdx,html,sarif} = item.data;
  const s=r.summary, out=$('report'), block=el('div',null,'card');
  out.replaceChildren(block);
  $('reportTitle').textContent=item.label;
  block.append(el('small',date(item)+' · '+(item.consent?'OSV 在线查询':'仅生成清单')+' · '+(item.saved?'已保存到本机':'仅本页可见')));
  if (item.warning) block.append(el('p',item.warning,'note warn'));
  const stats=el('div',null,'stats');
  for (const [title,n] of [['组件',s.components],['受影响',item.consent?s.affected:'—'],['无法判定',item.consent?s.unknown:'—'],['未查询',s.unscanned]]) {
    const st=el('div',title);
    st.append(el('strong',n,title==='受影响'&&n>0?'bad':''));
    stats.append(st);
  }
  block.append(stats);
  const partial=r.coverage.status!=='complete';
  let status=!item.consent?'仅生成了依赖清单，尚未查询漏洞。':partial?'覆盖不完整，请先检查未查询项和诊断。':'查询覆盖完整，结论仅限本次 OSV 数据。';
  if (s.incomplete_lookups) status+=' 有 '+s.incomplete_lookups+' 项查询不完整，请重试。';
  if (r.coverage.parse_diagnostics.includes('requirements_dependency_graph_unknown')) status+=' requirements 文件未提供完整依赖图。';
  block.append(el('div',status,partial?'note warn':'note'));
  if (partial) {
    const d=el('details');
    d.append(el('summary','覆盖诊断'),el('p',[...r.coverage.parse_diagnostics,...r.coverage.reasons].join(' · ')));
    block.append(d);
  }
  const tools=el('div',null,'tools');
  for (const [title,data,suffix] of [['HTML 报告',html,'html'],['JSON',r,'json'],['CycloneDX',cdx,'cdx.json'],['SARIF',sarif,'sarif.json']])
    tools.append(button('↓ '+title,()=>download(data,'sbom-'+item.id+'.'+suffix,suffix==='html')));
  block.append(tools);
  if (r.baseline) {
    const c=r.baseline.counts;
    block.append(el('p',(r.baseline.comparable?'基线对比':'基线不可直接比较')+' · 新增 '+c.new_finding+' · 升级后仍受影响 '+c.upgrade_still_affected+' · 确认修复 '+c.fixed_confirmed+'。详细变化见 HTML 报告。','note'));
  }
  if (r.findings.length) block.append(grid('公告判定',['组件','公告','状态','修复候选'],r.findings.map(f=>{
    const a=el('a',f.advisory);
    a.href='https://osv.dev/vulnerability/'+encodeURIComponent(f.advisory);
    a.target='_blank'; a.rel='noopener noreferrer';
    return [f.component,a,({affected:'受影响',unknown:'无法判定',not_affected:'不受影响'})[f.verdict],f.fixed.join(' / ')||'—'];
  }),true));
  block.append(grid('组件明细',['包名','版本','位置数','查询状态'],r.components.map(c=>[c.name,c.version,c.occurrences.length,
    ({complete:'已查询',partial:'不完整',blocked:'未查询'})[c.lookup.status]||c.lookup.status]), !r.findings.length));
  block.append(el('small','输入 SHA-256 · '+r.input.sha256));
  location.hash='result'; route();
}
options();route();
