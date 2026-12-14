// Only this dedicated worker blocks on OSV. Terminating it cancels the scan.
importScripts('./pyodide.js');
let calls = 0;
self.requestOSV = (method, path, body, timeout) => {
  if (!((method === 'POST' && path === '/v1/querybatch') ||
        (method === 'GET' && /^\/v1\/vulns\/[A-Za-z0-9._:-]+$/.test(path)))) {
    throw new Error('OSV endpoint rejected');
  }
  if (++calls > 800) throw new Error('Limit');
  postMessage({phase: method === 'POST' ? '查询候选公告' : '核对公告详情', calls});
  const req = new XMLHttpRequest();
  try {
    req.open(method, 'https://api.osv.dev' + path, false);
    req.timeout = timeout * 1000;
    req.responseType = 'arraybuffer';
    if (method === 'POST') req.setRequestHeader('Content-Type', 'application/json');
    req.send(method === 'POST' ? body : null);
    return {status: req.status, body: new Uint8Array(req.response)};
  } catch {
    return {status: 0};
  }
};

onmessage = async ({data}) => {
  let ready = false;
  try {
    postMessage({phase: '加载本地扫描引擎'});
    const [py, archive] = await Promise.all([
      loadPyodide({indexURL: new URL('./', self.location.href).href}),
      fetch('./scanner.zip').then(r => { if (!r.ok) throw new Error(); return r.arrayBuffer(); })
    ]);
    py.unpackArchive(archive, 'zip');
    py.runPython('from browser_scan import run');
    ready = true;
    postMessage({phase: '解析依赖与版本'});
    py.globals.set('input_json', JSON.stringify(data));
    const result = JSON.parse(py.runPython('run(input_json)'));
    postMessage({result});
  } catch (error) {
    const msg = String(error);
    if (!ready) console.error(msg.slice(-450));
    postMessage({error: !ready ? '扫描引擎加载失败，请刷新页面并检查网络和 WebAssembly 支持。'
      : calls > 800 ? '已达到浏览器查询上限，请改用 CLI。'
      : msg.includes('BaselineError') ? '基线数据不可用，请取消对比后重试。'
      : '无法完成扫描，请检查文件格式、版本和大小。npm 仅支持 lockfileVersion 2 或 3。'});
  }
};
