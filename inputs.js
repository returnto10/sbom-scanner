export const LIMIT = 8 * 1024 * 1024;

export function sourceFor(url, path) {
  const match = /^https:\/\/github\.com\/([a-z\d-]{1,39})\/([a-z\d._-]{1,100})\/?$/i.exec(url.trim());
  if (!match || /^\.+$/.test(match[2])) throw Error('请输入公开仓库首页地址，例如 https://github.com/owner/repo');
  const repo = match[2].replace(/\.git$/, '');
  if (!repo || /^\.+$/.test(repo)) throw Error('仓库名无效');
  const parts = path.trim().split('/');
  if (parts.length > 15 || parts.some(p => !/^[\w.-]{1,120}$/.test(p) || /^\.+$/.test(p))
      || !/^(package-lock\.json|requirements[\w.-]*\.txt)$/.test(parts.at(-1))) {
    throw Error('请填写相对路径，文件名应为 package-lock.json 或 requirements*.txt。');
  }
  return {label: match[1] + '/' + repo, name: parts.at(-1),
    url: 'https://raw.githubusercontent.com/' + match[1] + '/' + repo + '/HEAD/' + parts.join('/')};
}

export async function readManifest(input, signal) {
  let stream;
  if (input.url) {
    const r = await fetch(input.url, {credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer', signal});
    if (!r.ok) throw Error(r.status === 404 ? '未找到该清单，请检查仓库、默认分支与相对路径，或改用本地文件。'
      : 'GitHub 请求失败（' + r.status + '），请稍后重试。');
    if (Number(r.headers.get('content-length')) > LIMIT) throw Error('清单不能超过 8 MiB。');
    stream = r.body;
  } else {
    if (!input.file || !/^(package-lock\.json|requirements[\w.-]*\.txt)$/i.test(input.file.name))
      throw Error('请选择 package-lock.json 或 requirements*.txt。');
    if (input.file.size > LIMIT) throw Error('清单不能超过 8 MiB。');
    stream = input.file.stream();
  }
  const reader = stream.getReader();
  const decoder = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true});
  let n = 0, text = '';
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > LIMIT) { await reader.cancel(); throw Error('清单不能超过 8 MiB。'); }
    text += decoder.decode(value, {stream:true});
  }
  text += decoder.decode();
  if (!text.trim()) throw Error('清单内容为空。');
  return text;
}
