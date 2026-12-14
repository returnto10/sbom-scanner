import test from 'node:test';
import assert from 'node:assert/strict';
import {sourceFor, readManifest, LIMIT} from '../web/inputs.js';

test('read exactly one public manifest on the default branch', () => {
  const src = sourceFor('https://github.com/user/repo.git/', 'app/requirements-dev.txt');
  assert.equal(src.url, 'https://raw.githubusercontent.com/user/repo/HEAD/app/requirements-dev.txt');
});

test('reject credentials, unrelated hosts, traversal and unsupported files', () => {
  for (const url of ['http://github.com/a/b','https://github.com.evil/a/b',
                     'https://x@github.com/a/b','https://github.com/a/b?x=1',
                     'https://github.com/a/b/tree/test','https://github.com/a/..']) {
    assert.throws(() => sourceFor(url, 'package-lock.json'));
  }
  for (const path of ['../requirements.txt','/package-lock.json','package.json',
                      'a%2fb/package-lock.json','requirements.txt#file']) {
    assert.throws(() => sourceFor('https://github.com/u/r', path));
  }
});

test('local file preserves bytes and enforces the file limit', async () => {
  const file = new File(['\ufeffa==1\r\n'], 'requirements.txt');
  assert.equal(await readManifest({file}), '\ufeffa==1\r\n');
  await assert.rejects(readManifest({file: {name:'requirements.txt', size: LIMIT+1}}));
  await assert.rejects(readManifest({file:new File([''], 'package-lock.json')}));
});
