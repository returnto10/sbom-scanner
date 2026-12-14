"""Build a static distribution. Cache verified browser dependencies outside the site."""
import base64
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import sys
import tarfile
import time
from urllib.request import urlopen
import webbrowser
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / 'dist/site'
CACHE = ROOT / '.build-tmp/browser-wheels'
PYODIDE = 'pyodide-0.29.3.tgz'
INTEGRITY = '22UBuhOJawj7vKUnS7/F3xK+515LJdjiMAHoCfuS6/PbHiOrSQVnYwDe+2sbVwiOZ3sMMexdXICew6NqOMQGgA=='
LOCATIONS = {
    'semver-3.1.3': '6c/9b/62a54478970a9a56b08cef0fb95d8fd1ae22f4859565bcb3fea0395ed92d',
    'packaging-25.0': '20/12/38679034af332785aac8774540895e234f4d07f7545804097de4b666afd8',
    'packageurl_python-0.17.6': 'b1/2f/c7277b7615a93f51b5fbc1eacfc1b75e8103370e786fd8ce2abf6e5c04ab',
}
WHEELS = {
    'semver-3.1.3': '3d0612c1d1e7fd52371329f466b0de4a84ffb57fc082b546b9d90657ce77b835',
    'packaging-25.0': '29572ef2b1f17581046b3a2227d5c611fb25ec70ca1ba8554b24b0e69331a484',
    'packageurl_python-0.17.6': '31a85c2717bc41dd818f3c62908685ff9eebcb68588213745b14a6ee9e7df7c9',
}


def fetch(url, digest, algorithm='sha256'):
    path = CACHE / url.rsplit('/', 1)[1]
    if path.is_file() and hashlib.new(algorithm, path.read_bytes()).hexdigest() == digest:
        return path
    print('Downloading', path.name, flush=True)
    for attempt in range(3):
        try:
            with urlopen(url, timeout=60) as response:
                body = response.read(32 * 1024 * 1024)
            break
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2)
    if hashlib.new(algorithm, body).hexdigest() != digest:
        raise ValueError('Integrity check failed: ' + path.name)
    path.write_bytes(body)
    return path


def build():
    CACHE.mkdir(parents=True, exist_ok=True)
    SITE.mkdir(parents=True, exist_ok=True)
    runtime = fetch('https://registry.npmjs.org/pyodide/-/' + PYODIDE,
                    base64.b64decode(INTEGRITY).hex(), 'sha512')
    with tarfile.open(runtime) as archive:
        for name in ('pyodide.js', 'pyodide.asm.js', 'pyodide.asm.wasm',
                     'pyodide-lock.json', 'python_stdlib.zip'):
            (SITE / name).write_bytes(archive.extractfile('package/' + name).read())
    with ZipFile(SITE / 'scanner.zip', 'w', ZIP_DEFLATED) as bundle:
        for stem, digest in WHEELS.items():
            wheel = fetch(f'https://files.pythonhosted.org/packages/{LOCATIONS[stem]}/{stem}-py3-none-any.whl',
                          digest)
            with ZipFile(wheel) as package:
                for name in package.namelist():
                    if not name.endswith('/'):
                        bundle.writestr(name, package.read(name))
        for path in sorted((ROOT / 'src/sbom_scanner').rglob('*.py')):
            bundle.write(path, path.relative_to(ROOT / 'src'))
        bundle.write(ROOT / 'web/browser_scan.py', 'browser_scan.py')
    for name in ('index.html', 'style.css', 'app.js', 'worker.js', 'inputs.js', 'mark.svg'):
        shutil.copyfile(ROOT / 'web' / name, SITE / name)
    shutil.copyfile(ROOT / 'LICENSE', SITE / 'LICENSE.txt')
    for license_name in ('mpl', 'cpython'):
        shutil.copyfile(ROOT / f'third_party/licenses/{license_name}.txt', SITE / f'{license_name}.txt')
    print('Static site ready:', SITE, flush=True)


def serve():
    class Handler(SimpleHTTPRequestHandler):
        extensions_map = {**SimpleHTTPRequestHandler.extensions_map, '.wasm': 'application/wasm',
                          '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml'}

        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(SITE), **kwargs)

        def list_directory(self, path):
            self.send_error(404)

        def end_headers(self):
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('X-Content-Type-Options', 'nosniff')
            super().end_headers()

    with ThreadingHTTPServer(('127.0.0.1', 8787), Handler) as httpd:
        address = 'http://127.0.0.1:8787/'
        print(address, '  Ctrl+C to stop', flush=True)
        if '--no-open' not in sys.argv:
            webbrowser.open(address)
        httpd.serve_forever()


if __name__ == '__main__':
    build()
    if '--serve' in sys.argv:
        serve()
