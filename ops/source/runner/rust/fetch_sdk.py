#!/usr/bin/env python3
"""Fetch checksum-pinned Tinfoil verifier and EHBP sources for portable native builds."""
import fcntl
import hashlib
import io
import pathlib
import shutil
import tarfile
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent / 'build'
SOURCES = [
    ('tinfoil-rs', 'f700e45458f6927f02213d3234fae16ec16588c6', '572d0d5d30afe6efc14c7fc12b3040a59b28d5fe061bbc241f385a70a3f92f5a', 'sdk'),
    ('encrypted-http-body-protocol', '7e2f4f1b9a6fcff691954fcf3bc8dc1613e5b743', 'eac7e7c1fd658e05cb4a3387ee3efc0bf2f480696219db54368c855eb9d33183', 'ehbp'),
]
ROOT.mkdir(parents=True, exist_ok=True)
with (ROOT / '.download.lock').open('w') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    for repo, revision, checksum, destination in SOURCES:
        target = ROOT / destination
        marker = target / '.tilde-revision'
        if marker.exists() and marker.read_text() == revision:
            continue
        with urllib.request.urlopen(f'https://codeload.github.com/tinfoilsh/{repo}/tar.gz/{revision}', timeout=60) as response:
            archive = response.read()
        if hashlib.sha256(archive).hexdigest() != checksum:
            raise SystemExit('Tinfoil source checksum mismatch')
        with tempfile.TemporaryDirectory(prefix='tilde-tinfoil-') as temporary:
            with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
                bundle.extractall(temporary, filter='data')
            source = pathlib.Path(temporary) / f'{repo}-{revision}'
            if destination == 'sdk':
                manifest = source / 'crates' / 'client' / 'Cargo.toml'
                text = manifest.read_text()
                original = 'version = "0.8.0", git = "https://github.com/tinfoilsh/encrypted-http-body-protocol", tag = "v0.8.0"'
                if text.count(original) != 1:
                    raise SystemExit('Tinfoil EHBP dependency changed')
                manifest.write_text(text.replace(original, 'path = "../../../ehbp/rust"'))
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(source, target)
            marker.write_text(revision)
