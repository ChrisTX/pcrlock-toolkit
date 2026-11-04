"""libexec/sign-file-tpm2 against the kernel's scripts/sign-file, with file
keys (no TPM needed): RSA signatures are deterministic, so the signed modules
must be byte-identical; for EC everything but the signature must match."""

import os
import re
import shutil
import struct
import subprocess

import pytest
from conftest import REPO

SIGNER = REPO / "libexec/sign-file-tpm2"
SIGN_FILE = f"/usr/lib/modules/{os.uname().release}/build/scripts/sign-file"
MARKER = b"~Module signature appended~\n"

pytestmark = pytest.mark.skipif(
    not (os.access(SIGN_FILE, os.X_OK) and shutil.which("openssl")),
    reason="needs the running kernel's scripts/sign-file and openssl")


def key(tmp_path, kind):
    k, c = tmp_path / f"{kind}.key", tmp_path / f"{kind}.crt"
    newkey = ["rsa:2048"] if kind == "rsa" else ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"]
    subprocess.run(["openssl", "req", "-x509", "-newkey", *newkey, "-nodes", "-keyout", k,
                    "-out", c, "-subj", "/CN=test", "-days", "1"],
                   capture_output=True, check=True)
    return k, c


def module(tmp_path, name):
    p = tmp_path / name
    p.write_bytes(os.urandom(5000))
    return p


def sign(*args, hash_name="sha384"):
    env = {**os.environ, "SIGN_FILE_TPM2_OPENSSL_CONF": os.devnull,
           "SIGN_FILE_TPM2_HASH": hash_name, "SIGN_FILE_TPM2_SIGN_FILE": SIGN_FILE}
    return subprocess.run(["python3", SIGNER, "sha512", *map(str, args)],
                          capture_output=True, text=True, env=env, check=False)


def split(data):
    assert data.endswith(MARKER)
    n = struct.unpack(">I", data[-len(MARKER) - 4:-len(MARKER)])[0]
    end = -len(MARKER) - 12
    return data[:end - n], data[end - n:end], data[end:-len(MARKER)]


@pytest.mark.parametrize("hash_name", ["sha256", "sha384", "sha512"])
def test_rsa_identical_to_sign_file(tmp_path, hash_name):
    k, c = key(tmp_path, "rsa")
    a = module(tmp_path, "a.ko")
    b = tmp_path / "b.ko"
    shutil.copy(a, b)
    subprocess.run([SIGN_FILE, hash_name, k, c, a], check=True)
    r = sign(k, c, b, hash_name=hash_name)
    assert r.returncode == 0, r.stderr
    assert a.read_bytes() == b.read_bytes()


def test_der_certificate_and_dest(tmp_path):
    k, c = key(tmp_path, "rsa")
    der = tmp_path / "rsa.der"
    subprocess.run(["openssl", "x509", "-in", c, "-outform", "DER", "-out", der], check=True)
    a = module(tmp_path, "a.ko")
    b = tmp_path / "b.ko"
    shutil.copy(a, b)
    unsigned = a.read_bytes()
    subprocess.run([SIGN_FILE, "sha384", k, c, a], check=True)
    dest = tmp_path / "dest.ko"
    r = sign(k, der, b, dest)
    assert r.returncode == 0, r.stderr
    assert b.read_bytes() == unsigned
    assert dest.read_bytes() == a.read_bytes()


def test_ec_matches_except_signature(tmp_path):
    k, c = key(tmp_path, "ec")
    a = module(tmp_path, "a.ko")
    b = tmp_path / "b.ko"
    shutil.copy(a, b)
    subprocess.run([SIGN_FILE, "sha384", k, c, a], check=True)
    r = sign(k, c, b)
    assert r.returncode == 0, r.stderr
    (ma, sa, ia), (mb, sb, ib) = split(a.read_bytes()), split(b.read_bytes())
    assert ma == mb
    assert ia[:8] == ib[:8]  # everything in module_signature but the length
    assert structure(tmp_path, sa) == structure(tmp_path, sb)


def structure(tmp_path, der):
    """The CMS as asn1parse shows it, without offsets, lengths and the
    signature value (ECDSA signatures are randomised)."""
    p = tmp_path / "sig.der"
    p.write_bytes(der)
    out = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", p],
                         capture_output=True, text=True, check=True).stdout
    return [re.sub(r"^.*?(prim|cons):", "", line).split("[HEX DUMP]")[0].strip()
            for line in out.splitlines()]


def test_wrong_certificate_is_caught(tmp_path):
    k, _ = key(tmp_path, "rsa")
    _, other = key(tmp_path, "ec")
    m = module(tmp_path, "m.ko")
    before = m.read_bytes()
    r = sign(k, other, m)
    assert r.returncode != 0
    assert m.read_bytes() == before


def test_unsupported_hash(tmp_path):
    k, c = key(tmp_path, "rsa")
    r = sign(k, c, module(tmp_path, "m.ko"), hash_name="md5")
    assert r.returncode != 0
    assert "unsupported hash md5" in r.stderr
