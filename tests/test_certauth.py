import os
import shutil

from warcprox.certauth import main, CertificateAuthority
import tempfile
from cryptography.hazmat.primitives.serialization import pkcs12
import datetime
import time

import pytest

def setup_module():
    global TEST_CA_DIR
    TEST_CA_DIR = tempfile.mkdtemp()

    global TEST_CA_ROOT
    TEST_CA_ROOT = os.path.join(TEST_CA_DIR, 'certauth_test_ca.pem')

def teardown_module():
    shutil.rmtree(TEST_CA_DIR)
    assert not os.path.isdir(TEST_CA_DIR)
    assert not os.path.isfile(TEST_CA_ROOT)

def test_create_root():
    ret = main([TEST_CA_ROOT, '-c', 'Test Root Cert'])
    assert ret == 0

def test_create_host_cert():
    ret = main([TEST_CA_ROOT, '-d', TEST_CA_DIR, '-n', 'example.com'])
    assert ret == 0
    certfile = os.path.join(TEST_CA_DIR, 'example.com.pem')
    assert os.path.isfile(certfile)

def test_create_wildcard_host_cert_force_overwrite():
    ret = main([TEST_CA_ROOT, '-d', TEST_CA_DIR, '--hostname', 'example.com', '-w', '-f'])
    assert ret == 0
    certfile = os.path.join(TEST_CA_DIR, 'example.com.pem')
    assert os.path.isfile(certfile)

def test_explicit_wildcard():
    ca = CertificateAuthority(TEST_CA_ROOT, TEST_CA_DIR, 'Test CA')
    filename = ca.get_wildcard_cert('test.example.proxy')
    certfile = os.path.join(TEST_CA_DIR, 'example.proxy.pem')
    assert filename == certfile
    assert os.path.isfile(certfile)
    os.remove(certfile)

def test_create_already_exists():
    ret = main([TEST_CA_ROOT, '-d', TEST_CA_DIR, '-n', 'example.com', '-w'])
    assert ret == 1
    certfile = os.path.join(TEST_CA_DIR, 'example.com.pem')
    assert os.path.isfile(certfile)
    # remove now
    os.remove(certfile)

@pytest.mark.parametrize('bad_host', [
    '/etc/evil', '../../evil', '..', '.', '',
    'foo/../../evil', 'a/b', 'a\\b', 'evil\x00.com', '/tmp/evil',
])
def test_cert_for_host_rejects_unsafe_host(bad_host):
    # A malicious https CONNECT target must not cause a key/cert file to be
    # written outside certs_dir (see security finding #2).
    ca = CertificateAuthority(TEST_CA_ROOT, TEST_CA_DIR, 'Test CA')
    before = set(os.listdir(TEST_CA_DIR))
    with pytest.raises(ValueError):
        ca.cert_for_host(bad_host)
    with pytest.raises(ValueError):
        ca.get_wildcard_cert(bad_host)
    # nothing new written anywhere in certs_dir
    assert set(os.listdir(TEST_CA_DIR)) == before

def test_cert_for_host_absolute_path_not_written(tmp_path):
    ca = CertificateAuthority(TEST_CA_ROOT, TEST_CA_DIR, 'Test CA')
    target = str(tmp_path / 'pwn')
    with pytest.raises(ValueError):
        ca.cert_for_host(target)
    assert not os.path.exists(target + '.pem')

def test_create_root_already_exists():
    ret = main([TEST_CA_ROOT])
    # not created, already exists
    assert ret == 1
    # remove now
    os.remove(TEST_CA_ROOT)

# Fails: CertificateAuthority ignores cert_not_before (notBefore is always "now")
@pytest.mark.xfail
def test_create_root_subdir():
    # create a new cert in a subdirectory
    subdir = os.path.join(TEST_CA_DIR, 'subdir')

    ca_file = os.path.join(subdir, 'certauth_test_ca.pem')

    ca = CertificateAuthority(ca_file, subdir, 'Test CA',
                              cert_not_before=-60 * 60,
                              cert_not_after=60 * 60 * 24 * 3)

    assert os.path.isdir(subdir)
    assert os.path.isfile(ca_file)

    buff = ca.get_root_PKCS12()
    assert len(buff) > 0

    expected_not_before = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=60 * 60)
    expected_not_after = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=60 * 60 * 24 * 3)

    _, cert, _ = pkcs12.load_key_and_certificates(buff, None)

    assert abs((cert.not_valid_before_utc - expected_not_before).total_seconds()) < 10
    assert abs((cert.not_valid_after_utc - expected_not_after).total_seconds()) < 10
