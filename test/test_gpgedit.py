
import getpass
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from os import stat_result
from pathlib import Path, PosixPath
from unittest.mock import patch

import gpgedit
import pytest
from gpgedit import (BACKUP_SUFFIX, TMP_FILE_NAME, File, _augment,
                     _decrypt_data_to_temp, _encrypt_temp_to_data,
                     _file_changed, _initialize_temp, _launch_editor,
                     _make_backup, edit_encrypted, generate_encrypted,
                     audit, get_input_file, get_input_message, rekey)
from gpgedit.__main__ import main

# *** global variables ***
TEST_FILE = 'test.gpg'
RESOURCES = './resources'
MESSAGE = '***Hello world!***'
# 'legacy secret\n' under 'legacy-pass', as GnuPG 1.x wrote it: CAST5 with no integrity protection (MDC).
# Made with: gpg -a --symmetric --cipher-algo CAST5 --rfc2440
LEGACY_MESSAGE = """-----BEGIN PGP MESSAGE-----

jA0EAwMCth38VM8GYOdgySVzicHZQXAbTzo8xpS4zeOPaw85jzEdRgPktsh8dFBf
3O4UOp8Z
=EkgF
-----END PGP MESSAGE-----
"""


# *** functions ***
def make_file_struct(name: str = TEST_FILE):
    path = Path(name)
    out_file = File(path)
    return out_file

def write_msg_to_file(name: str = TEST_FILE, msg = 'test'):
    file_struct = make_file_struct(name)
    with file_struct.path.open(mode = 'w') as f:
        f.write(msg)
    return file_struct

def gpg_decrypt(path: Path, passwd: str):
    """Decrypt with gpg directly, independently of the code under test"""
    return subprocess.run(['gpg', '-d', '--batch', '--no-tty', '--passphrase-fd', '0', '--', str(path)],
                          input=passwd.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

def gpg_packets(path: Path):
    """The packet listing gpg gives for a file without its password, independently of the code under test"""
    return subprocess.run(['gpg', '--list-packets', '--batch', '--no-tty', '--no-symkey-cache', '--passphrase-fd', '0',
                           '--', str(path)], input=b'', stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode()

def assert_quantum_safe(path: Path):
    """AES-256, a SHA-512 key derivation at gpg's highest iteration count, and integrity protection"""
    packets = gpg_packets(path)
    # gpg 2.4 and later also list the AEAD mode ('aead 0' for none) between cipher and s2k
    assert re.search(r'symkey enc packet: version 4, cipher 9, (aead 0, )?s2k 3, hash 10', packets)
    assert 'count 65011712' in packets
    assert 'tag=18' in packets  # symmetrically encrypted and integrity protected data

def write_script(path: Path, body: str):
    path.write_text('#!/bin/sh\n' + body + '\n')
    path.chmod(stat.S_IRWXU)
    return path


# *** fixtures ***
@pytest.fixture
def shm_root(mocker):
    root = Path(tempfile.mkdtemp(prefix='gpgedit-test-', dir='/dev/shm'))
    mocker.patch('gpgedit.TMP_ROOT', str(root))
    yield root
    shutil.rmtree(root)

@pytest.fixture
def vault(mocker, shm_root, tmp_path):
    """Three encrypted files: a.gpg and b.gpg under 'old-pass', c.gpg under 'other-pass'"""
    directory = tmp_path/'vault'
    directory.mkdir()
    for name, msg, pswd in [('a.gpg', 'alpha', 'old-pass'), ('b.gpg', 'bravo', 'old-pass'),
                            ('c.gpg', 'charlie', 'other-pass')]:
        generate_encrypted_dummy(mocker, directory/name, msg=msg, pswd=pswd)
    return directory


# *** tests for classes ***
def test_init_file_object():
    test_file = make_file_struct(TEST_FILE)
    assert isinstance(test_file.path, PosixPath)


def test_make_file_struct_struct_stats():
    test_file = make_file_struct(TEST_FILE)
    with test_file.path.open('w') as f:
        f.write('test')
    try:
        test_file.get_stats()
        assert isinstance(test_file.stats[0], os.stat_result)
    except Exception as e:
        raise e
    finally:
        os.remove(test_file.path)


def test_file_mkdir():
    path_to_file = './test/test-deep/test.gpg'
    posix_path_to_file = Path(path_to_file)
    assert not posix_path_to_file.parent.exists()
    test_file = make_file_struct(path_to_file)
    try:
        test_file.mkdir(exist_ok=False)
        assert test_file.path.parent.exists()
    except Exception as e:
        raise e
    finally:
        shutil.rmtree(test_file.path.parent)
        assert not posix_path_to_file.parent.exists()


# *** tests for functions ***
def test_get_input_file():
    # TODO: Not sure how to test this!
    pass


def test__make_backup():
    test_file = write_msg_to_file(name=TEST_FILE, msg='test')            
    backup_file = _make_backup(test_file, backup_suffix=BACKUP_SUFFIX)
    assert test_file.path.name+BACKUP_SUFFIX == backup_file.path.name
    assert backup_file.path.exists()
    os.remove(backup_file.path)
    assert not backup_file.path.exists()
    

def test__initialize_temp(shm_root):
    out_file = _initialize_temp(shm_root)
    assert isinstance(out_file, File)
    assert out_file.path.name == TMP_FILE_NAME
    assert out_file.path.parent.parent == shm_root
    assert stat.S_IMODE(os.stat(out_file.path.parent).st_mode) == 0o700

def test__initialize_temp_gives_each_session_its_own_directory(shm_root):
    first = _initialize_temp(shm_root)
    second = _initialize_temp(shm_root)
    assert first.path.parent != second.path.parent

def test__initialize_temp_refuses_disk_backed_root():
    resources = Path(RESOURCES)
    before = sorted(resources.iterdir())
    with pytest.raises(Exception, match='RAM'):
        _initialize_temp(resources)
    assert sorted(resources.iterdir()) == before

def test__decrypt_data_to_temp(shm_root):
    original_file = File(Path(RESOURCES)/'test.txt')  
    original_file.path.write_text('test text')

    data_file = File(shm_root/'test.gpg')
    passwd = 'test-pswd'

    enc_dec_file = File(Path(RESOURCES)/'test-dec.txt')
    try:
        _encrypt_temp_to_data(original_file, data_file, passwd)
        _decrypt_data_to_temp(data_file, enc_dec_file, passwd)
        assert original_file.path.read_text() == enc_dec_file.path.read_text()
    except Exception as e:
        raise e
    finally:
        os.remove(original_file.path)
        if enc_dec_file.path.exists():
            os.remove(enc_dec_file.path)

@pytest.mark.parametrize('name', ['with space.gpg', '$(touch pwned).gpg', 'a;touch pwned;.gpg'])
def test_encrypt_decrypt_treats_path_as_literal(shm_root, name):
    plain_file = File(shm_root/'plain.txt')
    plain_file.path.write_text('test text')
    data_file = File(Path(RESOURCES)/name)
    dec_file = File(shm_root/('dec ' + name))
    passwd = 'test-pswd'
    try:
        _encrypt_temp_to_data(plain_file, data_file, passwd)
        _decrypt_data_to_temp(data_file, dec_file, passwd)
        assert dec_file.path.read_text() == 'test text'
        assert not Path('pwned').exists()
    finally:
        for leftover in (data_file.path, Path('pwned')):
            if leftover.exists():
                os.remove(leftover)

@pytest.mark.skipif(shutil.which('vim') is None, reason='needs vim')
def test__launch_editor_leaves_no_trace_in_home(mocker, tmp_path):
    home = tmp_path/'home'
    home.mkdir()
    work = tmp_path/'work'
    work.mkdir()
    test_file = File(work/'data')
    test_file.path.write_text('secret\n')
    # drive real vim non-interactively: yank and paste the line, then save
    wrapper = write_script(tmp_path/'editor', 
        'HOME=%s exec vim --not-a-term "$@" -c "normal yyp" -c wq </dev/null >/dev/null 2>&1' % home)
    mocker.patch('gpgedit.EDITOR', str(wrapper))

    _launch_editor(test_file)

    assert test_file.path.read_text() == 'secret\nsecret\n'
    assert list(home.iterdir()) == []
    assert list(work.iterdir()) == [test_file.path]

def test__launch_editor():
    # Not sure how to test this!
    pass

def test__augment_with_no_change(mocker):
    mocker.patch('gpgedit._launch_editor')

    test_file = File(Path(RESOURCES)/'test.txt')
    test_file.path.write_text('test text\n')
    with pytest.raises(Exception) as _:
        _augment(test_file)    

def test__augment_with_change(mocker):
    test_file = File(Path(RESOURCES)/'test.txt')
    original_message = 'test text\n'
    test_file.path.write_text(original_message)
    mocker.patch('gpgedit._launch_editor', new=overwrite_file)

    try:
        _augment(test_file)
        assert test_file.path.read_text() != original_message
    except Exception as e:
        raise e
    finally:
        if test_file.path.exists():
            os.remove(test_file.path)

def test__encrypt_temp_to_data(shm_root):
    temp_file = File(shm_root/'data-test.txt')
    temp_file.path.write_text('test text')

    data_file = File(Path(RESOURCES)/'test.gpg')
    passwd = 'test-pswd'
    try:
        _encrypt_temp_to_data(temp_file, data_file, passwd)
        assert temp_file.path.exists()
    except Exception as e:
        raise e
    finally:
        if data_file.path.exists():
            os.remove(data_file.path)

def test__file_changed():
    test_file = File(Path(RESOURCES)/'test.txt')
    original_message = 'test text\n'
    test_file.path.write_text(original_message)
    test_file.get_stats()
    
    try:
        assert not _file_changed(test_file)
        test_file.path.write_text('new message')
        assert _file_changed(test_file)
        assert not _file_changed(test_file)
    except Exception as e:
        raise e
    finally:
        os.remove(test_file.path)


def test_edit_encrypted(mocker, shm_root):
    encrypted_file_path = Path(RESOURCES)/'test.gpg'
    decrypted_file_path = Path(RESOURCES)/'decrypted.txt'
    pswd = 'test-pass'
    msg_original = 'this is a test'

    generate_encrypted_dummy(mocker, encrypted_file_path, pswd=pswd, msg=msg_original)
    
    mocker.patch('getpass.getpass', return_value=pswd)
    mocker.patch('gpgedit._augment', new=overwrite_file)
    
    try:
        edit_encrypted(encrypted_file_path)
        _decrypt_data_to_temp(File(encrypted_file_path), File(decrypted_file_path), pswd)
        assert decrypted_file_path.read_text() == MESSAGE
        assert list(shm_root.iterdir()) == []
    except Exception as e:
        raise e
    finally:
        os.remove(encrypted_file_path)
        os.remove(decrypted_file_path)

def test_edit_encrypted_cleans_up_when_temp_cannot_be_created(mocker, shm_root):
    encrypted_file_path = Path(RESOURCES)/'test.gpg'
    backup_file_path = Path(RESOURCES)/('test.gpg' + BACKUP_SUFFIX)
    generate_encrypted_dummy(mocker, encrypted_file_path)
    original = encrypted_file_path.read_bytes()
    mocker.patch('gpgedit.TMP_ROOT', RESOURCES)  # on disk, so refused

    try:
        with pytest.raises(Exception, match='RAM'):
            edit_encrypted(encrypted_file_path)
        assert not backup_file_path.exists()
        assert encrypted_file_path.read_bytes() == original
    finally:
        for leftover in (encrypted_file_path, backup_file_path):
            if leftover.exists():
                os.remove(leftover)

@pytest.mark.parametrize('signum', [signal.SIGTERM, signal.SIGHUP])
def test_edit_encrypted_removes_plaintext_when_signalled(mocker, shm_root, tmp_path, signum):
    encrypted_file_path = Path(RESOURCES)/'test.gpg'
    backup_file_path = Path(RESOURCES)/('test.gpg' + BACKUP_SUFFIX)
    decrypted_file_path = shm_root/'decrypted.txt'
    pswd = 'test-pass'
    generate_encrypted_dummy(mocker, encrypted_file_path, pswd=pswd, msg='this is a test')
    editor = write_script(tmp_path/'editor', 'exec sleep 30')
    session = (
        "import getpass, sys\n"
        "from pathlib import Path\n"
        "import gpgedit\n"
        "gpgedit.TMP_ROOT, gpgedit.EDITOR = sys.argv[1], sys.argv[2]\n"
        "getpass.getpass = lambda *args, **kwargs: sys.argv[4]\n"
        "gpgedit.install_signal_handlers()\n"
        "gpgedit.edit_encrypted(Path(sys.argv[3]))\n"
    )

    proc = subprocess.Popen([sys.executable, '-c', session, str(shm_root), str(editor),
                             str(encrypted_file_path), pswd])
    try:
        deadline = time.time() + 20
        while not list(shm_root.glob('*/' + TMP_FILE_NAME)):
            assert proc.poll() is None, 'session exited before reaching the editor'
            assert time.time() < deadline, 'session never decrypted to temp'
            time.sleep(0.05)
        assert list(shm_root.glob('*/' + TMP_FILE_NAME))[0].read_text() == 'this is a test\n'

        proc.send_signal(signum)
        assert proc.wait(timeout=20) != 0

        assert list(shm_root.iterdir()) == []
        assert not backup_file_path.exists()
        _decrypt_data_to_temp(File(encrypted_file_path), File(decrypted_file_path), pswd)
        assert decrypted_file_path.read_text() == 'this is a test\n'
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for leftover in (encrypted_file_path, backup_file_path):
            if leftover.exists():
                os.remove(leftover)


def test__prompt_for_path():
    pass

def test_get_input_message_does_not_echo(mocker):
    mocker.patch('builtins.input', side_effect=AssertionError('message was read with echo'))
    mocker.patch('getpass.getpass', return_value='hunter2')
    assert get_input_message() == 'hunter2'

def test_generate_encrypted(mocker, shm_root):
    mocker.patch('gpgedit.get_input_message', return_value='test message')
    mocker.patch('getpass.getpass', return_value='test-pswd')
    decrypted_file_path = shm_root/'decrypted.txt'

    try:
        test_file = Path(RESOURCES)/'test.gpg'
        generate_encrypted(test_file)
        assert test_file.exists()
        assert list(shm_root.iterdir()) == []
        _decrypt_data_to_temp(File(test_file), File(decrypted_file_path), 'test-pswd')
        assert decrypted_file_path.read_text() == 'test message\n'
    except Exception as e:
        raise e
    finally:
        os.remove(test_file)

def test_generate_encrypted_rejects_mistyped_passphrase(mocker, shm_root):
    mocker.patch('gpgedit.get_input_message', return_value='test message')
    mocker.patch('getpass.getpass', side_effect=['test-pswd', 'test-pswf'])
    test_file = Path(RESOURCES)/'test.gpg'

    try:
        with pytest.raises(Exception, match='do not match'):
            generate_encrypted(test_file)
        assert not test_file.exists()
        assert list(shm_root.iterdir()) == []
    finally:
        if test_file.exists():
            os.remove(test_file)

# *** tests for rekey ***
def test_rekey_reencrypts_every_file_under_new_passphrase(mocker, vault, shm_root):
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    rekey([vault/'a.gpg', vault/'b.gpg'])

    assert gpg_decrypt(vault/'a.gpg', 'new-pass').stdout == b'alpha\n'
    assert gpg_decrypt(vault/'b.gpg', 'new-pass').stdout == b'bravo\n'
    assert gpg_decrypt(vault/'a.gpg', 'old-pass').returncode != 0
    assert gpg_decrypt(vault/'b.gpg', 'old-pass').returncode != 0

def test_rekey_leaves_no_extra_files(mocker, vault, shm_root):
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    rekey([vault/'a.gpg', vault/'b.gpg'])

    assert sorted(p.name for p in vault.iterdir()) == ['a.gpg', 'b.gpg', 'c.gpg']
    assert list(shm_root.iterdir()) == []

def test_rekey_keeps_file_permissions(mocker, vault):
    (vault/'a.gpg').chmod(0o600)
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    rekey([vault/'a.gpg'])

    assert stat.S_IMODE(os.stat(vault/'a.gpg').st_mode) == 0o600

def test_rekey_keeps_armored_format(mocker, vault):
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    rekey([vault/'a.gpg'])

    assert (vault/'a.gpg').read_text().startswith('-----BEGIN PGP MESSAGE-----')

def test_rekey_same_file_listed_twice(mocker, vault):
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    rekey([vault/'a.gpg', vault/'a.gpg'])

    assert gpg_decrypt(vault/'a.gpg', 'new-pass').stdout == b'alpha\n'

def test_rekey_changes_nothing_when_one_file_has_another_passphrase(mocker, vault):
    paths = [vault/'a.gpg', vault/'b.gpg', vault/'c.gpg']
    before = [p.read_bytes() for p in paths]
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    with pytest.raises(Exception, match='c.gpg'):
        rekey(paths)

    assert [p.read_bytes() for p in paths] == before
    assert sorted(p.name for p in vault.iterdir()) == ['a.gpg', 'b.gpg', 'c.gpg']

def test_rekey_changes_nothing_when_a_file_is_missing(mocker, vault):
    before = (vault/'a.gpg').read_bytes()
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    with pytest.raises(Exception, match='nope.gpg'):
        rekey([vault/'a.gpg', vault/'nope.gpg'])

    assert (vault/'a.gpg').read_bytes() == before

def test_rekey_changes_nothing_when_new_passphrase_is_mistyped(mocker, vault):
    before = (vault/'a.gpg').read_bytes()
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pasd'])

    with pytest.raises(Exception, match='do not match'):
        rekey([vault/'a.gpg'])

    assert (vault/'a.gpg').read_bytes() == before

def test_rekey_changes_nothing_when_encryption_fails_part_way(mocker, vault):
    paths = [vault/'a.gpg', vault/'b.gpg']
    before = [p.read_bytes() for p in paths]
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])
    real_encrypt = gpgedit._encrypt_bytes_to_data
    calls = []

    def fail_on_second_file(*args, **kwargs):
        calls.append(args)
        if len(calls) == 2:
            raise Exception('disk full')
        return real_encrypt(*args, **kwargs)
    mocker.patch('gpgedit._encrypt_bytes_to_data', new=fail_on_second_file)

    with pytest.raises(Exception, match='disk full'):
        rekey(paths)

    assert [p.read_bytes() for p in paths] == before
    assert sorted(p.name for p in vault.iterdir()) == ['a.gpg', 'b.gpg', 'c.gpg']


def test_rekey_refuses_file_without_integrity_protection_by_default(mocker, tmp_path):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    mocker.patch('getpass.getpass', side_effect=['legacy-pass', 'new-pass', 'new-pass'])

    with pytest.raises(Exception, match='legacy_enc.txt'):
        rekey([legacy])

    assert legacy.read_text() == LEGACY_MESSAGE

def test_rekey_allow_legacy_upgrades_file_to_integrity_protected(mocker, tmp_path):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    mocker.patch('getpass.getpass', side_effect=['legacy-pass', 'new-pass', 'new-pass'])

    rekey([legacy], allow_legacy=True)

    # gpg_decrypt does not pass --ignore-mdc-error, so this only succeeds on a protected file
    decrypted = gpg_decrypt(legacy, 'new-pass')
    assert decrypted.returncode == 0
    assert decrypted.stdout == b'legacy secret\n'

def test_rekey_allow_legacy_also_handles_current_files(mocker, vault):
    legacy = vault/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    generate_encrypted_dummy(mocker, vault/'modern.gpg', msg='modern', pswd='legacy-pass')
    mocker.patch('getpass.getpass', side_effect=['legacy-pass', 'new-pass', 'new-pass'])

    rekey([legacy, vault/'modern.gpg'], allow_legacy=True)

    assert gpg_decrypt(legacy, 'new-pass').stdout == b'legacy secret\n'
    assert gpg_decrypt(vault/'modern.gpg', 'new-pass').stdout == b'modern\n'


# *** tests for the algorithms used ***
@pytest.fixture
def weak_gpg_conf(monkeypatch, tmp_path):
    """A gpg home whose gpg.conf asks for weak choices, which gpgedit must not take"""
    home = tmp_path/'gnupg'
    home.mkdir(mode=0o700)
    (home/'gpg.conf').write_text('cipher-algo CAST5\ns2k-cipher-algo CAST5\ns2k-digest-algo SHA1\ns2k-count 1024\n')
    monkeypatch.setenv('GNUPGHOME', str(home))
    return home

def test_generate_encrypted_is_quantum_safe(mocker, shm_root, tmp_path, weak_gpg_conf):
    generate_encrypted_dummy(mocker, tmp_path/'new.gpg')
    assert_quantum_safe(tmp_path/'new.gpg')

def test_edit_encrypted_is_quantum_safe(mocker, shm_root, tmp_path, weak_gpg_conf):
    legacy = tmp_path/'legacy.gpg'
    legacy.write_text(LEGACY_MESSAGE)
    # an edited file is written afresh, so even a weak one comes back strong
    mocker.patch('gpgedit._decrypt_data_to_temp', side_effect=lambda d, t, p: t.path.write_text('old'))
    mocker.patch('gpgedit._launch_editor', side_effect=lambda f: f.path.write_text('new text'))
    mocker.patch('getpass.getpass', return_value='legacy-pass')

    edit_encrypted(legacy)

    assert_quantum_safe(legacy)
    assert gpg_decrypt(legacy, 'legacy-pass').stdout == b'new text'

def test_rekey_is_quantum_safe(mocker, tmp_path, weak_gpg_conf):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    mocker.patch('getpass.getpass', side_effect=['legacy-pass', 'new-pass', 'new-pass'])

    rekey([legacy], allow_legacy=True)

    assert_quantum_safe(legacy)


# *** tests for audit ***
def test_audit_passes_a_file_gpgedit_wrote(mocker, vault, capsys):
    assert audit([vault/'a.gpg']) is True
    out = capsys.readouterr().out
    assert 'a.gpg: AES256' in out and 'ok' in out

def test_audit_flags_a_legacy_file(tmp_path, capsys):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)

    assert audit([legacy]) is False

    out = capsys.readouterr().out
    assert 'legacy_enc.txt: CAST5' in out
    assert 'no integrity protection' in out
    assert '--rekey --allow-legacy' in out

def test_audit_flags_a_small_key(tmp_path, capsys):
    path = tmp_path/'aes128.gpg'
    subprocess.run(['gpg', '-a', '--batch', '--no-tty', '--symmetric', '--cipher-algo', 'AES128',
                    '--passphrase', 'p', '--output', str(path)], input=b'x', check=True, stderr=subprocess.DEVNULL)

    assert audit([path]) is False

    out = capsys.readouterr().out
    assert 'aes128.gpg: AES128' in out
    assert '--rekey' in out and '--allow-legacy' not in out

def test_audit_reports_a_file_it_cannot_read(tmp_path, capsys):
    plain = tmp_path/'plain.txt'
    plain.write_text('not encrypted')

    assert audit([plain, tmp_path/'missing.gpg']) is False

    out = capsys.readouterr().out
    assert 'plain.txt: not a password-encrypted gpg file' in out
    assert 'missing.gpg: not a password-encrypted gpg file' in out

def test_audit_does_not_ask_for_a_password(mocker, vault):
    getpass_mock = mocker.patch('getpass.getpass')
    audit([vault/'a.gpg'])
    getpass_mock.assert_not_called()

def test_audit_leaves_files_unchanged(vault, tmp_path):
    legacy = vault/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    paths = sorted(vault.iterdir())
    before = [p.read_bytes() for p in paths]

    audit(paths)

    assert [p.read_bytes() for p in paths] == before
    assert sorted(vault.iterdir()) == paths


# *** tests for the command line ***
def test_main_audit_exits_nonzero_when_a_file_needs_rekeying(tmp_path):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    with pytest.raises(SystemExit) as exit_info:
        main(['--audit', str(legacy)])
    assert exit_info.value.code == 1

def test_main_audit_returns_normally_when_all_is_well(vault):
    main(['--audit', str(vault/'a.gpg'), str(vault/'b.gpg')])

def test_main_audit_needs_a_file():
    with pytest.raises(SystemExit):
        main(['--audit'])

def test_main_audit_and_rekey_are_exclusive(vault):
    with pytest.raises(SystemExit):
        main(['--audit', '--rekey', str(vault/'a.gpg')])

def test_main_rekey_allow_legacy_option(mocker, tmp_path):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    mocker.patch('getpass.getpass', side_effect=['legacy-pass', 'new-pass', 'new-pass'])

    main(['--rekey', '--allow-legacy', str(legacy)])

    assert gpg_decrypt(legacy, 'new-pass').stdout == b'legacy secret\n'

def test_main_rekey_without_allow_legacy_leaves_legacy_file(mocker, tmp_path):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    mocker.patch('getpass.getpass', side_effect=['legacy-pass', 'new-pass', 'new-pass'])

    with pytest.raises(Exception, match='legacy_enc.txt'):
        main(['--rekey', str(legacy)])

    assert legacy.read_text() == LEGACY_MESSAGE

def test_main_allow_legacy_only_applies_to_rekey(tmp_path):
    legacy = tmp_path/'legacy_enc.txt'
    legacy.write_text(LEGACY_MESSAGE)
    with pytest.raises(SystemExit):
        main(['--allow-legacy', str(legacy)])
    assert legacy.read_text() == LEGACY_MESSAGE

def test_main_rekey_option(mocker, vault):
    mocker.patch('getpass.getpass', side_effect=['old-pass', 'new-pass', 'new-pass'])

    main(['--rekey', str(vault/'a.gpg'), str(vault/'b.gpg')])

    assert gpg_decrypt(vault/'a.gpg', 'new-pass').stdout == b'alpha\n'
    assert gpg_decrypt(vault/'b.gpg', 'new-pass').stdout == b'bravo\n'
    assert gpg_decrypt(vault/'c.gpg', 'other-pass').stdout == b'charlie\n'

def test_main_rekey_needs_a_file():
    with pytest.raises(SystemExit):
        main(['--rekey'])

def test_main_without_rekey_takes_one_file(vault):
    before = (vault/'a.gpg').read_bytes()
    with pytest.raises(SystemExit):
        main([str(vault/'a.gpg'), str(vault/'b.gpg')])
    assert (vault/'a.gpg').read_bytes() == before

def test_main_makes_a_new_file_when_path_does_not_exist(mocker, vault):
    mocker.patch('gpgedit.get_input_message', return_value='delta')
    mocker.patch('getpass.getpass', return_value='some-pass')

    main([str(vault/'d.gpg')])

    assert gpg_decrypt(vault/'d.gpg', 'some-pass').stdout == b'delta\n'

def test_main_edits_an_existing_file(mocker, vault):
    mocker.patch('getpass.getpass', return_value='old-pass')
    mocker.patch('gpgedit._launch_editor', new=overwrite_file)

    main([str(vault/'a.gpg')])

    assert gpg_decrypt(vault/'a.gpg', 'old-pass').stdout == MESSAGE.encode()


# *** functions ***

def overwrite_file(file: 'File'):
    file.path.write_text(MESSAGE)

def generate_encrypted_dummy(mocker, path: Path, msg: str = 'test message', pswd: str = 'test-pswd'):
    mocker.patch('gpgedit.get_input_message', return_value=msg)
    mocker.patch('getpass.getpass', return_value=pswd)
    generate_encrypted(path)

# *** classes ***
