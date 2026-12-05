#!/usr/bin/python
import getpass
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path, PosixPath
from warnings import warn

# *** global variables ***
EDITOR = 'vim'
# no swap file, no viminfo, no undo/backup files: nothing vim writes may outlive the session
EDITOR_ARGS = ['-n', '-i', 'NONE', '-c', 'set noundofile nobackup nowritebackup']
BACKUP_SUFFIX = '-gpgedit_backup'
REKEY_SUFFIX = '-gpgedit_rekey'
TMP_ROOT = '/dev/shm'
TMP_DIR_PREFIX = 'gpgedit-'
TMP_FILE_NAME = 'data'
RAM_FILESYSTEMS = ('tmpfs', 'ramfs')
# Pinned so that what is written does not depend on the gpg version or a gpg.conf. A 256-bit key keeps
# about 128 bits of security against a quantum computer running Grover's algorithm, the level NIST and
# the NSA (CNSA 2.0) judge enough; the password is stretched with SHA-512 at gpg's highest iteration count.
ENCRYPTION_ARGS = ['--cipher-algo', 'AES256', '--s2k-cipher-algo', 'AES256', '--s2k-digest-algo', 'SHA512',
                   '--s2k-mode', '3', '--s2k-count', '65011712']
# OpenPGP algorithm ids (RFC 9580, section 9)
CIPHER_NAMES = {1: 'IDEA', 2: '3DES', 3: 'CAST5', 4: 'BLOWFISH', 7: 'AES128', 8: 'AES192', 9: 'AES256',
                10: 'TWOFISH', 11: 'CAMELLIA128', 12: 'CAMELLIA192', 13: 'CAMELLIA256'}
HASH_NAMES = {1: 'MD5', 2: 'SHA1', 3: 'RIPEMD160', 8: 'SHA256', 9: 'SHA384', 10: 'SHA512', 11: 'SHA224'}
QUANTUM_SAFE_CIPHERS = ('AES256',)
# data packets that carry integrity protection: 18 is CFB with a modification detection code, 20 is AEAD
PROTECTED_DATA_TAGS = (18, 20)


# *** functions ***
def get_input_file():
    return Path(input("Enter file: "))


def _make_backup(file: 'File', backup_suffix=BACKUP_SUFFIX):
    backup_file = File(path=file.path.parent/(file.path.name + backup_suffix))
    shutil.copy(file.path, backup_file.path)
    return backup_file


def _filesystem_type(path: PosixPath):
    path = path.resolve()
    fs_type, longest = None, -1
    with open('/proc/mounts') as mounts:
        for line in mounts:
            _, mount_point, mount_type = line.split()[:3]
            # /proc/mounts octal-escapes whitespace in mount points
            mount_point = Path(mount_point.encode().decode('unicode_escape'))
            if mount_point == path or mount_point in path.parents:
                # on a tie the later mount shadows the earlier one
                if len(mount_point.parts) >= longest:
                    fs_type, longest = mount_type, len(mount_point.parts)
    return fs_type


def _initialize_temp(root: PosixPath):
    fs_type = _filesystem_type(root)
    if fs_type not in RAM_FILESYSTEMS:
        raise Exception("%s is not RAM-backed (%s); refusing to decrypt there." % (root, fs_type))
    # mkdtemp creates the directory readable, writable and searchable only by us
    temp_dir = tempfile.mkdtemp(prefix=TMP_DIR_PREFIX, dir=str(root))
    return File(path=Path(temp_dir)/TMP_FILE_NAME)


def _remove_temp(temp_file: 'File'):
    if temp_file is not None:
        shutil.rmtree(temp_file.path.parent)


def _raise_on_signal(signum, frame):
    sys.exit(128 + signum)


def install_signal_handlers():
    # turn a closed terminal or a kill into an exception, so the finally blocks remove the plaintext
    for signum in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(signum, _raise_on_signal)


def _decrypt_data_to_temp(data_file: 'File', temp_file: 'File', passwd: str):
    cmd = ['gpg', '-d', '--batch', '--no-tty', '--passphrase-fd', '0',
           '--output', str(temp_file.path), '--', str(data_file.path)]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    proc.stdin.write(bytes(passwd, 'utf-8'))
    proc.stdin.close()
    if proc.wait() != 0:
        raise Exception("Error decrypting file.")

def _launch_editor(file: 'File'):
    subprocess.call([EDITOR] + EDITOR_ARGS + [str(file.path)])

def _augment(file: 'File'):
    file.get_stats()
    _launch_editor(file)
    file.get_stats()

    if (file.stats[-1].st_mtime == file.stats[-2].st_mtime
            and file.stats[-1].st_size == file.stats[-2].st_size):
        raise Exception("Data unchanged; not writing encrypted file.")


def _encrypt_temp_to_data(temp_file: 'File', data_file: 'File', passwd: str):
    cmd = ['gpg', '-a', '--yes', '--batch', '--no-tty', '--symmetric', *ENCRYPTION_ARGS, '--passphrase-fd', '0',
           '--output', str(data_file.path), '--', str(temp_file.path)]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    proc.stdin.write(bytes(passwd, 'utf-8'))
    proc.stdin.close()
    if proc.wait() != 0:
        raise Exception("Error encrypting file.")


def _decrypt_data_to_bytes(data_file: 'File', passwd: str, allow_legacy=False):
    cmd = ['gpg', '-d', '--batch', '--no-tty', '--passphrase-fd', '0']
    if allow_legacy:
        # files from GnuPG 1.x have no integrity protection (MDC), which gpg otherwise refuses to decrypt
        cmd.append('--ignore-mdc-error')
    cmd += ['--', str(data_file.path)]
    proc = subprocess.run(cmd, input=bytes(passwd, 'utf-8'), stdout=subprocess.PIPE)
    if proc.returncode != 0:
        raise Exception("Error decrypting %s." % data_file.path)
    return proc.stdout


def _encrypt_bytes_to_data(data: bytes, data_file: 'File', passwd: str):
    # the data goes in on stdin, so the passphrase needs a pipe of its own
    passwd_read, passwd_write = os.pipe()
    try:
        os.write(passwd_write, bytes(passwd, 'utf-8'))
        os.close(passwd_write)
        cmd = ['gpg', '-a', '--yes', '--batch', '--no-tty', '--symmetric', *ENCRYPTION_ARGS,
               '--passphrase-fd', str(passwd_read), '--output', str(data_file.path)]
        proc = subprocess.run(cmd, input=data, pass_fds=(passwd_read,))
    finally:
        os.close(passwd_read)
    if proc.returncode != 0:
        raise Exception("Error encrypting %s." % data_file.path)


def _file_changed(file: 'File'):
    file.get_stats()
    return (file.stats[-1].st_mtime != file.stats[-2].st_mtime
            or file.stats[-1].st_size != file.stats[-2].st_size)


def edit_encrypted(data_file_path: PosixPath):
    data_file = File(path=data_file_path)
    data_file.get_stats()

    backup_file = _make_backup(data_file)
    temp_file = None

    try:
        temp_file = _initialize_temp(Path(TMP_ROOT))
        passwd = getpass.getpass()
        _decrypt_data_to_temp(data_file, temp_file, passwd)
        _augment(temp_file)
        _encrypt_temp_to_data(temp_file, data_file, passwd)
    except BaseException as e:  # also a signal or Ctrl-C arriving mid-encryption
        if _file_changed(data_file):
            shutil.copy(backup_file.path, data_file.path)
            warn("Restored encrypted file from backup.", UserWarning)
        raise e
    finally:
        _remove_temp(temp_file)
        os.remove(backup_file.path)


def _prompt_for_path():
    path = input('Enter path (default .):')
    if len(path) == 0:
        return '.'
    else:
        return path

def get_input_message():
    return getpass.getpass('Message:')


def _get_new_passphrase(prompt='Password: '):
    passwd = getpass.getpass(prompt)
    if getpass.getpass('Repeat password: ') != passwd:
        raise Exception("Passwords do not match.")
    return passwd

def generate_encrypted(data_file_path: PosixPath):
    if not data_file_path.parent.exists():
        data_file_path.parent.mkdir(exist_ok=True)
    
    data_file = File(data_file_path)
    msg = get_input_message()
    msg += '\n'
    passwd = _get_new_passphrase()
    temp_file = None

    try:
        temp_file = _initialize_temp(Path(TMP_ROOT))
        with temp_file.path.open(mode='w') as f:
            f.write(msg)
        _encrypt_temp_to_data(temp_file, data_file, passwd)
    except Exception as e:
        raise e
    finally:
        _remove_temp(temp_file)


def rekey(data_file_paths, allow_legacy=False):
    """Re-encrypt files that share one password under a new password, changing all of them or none

    With allow_legacy, old files without integrity protection are accepted; they are written back with it.
    """
    data_files = [File(path) for path in dict.fromkeys(data_file_paths)]
    old_passwd = getpass.getpass('Old password: ')
    # the plaintext is only ever held in memory; decrypting everything first means a wrong
    # password or an unreadable file stops us before any file is touched
    plaintexts = [_decrypt_data_to_bytes(data_file, old_passwd, allow_legacy) for data_file in data_files]
    new_passwd = _get_new_passphrase('New password: ')

    new_files = []
    try:
        for data_file, plaintext in zip(data_files, plaintexts):
            new_file = File(data_file.path.parent/(data_file.path.name + REKEY_SUFFIX))
            new_files.append(new_file)
            _encrypt_bytes_to_data(plaintext, new_file, new_passwd)
            if _decrypt_data_to_bytes(new_file, new_passwd) != plaintext:
                raise Exception("Rekeyed %s does not decrypt to its original contents." % data_file.path)
            shutil.copymode(data_file.path, new_file.path)
        for data_file, new_file in zip(data_files, new_files):
            os.replace(new_file.path, data_file.path)
    finally:
        for new_file in new_files:
            if new_file.path.exists():
                os.remove(new_file.path)
    print("Rekeyed %d file(s)." % len(data_files))


def _inspect(data_file: 'File'):
    """How a file was encrypted, read from its packet headers without the password

    Returns the cipher name, key-derivation hash name, iteration count and whether the data is integrity
    protected, or None if the file is not encrypted with a password.
    """
    # the empty passphrase cannot decrypt anything, and with no symkey cache gpg will not use a remembered one
    cmd = ['gpg', '--list-packets', '--batch', '--no-tty', '--no-symkey-cache', '--passphrase-fd', '0',
           '--', str(data_file.path)]
    proc = subprocess.run(cmd, input=b'', stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    packets = proc.stdout.decode(errors='replace')
    symkey = re.search(r'symkey enc packet: version \d+, cipher (\d+),.*? hash (\d+)', packets)
    if symkey is None:
        return None
    count = re.search(r'count (\d+)', packets)
    tags = [int(tag) for tag in re.findall(r'\btag=(\d+)', packets)]
    cipher, digest = int(symkey.group(1)), int(symkey.group(2))
    return (CIPHER_NAMES.get(cipher, 'cipher %d' % cipher), HASH_NAMES.get(digest, 'hash %d' % digest),
            int(count.group(1)) if count else None, any(tag in PROTECTED_DATA_TAGS for tag in tags))


def audit(data_file_paths):
    """Report how each file is encrypted and which need rekeying; True if none do

    Needs no password and changes nothing.
    """
    all_ok = True
    for path in data_file_paths:
        found = _inspect(File(path)) if Path(path).is_file() else None
        if found is None:
            print('%s: not a password-encrypted gpg file' % path)
            all_ok = False
            continue
        cipher, digest, count, protected = found
        details = '%s, key from %s%s, %s' % (cipher, digest, ' x%d' % count if count else '',
                                             'integrity protected' if protected else 'no integrity protection')
        if not protected:
            verdict, all_ok = 'rekey with --rekey --allow-legacy', False
        elif cipher not in QUANTUM_SAFE_CIPHERS:
            verdict, all_ok = 'rekey with --rekey', False
        else:
            verdict = 'ok'
        print('%s: %s: %s' % (path, details, verdict))
    return all_ok


# *** classes ***
class File:
    def __init__(self, path: PosixPath):
        self.path = path
        self.stats = []

    def get_stats(self):
        self.stats.append(os.stat(self.path))

    def mkdir(self, exist_ok=False, parents=False):
        parent = self.path.parent
        parent.mkdir(exist_ok=exist_ok, parents=parents)
