"""What the scripted computers of `setup_isolate_interop.py` share."""
import contextlib
import os
import re
import stat


def files_below(folder, skip=(), change=None):
    """Every file with its mode, content and access lists."""
    found = {}
    for path in sorted(folder.rglob('*')):
        name = str(path.relative_to(folder))
        if any(re.search(pattern, name) for pattern in skip):
            continue
        info = path.lstat()
        value = [oct(info.st_mode)]
        if path.is_symlink():
            value.append(os.readlink(path))
        elif stat.S_ISREG(info.st_mode):
            value.append(path.read_bytes().decode('utf-8', 'backslashreplace'))
        if not path.is_symlink():
            value += [f'{key}: {os.getxattr(path, key).hex()}' for key in sorted(os.listxattr(path)) if 'posix_acl' in key]
        found[name] = value
    return found


class Crash(Exception):
    """The other implementation stopped with an error that it does not handle: there is nothing to compare with."""


@contextlib.contextmanager
def crashes():
    try:
        yield
    except Exception as error:
        raise Crash(f'{type(error).__name__}: {error}') from error


def load(kind):
    if kind == 'setup':
        import setup_cases
        return setup_cases
    if kind == 'isolate-windows':
        import isolate_windows_cases
        return isolate_windows_cases
    import isolate_cases
    isolate_cases.choose(macos=kind == 'isolate-macos')
    return isolate_cases
