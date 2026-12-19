"""Detector requirements: checking them, skipping detectors without them, installing them."""
import subprocess
import sys

import pytest

import detection.detectors
import main
from detection import detector_requirements as dr
from detection import evaluate as ev
from detection.detector_base.detector_base import Detector
from scripts import install_detectors as installer

DETECTOR = """
from detection.detector_base.detector_base import Detector
{extra}

class {name}(Detector):
    def detect(self, logline):
        pass
"""


@pytest.fixture
def add_detector(tmp_path, monkeypatch):
    """Create importable detectors in a temporary detector directory (``add_detector.path``)."""
    monkeypatch.setattr(detection.detectors, '__path__', [str(tmp_path)])
    before = set(sys.modules)

    def add(name, requirements=None, extra=""):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "detector.py").write_text(DETECTOR.format(name=name, extra=extra))
        if requirements is not None:
            (folder / "requirements.txt").write_text(requirements)
        return folder

    add.path = tmp_path
    yield add
    for module in set(sys.modules) - before:
        if module.startswith('detection.detectors.'):
            del sys.modules[module]


# --- Reading and checking requirements.txt ------------------------------------------------------

def test_no_requirements_file_means_no_requirements(tmp_path):
    assert dr.missing_requirements(tmp_path) == []
    assert dr.installed_versions(tmp_path) == {}


@pytest.mark.parametrize('line, problems', [
    ('tldextract', []),
    ('TLDExtract>=1  # a comment', []),
    ('tldextract>=1 --hash=sha256:abc', []),
    ('tldextract @ https://example.com/tldextract.zip', []),
    ('tldextract==0.0.1', ['tldextract==0.0.1 (installed: %s)' % dr.version('tldextract')]),
    ('no-such-package-xyz>=2', ['no-such-package-xyz>=2 (not installed)']),
    ('no-such-package-xyz @ https://example.com/x.zip', ['no-such-package-xyz (not installed)']),
    ('no-such-package-xyz; python_version < "3"', []),
    ('', []),
    ('# no-such-package-xyz', []),
    ('-r other.txt', []),
    ('--index-url https://example.com/simple', []),
    ('./detection/detectors/X/extension', []),
    ('git+ssh://git@example.com/x.git', []),
])
def test_missing_requirements(tmp_path, line, problems):
    (tmp_path / "requirements.txt").write_text(line + "\n")
    assert dr.missing_requirements(tmp_path) == problems


def test_invalid_requirement_is_an_error(tmp_path):
    (tmp_path / "requirements.txt").write_text("not a requirement\n")
    with pytest.raises(ValueError):
        dr.missing_requirements(tmp_path)


# --- load_detectors() ----------------------------------------------------------------------------

@pytest.mark.parametrize('listed', [True, False])
def test_detectors_with_missing_packages_are_skipped_and_reported(add_detector, listed):
    add_detector('ReqGood', 'tldextract\n')
    add_detector('ReqMissing', 'no-such-package-xyz\n', extra="raise AssertionError('must not be imported')")
    add_detector('ReqUndeclared', extra="import no_such_module_xyz.sub")
    skipped = {}
    names = ['ReqGood', 'ReqMissing', 'ReqUndeclared'] if listed else None
    loaded = ev.load_detectors(add_detector.path, names, skipped=skipped)
    assert [type(d).__name__ for d in loaded] == ['ReqGood']
    assert skipped == {'ReqMissing': ['no-such-package-xyz (not installed)'],
                       'ReqUndeclared': ['module no_such_module_xyz (not installed)']}


@pytest.mark.parametrize('requirements, extra', [
    (None, "raise RuntimeError('broken')"),
    (None, "import detection.no_such_module"),      # a bug in the detector, not a missing package
    (None, "from detection import no_such_name"),
    ("not a requirement\n", ""),
])
def test_other_failures_still_abort(add_detector, requirements, extra):
    add_detector('ReqBroken', requirements, extra)
    skipped = {}
    with pytest.raises(RuntimeError, match='ReqBroken'):
        ev.load_detectors(add_detector.path, ['ReqBroken'], skipped=skipped)
    assert skipped == {}


def test_unknown_detector_still_aborts(add_detector):
    with pytest.raises(RuntimeError, match='NoSuchDetector'):
        ev.load_detectors(add_detector.path, ['NoSuchDetector'], skipped={})


def test_missing_packages_abort_without_skipped(add_detector):
    add_detector('ReqMissing', 'no-such-package-xyz\n')
    with pytest.raises(RuntimeError, match='ReqMissing'):
        ev.load_detectors(add_detector.path, ['ReqMissing'])


# --- Confirmation and metadata in main.py ---------------------------------------------------------

SKIPPED = {'A': ['x (not installed)'], 'B': ['y==1 (installed: 2)']}


def confirm(monkeypatch, answer, detectors=('loaded',), skipped=SKIPPED):
    """Run confirm_skipped_detectors(); return (questions asked, run report)."""
    asked = []
    monkeypatch.setattr(main, 'ask_yes_no', lambda question: asked.append(question) or answer)
    report = main.start_run_report({})
    try:
        main.confirm_skipped_detectors(skipped, list(detectors), report)
    finally:
        confirm.asked = asked
    return asked, report


def test_nothing_skipped_asks_nothing(results_dir, monkeypatch):
    asked, report = confirm(monkeypatch, False, skipped={})
    assert asked == [] and report.state['warnings'] == []


def test_confirmed_run_continues_with_warnings(results_dir, monkeypatch):
    asked, report = confirm(monkeypatch, True)
    texts = [w['text'] for w in report.state['warnings']]
    assert len(asked) == 1
    assert any('A' in t and 'x (not installed)' in t for t in texts)
    assert any('B' in t and 'y==1 (installed: 2)' in t for t in texts)


def test_declined_run_aborts(results_dir, monkeypatch):
    with pytest.raises(main.RunAborted, match='A, B'):
        confirm(monkeypatch, False)


def test_no_detector_left_aborts_without_asking(results_dir, monkeypatch):
    with pytest.raises(main.RunAborted, match='no detector left'):
        confirm(monkeypatch, True, detectors=())
    assert confirm.asked == []


def test_versions_of_declared_packages_by_detector(add_detector, monkeypatch):
    add_detector('ReqGood', 'tldextract\n')
    add_detector('ReqNone')
    monkeypatch.setattr(main, 'DETECTOR_PATH', add_detector.path)

    class Builtin(Detector):  # not from detection/detectors, like RulesSuspicious
        def detect(self, logline):
            pass

    loaded = ev.load_detectors(add_detector.path) + [Builtin()]
    assert main.detector_libraries(loaded) == {'ReqGood': {'tldextract': dr.version('tldextract')}}


# --- scripts/install_detectors.py -----------------------------------------------------------------

@pytest.fixture
def pip_calls(add_detector, monkeypatch):
    """Two detectors with and one without requirements; records pip calls instead of running them."""
    add_detector('ReqA', 'a\n')
    add_detector('ReqB', 'b\n')
    add_detector('ReqNone')
    calls = []

    def run(command, cwd=None):
        calls.append((command, cwd))
        return subprocess.CompletedProcess(command, 3)

    monkeypatch.setattr(installer, 'PROJECT_ROOT', add_detector.path)
    monkeypatch.setattr(installer, 'DETECTOR_PATH', add_detector.path)
    monkeypatch.setattr(installer, 'CONFIG_PATH', add_detector.path / 'config.yaml')
    monkeypatch.setattr(installer.subprocess, 'run', run)
    return calls


def files_of(command):
    return [command[i + 1] for i, arg in enumerate(command) if arg == '-r']


def test_installer_resolves_framework_and_detectors_in_one_pip_call(pip_calls, add_detector):
    root = add_detector.path
    assert installer.main(['ReqA', 'ReqB', 'ReqNone', '--dry-run']) == 3  # pip's exit code
    (command, cwd), = pip_calls
    assert command[:5] == [sys.executable, '-m', 'pip', 'install', '--dry-run'] and cwd == root
    assert files_of(command) == [str(root / 'requirements.txt'), str(root / 'ReqA' / 'requirements.txt'),
                                 str(root / 'ReqB' / 'requirements.txt')]


@pytest.mark.parametrize('config, installed', [
    (None, ['ReqA', 'ReqB']),
    ('detectors:\n', ['ReqA', 'ReqB']),
    ('detectors:\n  active: ["ReqB"]\n', ['ReqB']),
    ('detectors:\n  active: ["ReqNone"]\n', []),
    ('detectors:\n  active: []\n', []),
])
def test_installer_defaults_to_the_active_detectors(pip_calls, add_detector, config, installed):
    if config is not None:
        (add_detector.path / 'config.yaml').write_text(config)
    installer.main([])
    files = files_of(pip_calls[0][0])[1:] if pip_calls else []
    assert files == [str(add_detector.path / name / 'requirements.txt') for name in installed]


def test_installer_rejects_unknown_detectors(pip_calls):
    with pytest.raises(SystemExit):
        installer.main(['NoSuchDetector'])
    assert pip_calls == []
