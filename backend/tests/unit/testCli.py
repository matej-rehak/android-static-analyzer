from typer.testing import CliRunner

from apkscan import __version__
from apkscan.cli import app

runner = CliRunner()


def testVersionWritePackageVersion():
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert __version__ in result.output


def testNoArgumentsShowsHelp():
    result = runner.invoke(app, [])

    assert result.exit_code == 2
    assert "Usage:" in result.output
    assert "version" in result.output

def testAnalyzeMissingFileFails(tmp_path):
    result = runner.invoke(app, ["analyze", str(tmp_path / "chybi.apk")])

    assert result.exit_code == 1
    assert "neexistuje" in result.output


def testAnalyzeNonApkFileFails(tmp_path):
    textFile = tmp_path / "text.apk"
    textFile.write_text("tohle není apk")

    result = runner.invoke(app, ["analyze", str(textFile)])

    assert result.exit_code == 1
    assert "není APK" in result.output
