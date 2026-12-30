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

def testAnalyzeDirectoryWithoutOutputPrintsSummary(tmp_path):
    (tmp_path / "broken.apk").write_text("tohle není apk")

    result = runner.invoke(app, ["analyze", str(tmp_path)])

    assert result.exit_code == 0
    assert "fileName;sha256;score;level;ruleIds;error" in result.stdout
    assert "broken.apk;" in result.stdout
    assert list(tmp_path.iterdir()) == [tmp_path / "broken.apk"]


def testAnalyzeDirectoryWithLimitAnalyzesOnlyFirstApks(tmp_path):
    (tmp_path / "a.apk").write_text("tohle není apk")
    (tmp_path / "b.apk").write_text("tohle není apk")
    (tmp_path / "c.apk").write_text("tohle není apk")

    result = runner.invoke(app, ["analyze", str(tmp_path), "--limit", "2"])

    assert result.exit_code == 0
    assert "a.apk;" in result.stdout
    assert "b.apk;" in result.stdout
    assert "c.apk;" not in result.stdout


def testAnalyzeDirectoryWithZeroLimitFails(tmp_path):
    result = runner.invoke(app, ["analyze", str(tmp_path), "--limit", "0"])

    assert result.exit_code == 2


def testAnalyzeDirectoryWithoutApkFilesFails(tmp_path):
    result = runner.invoke(app, ["analyze", str(tmp_path)])

    assert result.exit_code == 1
    assert "nejsou žádné APK" in result.output


def testAnalyzeDirectoryRecordsBrokenSampleAndContinues(tmp_path):
    samplesDirectory = tmp_path / "samples"
    samplesDirectory.mkdir()
    (samplesDirectory / "broken.apk").write_text("tohle není apk")
    outputDirectory = tmp_path / "out"

    result = runner.invoke(
        app,
        ["analyze", str(samplesDirectory), "--output", str(outputDirectory)]
    )

    summaryLines = (outputDirectory / "summary.csv").read_text(encoding = "utf-8-sig").splitlines()
    assert result.exit_code == 0
    assert summaryLines[0] == "fileName;sha256;score;level;ruleIds;error"
    assert summaryLines[1].startswith("broken.apk;")
    assert "není APK" in summaryLines[1]

def testAnalyzeWithoutYaraRulesFails(tmp_path):
    apkPath = tmp_path / "app.apk"
    apkPath.write_text("tohle není apk")
    emptyYaraDirectory = tmp_path / "yara"
    emptyYaraDirectory.mkdir()

    result = runner.invoke(app, ["analyze", str(apkPath), "--yara", str(emptyYaraDirectory)])

    assert result.exit_code == 1
    assert "YARA" in result.output
