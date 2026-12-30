import csv
import io
from pathlib import Path
from typing import Annotated

import typer

from apkscan import __version__
from apkscan.analyzer import AnalysisRules, analyzeApk
from apkscan.constants import (
    DEFAULT_RULES_DIRECTORY,
    DEFAULT_YARA_DIRECTORY,
    SUMMARY_COLUMNS,
    SUMMARY_DECIMAL_SEPARATOR,
    SUMMARY_DELIMITER,
    SUMMARY_FILE_NAME,
)
from apkscan.exceptions import InvalidApkError, InvalidRuleError
from apkscan.report import reportToJson
from apkscan.rules import loadRules
from apkscan.scanner import loadYaraRules

app = typer.Typer(help = "Statická analýza Android APK.", no_args_is_help = True)


@app.callback()
def main() -> None:
    pass


@app.command("version")
def showVersion() -> None:
    typer.echo(f"apkscan {__version__}")


@app.command("analyze")
def analyze(
    inputPath: Annotated[
        Path,
        typer.Argument(
            help = "Cesta k APK, nebo ke složce s APK soubory."
        )
    ],
    rulesDirectory: Annotated[
        Path,
        typer.Option(
            "--rules",
            help = "Složka s pravidly vzorů (YAML)."
        )
    ] = DEFAULT_RULES_DIRECTORY,
    yaraDirectory: Annotated[
        Path,
        typer.Option(
            "--yara",
            help = "Složka s YARA pravidly (.yar)."
        )
    ] = DEFAULT_YARA_DIRECTORY,
    outputPath: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help = "U souboru: kam uložit JSON report. "
            + "U složky: kam uložit reporty a souhrn summary.csv. Bez něj se výsledek vypíše."
        )
    ] = None,
    limit: Annotated[
        int | None,
        typer.Option(
            "--limit",
            min = 1,
            help = "U složky: kolik prvních APK analyzovat (podle názvu souboru)."
        )
    ] = None
) -> None:
    try:
        analysisRules = AnalysisRules(
            patternRules = loadRules(rulesDirectory),
            yaraRules = loadYaraRules(yaraDirectory)
        )
    except InvalidRuleError as error:
        typer.echo("Chyba: " + str(error), err = True)
        raise typer.Exit(code = 1) from error

    if inputPath.is_dir():
        analyzeApkDirectory(inputPath, outputPath, analysisRules, limit)
    else:
        analyzeSingleApk(inputPath, outputPath, analysisRules)


def analyzeSingleApk(apkPath: Path, outputPath: Path | None, analysisRules: AnalysisRules) -> None:
    try:
        report = analyzeApk(apkPath, analysisRules)
    except (FileNotFoundError, InvalidApkError) as error:
        typer.echo("Chyba: " + str(error), err = True)
        raise typer.Exit(code = 1) from error

    reportJson = reportToJson(report)

    if outputPath is None:
        typer.echo(reportJson)
    else:
        outputPath.write_text(reportJson, encoding = "utf-8")
        typer.echo("Report uložen do " + str(outputPath))


def analyzeApkDirectory(
    inputDirectory: Path,
    outputDirectory: Path | None,
    analysisRules: AnalysisRules,
    limit: int | None
) -> None:
    apkPaths = sorted(inputDirectory.glob("*.apk"))
    if len(apkPaths) == 0:
        typer.echo("Chyba: ve složce " + str(inputDirectory) + " nejsou žádné APK.", err = True)
        raise typer.Exit(code = 1)

    if limit is not None:
        apkPaths = apkPaths[:limit]

    if outputDirectory is not None:
        outputDirectory.mkdir(parents = True, exist_ok = True)
    summaryRows: list[dict[str, str]] = []
    errorCount = 0

    for index, apkPath in enumerate(apkPaths, start = 1):
        typer.echo("[" + str(index) + "/" + str(len(apkPaths)) + "] " + apkPath.name, err = True)

        # Jeden rozbitý vzorek nesmí zastavit analýzu celé složky, proto se zachytí jakákoli chyba.
        try:
            report = analyzeApk(apkPath, analysisRules)
        except Exception as error:
            errorCount += 1
            summaryRows.append(
                {
                    "fileName": apkPath.name,
                    "sha256": "",
                    "score": "",
                    "level": "",
                    "ruleIds": "",
                    "error": str(error)
                }
            )
            continue

        if outputDirectory is not None:
            reportPath = outputDirectory / (report.apk.sha256 + ".json")
            reportPath.write_text(reportToJson(report), encoding = "utf-8")

        ruleIds: list[str] = []
        for finding in report.findings:
            ruleIds.append(finding.ruleId)

        summaryRows.append(
            {
                "fileName": apkPath.name,
                "sha256": report.apk.sha256,
                "score": str(report.risk.score).replace(".", SUMMARY_DECIMAL_SEPARATOR),
                "level": report.risk.level.value,
                "ruleIds": " ".join(ruleIds),
                "error": ""
            }
        )

    summaryText = io.StringIO()

    writer = csv.DictWriter(
        summaryText,
        fieldnames = SUMMARY_COLUMNS,
        delimiter = SUMMARY_DELIMITER,
        lineterminator = "\n"
    )

    writer.writeheader()

    for row in summaryRows:
        writer.writerow(row)

    analyzedCount = len(apkPaths) - errorCount
    resultMessage = "Hotovo: analyzováno " + str(analyzedCount) + ", chyb " + str(errorCount) + "."

    if outputDirectory is None:
        typer.echo(summaryText.getvalue(), nl = False)
        typer.echo(resultMessage, err = True)
    else:
        summaryPath = outputDirectory / SUMMARY_FILE_NAME
        summaryPath.write_text(summaryText.getvalue(), encoding = "utf-8-sig")
        typer.echo(resultMessage + " Souhrn: " + str(summaryPath), err = True)
