from pathlib import Path
from typing import Annotated

import typer

from apkscan import __version__
from apkscan.analyzer import analyzeApk
from apkscan.constants import DEFAULT_RULES_DIRECTORY
from apkscan.exceptions import InvalidApkError, InvalidRuleError

app = typer.Typer(help = "Statická analýza Android APK.", no_args_is_help = True)


@app.callback()
def main() -> None:
    pass


@app.command("version")
def showVersion() -> None:
    typer.echo(f"apkscan {__version__}")


@app.command("analyze")
def analyze(
    apkPath: Annotated[
        Path,
        typer.Argument(
            help = "Cesta k analyzovanému APK."
        )
    ],
    rulesDirectory: Annotated[
        Path,
        typer.Option(
            "--rules",
            help = "Složka s pravidly vzorů (YAML)."
        )
    ] = DEFAULT_RULES_DIRECTORY,
    outputPath: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help = "Soubor, do kterého se uloží JSON report. Bez něj se report vypíše."
        )
    ] = None
) -> None:
    try:
        report = analyzeApk(apkPath, rulesDirectory)
    except (FileNotFoundError, InvalidApkError, InvalidRuleError) as error:
        typer.echo("Chyba: " + str(error), err = True)
        raise typer.Exit(code = 1) from error

    reportJson = report.model_dump_json(indent = 2)

    if outputPath is None:
        typer.echo(reportJson)
    else:
        outputPath.write_text(reportJson, encoding = "utf-8")
        typer.echo("Report uložen do " + str(outputPath))
