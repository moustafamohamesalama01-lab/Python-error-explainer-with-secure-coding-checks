"use strict";
// Shows the findings of diagnostica.py as VS Code diagnostics.
// The settings have "machine" scope, so a downloaded project cannot choose
// which program gets run.

const vscode = require("vscode");
const path = require("path");
const { execFile } = require("child_process");

function check(document, collection) {
  if (document.languageId !== "python" || document.uri.scheme !== "file") return;
  const settings = vscode.workspace.getConfiguration("spiegaErrore");
  const folder = settings.get("folder");
  if (!folder || !path.isAbsolute(folder)) {
    vscode.window.setStatusBarMessage("spiega-errore: set spiegaErrore.folder in Settings", 5000);
    return;
  }
  const script = path.join(folder, "diagnostica.py");
  execFile(
    settings.get("python"),
    ["-I", script, document.uri.fsPath],
    { timeout: 20000, cwd: folder, windowsHide: true },
    (error, stdout) => {
      let findings;
      try {
        findings = JSON.parse(stdout);
      } catch (e) {
        collection.delete(document.uri);
        vscode.window.setStatusBarMessage("spiega-errore: could not check this file", 5000);
        return;
      }
      collection.set(
        document.uri,
        findings.map((f) => {
          const line = Math.min(Math.max(f.line - 1, 0), document.lineCount - 1);
          const item = new vscode.Diagnostic(
            document.lineAt(line).range,
            f.message,
            vscode.DiagnosticSeverity.Warning
          );
          item.source = "spiega-errore";
          item.code = f.rule;
          return item;
        })
      );
    }
  );
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("spiega-errore");
  context.subscriptions.push(
    collection,
    vscode.workspace.onDidSaveTextDocument((d) => check(d, collection)),
    vscode.workspace.onDidOpenTextDocument((d) => check(d, collection)),
    vscode.workspace.onDidCloseTextDocument((d) => collection.delete(d.uri)),
    vscode.commands.registerCommand("spiegaErrore.check", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) check(editor.document, collection);
    })
  );
  vscode.workspace.textDocuments.forEach((d) => check(d, collection));
}

module.exports = { activate, deactivate() {} };
