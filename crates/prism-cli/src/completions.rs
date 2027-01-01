//! Shell completion generators for `bash`, `zsh`, `fish`, and `powershell`.

use std::process::ExitCode;

const SUBCOMMANDS: &str = "scan init fix badge suite self-audit sca logs db av archive watch c-audit policy-check test-env storage correlate root-causes accuracy doctor bench system analyzers baseline math graph git-scan diff import-sarif completions mcp ui desktop version help";

pub(crate) fn cmd_completions(args: &[String]) -> ExitCode {
    let Some(shell) = args.first().map(|s| s.to_ascii_lowercase()) else {
        eprintln!("Usage: prism completions <bash|zsh|fish|powershell>");
        return ExitCode::from(2);
    };

    match shell.as_str() {
        "bash" => {
            println!(
                "_prism_complete() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )\n}}\ncomplete -F _prism_complete prism",
                SUBCOMMANDS
            );
            ExitCode::SUCCESS
        }
        "zsh" => {
            println!(
                "#compdef prism\n_prism() {{\n  local -a cmds\n  cmds=({})\n  _describe 'command' cmds\n}}\ncompdef _prism prism",
                SUBCOMMANDS
            );
            ExitCode::SUCCESS
        }
        "fish" => {
            for cmd in SUBCOMMANDS.split_whitespace() {
                println!(
                    "complete -c prism -f -n '__fish_use_subcommand' -a '{}'",
                    cmd
                );
            }
            ExitCode::SUCCESS
        }
        "powershell" | "pwsh" => {
            let list = SUBCOMMANDS
                .split_whitespace()
                .map(|c| format!("'{}'", c))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "Register-ArgumentCompleter -Native -CommandName prism -ScriptBlock {{\n  param($wordToComplete)\n  @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n}}",
                list
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!(
                "Unsupported shell '{}'. Choose bash, zsh, fish, or powershell.",
                other
            );
            ExitCode::from(2)
        }
    }
}
