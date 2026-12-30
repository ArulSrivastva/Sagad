# Run vhs docs/assets/demo.tape from the repository root with Go installed.
Output docs/assets/demo.gif
Set Shell "bash"
Set FontSize 20
Set Width 1140
Set Height 460
Set Framerate 12
Set TypingSpeed 65ms
Set Theme "Dracula"
Hide
Type "export PS1='$ '; cd examples/verify-broken-targets; set -o pipefail"
Enter
Type "verify() { bash $1/run.sh | grep -E '^(PHASE|HAPPY_PATH|IDEMPOTENT|CLIENT_RETRY|LATE_UNDO|ODD_INPUTS)' | cut -c1-49 | sed '1s@ TIM.*@@'; }"
Enter
Type "verify 01-honest >/dev/null"
Enter
Sleep 3s
Ctrl+L
Show
Type "# sagactl verify --torture: rollback does nothing"
Enter
Type "verify 02-lying-noop-undo; echo exit=$?"
Enter
Sleep 6s
Ctrl+L
Type "# Same checks with a working rollback"
Enter
Type "verify 01-honest; echo exit=$?"
Enter
Sleep 7s
