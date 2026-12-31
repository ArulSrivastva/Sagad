# Charm VHS tape for generating assets/demo.gif
# Regenerate locally with: vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 680
Set Theme "Catppuccin Mocha"
Set Padding 24
Set TypingSpeed 45ms

Type "sagactl demo"
Sleep 500ms
Enter

# Pause on the S0 -> S1 -> S2 lying-undo diff and honest-undo pass
Sleep 6s
