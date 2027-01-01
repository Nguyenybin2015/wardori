# Renders the 60-second demo with https://github.com/charmbracelet/vhs
# Run from the repository root: vhs docs/demo/wardori-60s.tape
# The commands run for real; see docs/demo/README.md for what they need.
Output docs/demo/wardori-60s.gif

Require bash
Require wardori

Set Shell "bash"
Set FontSize 16
Set Width 1400
Set Height 900
Set TypingSpeed 40ms
Set Padding 20

Type "docs/demo/run-60s-demo.sh"
Enter
# The last line of the third beat. The run fails here if a beat stopped early.
Wait+Screen@120s /Post-Fix Coverage Receipt/
Sleep 15s
