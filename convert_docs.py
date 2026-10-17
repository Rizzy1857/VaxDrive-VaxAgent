import subprocess
import os

files = [
    ("docs/ONBOARDING.md", "ONBOARDING & SENIOR ENGINEER TRAPS"),
    ("docs/HARDWARE_REQUIREMENTS.md", "HARDWARE REQUIREMENTS"),
    ("docs/IncidentRunbook.md", "INCIDENT RESPONSE RUNBOOK"),
    ("docs/HardeningChecklist.md", "HARDENING CHECKLIST")
]

latex_content = "\\newpage\n\\appendix\n"

for path, title in files:
    if os.path.exists(path):
        # We want to change the top-level header to match our desired title if needed, 
        # or just let pandoc do it. But pandoc's top level is \section.
        # Let's run pandoc: pandoc docs/ONBOARDING.md -f markdown -t latex --top-level-division=section
        result = subprocess.run(
            ['pandoc', path, '-f', 'markdown', '-t', 'latex', '--top-level-division=section'],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            latex_content += f"% --- {title} ---\n"
            latex_content += result.stdout + "\n\n"
        else:
            print(f"Error converting {path}: {result.stderr}")

with open("appendices.tex", "w") as f:
    f.write(latex_content)

print("Conversion complete.")
