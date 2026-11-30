PDF Prompt Injection Checker
=====================
## Download v1.0

| Platform | File |
|---|---|
| Windows x64 (no install) | [PDF_Injection_Checker_v1.0_win64.zip](https://github.com/Riwu1219/PDF-Prompt-Injection-Checker/releases/download/v1.0/PDF_Injection_Checker_v1.0_win64.zip) |
| macOS / Linux | [PDF_Injection_Checker_v1.0_macos_linux.zip](https://github.com/Riwu1219/PDF-Prompt-Injection-Checker/releases/download/v1.0/PDF_Injection_Checker_v1.0_macos_linux.zip) |

See the [release notes](https://github.com/Riwu1219/PDF-Prompt-Injection-Checker/releases/tag/v1.0) for details.

=====================

Finds text that is hidden from humans but still readable by software
(prompt-injection / canary tricks), plus structural red flags in PDF files.


What you see
------------
PDF_Injection_Checker.exe   Double-click to open the checker window.
README.md                   This file.

Support folders (leave them alone, they are needed):
_internal\                  Runtime files for the exe (keep next to the exe).
_extras\                    Source code, fallback launchers, screenshot.


Download (no Git needed)
------------------------
On the GitHub page click the green "Code" button -> "Download ZIP", unpack the
ZIP, then double-click PDF_Injection_Checker.exe. No Git and no Python needed.
The ZIP (or Release asset, when one is published) always contains the latest
build - keep the exe together with the _internal and _extras folders.

How to use (Windows, no extra installation)
-------------------------------------
1. Double-click PDF_Injection_Checker.exe - a window opens.
2. Click "Choose PDF file(s)…" or "Choose folder…", or drag a PDF onto the exe.
3. Results appear in the window: CLEAN or the list of findings with the hidden
   text it found. A JSON copy of each result is saved in reports\.
   "Open reports folder" opens reports\ directly in Windows Explorer.
   If Windows shows an explorer.exe error (0xc0000142) or nothing happens,
   the checker was started by a restricted launcher (an AI assistant window,
   an IDE, a download prompt). Close it and double-click
   PDF_Injection_Checker.exe in File Explorer instead - then the button opens
   Explorer normally. The folder path is copied either way, so it can be
   pasted into the Explorer address bar.
   If Windows blocks Explorer from this app, the same button shows the saved
   reports inside the window instead; "Reports…" opens that in-app list at
   any time, and "Copy path" copies the folder path for pasting into Explorer.

Nothing else is required: the exe is self-contained. Keep the two support
folders next to it (move the whole folder when copying the tool elsewhere).

If Windows shows "Windows protected your PC"
--------------------------------------------------------------------------
The exe is not code-signed, and files copied from the internet or another
computer carry a "downloaded" mark that makes SmartScreen warn about any
unfamiliar exe. First run only, do this:

  Click (More info), then (Run anyway).

If the PC has "Smart App Control" turned on,
Windows blocks every unsigned exe with no "Run anyway" option. In that case
turn Smart App Control off in Windows Security, or use the Python fallback:
python _extras\scripts\main.py (needs Python 3.8+).

To remove this warning for other people's PCs permanently, the exe would need
a real code-signing certificate (a paid certificate; self-signed does not help
on other machines).

Fallback if antivirus blocks the exe: run _extras\check_pdfs.bat (needs
Python 3.8+, no extra packages), or "python _extras\scripts\main.py".


How to use (macOS / Linux)
--------------------------
  python3 _extras/scripts/main.py              # checks every PDF in this folder
  python3 _extras/scripts/main.py file.pdf     # checks one file
  sh _extras/check_pdfs.sh                     # same as the first command

Requires Python 3.8+ (preinstalled on most Linux distributions; on macOS
install Apple's Command Line Tools once, or use any Python 3 you already have).


What it checks
--------------
1. Text drawn in the page-background colour (e.g. white text on white paper)
2. Tiny text (below 4 pt) and near-white grey text
3. Metadata carrying instruction wording, base64 blobs or invisible characters
4. Text placed outside the visible page box
5. Zero-width, bidi-control, tag and other invisible Unicode characters
6. Structural channels: hidden optional-content groups, JavaScript / OpenAction /
   Launch / embedded files, AA / XFA, risky annotation types, invisible render
   modes (Tr 3 and 7), fully transparent text, text painted over by a shape,
   text clipped away by the clipping path
Plus an instruction-wording keyword scan over the extracted text.


Findings vs notes
-----------------
Lines starting with [1]...[6] are real FINDINGS and make the file fail.
Lines starting with [note] are normal things (links, form fields, link
annotations, form XObjects) and do NOT make a file "dirty".

Verdicts: CLEAN / N FINDING(S).


Limits
------
- Image-only / scanned PDFs: the tool does not do OCR, so text that only exists
  inside pictures cannot be judged.
- Broken PDFs: the file is reported as [ERROR] and the run continues.
- This is a best-effort static check, not a guarantee.
