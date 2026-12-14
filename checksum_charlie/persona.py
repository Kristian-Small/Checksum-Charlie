"""Charlie's personality. Used only for interactive console output, never for logs or JSON."""

ASCII_BANNER = r"""
   ___ _               _                      ___ _            _ _ _
  / __| |_  ___ _ _ __| |__  _ _ _ __  _ __  / __| |_  ___ _ _| | (_)___
 | (__| ' \/ -_) '_(_-< / / | ' \ '  \| '  \| (__| ' \/ -_) '_| | | / -_)
  \___|_||_\___|_| /__|_\_\_|_||_|_|_||_|_|_|\___|_||_\___|_| |_|_|_\___|
                 [ The Neighborhood File Integrity Watchdog ]
"""

MASCOT = """
     [DETECTIVE] CHECKSUM CHARLIE  Status: Tapping his notepad & patrolling the sectors.
     "Trust is good, but verification with a paper trail is better."
"""

PHRASES = {
    "TAMPER_DETECTED": "BURGLAR ALARM! Muddy boots all over this one.",
    "FILE_MISSING": "The file walked out the door and nobody saw it leave.",
    "FILE_UNREADABLE": "Locked door. I can't get a look inside.",
    "NEW_FILE": "A stranger moved into the neighborhood without registering.",
    "METADATA_CHANGED": "Same contents, but somebody touched the locks.",
    "LEDGER_INVALID": "My own notebook has been scribbled in. Do not trust it.",
    "FILE_RECOVERED": "Back to normal. Case reopened and closed again.",
    "LEDGER_RECOVERED": "Notebook checks out again.",
}
