# Security tutor: how to use it

This tutor checks Python code for three kinds of mistake:

- **SQL injection**: user text can change a database command.
- **Command injection**: user text can run other programs.
- **Path traversal**: user text can reach files outside the folder.

It runs on your computer. It reads your code. It never runs your code.

## Run it on Windows

Use `py` instead of `python`. Run these commands in the `spiega-errore` folder.

1. **Scan** a file. It shows the findings and the path the data takes.

   ```
   py tutor.py scan path\to\your_file.py
   ```

2. **Guide** you through one file. It asks one question at a time. It offers a fix only when the fix is certainly correct.

   ```
   py tutor.py guide path\to\your_file.py
   ```

3. **Retest** you. A concept is ready for a retest 48 hours after you meet it. You type a whole safe program, then a line with only `END`.

   ```
   py tutor.py retest
   ```

4. **Report** your numbers: mistakes, fixes and retests.

   ```
   py tutor.py report
   ```

In `guide`, a fix is written to your file only if you type `yes` after you see the change.

## What stays local

- The tutor does not use the network.
- Scanned code is read, never run.
- Memory is saved in one file: `.spiega_errore_memory.json` in your user folder. You can change the place with the environment variable `SPIEGA_ERRORE_MEMORY`.
- The memory file holds only the concept (sql, command or path), the rule code, the date and the retest result. It never holds your code, file names or secrets.

## Turn on the Claude Code hook (optional)

The hook checks a Python file after Claude Code edits or writes it. It is off until you add it.

1. Open `docs/claude-hook.example.json`.
2. Replace `PATH/TO` with the real path to the `spiega-errore` folder.
3. Copy the `hooks` part into your project file `.claude/settings.json`. Keep any settings that are already there.

If a changed `.py` file has findings, the hook sends the findings back to the Claude Code session. Other file types are ignored.

## Honest limits

- The tutor only checks SQL, command and path problems.
- It checks one file at a time. It does not follow data between files.
- The automatic fix is narrow. It covers only some SQL and command cases. It never fixes path traversal. For path problems, you change the code yourself.
- A clean result does not prove that code is safe. It only means the tutor found no problem of these three kinds.
- No real users have tested this tutor yet.
